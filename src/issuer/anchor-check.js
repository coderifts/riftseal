// A horgonyzáskori benyújtás kibocsátói ellenőrzése (MIP-PROTO-44, MIP-PROTO-13, MIP-OBJ-26): az utolsó horgonyzott
// E_anchor-tól a (store_root, writer_epoch) párokból újraszámolt fejlánc, számláló-értékenként pontosan egy hármas, a
// gyökerek a leveleken, a konzisztencia az előző horgonyhoz, az `attempted_at`-korlátok, a COMMITTED utáni REJECTED és a
// bizonyíték nélküli wire_mismatch; a COMMITTED-nyilvántartás bejegyzései a COMMITTED levelekből a receipttel.
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';
import { validateRecord, recordBytes } from '../store/soft/record.js';
import { mth, isConsistent } from '../store/soft/merkle.js';
import { recomputeChain } from '../store/soft/soft-tpm.js';
import { verifySoftHead } from '../store/soft/head.js';
import { checkTpmHead } from './tpm-registration.js';
import { anchorHead } from './anchor-tsa.js';
import { digest } from '../digest.js';
import { TYP } from './constants.js';
import { verifyEvidence } from './evidence.js';
import { bindingKey, bindingState } from './bindings.js';

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function checkHead(iss, st, sub) {
  const h = sub.head;
  if (!same(sub.counterId, st.counterId) || !same(sub.chainId, st.chainId) || !same(h.counterId, st.counterId) || !same(h.chainId, st.chainId)) return 'a fej nem a regisztrált fogyasztási pont tárából való (counter_id, chain_id; MIP-PROTO-13)';
  const nonce = iss.anchorNonces.get(sub.storeId);
  if (!nonce || !same(h.nonce, nonce)) return 'a fej nem a kibocsátó friss nonce-ára szól (MIP-PROTO-44)';
  if (st.attesting) {
    // a mutációs fejek sorrendben (nonce nélkül), majd a horgonyzáskori fej a kibocsátói nonce-szal (MIP-PROTO-44)
    for (const t of sub.triples) { const e = checkTpmHead(st, t.head); if (e) return e; }
    return checkTpmHead(st, h, { nonce });
  }
  if (!verifySoftHead(h, iss.executorKeyFor(st).key)) return 'érvénytelen fej-aláírás';
  return null;
}

/** Fejlánc és gyökerek: bármely eltérés kompromittálás (MIP-PROTO-44). */
function checkTriples(st, sub, data) {
  const prev = st.lastAnchor;
  const t = sub.triples;
  const counters = t.map((x) => x.counter);
  const expected = Array.from({ length: sub.head.counter - prev.counter }, (_, i) => prev.counter + 1 + i);
  if (counters.length !== expected.length || counters.some((c, i) => c !== expected[i])) return 'a számláló-értékenként pontosan egy hármas feltétel bukik (hiányzó vagy többlet hármas)';
  let e = prev.chain;
  for (const x of t) {
    e = recomputeChain(e, [{ storeRoot: x.storeRoot, writerEpoch: x.writerEpoch }]);
    if (!same(e, x.chain)) return 'az újraszámolt fejlánc nem egyezik a tanúsított E-vel';
    if (!same(mth(data.slice(0, x.size)), x.storeRoot)) return 'a hármas store_root-ja a levelekből nem számolható (a gyökerek egymáshoz nem konzisztensek)';
  }
  if (!same(e, sub.head.chain)) return 'az újraszámolt fejlánc nem egyezik a horgonyzott fej E-jével';
  return null;
}

function checkSemantics(all, fresh) {
  const byJti = new Map();
  for (const r of all) {
    if (!r.get('jti')) continue;
    const k = hex(r.get('jti'));
    const prev = byJti.get(k);
    if (prev === 'COMMITTED' && r.get('state') === 'REJECTED') return 'COMMITTED utáni REJECTED levél ugyanarra a jti-re';
    byJti.set(k, prev === 'COMMITTED' ? prev : r.get('state'));
  }
  for (const r of fresh) {
    if (r.get('state') === 'REJECTED' && r.get('reason') === 'wire_mismatch' && r.get('wire_evidence_hash') === null) return 'wire_evidence_hash nélküli wire_mismatch REJECTED (MIP-WIRE-8)';
  }
  return null;
}

function attemptedBounds(iss, st, fresh, now) {
  const out = [];
  for (const r of fresh) {
    if (!r.get('jti')) continue;
    const p = iss.permits.get(hex(r.get('jti')));
    const at = r.get('attempted_at');
    if (at > now) out.push([r, 'az attempted_at későbbi a rekordot tartalmazó fej horgony-idejénél (MIP-OBJ-26)']);
    else if (at < st.lastAnchor.time || (p && at < p.issuedAt)) out.push([r, 'visszadátumozott attempted_at (MIP-OBJ-26)']);
  }
  return out;
}

function commitEntry(iss, st, sub, r) {
  const jti = hex(r.get('jti'));
  const p = iss.permits.get(jti);
  const key = bindingKey(r.get('package_digest'), r.get('binding_index'));
  const b = bindingState(iss, key);
  const receipt = sub.receipts?.get(jti);
  let rp = null;
  try { rp = decode(coseVerify(receipt, iss.executorKeyFor(st).key, { expectedTyp: TYP.receipt }).payload); } catch { rp = null; }
  if (!rp) return { jti, entry: false, why: 'a receipt aláírása nem a végrehajtó regisztrált kulcsáé' };
  if (!p || !same(rp.get('package_digest'), p.packageDigest) || rp.get('binding_index') !== p.bindingIndex || !same(r.get('package_digest'), p.packageDigest) || r.get('binding_index') !== p.bindingIndex) {
    return { jti, entry: false, why: 'a fej-levél package_digest-je vagy binding_index-e nem a Permitben aláírt' };
  }
  if (!p.activated) {
    Object.assign(b, { reconciling: true, reconcileReason: 'a COMMITTED levél jti-je az aktiválási nyilvántartásban nem szerepel' });
    iss.alert('committed_without_activation', { jti });
    return { jti, entry: false, why: 'reconciling' };
  }
  if (rp.get('outcome') === 'UNCERTAIN') {
    Object.assign(b, { reconciling: true, reconcileReason: 'outcome: UNCERTAIN' });
    return { jti, entry: false, why: 'uncertain' };
  }
  b.committed = { jti, storeId: sub.storeId, anchorIndex: iss.registries.anchors.size };
  iss.registries.committed.append(new Map([['binding', key], ['jti', jti], ['store_id', sub.storeId]]));
  p.closed = true;
  return { jti, entry: true };
}

/** A cél fajtája a Permit target_scope-jából (MIP-OBJ-40): DB-célon bizonyítékos felszabadítás nincs. */
export function targetKindOf(p) {
  const ts = p?.payload.get('target_scope');
  if (!ts) return 'unknown';
  if (ts.has('dsn_hash')) return 'db';
  if (ts.has('provider')) return 'provider';
  return 'git';
}

function evidenceFrees(iss, st, sub, r, p) {
  const h = r.get('wire_evidence_hash');
  if (!h || !p) return false;
  const pre = (sub.evidence ?? []).find((e) => same(digest('input', e), h));
  if (!pre) return false;
  const first = [...st.leafRecords, ...sub.records]
    .filter((x) => x.get('jti') && same(x.get('package_digest'), r.get('package_digest')) && x.get('binding_index') === r.get('binding_index'))
    .reduce((m, x) => Math.min(m, x.get('attempted_at')), Infinity);
  return verifyEvidence(iss, { evidence: pre, reason: r.get('reason'), record: r, targetKind: targetKindOf(p), firstAttemptedAt: first });
}

function applyRecords(iss, st, sub, fresh, flagged) {
  const result = { committed: [], reconciling: [] };
  for (const [r, why] of flagged) {
    Object.assign(bindingState(iss, bindingKey(r.get('package_digest'), r.get('binding_index'))), { reconciling: true, reconcileReason: why });
    result.reconciling.push(hex(r.get('jti')));
  }
  for (const r of fresh) {
    if (!r.get('jti') || flagged.some(([x]) => x === r)) continue;
    const jti = hex(r.get('jti'));
    const p = iss.permits.get(jti);
    if (p) p.anchored = true;
    const b = bindingState(iss, bindingKey(r.get('package_digest'), r.get('binding_index')));
    const state = r.get('state');
    if (state === 'COMMITTED') result.committed.push(commitEntry(iss, st, sub, r));
    if (state === 'RECONCILING') { Object.assign(b, { reconciling: true, reconcileReason: 'RECONCILING levél' }); result.reconciling.push(jti); }
    if (state === 'REJECTED' && r.get('reason') === 'store_conflict') iss.revoke(jti);
    else if (state === 'REJECTED') {
      const freed = evidenceFrees(iss, st, sub, r, p);
      b.hold = freed ? null : { jti, until: (p?.notAfter ?? 0) + iss.policy.payload.get('anchor_grace') };
      b.released = false;
      if (p) p.closed = true;
    }
  }
  return result;
}

/**
 * A PROTO-42 tartaléka: a fogyasztó aktiválással aktivált, de az aktiválást követő második horgonyzásig fej (levél) nélkül
 * maradt jti-t a kibocsátó visszavonja (a pillanatkép-bejegyzés okot nem hordoz), és a tulajdonosnak riasztás megy.
 */
function fallbackRevocation(iss, storeId) {
  for (const p of iss.permits.values()) {
    if (!p.activated || p.anchored || p.storeId !== storeId || iss.revokedJtis.has(p.jtiHex)) continue;
    p.anchorsSinceActivation = (p.anchorsSinceActivation ?? 0) + 1;
    if (p.anchorsSinceActivation >= 2) {
      iss.revoke(p.jtiHex);
      iss.alert('fallback_revocation', { jti: p.jtiHex, store_id: storeId });
    }
  }
}

/**
 * Attesztáló tárnál a horgonyzott fej RFC 3161 horgonya (MIP-PROTO-44, MIP-OBJ-28); a TSA kiesése a MIP-PROTO-30
 * dokumentált felfüggesztése: a fej elfogadott, de horgonyozatlan, és nincs RECONCILING.
 */
function anchorHeadWithTsa(iss, st, head, now) {
  if (!iss.tsa || !st.attesting) return {};
  try {
    const a = anchorHead(iss, iss.tsa, head, now);
    st.lastAnchor.time = a.time;
    st.tsaAnchors = [...(st.tsaAnchors ?? []), a];
    return { tsa: { time: a.time } };
  } catch {
    return { unanchored: true };
  }
}

/**
 * P9 (MIP-GIT-17): a bukás-jelentéses kötések horgonyzáskori végkimenete e tár leveleiből. ATTEMPTED (vagy utána COMMITTED /
 * RECONCILING) levél REJECTED nélkül → kompromittálás (MIP-PROTO-44), a writer_epoch visszavonva; REJECTED levél → a REJECTED
 * levél szabálya (a kötés a Permit lejáratáig foglalt); levél nélkül → a kötés szabad. Mellékhatás nélkül dönt:
 * @returns { violation: a kompromittálás oka vagy null, resolved: a feloldandó kötések (csak elfogadott benyújtás után alkalmazva) }
 */
function failureReportAtAnchor(iss, st, all) {
  const resolved = [];
  for (const b of iss.bindings.values()) {
    const fr = b.failureReport;
    if (!fr) continue;
    const p = iss.permits.get(fr.jti);
    if (p?.storeId && p.storeId !== st.storeId) continue;
    const states = all.filter((r) => r.get('jti') && hex(r.get('jti')) === fr.jti).map((r) => r.get('state'));
    if (states.length && !states.includes('REJECTED')) return { violation: `bukás-jelentés és ATTEMPTED levél ugyanarra a jti-re (${fr.jti}, MIP-GIT-17)`, resolved: [] };
    resolved.push(b);
  }
  return { violation: null, resolved };
}

function resolveFailureReports(bindings) {
  for (const b of bindings) {
    b.failureReport = null;
    if (b.reconcileReason?.startsWith('bukás-jelentés')) Object.assign(b, { reconciling: false, reconcileReason: null });
  }
}

/** A benyújtás ellenőrzése és elfogadása. @returns { accepted, compromised?, reconciling, committed, reason? } */
export function verifyAnchorSubmission(iss, sub) {
  const st = iss.stores.get(sub.storeId);
  if (!st) return { accepted: false, reason: 'ismeretlen tár' };
  if (st.compromised) return { accepted: false, compromised: true, reason: 'a tár kompromittált' };
  const bad = checkHead(iss, st, sub);
  if (bad) return { accepted: false, reason: bad };
  let fresh;
  try { fresh = sub.records.map(validateRecord); } catch (e) { return iss.compromise(st, `séma-hiba a levélben: ${e.message}`); }
  // a tár által állított új gyökér konzisztens-e a kibocsátó utolsó horgonyzott gyökerével (RFC 6962 §2.1.2)
  if (!isConsistent(st.lastAnchor.size, st.lastAnchor.root, sub.size, sub.root, sub.consistency)) {
    st.reconciling = true;
    return { accepted: false, reconciling: true, reason: 'a konzisztencia-bizonyíték az utolsó horgonyzott gyökérhez bukik (MIP-PROTO-44)' };
  }
  const data = [...st.leaves, ...fresh.map(recordBytes)];
  if (data.length !== sub.size || !same(mth(data), sub.root)) return iss.compromise(st, 'a benyújtott levelek nem a tár állított gyökerét adják');
  const tri = checkTriples(st, sub, data);
  if (tri) return iss.compromise(st, tri);
  const sem = checkSemantics([...st.leafRecords, ...fresh], fresh);
  if (sem) return iss.compromise(st, sem);
  const reported = failureReportAtAnchor(iss, st, [...st.leafRecords, ...fresh]);
  if (reported.violation) return iss.compromise(st, reported.violation);
  const now = iss.now();
  const flagged = attemptedBounds(iss, st, fresh, now);
  const result = applyRecords(iss, st, sub, fresh, flagged);
  st.leaves = data;
  st.leafRecords = [...st.leafRecords, ...fresh];
  st.lastAnchor = { size: data.length, root: mth(data), counter: sub.head.counter, chain: sub.head.chain, time: now };
  iss.registries.anchors.append(new Map([['store_id', sub.storeId], ['size', data.length], ['root', mth(data)], ['time', now]]));
  iss.anchorNonces.delete(sub.storeId);
  fallbackRevocation(iss, sub.storeId);
  const tsaAnchor = anchorHeadWithTsa(iss, st, sub.head, now);
  const logMismatch = iss.checkDef17(sub.storeId);
  if (logMismatch) { st.reconciling = true; return { accepted: false, reconciling: true, reason: logMismatch }; }
  resolveFailureReports(reported.resolved);
  return { accepted: true, ...result, ...tsaAnchor };
}
