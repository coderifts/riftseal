// Issuer check of the submission at anchoring (MIP-PROTO-44, MIP-PROTO-13, MIP-OBJ-26): the head chain recomputed from the
// (store_root, writer_epoch) pairs starting at the last anchored E_anchor, exactly one triple per counter value, the roots over
// the leaves, consistency with the previous anchor, the `attempted_at` bounds, REJECTED after COMMITTED and wire_mismatch without
// evidence; the COMMITTED register entries come from the COMMITTED leaves with the receipt.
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
  if (!same(sub.counterId, st.counterId) || !same(sub.chainId, st.chainId) || !same(h.counterId, st.counterId) || !same(h.chainId, st.chainId)) return 'the head is not from the store of the registered consumption point (counter_id, chain_id; MIP-PROTO-13)';
  const nonce = iss.anchorNonces.get(sub.storeId);
  if (!nonce || !same(h.nonce, nonce)) return 'the head is not over the issuer fresh nonce (MIP-PROTO-44)';
  if (st.attesting) {
    // the mutation heads in order (without nonce), then the anchoring head with the issuer nonce (MIP-PROTO-44)
    for (const t of sub.triples) { const e = checkTpmHead(st, t.head); if (e) return e; }
    return checkTpmHead(st, h, { nonce });
  }
  if (!verifySoftHead(h, iss.executorKeyFor(st).key)) return 'invalid head signature';
  return null;
}

/** Head chain and roots: any mismatch is a compromise (MIP-PROTO-44). */
function checkTriples(st, sub, data) {
  const prev = st.lastAnchor;
  const t = sub.triples;
  const counters = t.map((x) => x.counter);
  const expected = Array.from({ length: sub.head.counter - prev.counter }, (_, i) => prev.counter + 1 + i);
  if (counters.length !== expected.length || counters.some((c, i) => c !== expected[i])) return 'the exactly-one-triple-per-counter-value condition fails (missing or extra triple)';
  let e = prev.chain;
  for (const x of t) {
    e = recomputeChain(e, [{ storeRoot: x.storeRoot, writerEpoch: x.writerEpoch }]);
    if (!same(e, x.chain)) return 'the recomputed head chain does not match the certified E';
    if (!same(mth(data.slice(0, x.size)), x.storeRoot)) return 'the triple store_root cannot be computed from the leaves (the roots are not consistent with each other)';
  }
  if (!same(e, sub.head.chain)) return 'the recomputed head chain does not match the E of the anchored head';
  return null;
}

function checkSemantics(all, fresh) {
  const byJti = new Map();
  for (const r of all) {
    if (!r.get('jti')) continue;
    const k = hex(r.get('jti'));
    const prev = byJti.get(k);
    if (prev === 'COMMITTED' && r.get('state') === 'REJECTED') return 'REJECTED leaf after COMMITTED for the same jti';
    byJti.set(k, prev === 'COMMITTED' ? prev : r.get('state'));
  }
  for (const r of fresh) {
    if (r.get('state') === 'REJECTED' && r.get('reason') === 'wire_mismatch' && r.get('wire_evidence_hash') === null) return 'wire_mismatch REJECTED without wire_evidence_hash (MIP-WIRE-8)';
  }
  return null;
}

function attemptedBounds(iss, st, fresh, now) {
  const out = [];
  for (const r of fresh) {
    if (!r.get('jti')) continue;
    const p = iss.permits.get(hex(r.get('jti')));
    const at = r.get('attempted_at');
    if (at > now) out.push([r, 'attempted_at is later than the anchor time of the head containing the record (MIP-OBJ-26)']);
    else if (at < st.lastAnchor.time || (p && at < p.issuedAt)) out.push([r, 'backdated attempted_at (MIP-OBJ-26)']);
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
  if (!rp) return { jti, entry: false, why: 'the receipt signature is not from the registered executor key' };
  if (!p || !same(rp.get('package_digest'), p.packageDigest) || rp.get('binding_index') !== p.bindingIndex || !same(r.get('package_digest'), p.packageDigest) || r.get('binding_index') !== p.bindingIndex) {
    return { jti, entry: false, why: 'the head leaf package_digest or binding_index is not the one signed in the Permit' };
  }
  if (!p.activated) {
    Object.assign(b, { reconciling: true, reconcileReason: 'the jti of the COMMITTED leaf is not in the activation register' });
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

/** The target kind from the Permit target_scope (MIP-OBJ-40): a DB target has no evidence-based release. */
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
    if (state === 'RECONCILING') { Object.assign(b, { reconciling: true, reconcileReason: 'RECONCILING leaf' }); result.reconciling.push(jti); }
    if (state === 'REJECTED' && r.get('reason') === 'store_conflict') iss.revoke(jti, 'store_conflict');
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
 * The PROTO-42 fallback: the issuer revokes a jti activated by a consuming activation that still has no head (leaf) by the
 * second anchoring after activation (the snapshot entry carries no reason), and an alert goes to the owner.
 */
function fallbackRevocation(iss, storeId) {
  for (const p of iss.permits.values()) {
    if (!p.activated || p.anchored || p.storeId !== storeId || iss.revokedJtis.has(p.jtiHex)) continue;
    p.anchorsSinceActivation = (p.anchorsSinceActivation ?? 0) + 1;
    if (p.anchorsSinceActivation >= 2) {
      iss.revoke(p.jtiHex, 'fallback_revocation');
      iss.alert('fallback_revocation', { jti: p.jtiHex, store_id: storeId });
    }
  }
}

/**
 * For an attesting store, the RFC 3161 anchor of the anchored head (MIP-PROTO-44, MIP-OBJ-28); a TSA outage is the documented
 * MIP-PROTO-30 suspension: the head is accepted but unanchored, and there is no RECONCILING.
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
 * P9 (MIP-GIT-17): the final outcome at anchoring of bindings with a failure report, from this store's leaves. An ATTEMPTED (or
 * later COMMITTED / RECONCILING) leaf without REJECTED → compromise (MIP-PROTO-44), the writer_epoch revoked; a REJECTED leaf → the
 * REJECTED leaf rule (the binding is held until the Permit expires); no leaf → the binding is free. Decides without side effects:
 * @returns { violation: the compromise reason or null, resolved: the bindings to resolve (applied only after an accepted submission) }
 */
function failureReportAtAnchor(iss, st, all) {
  const resolved = [];
  for (const b of iss.bindings.values()) {
    const fr = b.failureReport;
    if (!fr) continue;
    const p = iss.permits.get(fr.jti);
    if (p?.storeId && p.storeId !== st.storeId) continue;
    const states = all.filter((r) => r.get('jti') && hex(r.get('jti')) === fr.jti).map((r) => r.get('state'));
    if (states.length && !states.includes('REJECTED')) return { violation: `failure report and ATTEMPTED leaf for the same jti (${fr.jti}, MIP-GIT-17)`, resolved: [] };
    resolved.push(b);
  }
  return { violation: null, resolved };
}

function resolveFailureReports(bindings) {
  for (const b of bindings) {
    b.failureReport = null;
    if (b.reconcileReason?.startsWith('failure report')) Object.assign(b, { reconciling: false, reconcileReason: null });
  }
}

/** Checks and accepts the submission. @returns { accepted, compromised?, reconciling, committed, reason? } */
export function verifyAnchorSubmission(iss, sub) {
  const st = iss.stores.get(sub.storeId);
  if (!st) return { accepted: false, reason: 'unknown store' };
  if (st.compromised) return { accepted: false, compromised: true, reason: 'the store is compromised' };
  const bad = checkHead(iss, st, sub);
  if (bad) return { accepted: false, reason: bad };
  let fresh;
  try { fresh = sub.records.map(validateRecord); } catch (e) { return iss.compromise(st, `schema error in the leaf: ${e.message}`); }
  // whether the new root claimed by the store is consistent with the issuer's last anchored root (RFC 6962 §2.1.2)
  if (!isConsistent(st.lastAnchor.size, st.lastAnchor.root, sub.size, sub.root, sub.consistency)) {
    st.reconciling = true;
    return { accepted: false, reconciling: true, reason: 'the consistency proof to the last anchored root fails (MIP-PROTO-44)' };
  }
  const data = [...st.leaves, ...fresh.map(recordBytes)];
  if (data.length !== sub.size || !same(mth(data), sub.root)) return iss.compromise(st, 'the submitted leaves do not yield the root claimed by the store');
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
