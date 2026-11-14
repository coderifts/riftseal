// Az aktiválási szakasz (MIP-PROTO-42, MIP-PROTO-16, MIP-PROTO-17, MIP-PROTO-9, MIP-OBJ-5): a kibocsátó a teljes aktiválási
// kérelemre (jti, érvényes bizonyíték, a Permitben aláírt `package_digest`) ellenőriz; jti-nként egy fogyasztó aktiválás;
// minden elutasításra a végrehajtó egyetlen általános okot kap (`activation_denied`), csak a `retry` tér el; a részletes
// ok a kibocsátó audit-rekordjában és a tulajdonosi riasztásban áll. Az aktiválási szakasz tár-mutációt nem végez.
import { createHash } from 'node:crypto';
import { verify as coseVerify } from '../cose.js';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { checkPayload } from '../verifier/schema.js';
import { BadRequest } from './rejection.js';
import { checkBody, ACTIVATE_REQUEST } from './wire.js';
import { TYP, MIP_VERSION, LEEWAY, MIN_NONCE, GIT_OID_LENGTH } from './constants.js';

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const EVIDENCE_KEYS = [7, 3, 6, 'package_digest', 'consumption_point_id', 'target_scope_hash', 'nonce'];

/** A kibocsátó nem válaszol (HTTP 503, döntés nélkül): nincs aktiválás, a jti nem fogy (MIP-PROTO-42). */
export class ServiceUnavailable extends Error {
  constructor(message) { super(message); this.name = 'ServiceUnavailable'; this.status = 503; }
}

/**
 * P9 (MIP-OBJ-40): a DB-cél `tables` listája a jóváhagyott `schema.table` lista, a hash előtt bájtlexikografikusan rendezve;
 * rendezetlen (vagy ismétlődő) lista séma-hiba. @returns a hiba szövege vagy null
 */
export function targetScopeIssue(targetScope) {
  if (!(targetScope instanceof Map) || !targetScope.has('tables')) return null;
  const t = targetScope.get('tables');
  if (!Array.isArray(t) || t.some((x) => typeof x !== 'string')) return 'a target_scope.tables tstr-tömb (MIP-OBJ-40)';
  for (let i = 1; i < t.length; i += 1) {
    if (Buffer.compare(Buffer.from(t[i - 1]), Buffer.from(t[i])) >= 0) return 'a target_scope.tables nem bájtlexikografikusan rendezett, vagy ismétlődő (MIP-OBJ-40)';
  }
  return null;
}

/** A Permit `target_scope_hash`-e: SHA-256 a 2.2 `target-scope` prefixén, a tájékoztató mezők nélkül (MIP-OBJ-40). */
export function targetScopeHash(targetScope) {
  const m = new Map([...targetScope].filter(([k]) => k !== 'repository_full_name'));
  return digest('target-scope', encode(m));
}

const answer = (activated, retry) => new Map([['activated', activated], ...(activated ? [] : [['reason', 'activation_denied']]), ['retry', retry], ['mip_version', MIP_VERSION]]);

function openEvidence(iss, bytes, permit) {
  const key = iss.executorByKid(permit.get(8).get(3));
  if (!key) throw new BadRequest('ismeretlen cnf-kulcs');
  let payload;
  try { payload = decode(coseVerify(bytes, key.key, { expectedTyp: TYP['activation-evidence'] }).payload); } catch {
    throw new BadRequest('érvénytelen aktiválási bizonyíték: nincs válasz (MIP-PROTO-16)');
  }
  const ok = payload instanceof Map && payload.size === EVIDENCE_KEYS.length && EVIDENCE_KEYS.every((k) => payload.has(k))
    && payload.get(7) instanceof Uint8Array && payload.get(7).length === 16 && payload.get('nonce') instanceof Uint8Array && payload.get('nonce').length >= MIN_NONCE
    && payload.get('target_scope_hash') instanceof Uint8Array && payload.get('package_digest') instanceof Uint8Array;
  if (!ok) throw new BadRequest('a bizonyíték a 2.1 activation-evidence sora (nonce legalább 16 bájt); nincs válasz');
  return payload;
}

function openPermit(iss, bytes) {
  try {
    const payload = decode(coseVerify(bytes, iss.signer.publicKey, { expectedTyp: TYP.permit }).payload);
    checkPayload('permit', payload);
    return payload;
  } catch {
    return null;
  }
}

function deny(iss, jtiHex, detail, { final, alert = null, retry = final ? 'none' : 'allowed' }) {
  iss.audit.push({ kind: 'activation_denied', jti: jtiHex, detail, final });
  if (alert) iss.alert(alert, { jti: jtiHex, detail });
  if (final && jtiHex) iss.revoke(jtiHex);
  return answer(false, retry);
}

function expectedNonce(cp, git) {
  if (git !== null && git !== undefined) {
    const bad = !(git instanceof Map) || !(git.get('parent_oid') instanceof Uint8Array) || !(git.get(cp.kind === 'hosted_check' ? 'tree_oid' : 'new_tip_oid') instanceof Uint8Array);
    const oids = git instanceof Map ? [git.get('parent_oid'), git.get(cp.kind === 'hosted_check' ? 'tree_oid' : 'new_tip_oid')] : [];
    const raw20 = oids.every((o) => o instanceof Uint8Array && o.length === GIT_OID_LENGTH);
    if ((bad || !raw20) && (cp.kind === 'git_hook' || cp.kind === 'hosted_check')) throw new BadRequest('a git {parent_oid, new_tip_oid | tree_oid}: nyers 20 bájtos OID-k (MIP-GIT-2, MIP-GIT-27)');
  }
  if (cp.kind === 'git_hook') return git ? new Uint8Array(Buffer.concat([Buffer.from(git.get('parent_oid')), Buffer.from(git.get('new_tip_oid'))])) : null;
  if (cp.kind === 'hosted_check') return git ? new Uint8Array(Buffer.concat([Buffer.from(git.get('parent_oid')), Buffer.from(git.get('tree_oid'))])) : null;
  return undefined; // friss nonce
}

/** A nem fogyasztó ellenőrzések: lejárat, aud, nonce, scope, epochok, tár-epoch, leltár. */
function checks(iss, req, permit, ev, p) {
  if (iss.revokedJtis.has(p.jtiHex)) return { final: true, detail: 'visszavont Permit (MIP-OBJ-27)' };
  if (iss.now() > permit.get(4) + LEEWAY) return { final: true, detail: 'lejárt Permit' };
  if (ev.get(3) !== permit.get(3)) return { final: true, detail: 'aud-eltérés' };
  const cp = iss.config.consumptionPoints[ev.get('consumption_point_id')];
  if (!cp) return { final: true, detail: 'ismeretlen fogyasztási pont' };
  const want = expectedNonce(cp, req.get('git'));
  if (want === null || (want && !same(want, ev.get('nonce')))) return { final: false, detail: 'a git-úton a nonce a parent_oid ‖ new_tip_oid, hosztolt úton a parent_oid ‖ tree_oid (MIP-PROTO-42)', retry: 'none' };
  if (want === undefined) {
    if (iss.seenNonces.has(hex(ev.get('nonce')))) return { final: false, detail: 'nem friss nonce', retry: 'none' };
  }
  if (!same(ev.get('target_scope_hash'), targetScopeHash(permit.get('target_scope')))) return { final: true, detail: 'a target_scope_hash eltér a Permit target_scope-jától (MIP-PROTO-42)' };
  if (permit.get('policy_epoch') !== iss.policyEpoch || permit.get('mandate_epoch') !== iss.mandateEpoch) return { final: true, detail: 'a Permit policy- vagy mandátum-epochja nem az aktuális (MIP-OBJ-5, MIP-PROTO-20)' };
  const st = iss.stores.get(req.get('store_id'));
  if (!st || !st.validEpochs.has(req.get('writer_epoch')) || iss.isRevokedEpoch(req.get('store_id'), req.get('writer_epoch'))) return { final: true, detail: 'a tár writer_epoch-ja visszavont vagy nem regisztrált (MIP-PROTO-9)' };
  const inv = iss.config.inventory(permit.get('target_scope'));
  if (inv === 'unknown') return { final: false, detail: 'a leltár unknown (átmeneti)', retry: 'allowed' };
  if (inv === 'tainted') return { final: true, detail: 'a leltár tainted' };
  return null;
}

function readCacheKey(req) {
  return `${hex(createHash('sha256').update(req.get('evidence')).digest())}:${req.get('run_id') ?? ''}`;
}

export function activate(iss, body) {
  const req = checkBody(body, ACTIVATE_REQUEST, 'aktiválási kérelem');
  if (!['consume', 'read'].includes(req.get('check'))) throw new BadRequest('a check consume vagy read');
  const permit = openPermit(iss, req.get('permit'));
  if (!permit) return deny(iss, null, 'érvénytelen Permit', { final: false, retry: 'none' });
  const ev = openEvidence(iss, req.get('evidence'), permit);
  if (!same(ev.get(7), permit.get(7))) throw new BadRequest('a bizonyíték más jti-re szól: nincs válasz');
  const jtiHex = hex(permit.get(7));
  const p = iss.permits.get(jtiHex);
  if (!p) return deny(iss, jtiHex, 'nem e kibocsátó Permitje', { final: false, retry: 'none' });
  if (!same(ev.get('package_digest'), permit.get('package_digest')) || !same(req.get('package_digest'), permit.get('package_digest'))) {
    return deny(iss, jtiHex, 'a bizonyíték package_digest-je eltér a Permitben aláírttól', { final: false, retry: 'none', alert: 'package_digest_mismatch' });
  }
  let canary;
  try { canary = iss.canaryCheck(permit.get('package_digest')); } catch {
    throw new ServiceUnavailable('a kanári-egyeztetés nem válaszol: nincs aktiválás');
  }
  if (canary) {
    iss.alertReceipt({ jti: jtiHex, package_digest: hex(permit.get('package_digest')) });
    return deny(iss, jtiHex, 'kanári-találat (MIP-PROTO-17)', { final: true, alert: 'canary_activation' });
  }
  const read = req.get('check') === 'read';
  const ck = readCacheKey(req);
  if (read && iss.readDecisions.has(ck)) return iss.readDecisions.get(ck);
  if (!read && p.activated) return deny(iss, jtiHex, 'második fogyasztó aktiválási kérelem ugyanarra a jti-re', { final: false, retry: 'none', alert: 'second_activation' });
  const bad = checks(iss, req, permit, ev, p);
  if (bad) return deny(iss, jtiHex, bad.detail, { final: bad.final, retry: bad.retry ?? (bad.final ? 'none' : 'allowed') });
  const out = answer(true, 'none');
  if (read) { iss.readDecisions.set(ck, out); return out; }
  iss.seenNonces.add(hex(ev.get('nonce')));
  p.git = req.get('git') ?? null; // a git-úton mért OID-k (a kibocsátó saját lekéréséhez, MIP-GIT-25, MIP-OBJ-26)
  iss.markActivated(jtiHex, { storeId: req.get('store_id'), writerEpoch: req.get('writer_epoch') });
  return out;
}
