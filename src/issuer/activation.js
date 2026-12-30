// The activation phase (MIP-PROTO-42, MIP-PROTO-16, MIP-PROTO-17, MIP-PROTO-9, MIP-OBJ-5): the issuer checks the full activation
// request (jti, valid evidence, the `package_digest` signed in the Permit); one consuming activation per jti; for every
// rejection the executor gets a single generic reason (`activation_denied`), only `retry` differs; the detailed reason is in
// the issuer audit record and in the owner alert. The activation phase performs no store mutation.
import { createHash } from 'node:crypto';
import { verify as coseVerify } from '../cose.js';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { checkPayloadAt } from '../verifier/schema.js';
import { BadRequest } from './rejection.js';
import { checkBody, ACTIVATE_REQUEST } from './wire.js';
import { TYP, MIP_VERSION, LEEWAY, MIN_NONCE, GIT_OID_LENGTH } from './constants.js';

/** The consumption point kinds that read no inventory: `unknown` is their standing state (MIP-HOOK-6, MIP-TOOL-6). */
export const NO_INVENTORY_KINDS = Object.freeze(['hook_gate', 'tool_gate']);

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const EVIDENCE_KEYS = [7, 3, 6, 'package_digest', 'consumption_point_id', 'target_scope_hash', 'nonce'];

/** The issuer does not answer (HTTP 503, no decision): no activation, the jti is not consumed (MIP-PROTO-42). */
export class ServiceUnavailable extends Error {
  constructor(message) { super(message); this.name = 'ServiceUnavailable'; this.status = 503; }
}

/**
 * P9 (MIP-OBJ-40): the DB target `tables` list is the approved `schema.table` list, sorted bytewise lexicographically before
 * hashing; an unsorted (or duplicated) list is a schema error. @returns the error text or null
 */
export function targetScopeIssue(targetScope) {
  if (!(targetScope instanceof Map) || !targetScope.has('tables')) return null;
  const t = targetScope.get('tables');
  if (!Array.isArray(t) || t.some((x) => typeof x !== 'string')) return 'target_scope.tables must be a tstr array (MIP-OBJ-40)';
  for (let i = 1; i < t.length; i += 1) {
    if (Buffer.compare(Buffer.from(t[i - 1]), Buffer.from(t[i])) >= 0) return 'target_scope.tables is not sorted bytewise lexicographically, or has duplicates (MIP-OBJ-40)';
  }
  return null;
}

/** The Permit `target_scope_hash`: SHA-256 with the 2.2 `target-scope` prefix, without the informative fields (MIP-OBJ-40). */
export function targetScopeHash(targetScope) {
  const m = new Map([...targetScope].filter(([k]) => k !== 'repository_full_name'));
  return digest('target-scope', encode(m));
}

const answer = (activated, retry) => new Map([['activated', activated], ...(activated ? [] : [['reason', 'activation_denied']]), ['retry', retry], ['mip_version', MIP_VERSION]]);

function openEvidence(iss, bytes, permit) {
  const key = iss.executorByKid(permit.get(8).get(3));
  if (!key) throw new BadRequest('unknown cnf key');
  let payload;
  try { payload = decode(coseVerify(bytes, key.key, { expectedTyp: TYP['activation-evidence'] }).payload); } catch {
    throw new BadRequest('invalid activation evidence: no answer (MIP-PROTO-16)');
  }
  const ok = payload instanceof Map && payload.size === EVIDENCE_KEYS.length && EVIDENCE_KEYS.every((k) => payload.has(k))
    && payload.get(7) instanceof Uint8Array && payload.get(7).length === 16 && payload.get('nonce') instanceof Uint8Array && payload.get('nonce').length >= MIN_NONCE
    && payload.get('target_scope_hash') instanceof Uint8Array && payload.get('package_digest') instanceof Uint8Array;
  if (!ok) throw new BadRequest('the evidence must match the 2.1 activation-evidence row (nonce at least 16 bytes); no answer');
  return payload;
}

/** The payload of a Permit signed with this issuer's key (checked against the 2.1 row), or null. */
export function openPermit(iss, bytes) {
  try {
    const v = coseVerify(bytes, iss.signer.publicKey, { expectedTyp: TYP.permit });
    const payload = decode(v.payload);
    checkPayloadAt('permit', payload, v.specVersion); // semakor-a-3b: the Permit's own table version (1.2av: decision)
    return payload;
  } catch {
    return null;
  }
}

function deny(iss, jtiHex, detail, { final, alert = null, retry = final ? 'none' : 'allowed' }) {
  iss.addAudit({ kind: 'activation_denied', jti: jtiHex, detail, final });
  if (alert) iss.alert(alert, { jti: jtiHex, detail });
  if (final && jtiHex) iss.revoke(jtiHex, 'final_activation_rejection');
  return answer(false, retry);
}

function expectedNonce(cp, git) {
  if (git !== null && git !== undefined) {
    const bad = !(git instanceof Map) || !(git.get('parent_oid') instanceof Uint8Array) || !(git.get(cp.kind === 'hosted_check' ? 'tree_oid' : 'new_tip_oid') instanceof Uint8Array);
    const oids = git instanceof Map ? [git.get('parent_oid'), git.get(cp.kind === 'hosted_check' ? 'tree_oid' : 'new_tip_oid')] : [];
    const raw20 = oids.every((o) => o instanceof Uint8Array && o.length === GIT_OID_LENGTH);
    if ((bad || !raw20) && (cp.kind === 'git_hook' || cp.kind === 'hosted_check')) throw new BadRequest('git {parent_oid, new_tip_oid | tree_oid} must be raw 20-byte OIDs (MIP-GIT-2, MIP-GIT-27)');
  }
  if (cp.kind === 'git_hook') return git ? new Uint8Array(Buffer.concat([Buffer.from(git.get('parent_oid')), Buffer.from(git.get('new_tip_oid'))])) : null;
  if (cp.kind === 'hosted_check') return git ? new Uint8Array(Buffer.concat([Buffer.from(git.get('parent_oid')), Buffer.from(git.get('tree_oid'))])) : null;
  return undefined; // fresh nonce
}

/** The non-consuming checks: expiry, aud, nonce, scope, epochs, store epoch, inventory. */
function checks(iss, req, permit, ev, p) {
  if (iss.revokedJtis.has(p.jtiHex)) return { final: true, detail: 'revoked Permit (MIP-OBJ-27)' };
  if (iss.now() > permit.get(4) + LEEWAY) return { final: true, detail: 'expired Permit' };
  if (ev.get(3) !== permit.get(3)) return { final: true, detail: 'aud mismatch' };
  const cp = iss.config.consumptionPoints[ev.get('consumption_point_id')];
  if (!cp) return { final: true, detail: 'unknown consumption point' };
  const want = expectedNonce(cp, req.get('git'));
  if (want === null || (want && !same(want, ev.get('nonce')))) return { final: false, detail: 'on the git path the nonce is parent_oid ‖ new_tip_oid, on the hosted path parent_oid ‖ tree_oid (MIP-PROTO-42)', retry: 'none' };
  if (want === undefined) {
    if (iss.seenNonces.has(hex(ev.get('nonce')))) return { final: false, detail: 'nonce is not fresh', retry: 'none' };
  }
  if (!same(ev.get('target_scope_hash'), targetScopeHash(permit.get('target_scope')))) return { final: true, detail: 'the target_scope_hash differs from the Permit target_scope (MIP-PROTO-42)' };
  if (permit.get('policy_epoch') !== iss.policyEpoch || permit.get('mandate_epoch') !== iss.mandateEpoch) return { final: true, detail: 'the Permit policy or mandate epoch is not the current one (MIP-OBJ-5, MIP-PROTO-20)' };
  // audit-1 (M1, MIP-PROTO-9): store_id and writer_epoch are not signed (the request body): the store must be the consumption
  // point's own, the one its configuration names for the consumption_point_id the signed evidence carries, or a registered successor
  // of it (MIP-PROTO-43); the epoch a registered, non-revoked one of that store. A mismatch is refused without revoking the jti
  // (not final): a request that names another store or an old epoch is not the consumption point's, and cannot burn its Permit
  const storeIssue = storeOfActivation(iss, cp, req, ev.get('consumption_point_id'));
  if (storeIssue) return { final: false, detail: storeIssue, retry: 'none' };
  const inv = iss.config.inventory(permit.get('target_scope'));
  // hook-gate-1 (MIP 1.2bb, MIP-HOOK-6): the hook gate reads no inventory of the developer's machine; `unknown` is its standing state
  // there, not a transient one, so it does not stop the activation (the Permit and the receipt say unknown, never clean)
  // tool-gate-1 (MIP 1.2be, MIP-TOOL-6): the same for the MCP tool gate; no other kind
  if (inv === 'unknown' && !NO_INVENTORY_KINDS.includes(cp.kind)) return { final: false, detail: 'the inventory is unknown (transient)', retry: 'allowed' };
  if (inv === 'tainted') return { final: true, detail: 'the inventory is tainted' };
  return null;
}

/** audit-1 (M1): whether the store is the consumption point's configured store or a registered successor of it (MIP-PROTO-43). */
function storeOfPoint(iss, cpStoreId, storeId) {
  const seen = new Set();
  for (let id = storeId; id && !seen.has(id); id = iss.stores.get(id)?.predecessor ?? null) {
    if (id === cpStoreId) return true;
    seen.add(id);
  }
  return false;
}

/** audit-1 (M1, MIP-PROTO-9): why the request's store or epoch is not the consumption point's (null: they are). */
function storeOfActivation(iss, cp, req, cpId) {
  const storeId = req.get('store_id'); const epoch = req.get('writer_epoch');
  if (typeof cp.storeId !== 'string' || !storeOfPoint(iss, cp.storeId, storeId)) {
    return `the store ${storeId} is not the store of the consumption point ${cpId} (${cp.storeId ?? 'none configured'}) or a registered successor of it (MIP-PROTO-9)`;
  }
  const st = iss.stores.get(storeId);
  if (!st || !st.validEpochs.has(epoch) || iss.isRevokedEpoch(storeId, epoch)) return 'the store writer_epoch is revoked or not registered (MIP-PROTO-9)';
  return null;
}

/** audit-1 (M4): the bound of the reading-decision cache (the oldest entry goes first). */
export const READ_DECISIONS_MAX = 1024;

/** audit-1 (M4): a positive reading decision into the bounded cache (at READ_DECISIONS_MAX the oldest entry is dropped). */
function cacheReadDecision(iss, key, entry) {
  iss.readDecisions.delete(key);
  while (iss.readDecisions.size >= READ_DECISIONS_MAX) iss.readDecisions.delete(iss.readDecisions.keys().next().value);
  iss.readDecisions.set(key, entry);
}

function readCacheKey(req) {
  return `${hex(createHash('sha256').update(req.get('evidence')).digest())}:${req.get('run_id') ?? ''}`;
}

export function activate(iss, body) {
  const req = checkBody(body, ACTIVATE_REQUEST, 'activation request');
  if (!['consume', 'read'].includes(req.get('check'))) throw new BadRequest('check must be consume or read');
  const permit = openPermit(iss, req.get('permit'));
  if (!permit) return deny(iss, null, 'invalid Permit', { final: false, retry: 'none' });
  const ev = openEvidence(iss, req.get('evidence'), permit);
  if (!same(ev.get(7), permit.get(7))) throw new BadRequest('the evidence is for another jti: no answer');
  const jtiHex = hex(permit.get(7));
  const p = iss.permits.get(jtiHex);
  if (!p) return deny(iss, jtiHex, 'not a Permit of this issuer', { final: false, retry: 'none' });
  if (!same(ev.get('package_digest'), permit.get('package_digest')) || !same(req.get('package_digest'), permit.get('package_digest'))) {
    return deny(iss, jtiHex, 'the evidence package_digest differs from the one signed in the Permit', { final: false, retry: 'none', alert: 'package_digest_mismatch' });
  }
  let canary;
  try { canary = iss.canaryCheck(permit.get('package_digest')); } catch {
    throw new ServiceUnavailable('the canary check does not answer: no activation');
  }
  if (canary) {
    iss.alertReceipt({ jti: jtiHex, package_digest: hex(permit.get('package_digest')) });
    return deny(iss, jtiHex, 'canary hit (MIP-PROTO-17)', { final: true, alert: 'canary_activation' });
  }
  const read = req.get('check') === 'read';
  const ck = readCacheKey(req);
  // audit-1 (M4): a cached positive reading decision holds only while the Permit is in its window and not revoked
  if (read && iss.readDecisions.has(ck)) {
    const cached = iss.readDecisions.get(ck);
    if (!iss.revokedJtis.has(jtiHex) && iss.now() <= cached.notAfter + LEEWAY) return cached.answer;
    iss.readDecisions.delete(ck);
  }
  if (!read && p.activated) return deny(iss, jtiHex, 'second consuming activation request for the same jti', { final: false, retry: 'none', alert: 'second_activation' });
  const bad = checks(iss, req, permit, ev, p);
  if (bad) return deny(iss, jtiHex, bad.detail, { final: bad.final, retry: bad.retry ?? (bad.final ? 'none' : 'allowed') });
  const out = answer(true, 'none');
  if (read) { cacheReadDecision(iss, ck, { answer: out, notAfter: permit.get(4) }); return out; }
  iss.seenNonces.add(hex(ev.get('nonce')));
  p.git = req.get('git') ?? null; // the OIDs measured on the git path (for the issuer's own fetch, MIP-GIT-25, MIP-OBJ-26)
  iss.markActivated(jtiHex, { storeId: req.get('store_id'), writerEpoch: req.get('writer_epoch') });
  return out;
}

/**
 * The activation of an issuer in the same process (the hosted runtime, the test worlds): the wire answer of MIP-WIRE-18, plus,
 * outside the wire body, the issuer's own reason of a denial (the `detail` of its audit record) as `hint`. The hint is for the
 * issuer side only (the runtime's own log, live-6): it must never reach the consumption point or a check run, because the
 * issuer's reason can name a canary hit (MIP-PROTO-17; MIP-CONF-281, MIP-CONF-651: a canary rejection is indistinguishable on the
 * consumer side). The wire body is unchanged. @returns { status: 200 | 400 | 503, body, hint }
 */
export function activateInProcess(iss, m) {
  const before = iss.audit.length;
  try {
    const body = iss.activate(m);
    const denial = body.get('activated') === true ? null : iss.audit.slice(before).find((x) => x.kind === 'activation_denied');
    return { status: 200, body, hint: denial?.detail ?? null };
  } catch (e) {
    if (e instanceof BadRequest) return { status: 400, body: null, hint: e.message };
    if (e.status === 503) return { status: 503, body: null, hint: e.message };
    throw e;
  }
}
