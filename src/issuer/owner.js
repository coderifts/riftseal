// Owner objects (MIP-OBJ-27): the MIP-DEF-20 assertion record from the owner's `key_class` A, allow-listed authenticator;
// content [op, jti, package_digest, binding_index, reason] (without `iat`); the object is valid only for its own op; the issuer
// consumes the nonce once; a COSE_Sign1 "owner" object is not accepted.
// `release_binding`: the content jti is the jti currently locking the binding, (package_digest, binding_index) is the binding
// to release. `delete_committed_entry`: affects only the entry of a source leaf (a) from a compromised store or (b) absent from
// the anchored head; it has no effect on the entry of a valid, anchored leaf from an uncompromised store, and an alert is raised.
import { MIP_VERSION } from './constants.js';
import { checkBody, OWNER_REQUEST } from './wire.js';
import { BadRequest } from './rejection.js';
import { verifyAssertionRecord, recordSignCount, AssertionError } from './webauthn.js';
import { bindingKey, bindingState } from './bindings.js';

const hex = (b) => Buffer.from(b).toString('hex');
export const OPS = Object.freeze(['release_binding', 'delete_committed_entry']);
export const DELETE_BASES = Object.freeze(['compromised_store', 'not_anchored']);

const result = (applied, why = null) => new Map([['applied', applied], ...(why ? [['reason', why]] : []), ['mip_version', MIP_VERSION]]);

function checkContent(c, kind) {
  const ok = Array.isArray(c) && c.length === 5 && typeof c[0] === 'string' && c[1] instanceof Uint8Array && c[1].length === 16
    && c[2] instanceof Uint8Array && c[2].length === 32 && Number.isSafeInteger(c[3]) && typeof c[4] === 'string';
  if (!ok) throw new AssertionError('E_CONTENT_SCHEMA', 'the content must be [op, jti, package_digest, binding_index, reason] (without iat; MIP-OBJ-27)');
  if (c[0] !== kind) throw new AssertionError('E_OP', 'the object is valid only for its own op (MIP-OBJ-27)');
}

/** The jti currently locking the binding: the last Permit issued on the binding. */
function holderOf(iss, b) { return b.permits.at(-1) ?? null; }

function release(iss, c) {
  const key = bindingKey(c[2], c[3]);
  const b = bindingState(iss, key);
  const holder = holderOf(iss, b);
  if (!holder || holder !== hex(c[1])) return result(false, 'the content jti is not the jti currently locking the binding, or it is another binding');
  Object.assign(b, { released: true, reconciling: false, reconcileReason: null });
  iss.registries.ownerObjects.append(new Map([['op', 'release_binding'], ['binding', key], ['jti', hex(c[1])]]));
  return result(true);
}

function deleteEntry(iss, c) {
  const key = bindingKey(c[2], c[3]);
  const b = bindingState(iss, key);
  if (!b.committed || b.committed.jti !== hex(c[1])) return result(false, 'the binding is not the COMMITTED entry to delete');
  const st = iss.stores.get(b.committed.storeId);
  const compromised = Boolean(st?.compromised);
  const anchored = iss.leafAnchored(b.committed);
  const basisOk = (c[4] === 'compromised_store' && compromised) || (c[4] === 'not_anchored' && !anchored);
  if (!basisOk) {
    iss.alert('delete_committed_entry_ineffective', { binding: key, basis: c[4] });
    return result(false, 'deletion has no effect on the entry of a valid, anchored leaf from an uncompromised store');
  }
  iss.registries.ownerObjects.append(new Map([['op', 'delete_committed_entry'], ['binding', key], ['jti', hex(c[1])]]));
  iss.registries.committed.append(new Map([['op', 'delete'], ['binding', key], ['jti', hex(c[1])]]));
  b.committed = null;
  const holder = iss.successorHolder(c[2], c[3]);
  if (holder) Object.assign(b, { reconciling: true, reconcileReason: 'the binding uniqueness record in the successor store is taken; release_binding is required' });
  else Object.assign(b, { reconciling: false, reconcileReason: null });
  return result(true);
}

export function ownerObject(iss, body) {
  const req = checkBody(body, OWNER_REQUEST, 'owner object');
  const kind = req.get('kind');
  if (kind === 'nonce') return new Map([['nonce', iss.nonces.issue('owner')], ['mip_version', MIP_VERSION]]);
  if (!OPS.includes(kind)) throw new BadRequest(`unknown kind: ${kind}`);
  if (req.has('object') && !req.has('record')) return result(false, 'an owner object in COSE_Sign1 form is not accepted; the MIP-DEF-20 assertion record is required');
  const rec = req.get('record');
  try {
    verifyAssertionRecord(rec, { mandate: iss.mandate.payload, role: 'owner', requireKeyClassA: true, nonces: null, rpIdHash: iss.rpIdHash, forbidBackupEligible: iss.config.profile === 'solo', origin: iss.config.approvalOrigin ?? null, signCounts: iss.signCounts });
    checkContent(rec.get('content'), kind);
    if (!iss.nonces.consume(rec.get('nonce'), 'owner')) throw new AssertionError('E_NONCE_REUSED', 'nonce not issued by the issuer or already consumed');
    recordSignCount(rec, iss.signCounts);
  } catch (e) {
    if (e instanceof AssertionError) return result(false, e.code);
    throw e;
  }
  iss.storeOwnerObject(rec);
  return kind === 'release_binding' ? release(iss, rec.get('content')) : deleteEntry(iss, rec.get('content'));
}
