// A tulajdonosi objektumok (MIP-OBJ-27): a MIP-DEF-20 assertion-rekord a tulajdonos `key_class` A, engedőlistás
// autentikátorával; content [op, jti, package_digest, binding_index, reason] (`iat` nélkül); az objektum csak a saját
// op-jára érvényes; a nonce-t a kibocsátó egyszer használja el; COSE_Sign1 „tulajdonosi” objektum nem fogadható.
// `release_binding`: a content jti-je a kötést jelenleg zároló jti, a (package_digest, binding_index) a felszabadítandó
// kötés. `delete_committed_entry`: csak (a) kompromittált tárból való vagy (b) horgonyzott fejben nem szereplő forrás-levél
// bejegyzésére hat; érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére hatástalan, és riasztás megy.
import { MIP_VERSION } from './constants.js';
import { checkBody, OWNER_REQUEST } from './wire.js';
import { BadRequest } from './rejection.js';
import { verifyAssertionRecord, AssertionError } from './webauthn.js';
import { bindingKey, bindingState } from './bindings.js';

const hex = (b) => Buffer.from(b).toString('hex');
export const OPS = Object.freeze(['release_binding', 'delete_committed_entry']);
export const DELETE_BASES = Object.freeze(['compromised_store', 'not_anchored']);

const result = (applied, why = null) => new Map([['applied', applied], ...(why ? [['reason', why]] : []), ['mip_version', MIP_VERSION]]);

function checkContent(c, kind) {
  const ok = Array.isArray(c) && c.length === 5 && typeof c[0] === 'string' && c[1] instanceof Uint8Array && c[1].length === 16
    && c[2] instanceof Uint8Array && c[2].length === 32 && Number.isSafeInteger(c[3]) && typeof c[4] === 'string';
  if (!ok) throw new AssertionError('E_CONTENT_SCHEMA', 'a content [op, jti, package_digest, binding_index, reason] (iat nélkül; MIP-OBJ-27)');
  if (c[0] !== kind) throw new AssertionError('E_OP', 'az objektum csak a saját op-jára érvényes (MIP-OBJ-27)');
}

/** A kötést jelenleg zároló jti: a legutolsó kiadott Permit a kötésen. */
function holderOf(iss, b) { return b.permits.at(-1) ?? null; }

function release(iss, c) {
  const key = bindingKey(c[2], c[3]);
  const b = bindingState(iss, key);
  const holder = holderOf(iss, b);
  if (!holder || holder !== hex(c[1])) return result(false, 'a content jti-je nem a kötést jelenleg zároló jti, vagy más kötés');
  Object.assign(b, { released: true, reconciling: false, reconcileReason: null });
  iss.registries.ownerObjects.append(new Map([['op', 'release_binding'], ['binding', key], ['jti', hex(c[1])]]));
  return result(true);
}

function deleteEntry(iss, c) {
  const key = bindingKey(c[2], c[3]);
  const b = bindingState(iss, key);
  if (!b.committed || b.committed.jti !== hex(c[1])) return result(false, 'a kötés nem a törlendő COMMITTED-bejegyzés');
  const st = iss.stores.get(b.committed.storeId);
  const compromised = Boolean(st?.compromised);
  const anchored = iss.leafAnchored(b.committed);
  const basisOk = (c[4] === 'compromised_store' && compromised) || (c[4] === 'not_anchored' && !anchored);
  if (!basisOk) {
    iss.alert('delete_committed_entry_ineffective', { binding: key, basis: c[4] });
    return result(false, 'érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére a törlés hatástalan');
  }
  iss.registries.ownerObjects.append(new Map([['op', 'delete_committed_entry'], ['binding', key], ['jti', hex(c[1])]]));
  iss.registries.committed.append(new Map([['op', 'delete'], ['binding', key], ['jti', hex(c[1])]]));
  b.committed = null;
  const holder = iss.successorHolder(c[2], c[3]);
  if (holder) Object.assign(b, { reconciling: true, reconcileReason: 'az utód tárban a kötés-egyszeriségi rekord foglalt; release_binding kell' });
  else Object.assign(b, { reconciling: false, reconcileReason: null });
  return result(true);
}

export function ownerObject(iss, body) {
  const req = checkBody(body, OWNER_REQUEST, 'tulajdonosi objektum');
  const kind = req.get('kind');
  if (kind === 'nonce') return new Map([['nonce', iss.nonces.issue('owner')], ['mip_version', MIP_VERSION]]);
  if (!OPS.includes(kind)) throw new BadRequest(`ismeretlen kind: ${kind}`);
  if (req.has('object') && !req.has('record')) return result(false, 'COSE_Sign1 alakú tulajdonosi objektum nem fogadható; a MIP-DEF-20 assertion-rekord kell');
  const rec = req.get('record');
  try {
    verifyAssertionRecord(rec, { mandate: iss.mandate.payload, role: 'owner', requireKeyClassA: true, nonces: null, rpIdHash: iss.rpIdHash, forbidBackupEligible: iss.config.profile === 'solo', origin: iss.config.approvalOrigin ?? null });
    checkContent(rec.get('content'), kind);
    if (!iss.nonces.consume(rec.get('nonce'), 'owner')) throw new AssertionError('E_NONCE_REUSED', 'kibocsátói nonce nélküli vagy már elhasznált nonce');
  } catch (e) {
    if (e instanceof AssertionError) return result(false, e.code);
    throw e;
  }
  iss.storeOwnerObject(rec);
  return kind === 'release_binding' ? release(iss, rec.get('content')) : deleteEntry(iss, rec.get('content'));
}
