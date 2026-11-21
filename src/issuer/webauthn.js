// Issuer check of the MIP-DEF-20 assertion record (for owner objects, MIP-OBJ-27, and for the two break-glass owner keys,
// MIP-PROTO-35): the record shape, the issuer's single-use nonce, the challenge (SHA-256(nonce ‖ the deterministic CBOR array of
// the content), base64url), the UV bit (MIP-OBJ-18), the credential from the mandate credential list (MIP-OBJ-19), and the ES256
// signature. approver-2: the client data and authenticator data checks come from src/webauthn/checks.js (shared with the approver
// tool and service), with the UP bit, crossOrigin / topOrigin and the sign count (SignCountBook, src/issuer/sign-counts.js).
import { createHash, verify as cryptoVerify, randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { keyFromCose, sameBytes } from '../verifier/keys.js';
import { MIN_NONCE } from './constants.js';
import { checkAuthenticatorData, checkClientData, WebAuthnCheckError } from '../webauthn/checks.js';

const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const RECORD_KEYS = ['assertion', 'content', 'iat', 'nonce'];
const ASSERTION_KEYS = ['authenticatorData', 'clientDataJSON', 'credential_id', 'signature'];
/** MIP-SOLO-1 allow list: format and type (for the owner object's authenticator regardless of profile). */
export const ALLOWED_FORMAT = 'packed';
export const ALLOWED_TYPES = Object.freeze(['basic_full', 'attca']);

export class AssertionError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'AssertionError';
    this.code = code;
  }
}

/** The issuer's single-use nonces (MIP-DEF-20, MIP-OBJ-27). */
export class NonceBook {
  constructor() { this.issued = new Map(); }
  issue(purpose) {
    const n = new Uint8Array(randomBytes(16));
    this.issued.set(Buffer.from(n).toString('hex'), { purpose, used: false });
    return n;
  }
  /** Whether the nonce was issued for this purpose and is not consumed yet (no state change). */
  usable(nonce, purpose) {
    const e = this.issued.get(Buffer.from(nonce).toString('hex'));
    return Boolean(e && !e.used && e.purpose === purpose);
  }
  /** Consumes the nonce; false for an unknown or already consumed nonce. */
  consume(nonce, purpose) {
    const e = this.issued.get(Buffer.from(nonce).toString('hex'));
    if (!e || e.used || e.purpose !== purpose) return false;
    e.used = true;
    return true;
  }
}

const sameKeys = (m, keys) => m instanceof Map && m.size === keys.length && keys.every((k) => m.has(k));

function checkShape(rec) {
  if (!(rec instanceof Map)) throw new AssertionError('E_NOT_ASSERTION_RECORD', 'the owner object must be a MIP-DEF-20 assertion record (COSE_Sign1 is not accepted)');
  if (!sameKeys(rec, RECORD_KEYS) || !sameKeys(rec.get('assertion'), ASSERTION_KEYS)) throw new AssertionError('E_NOT_ASSERTION_RECORD', 'the record fields are: assertion, nonce, content, iat');
  const a = rec.get('assertion');
  for (const k of ASSERTION_KEYS) if (!(a.get(k) instanceof Uint8Array)) throw new AssertionError('E_RECORD_FORMAT', `assertion.${k} must be bstr`);
  if (!Number.isSafeInteger(rec.get('iat')) || rec.get('iat') < 0) throw new AssertionError('E_RECORD_FORMAT', 'the record-level iat must be uint');
  if (!Array.isArray(rec.get('content'))) throw new AssertionError('E_CONTENT_FORMAT', 'the content must be a CBOR array');
}

/** The shared checks (src/webauthn/checks.js) as the issuer's AssertionError, the code unchanged. */
function shared(fn) {
  try { return fn(); } catch (e) {
    if (e instanceof WebAuthnCheckError) throw new AssertionError(e.code, e.detail);
    throw e;
  }
}

function checkChallenge(rec, rpIdHash, forbidBackupEligible, origin) {
  const a = rec.get('assertion');
  const nonce = rec.get('nonce');
  if (!(nonce instanceof Uint8Array) || nonce.length < MIN_NONCE) throw new AssertionError('E_NONCE', 'missing nonce or nonce shorter than 16 bytes (MIP-DEF-20)');
  const expected = sha256(nonce, encode(rec.get('content'))).toString('base64url');
  // MIP 1.2aq U-147 (MIP-SOLO-9): with a deployment `approval_origin`, `clientDataJSON.origin` must be the approver app's own origin
  shared(() => checkClientData(a.get('clientDataJSON'), { type: 'webauthn.get', challenge: expected, origin: origin || null }));
  return shared(() => checkAuthenticatorData(a.get('authenticatorData'), { rpIdHash: rpIdHash ?? null, forbidBackupEligible }));
}

/**
 * Checks the record. @param o { mandate (payload Map), role ('owner' | 'approver'), requireKeyClassA, nonces: NonceBook,
 * purpose, rpIdHash, signCounts (SignCountBook: the sign count is checked here and recorded when this call consumes the nonce;
 * a caller that consumes the nonce itself records with recordSignCount) } → the mandate credential entry.
 */
export function verifyAssertionRecord(rec, { mandate, role, requireKeyClassA = false, nonces, purpose, rpIdHash, forbidBackupEligible = false, origin = null, signCounts = null }) {
  checkShape(rec);
  const { signCount } = checkChallenge(rec, rpIdHash, forbidBackupEligible, origin);
  const a = rec.get('assertion');
  const cred = mandate.get('credentials').find((c) => sameBytes(c.get('credential_id'), a.get('credential_id')));
  if (!cred) throw new AssertionError('E_CREDENTIAL', 'the credential_id is not in the owner-signed mandate (MIP-OBJ-19)');
  if (cred.get('role') !== role) throw new AssertionError('E_ROLE', `credential without the ${role} role (MIP-OBJ-19)`);
  if (requireKeyClassA && cred.get('key_class') !== 'A') throw new AssertionError('E_KEY_CLASS', 'the owner object authenticator must be key_class A (MIP-OBJ-27)');
  if (requireKeyClassA && (cred.get('attestation_format') !== ALLOWED_FORMAT || !ALLOWED_TYPES.includes(cred.get('attestation_type')))) {
    throw new AssertionError('E_ATTESTATION_FORMAT', 'the owner object authenticator has a format outside the MIP-SOLO-1 allow list');
  }
  const key = keyFromCose(cred.get('public_key'));
  const ok = key && key.asymmetricKeyType === 'ec'
    && cryptoVerify('sha256', Buffer.concat([Buffer.from(a.get('authenticatorData')), sha256(a.get('clientDataJSON'))]), key, a.get('signature'));
  if (!ok) throw new AssertionError('E_SIGNATURE', 'the WebAuthn signature is invalid under the mandate public key');
  const credHex = Buffer.from(a.get('credential_id')).toString('hex');
  // a replay is named by its nonce first (E_NONCE_REUSED), then the sign count of a fresh nonce is checked, then the nonce consumed
  if (nonces && !nonces.usable(rec.get('nonce'), purpose)) throw new AssertionError('E_NONCE_REUSED', 'the nonce was not issued by the issuer for this purpose, or is already consumed (MIP-OBJ-27)');
  if (signCounts) shared(() => signCounts.check(credHex, signCount));
  if (nonces && !nonces.consume(rec.get('nonce'), purpose)) throw new AssertionError('E_NONCE_REUSED', 'the nonce was not issued by the issuer for this purpose, or is already consumed (MIP-OBJ-27)');
  if (signCounts && nonces) signCounts.record(credHex, signCount);
  return cred;
}

/** The sign count of an accepted record (for a caller that consumes the nonce after verifyAssertionRecord, the owner object). */
export function recordSignCount(rec, signCounts) {
  if (!signCounts) return;
  const a = rec.get('assertion');
  signCounts.record(Buffer.from(a.get('credential_id')).toString('hex'), Buffer.from(a.get('authenticatorData').subarray(33, 37)).readUInt32BE(0));
}
