// Issuer check of the MIP-DEF-20 assertion record (for owner objects, MIP-OBJ-27, and for the two break-glass owner keys,
// MIP-PROTO-35): the record shape, the issuer's single-use nonce, the challenge (SHA-256(nonce ‖ the deterministic CBOR array of
// the content), base64url), the UV bit (MIP-OBJ-18), the credential from the mandate credential list (MIP-OBJ-19), and the ES256
// signature.
import { createHash, verify as cryptoVerify, randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { keyFromCose, sameBytes } from '../verifier/keys.js';
import { MIN_NONCE } from './constants.js';

const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const RECORD_KEYS = ['assertion', 'content', 'iat', 'nonce'];
const ASSERTION_KEYS = ['authenticatorData', 'clientDataJSON', 'credential_id', 'signature'];
const UV = 0x04;
const BE = 0x08; // Backup Eligibility (authenticator data bit 3): syncable credential
const B64URL = /^[A-Za-z0-9_-]+$/;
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

function checkChallenge(rec, rpIdHash, forbidBackupEligible, origin) {
  const a = rec.get('assertion');
  const nonce = rec.get('nonce');
  if (!(nonce instanceof Uint8Array) || nonce.length < MIN_NONCE) throw new AssertionError('E_NONCE', 'missing nonce or nonce shorter than 16 bytes (MIP-DEF-20)');
  let cd;
  try { cd = JSON.parse(Buffer.from(a.get('clientDataJSON')).toString('utf8')); } catch { cd = null; }
  if (!cd || cd.type !== 'webauthn.get' || typeof cd.challenge !== 'string') throw new AssertionError('E_CLIENT_DATA', 'the clientDataJSON is not webauthn.get');
  if (!B64URL.test(cd.challenge)) throw new AssertionError('E_CHALLENGE_ENCODING', 'the challenge must be base64url (MIP-OBJ-27), not base64');
  const expected = sha256(nonce, encode(rec.get('content'))).toString('base64url');
  if (cd.challenge !== expected) throw new AssertionError('E_CHALLENGE', 'the challenge is not SHA-256(nonce ‖ the deterministic CBOR array of the content) (MIP-DEF-20)');
  // MIP 1.2aq U-147 (MIP-SOLO-9): with a deployment `approval_origin`, `clientDataJSON.origin` must be the approver app's own origin
  if (origin && cd.origin !== origin) throw new AssertionError('E_ORIGIN', `the clientDataJSON.origin (${String(cd.origin)}) is not the approver app origin (MIP-SOLO-9)`);
  const ad = a.get('authenticatorData');
  if (ad.length < 37) throw new AssertionError('E_AUTH_DATA', 'authenticatorData too short');
  if (rpIdHash && !sameBytes(ad.subarray(0, 32), rpIdHash)) throw new AssertionError('E_RP_ID', 'the rpIdHash is not the issuer RP ID hash');
  if ((ad[32] & UV) === 0) throw new AssertionError('E_UV', 'the UV bit is not set (MIP-OBJ-18)');
  if (forbidBackupEligible && (ad[32] & BE) !== 0) throw new AssertionError('E_BACKUP_ELIGIBLE', 'in the solo profile an assertion from a backup-eligible (BE = 1, syncable) credential is not accepted');
}

/**
 * Checks the record. @param o { mandate (payload Map), role ('owner' | 'approver'), requireKeyClassA, nonces: NonceBook,
 * purpose, rpIdHash } → the mandate credential entry.
 */
export function verifyAssertionRecord(rec, { mandate, role, requireKeyClassA = false, nonces, purpose, rpIdHash, forbidBackupEligible = false, origin = null }) {
  checkShape(rec);
  checkChallenge(rec, rpIdHash, forbidBackupEligible, origin);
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
  if (nonces && !nonces.consume(rec.get('nonce'), purpose)) throw new AssertionError('E_NONCE_REUSED', 'the nonce was not issued by the issuer for this purpose, or is already consumed (MIP-OBJ-27)');
  return cred;
}
