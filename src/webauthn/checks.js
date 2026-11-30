// The WebAuthn checks shared by the issuer (src/issuer/webauthn.js), the approver tool (src/approver/approval.js) and the approver
// service (src/approver/service.js): the client data (type, challenge, origin, crossOrigin, topOrigin) and the authenticator data
// (rpIdHash, the UP, UV, BE and AT flags, the sign count). One function each, so the three sides cannot drift (approver-2, the gaps
// R5, R12 of approver-1). node:crypto only, no dependency (Peter's decision D3).
import { createHash } from 'node:crypto';
import { parseJsonBytes } from '../verifier/json-bytes.js';

export const FLAGS = Object.freeze({ UP: 0x01, UV: 0x04, BE: 0x08, AT: 0x40, ED: 0x80 });
const B64URL = /^[A-Za-z0-9_-]+$/;

export class WebAuthnCheckError extends Error {
  /** @param code the E_ code, @param detail the English reason without the code */
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.name = 'WebAuthnCheckError';
    this.code = code;
    this.detail = detail;
  }
}

const fail = (code, detail) => { throw new WebAuthnCheckError(code, detail); };
export const sha256 = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());
const same = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/**
 * The client data. @param bytes the clientDataJSON bytes, @param o { type ('webauthn.get' | 'webauthn.create'), challenge (the
 * expected base64url string), origin (the expected origin; null: not measured, the issuer's team profile without approval_origin) }
 * @returns the parsed client data
 */
export function checkClientData(bytes, { type, challenge, origin = null }) {
  let cd = null;
  // audit-5 F1 (M19, 1.2at U-214): the verifiers' reading (src/verifier/json-bytes.js, python json_bytes.py): strict UTF-8, no NaN
  try { cd = parseJsonBytes(bytes); } catch { cd = null; }
  if (!cd || typeof cd !== 'object' || cd.type !== type || typeof cd.challenge !== 'string') fail('E_CLIENT_DATA', `the clientDataJSON is not ${type}`);
  if (!B64URL.test(cd.challenge)) fail('E_CHALLENGE_ENCODING', 'the challenge must be base64url (MIP-OBJ-27), not base64');
  if (cd.challenge !== challenge) fail('E_CHALLENGE', 'the challenge is not SHA-256(nonce ‖ the deterministic CBOR array of the content) (MIP-DEF-20)');
  if (origin !== null && cd.origin !== origin) fail('E_ORIGIN', `the clientDataJSON.origin (${String(cd.origin)}) is not the approver app origin (MIP-SOLO-9)`);
  // approver-2: an assertion made inside a frame of another origin is not the approver page's own; crossOrigin, when present,
  // is false, and topOrigin (set only for a cross-origin frame) is absent
  if ('crossOrigin' in cd && cd.crossOrigin !== false) fail('E_CROSS_ORIGIN', 'the clientDataJSON.crossOrigin is not false: the ceremony ran in a cross-origin frame');
  if ('topOrigin' in cd) fail('E_TOP_ORIGIN', 'the clientDataJSON carries a topOrigin: the ceremony ran in a cross-origin frame');
  return cd;
}

/**
 * The authenticator data. @param ad the bytes, @param o { rpIdHash (null: not measured), forbidBackupEligible (the solo profile,
 * MIP-SOLO-3), attested (registration: the AT flag and the attested credential data are required) }
 * @returns { flags, signCount, attested: { aaguid, credentialId, cosePublicKey (bytes) } | null }
 */
export function checkAuthenticatorData(ad, { rpIdHash = null, forbidBackupEligible = false, attested = false }) {
  if (!(ad instanceof Uint8Array) || ad.length < 37) fail('E_AUTH_DATA', 'authenticatorData too short');
  if (rpIdHash && !same(ad.subarray(0, 32), rpIdHash)) fail('E_RP_ID', 'the rpIdHash is not the issuer RP ID hash');
  const flags = ad[32];
  if ((flags & FLAGS.UP) === 0) fail('E_UP', 'the UP (user presence) bit is not set: the authenticator did not register a touch');
  if ((flags & FLAGS.UV) === 0) fail('E_UV', 'the UV bit is not set (MIP-OBJ-18)');
  if (forbidBackupEligible && (flags & FLAGS.BE) !== 0) fail('E_BACKUP_ELIGIBLE', 'in the solo profile an assertion from a backup-eligible (BE = 1, syncable) credential is not accepted');
  const signCount = Buffer.from(ad.subarray(33, 37)).readUInt32BE(0);
  if (!attested) return { flags, signCount, attested: null };
  if ((flags & FLAGS.AT) === 0 || ad.length < 55) fail('E_AUTH_DATA', 'the authenticatorData carries no attested credential data');
  const idLen = Buffer.from(ad.subarray(53, 55)).readUInt16BE(0);
  if (idLen < 16 || ad.length < 55 + idLen + 1) fail('E_AUTH_DATA', 'the attested credential ID is shorter than 16 bytes or cut off');
  return { flags, signCount, attested: { aaguid: ad.subarray(37, 53), credentialId: ad.subarray(55, 55 + idLen), coseKeyOffset: 55 + idLen } };
}

/**
 * The sign count rule (approver-2): when both the stored and the received value are 0, the authenticator keeps no counter and there
 * is no check; otherwise the received value is strictly greater than the stored one. @param stored the last value seen (undefined:
 * none yet) @param received
 */
export function checkSignCount(stored, received) {
  if (stored === undefined) return;
  if (stored === 0 && received === 0) return;
  if (!(received > stored)) fail('E_SIGN_COUNT', `the sign count ${received} is not greater than the last one seen (${stored}) for this credential: a cloned or replayed authenticator`);
}
