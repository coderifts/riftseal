// The enrollment of an approver hardware key (riftseal-approver enroll, approver-2; Peter's decision D1: in the solo profile the
// approver is an attested hardware FIDO2 key, key_class A, `packed`, MIP-SOLO-1, at least two enrolled). The creation options come
// from the server (the configured RP ID, a server-held high-entropy challenge, excludeCredentials with the keys already enrolled,
// a discoverable credential, user verification required, a cross-platform authenticator, direct attestation, ES256 only); the
// response is checked on the server: the client data (webauthn.create, challenge, origin), the authenticator data (rpIdHash, UP, UV,
// AT, in the solo profile BE = 0) and the attestation through checkRegistration (packed, x5c, the MDS3 root, the AAGUID, in the
// solo profile a hardware key). The accepted credential is an entry of the credentials JSON file the provision sign step reads.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { decode, decodePrefix } from '../cbor.js';
import { keyFromCose } from '../verifier/keys.js';
import { checkRegistration, AttestationError } from '../issuer/attestation.js';
import { checkAuthenticatorData, checkClientData, FLAGS, sha256, WebAuthnCheckError } from '../webauthn/checks.js';

export const COSE_ES256 = -7;
const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s, what) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new RegistrationError('E_REGISTRATION_INPUT', `${what} is not base64url`);
  return new Uint8Array(Buffer.from(s, 'base64url'));
};

export class RegistrationError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'RegistrationError'; this.code = code; }
}

/**
 * The creation options (the JSON form PublicKeyCredential.parseCreationOptionsFromJSON reads). @param o { rpId, challenge (bytes),
 * userId (bytes), label, exclude (the credential IDs already enrolled, bytes) }
 */
export function creationOptions({ rpId, challenge, userId, label, exclude = [] }) {
  return {
    challenge: b64u(challenge),
    rp: { id: rpId, name: 'RiftSeal approver' },
    user: { id: b64u(userId), name: label, displayName: label },
    pubKeyCredParams: [{ type: 'public-key', alg: COSE_ES256 }],
    timeout: 180000,
    excludeCredentials: exclude.map((id) => ({ type: 'public-key', id: b64u(id), transports: ['usb', 'nfc'] })),
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required', authenticatorAttachment: 'cross-platform' },
    attestation: 'direct',
  };
}

/** The MDS3-derived authenticator entries (JSON: [{ aaguid (hex), attestationTypes, hardware, roots: [base64 DER] }]). */
export function loadMds(path) {
  let list;
  try { list = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new RegistrationError('E_REGISTRATION_INPUT', `${path} is not a readable MDS entry list (${e.message})`); }
  if (!Array.isArray(list) || list.length === 0) throw new RegistrationError('E_REGISTRATION_INPUT', `${path} lists no authenticator`);
  return list.map((e, i) => {
    if (!/^[0-9a-f]{32}$/.test(e?.aaguid ?? '') || !Array.isArray(e.attestationTypes) || typeof e.hardware !== 'boolean' || !Array.isArray(e.roots) || e.roots.length === 0) {
      throw new RegistrationError('E_REGISTRATION_INPUT', `${path}[${i}] is not { aaguid (32 hex), attestationTypes, hardware, roots (base64 DER) }`);
    }
    return { aaguid: e.aaguid, attestationTypes: e.attestationTypes, hardware: e.hardware, roots: e.roots.map((r) => new Uint8Array(Buffer.from(r, 'base64'))) };
  });
}

/** The COSE public key of the attested credential data: ES256 (EC2, P-256, alg -7) only. */
function credentialKey(ad, offset) {
  let item;
  try { item = decodePrefix(ad.subarray(offset)); } catch (e) { throw new RegistrationError('E_REGISTRATION_KEY', `the credential public key is not CBOR (${e.message})`); }
  if ((ad[32] & FLAGS.ED) === 0 && offset + item.length !== ad.length) throw new RegistrationError('E_REGISTRATION_KEY', 'trailing bytes after the credential public key without the ED flag');
  const cose = item.value;
  if (!(cose instanceof Map) || cose.get(3) !== COSE_ES256) throw new RegistrationError('E_REGISTRATION_KEY', 'the credential public key is not ES256 (COSE alg -7)');
  const key = keyFromCose(cose);
  if (!key || key.asymmetricKeyType !== 'ec') throw new RegistrationError('E_REGISTRATION_KEY', 'the credential public key is not an EC2 P-256 key');
  return key;
}

/**
 * The server-side check of a registration response (the JSON PublicKeyCredential.toJSON() gives). @param o { response, challenge
 * (the base64url string the server issued), origin, rpId, profile, mds (loadMds) } @returns the credentials JSON entry
 */
export function verifyRegistration({ response, challenge, origin, rpId, profile, mds }) {
  if (response?.type !== 'public-key' || typeof response.response !== 'object' || response.response === null) throw new RegistrationError('E_REGISTRATION_INPUT', 'the response is not a public-key credential');
  const rawId = fromB64u(response.rawId ?? response.id, 'rawId');
  const clientDataJSON = fromB64u(response.response.clientDataJSON, 'clientDataJSON');
  const attestationObject = fromB64u(response.response.attestationObject, 'attestationObject');
  let ad;
  let checked;
  try {
    checkClientData(clientDataJSON, { type: 'webauthn.create', challenge, origin });
    let att;
    try { att = decode(attestationObject); } catch (e) { throw new RegistrationError('E_REGISTRATION_INPUT', `the attestationObject is not deterministic CBOR (${e.message})`); }
    if (!(att instanceof Map) || typeof att.get('fmt') !== 'string' || !(att.get('attStmt') instanceof Map) || !(att.get('authData') instanceof Uint8Array)) {
      throw new RegistrationError('E_REGISTRATION_INPUT', 'the attestationObject is not { fmt, attStmt, authData }');
    }
    ad = att.get('authData');
    checked = checkAuthenticatorData(ad, { rpIdHash: sha256(new TextEncoder().encode(rpId)), forbidBackupEligible: profile === 'solo', attested: true });
    if (Buffer.compare(Buffer.from(checked.attested.credentialId), Buffer.from(rawId)) !== 0) throw new RegistrationError('E_REGISTRATION_INPUT', 'the attested credential ID is not the response rawId');
    const key = credentialKey(ad, checked.attested.coseKeyOffset);
    const reg = checkRegistration({ fmt: att.get('fmt'), attStmt: att.get('attStmt'), authData: ad, clientDataHash: sha256(clientDataJSON), conveyance: 'direct' }, { mds, profile });
    return {
      role: 'approver', credential_id_hex: Buffer.from(rawId).toString('hex'), aaguid_hex: Buffer.from(reg.aaguid).toString('hex'),
      public_key_pem: key.export({ type: 'spki', format: 'pem' }), key_class: 'A', attestation_format: 'packed', attestation_type: reg.attestationType,
      // installer-1: the RP ID the key was registered for (its assertions carry sha256 of it; another RP ID needs a new enrollment)
      rp_id: rpId,
    };
  } catch (e) {
    if (e instanceof WebAuthnCheckError || e instanceof AttestationError) throw new RegistrationError(e.code, e instanceof WebAuthnCheckError ? e.detail : e.message.replace(/^E_[A-Z_]+: /, ''));
    throw e;
  }
}

/** The credentials JSON file (the provision sign step's input): read, or [] when it does not exist yet. */
export function readCredentials(path) {
  if (!existsSync(path)) return [];
  let list;
  try { list = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new RegistrationError('E_REGISTRATION_INPUT', `${path} is not a readable credentials file (${e.message})`); }
  if (!Array.isArray(list)) throw new RegistrationError('E_REGISTRATION_INPUT', `${path} is not a JSON array`);
  return list;
}

/** Appends one entry (atomic, 0600); a credential ID already in the file is refused. */
export function appendCredential(path, entry) {
  const list = readCredentials(path);
  if (list.some((c) => c?.credential_id_hex === entry.credential_id_hex)) throw new RegistrationError('E_REGISTRATION_DUPLICATE', 'this credential is already enrolled');
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify([...list, entry], null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
  return list.length + 1;
}

export const newChallenge = () => new Uint8Array(randomBytes(32));
