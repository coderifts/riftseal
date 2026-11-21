// The software authenticator of the hosted solo deployment's self-test: the credential form of the conformance test authenticator
// (src/ui/test-authenticator.js: P-256, RFC 6979 signatures, a synthetic WebAuthn assertion with UP | UV), with keys generated here
// and kept in a state file. It is a software key, not a passkey: its mandate entries are `key_class` B (MIP-OBJ-19) with
// `attestation_format` none and `attestation_type` none (MIP 1.2as U-186: it has no attestation) and an all-zero AAGUID; MIP-SOLO-1
// asks for a hardware security key in the solo profile, so a deployment approved with it is not MIP-SOLO-1 conformant, and the
// receipt's `solo` descriptor shows it (it does not claim `second_hardware_key`, src/issuer/solo.js).
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { signP256, scalarFromJwk, p1363ToDer } from '../fixtures/ecdsa-p256.js';
import { ProvisionError } from './journal.js';

export const SOFTWARE_MARKER = 'software authenticator, not a passkey';
export const STATE_FORMAT = 'riftseal-software-authenticator/1';
const ZERO_AAGUID = '0'.repeat(32);
const ROLES = Object.freeze([['approver1', 'approver'], ['approver2', 'approver'], ['owner', 'owner']]);

/** New credentials: { state (the JSON object of the state file, with the private keys), entries (the public credential list) }. */
export function softwareAuthenticator() {
  const creds = ROLES.map(([name, role]) => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    return { name, role, credential_id_hex: randomBytes(16).toString('hex'), private_jwk: privateKey.export({ format: 'jwk' }), public_key_pem: createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }) };
  });
  return {
    state: { format: STATE_FORMAT, warning: `${SOFTWARE_MARKER}: these private keys sign approvals; keep this file 0600, outside the runtime directory`, credentials: creds.map(({ name, role, credential_id_hex, private_jwk }) => ({ name, role, credential_id_hex, private_jwk })) },
    entries: creds.map(({ role, credential_id_hex, public_key_pem }) => ({ role, credential_id_hex, aaguid_hex: ZERO_AAGUID, public_key_pem, key_class: 'B', attestation_format: 'none', attestation_type: 'none' })),
  };
}

/**
 * The credentials of a state file, in the shape TestAuthenticator signs with ({ signRaw, webauthn: { credential_id_hex } }), by name.
 * approver-2: each credential keeps its sign count in the state file (`sign_count`, absent: 0); nextSignCount() increments it and
 * writes the file back (atomic, 0600) before the assertion is made, so a later run never repeats a value the issuer has seen.
 */
export function loadSoftwareAuthenticator(path) {
  let doc;
  try { doc = JSON.parse(readFileSync(path, 'utf8')); } catch { throw new ProvisionError('E_AUTHENTICATOR', `${path} is not a readable software authenticator state`); }
  if (doc?.format !== STATE_FORMAT || !Array.isArray(doc.credentials)) throw new ProvisionError('E_AUTHENTICATOR', `${path} is not a ${STATE_FORMAT} file`);
  const save = () => {
    const tmp = `${path}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, path);
  };
  return Object.fromEntries(doc.credentials.map((c) => {
    createPrivateKey({ key: c.private_jwk, format: 'jwk' }); // a malformed key fails here, not at the first signature
    if (c.sign_count !== undefined && (!Number.isSafeInteger(c.sign_count) || c.sign_count < 0)) throw new ProvisionError('E_AUTHENTICATOR', `${path}: the sign_count of ${c.name} is not a non-negative integer`);
    const d = scalarFromJwk(c.private_jwk);
    const nextSignCount = () => { c.sign_count = (c.sign_count ?? 0) + 1; save(); return c.sign_count; };
    return [c.name, { role: c.role, signRaw: (m) => signP256(d, m), webauthn: { credential_id_hex: c.credential_id_hex }, nextSignCount }];
  }));
}

/**
 * approver-2: what a browser with this software key returns for the approver service's request options (the
 * PublicKeyCredential.toJSON() form), so the selftest can go through the approver service. UP | UV, BE = 0, the next sign count of
 * the state file; the client data names the configured origin (a software key in a test tool, not a browser: key_class B).
 */
export function softwareAssertion(cred, publicKey, { origin, rpId }) {
  const sha = (...p) => createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
  const id = Buffer.from(cred.webauthn.credential_id_hex, 'hex');
  if (!(publicKey.allowCredentials ?? []).some((c) => c.id === id.toString('base64url'))) throw new ProvisionError('E_AUTHENTICATOR', 'the approver service does not offer this software credential (it is not an approver of the mandate, or it already approved)');
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: publicKey.challenge, origin, crossOrigin: false }));
  const count = Buffer.alloc(4); count.writeUInt32BE(cred.nextSignCount(), 0);
  const authenticatorData = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([0x05]), count]);
  const signature = Buffer.from(p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([authenticatorData, sha(clientDataJSON)])))));
  const b = (x) => Buffer.from(x).toString('base64url');
  return { id: b(id), rawId: b(id), type: 'public-key', response: { clientDataJSON: b(clientDataJSON), authenticatorData: b(authenticatorData), signature: b(signature) } };
}
