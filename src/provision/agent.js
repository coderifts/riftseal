// Agent enrollment, audit-3 (H10): an invitation from the owner's side, a request from the agent's, the pairing code checked online
// on the owner's side.
//   1. `riftseal-provision agent invite --spiffe <id> --out <file>` (the owner's machine): a P-256 invitation key, its private key
//      kept next to the deployment CA key (0600), never in a file that travels; the journal records the invitation (its ID, the
//      SPIFFE ID, the key fingerprint, the expiry INVITE_TTL_S, the failed pairings). The invitation file (no secret: the ID, the
//      SPIFFE ID, the public key, the expiry) goes to the agent machine.
//   2. `riftseal-agent enroll --dir <dir> --invite <file>` (the agent machine): the agent's P-256 key and the enrollment request,
//      and a six-digit pairing code shown once. The request carries the code sealed to the invitation key (ECDH P-256, HKDF-SHA256,
//      AES-256-GCM with the request's fields as the associated data) and is signed by the agent key (proof of possession).
//   3. `riftseal-provision agent approve --request <file> --out <dir>` (the owner's machine): the operator types the code shown on
//      the agent machine; the request opens only under the invitation key, and its sealed code must be the typed one. At most
//      PAIRING_ATTEMPTS failed pairings, then the invitation is refused for good (its key deleted); past the expiry too.
// Why this construction: before audit-3 the code was the HMAC key of a MAC the request carried, so the request alone was an offline
// oracle of the code (10^6 HMACs, seconds). Now nothing in the request depends on the code except a ciphertext under a key the
// request does not carry (the invitation's private key, 256 bits, on the owner's side): the full code space tried on the file
// checks nothing, and the only check is the online one on the owner's side, bounded by the attempts and the expiry. A request
// swapped on the way (another key, the attacker's own sealed code) does not open to the code shown on the agent machine.
// The invitation file is not secret, but it is the agent's only source of the invitation key: both commands print the key's
// fingerprint (INVITE_FINGERPRINT_HEX hex digits) so the operator compares them; an invitation swapped on the way to the agent and
// a request swapped on the way back is the one case the fingerprint comparison, not the code, closes.
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, randomBytes, randomInt, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { ProvisionError } from './journal.js';
import { p256, privatePem, publicPem } from './material.js';

export const ENROLL_FORMAT = 'riftseal-agent-enroll/2';
export const ENROLL_FORMAT_1 = 'riftseal-agent-enroll/1';
export const INVITE_FORMAT = 'riftseal-agent-invite/1';
export const SPIFFE_ID = /^spiffe:\/\/[^/\s]+\/\S+$/;
/** An invitation's lifetime (seconds) and the failed pairings it allows. */
export const INVITE_TTL_S = 3600;
export const PAIRING_ATTEMPTS = 3;
/** The fingerprint the two commands print: the first hex digits of SHA-256 over the invitation key's SPKI (80 bits). */
export const INVITE_FINGERPRINT_HEX = 20;
const CODE = /^[0-9]{6}$/;
const ID = /^[0-9a-f]{32}$/;
const HKDF_INFO = Buffer.from('riftseal-agent-enroll/2 pairing code', 'utf8');

const spkiOf = (key) => key.export({ type: 'spki', format: 'der' });
/** The invitation key fingerprint, in groups of four hex digits. */
export const inviteFingerprint = (publicKey) => createHash('sha256').update(spkiOf(publicKey)).digest('hex').slice(0, INVITE_FINGERPRINT_HEX).match(/.{4}/g).join(' ');

/** The request fields the seal and the signature cover, newline-separated in a fixed order. */
const fieldsOf = (b) => Buffer.from([b.format, b.invite_id, b.spiffe_id, b.public_key_pem, b.nonce_hex].join('\n'), 'utf8');
const signedOf = (b) => Buffer.concat([fieldsOf(b), Buffer.from(`\n${b.sealed.epk_pem}\n${b.sealed.iv_hex}\n${b.sealed.ct_hex}`, 'utf8')]);

function p256Public(pem, what) {
  let k;
  try { k = createPublicKey(pem); } catch { throw new ProvisionError('E_ENROLL_REQUEST', `the ${what} is not a key`); }
  if (k.asymmetricKeyType !== 'ec' || k.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new ProvisionError('E_ENROLL_REQUEST', `the ${what} is P-256`);
  return k;
}

/** The AES-256-GCM key of the seal: HKDF-SHA256 over the ECDH secret, salted with both public keys. */
const sealKey = (privateKey, publicKey, epk, invite) => Buffer.from(hkdfSync('sha256', diffieHellman({ privateKey, publicKey }), Buffer.concat([spkiOf(epk), spkiOf(invite)]), HKDF_INFO, 32));

/** The owner's side: a new invitation. @returns { id, privateKeyPem (kept by the owner, never sent), invitation (the file), fingerprint } */
export function enrollInvitation({ spiffeId, now }) {
  if (!SPIFFE_ID.test(spiffeId ?? '')) throw new ProvisionError('E_ENROLL_REQUEST', 'the SPIFFE ID is spiffe://<trust domain>/<path>');
  const key = p256();
  const id = randomBytes(16).toString('hex');
  const invitation = { format: INVITE_FORMAT, id, spiffe_id: spiffeId, public_key_pem: publicPem(key.publicKey), expires_at: now + INVITE_TTL_S };
  return { id, privateKeyPem: privatePem(key.privateKey), invitation, fingerprint: inviteFingerprint(key.publicKey) };
}

/** The invitation file as the agent reads it. @throws ProvisionError E_ENROLL_REQUEST */
export function readInvitation(inv) {
  const i = inv ?? {};
  if (i.format !== INVITE_FORMAT || !ID.test(i.id ?? '') || !SPIFFE_ID.test(i.spiffe_id ?? '') || typeof i.public_key_pem !== 'string' || !Number.isSafeInteger(i.expires_at)) {
    throw new ProvisionError('E_ENROLL_REQUEST', `the invitation is not a ${INVITE_FORMAT} object`);
  }
  return { ...i, publicKey: p256Public(i.public_key_pem, 'invitation key') };
}

/**
 * The agent side. @param o { invitation (the file's object) }
 * @returns { privateKeyPem, request (the JSON object to carry), code (to show, never stored), fingerprint (of the invitation key) }
 */
export function enrollRequest({ invitation }) {
  const inv = readInvitation(invitation);
  const key = p256();
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  const body = { format: ENROLL_FORMAT, invite_id: inv.id, spiffe_id: inv.spiffe_id, public_key_pem: publicPem(key.publicKey), nonce_hex: randomBytes(16).toString('hex') };
  const e = p256();
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', sealKey(e.privateKey, inv.publicKey, e.publicKey, inv.publicKey), iv).setAAD(fieldsOf(body));
  const ct = Buffer.concat([c.update(code, 'utf8'), c.final(), c.getAuthTag()]);
  const sealed = { epk_pem: publicPem(e.publicKey), iv_hex: iv.toString('hex'), ct_hex: ct.toString('hex') };
  const pop = cryptoSign('sha256', signedOf({ ...body, sealed }), key.privateKey).toString('base64');
  return { privateKeyPem: privatePem(key.privateKey), request: { ...body, sealed, pop_b64: pop }, code, fingerprint: inviteFingerprint(inv.publicKey) };
}

/** The request's form (before the invitation is looked up). @throws ProvisionError E_ENROLL_REQUEST */
export function requestForm(request) {
  const r = request ?? {};
  if (r.format === ENROLL_FORMAT_1) throw new ProvisionError('E_ENROLL_REQUEST', `a ${ENROLL_FORMAT_1} request (its pairing code was the key of a MAC it carried, audit-3): enroll again from an invitation (riftseal-provision agent invite)`);
  const s = r.sealed ?? {};
  if (r.format !== ENROLL_FORMAT || !ID.test(r.invite_id ?? '') || !SPIFFE_ID.test(r.spiffe_id ?? '') || typeof r.public_key_pem !== 'string' || !/^[0-9a-f]{32}$/.test(r.nonce_hex ?? '')
    || typeof s.epk_pem !== 'string' || !/^[0-9a-f]{24}$/.test(s.iv_hex ?? '') || !/^[0-9a-f]{44}$/.test(s.ct_hex ?? '') || typeof r.pop_b64 !== 'string') {
    throw new ProvisionError('E_ENROLL_REQUEST', `the request is not a ${ENROLL_FORMAT} object`);
  }
  return r;
}

/**
 * The owner's side: the proof of possession and the pairing code, under the invitation's private key.
 * @param o { invitationKeyPem, spiffeId (the invitation's) }
 * @returns { spiffeId, publicKey (KeyObject), point (for the builder) }
 * @throws ProvisionError E_ENROLL_REQUEST (malformed, not of this invitation, no proof of possession), E_PAIRING_CODE (the code is
 *   not the one sealed in the request, or the request does not open under the invitation key); `pairing` true on the errors that
 *   count as a failed pairing (every one after the code's form)
 */
export function checkEnrollRequest(request, code, { invitationKeyPem, spiffeId }) {
  if (!CODE.test(code ?? '')) throw new ProvisionError('E_PAIRING_CODE', 'the pairing code is the six digits the agent printed');
  const r = requestForm(request);
  const fail = (c, m) => Object.assign(new ProvisionError(c, m), { pairing: true });
  if (r.spiffe_id !== spiffeId) throw fail('E_ENROLL_REQUEST', `the request names ${r.spiffe_id}, the invitation ${spiffeId}`);
  const publicKey = p256Public(r.public_key_pem, 'agent key');
  if (!cryptoVerify('sha256', signedOf(r), publicKey, Buffer.from(r.pop_b64, 'base64'))) throw fail('E_ENROLL_REQUEST', 'the request is not signed by its key (proof of possession)');
  const inviteKey = createPrivateKey(invitationKeyPem);
  const epk = p256Public(r.sealed.epk_pem, 'seal key');
  let sealedCode;
  try {
    const ct = Buffer.from(r.sealed.ct_hex, 'hex');
    const d = createDecipheriv('aes-256-gcm', sealKey(inviteKey, epk, epk, createPublicKey(inviteKey)), Buffer.from(r.sealed.iv_hex, 'hex')).setAAD(fieldsOf(r));
    d.setAuthTag(ct.subarray(ct.length - 16));
    sealedCode = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  } catch { throw fail('E_PAIRING_CODE', 'the request does not open under this invitation\'s key (another request, or a changed one)'); }
  if (sealedCode.length !== 6 || !timingSafeEqual(sealedCode, Buffer.from(code, 'utf8'))) throw fail('E_PAIRING_CODE', 'the pairing code does not match this request (a different request, or a mistyped code)');
  // the builder needs the point and the SPKI; a public-only P-256 JWK gives both
  const jwk = publicKey.export({ format: 'jwk' });
  const point = new Uint8Array([0x04, ...Buffer.from(jwk.x, 'base64url'), ...Buffer.from(jwk.y, 'base64url')]);
  return { spiffeId: r.spiffe_id, publicKey, point: { point, spki: new Uint8Array(spkiOf(publicKey)) } };
}
