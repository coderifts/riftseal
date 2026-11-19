// Agent enrollment: the agent machine generates its P-256 key and an enrollment request for one SPIFFE ID (bin/riftseal-agent.js
// enroll), and prints a six-digit pairing code; the operator carries the request file and types the code into
// `riftseal-provision agent approve`, which checks the code and the proof of possession, issues the client certificate from the
// deployment CA and adds the SPIFFE ID to the agents that the mandate's scope.workloads will list.
// The request is not a PKCS#10 CSR: it is a JSON object with the SPKI of the key, signed by that key (proof of possession) and
// MACed with the pairing code (HMAC-SHA256), so a request file swapped on the way does not match the code shown on the agent machine.
import { createHmac, createPublicKey, randomBytes, randomInt, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { ProvisionError } from './journal.js';
import { p256, privatePem, publicPem } from './material.js';

export const ENROLL_FORMAT = 'riftseal-agent-enroll/1';
export const SPIFFE_ID = /^spiffe:\/\/[^/\s]+\/\S+$/;
const CODE = /^[0-9]{6}$/;

/** The bytes the MAC and the signature cover: the four fields in a fixed order, newline-separated. */
const signed = (b) => Buffer.from([b.format, b.spiffe_id, b.public_key_pem, b.nonce_hex].join('\n'), 'utf8');

/**
 * The agent side. @param o { spiffeId } @returns { privateKeyPem, request (the JSON object to carry), code (to show, never stored) }
 */
export function enrollRequest({ spiffeId }) {
  if (!SPIFFE_ID.test(spiffeId ?? '')) throw new ProvisionError('E_ENROLL_REQUEST', 'the SPIFFE ID is spiffe://<trust domain>/<path>');
  const key = p256();
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  const body = { format: ENROLL_FORMAT, spiffe_id: spiffeId, public_key_pem: publicPem(key.publicKey), nonce_hex: randomBytes(16).toString('hex') };
  const mac = createHmac('sha256', code).update(signed(body)).digest('hex');
  const pop = cryptoSign('sha256', signed(body), key.privateKey).toString('base64');
  return { privateKeyPem: privatePem(key.privateKey), request: { ...body, mac_hex: mac, pop_b64: pop }, code };
}

/**
 * The provisioning side: the code and the proof of possession. @returns { spiffeId, publicKey (KeyObject), point (for the builder) }
 * @throws ProvisionError E_ENROLL_REQUEST (malformed), E_PAIRING_CODE (the code does not match the request)
 */
export function checkEnrollRequest(request, code) {
  if (!CODE.test(code ?? '')) throw new ProvisionError('E_PAIRING_CODE', 'the pairing code is the six digits the agent printed');
  const r = request ?? {};
  if (r.format !== ENROLL_FORMAT || !SPIFFE_ID.test(r.spiffe_id ?? '') || typeof r.public_key_pem !== 'string' || !/^[0-9a-f]{32}$/.test(r.nonce_hex ?? '') || !/^[0-9a-f]{64}$/.test(r.mac_hex ?? '') || typeof r.pop_b64 !== 'string') {
    throw new ProvisionError('E_ENROLL_REQUEST', `the request is not a ${ENROLL_FORMAT} object`);
  }
  const expected = createHmac('sha256', code).update(signed(r)).digest();
  if (!timingSafeEqual(expected, Buffer.from(r.mac_hex, 'hex'))) throw new ProvisionError('E_PAIRING_CODE', 'the pairing code does not match this request (a different request, or a mistyped code)');
  let publicKey;
  try { publicKey = createPublicKey(r.public_key_pem); } catch { throw new ProvisionError('E_ENROLL_REQUEST', 'the request public key is not a key'); }
  if (publicKey.asymmetricKeyType !== 'ec' || publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new ProvisionError('E_ENROLL_REQUEST', 'the agent key is P-256');
  if (!cryptoVerify('sha256', signed(r), publicKey, Buffer.from(r.pop_b64, 'base64'))) throw new ProvisionError('E_ENROLL_REQUEST', 'the request is not signed by its key (proof of possession)');
  // the builder needs the point and the SPKI; a public-only P-256 JWK gives both
  const jwk = publicKey.export({ format: 'jwk' });
  const point = new Uint8Array([0x04, ...Buffer.from(jwk.x, 'base64url'), ...Buffer.from(jwk.y, 'base64url')]);
  return { spiffeId: r.spiffe_id, publicKey, point: { point, spki: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })) } };
}
