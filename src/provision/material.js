// The key and certificate material of `riftseal provision`, generated on the operator's machine (node:crypto randomness): Ed25519
// for the owner, the recovery key and the issuer, P-256 for the executor (the receipt is ESP256), the issuer endpoint TLS key and the
// local CA that issues the issuer endpoint certificate and the agents' client certificates (SPIFFE URI SAN, MIP-PROTO-7). The X.509
// encoding reuses the RFC 5280 builder of src/fixtures/x509.js (ECDSA P-256 with RFC 6979 nonces), here with random keys.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { buildCertificate, keyMaterial, name, toPem, OIDS } from '../fixtures/x509.js';
import { scalarFromJwk } from '../fixtures/ecdsa-p256.js';

const DAY = 86400;
export const CA_VALIDITY = 3 * 365 * DAY;
export const LEAF_VALIDITY = 365 * DAY;
const ORG = [OIDS.o, 'RiftSeal deployment'];
const CA_NAME = name([ORG, [OIDS.cn, 'RiftSeal deployment CA']]);

const hex = (b) => Buffer.from(b).toString('hex');

/** The RFC 9679 thumbprint (hex) of a public key: the fingerprint the provisioning prints and the journal records. */
export const fingerprint = (key) => hex(thumbprint(coseKeyFromKeyObject(key.type === 'private' ? createPublicKey(key) : key)));

export function ed25519() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey };
}

/** A P-256 key with the scalar form the X.509 builder signs with. */
export function p256() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const material = keyMaterial(scalarFromJwk(privateKey.export({ format: 'jwk' })));
  return { privateKey, publicKey, material };
}

/** P-256 material from an existing private key (the CA key read back from its file). */
export const materialOf = (privateKey) => keyMaterial(scalarFromJwk(privateKey.export({ format: 'jwk' })));

export const privatePem = (k) => k.export({ type: 'pkcs8', format: 'pem' });
export const publicPem = (k) => (k.type === 'private' ? createPublicKey(k) : k).export({ type: 'spki', format: 'pem' });

/** The 32-byte Ed25519 private scalar seed in hex (printed once for the recovery key, never written). */
export const ed25519SeedHex = (privateKey) => hex(Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url'));

const serial = () => {
  const b = randomBytes(8);
  b[0] &= 0x7f; // a positive INTEGER
  return BigInt(`0x${hex(b)}`) || 1n;
};

/** The self-signed deployment CA (pathLen 0): it issues only end-entity certificates. */
export function caCertificate(ca, now) {
  const der = buildCertificate({ serial: serial(), issuer: CA_NAME, subject: CA_NAME, notBefore: now - 60, notAfter: now + CA_VALIDITY, subjectKey: ca, issuerKey: ca, ca: true, pathLen: 0 });
  return toPem(der);
}

/**
 * The issuer endpoint certificate (serverAuth). installer-2: its SAN is the list `san` ({ ip } / { dns } entries: 127.0.0.1 and
 * localhost always, the listen host, the journal's issuer.san; src/provision/issuer-endpoint.js issuerSan), its CN the first name.
 */
export function serverCertificate(ca, subject, san, now) {
  const cn = san.find((n) => n.dns && n.dns !== 'localhost')?.dns ?? san.find((n) => n.ip && n.ip !== '127.0.0.1')?.ip ?? san[0].dns ?? san[0].ip;
  const der = buildCertificate({ serial: serial(), issuer: CA_NAME, subject: name([ORG, [OIDS.cn, cn]]), notBefore: now - 60, notAfter: now + LEAF_VALIDITY, subjectKey: subject, issuerKey: ca, ca: false, eku: [OIDS.serverAuth], san });
  return toPem(der);
}

/**
 * The self-signed webhook server certificate (serverAuth) of the origin behind the tunnel; SAN: the host of
 * RIFTSEAL_GITHUB_WEBHOOK_LISTEN, 127.0.0.1 and localhost. GitHub does not see it (it sees the tunnel's certificate); the webhook is
 * authenticated by the X-Hub-Signature-256 HMAC, not by this certificate.
 */
export function webhookCertificate(key, host, now) {
  const seen = new Set();
  const san = [/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ? { ip: host } : { dns: host }, { ip: '127.0.0.1' }, { dns: 'localhost' }]
    .filter((n) => { const k = JSON.stringify(n); if (seen.has(k)) return false; seen.add(k); return true; });
  const self = name([ORG, [OIDS.cn, `RiftSeal webhook ${host}`]]);
  return toPem(buildCertificate({ serial: serial(), issuer: self, subject: self, notBefore: now - 60, notAfter: now + LEAF_VALIDITY, subjectKey: key, issuerKey: key, ca: false, eku: [OIDS.serverAuth], san }));
}

/**
 * approver-2 (Peter's decision D2): the approver page certificate, a self-signed leaf (not a CA) for the RP ID name only (SAN DNS
 * = the RP ID, e.g. approve.riftseal.invalid), serverAuth. The provision step that issues it and the browser trust step are the next
 * round; the service starts with a given certificate and key file.
 */
export function approverPageCertificate(key, rpId, now, validity = LEAF_VALIDITY) {
  const self = name([ORG, [OIDS.cn, rpId]]);
  return toPem(buildCertificate({ serial: serial(), issuer: self, subject: self, notBefore: now - 60, notAfter: now + validity, subjectKey: key, issuerKey: key, ca: false, eku: [OIDS.serverAuth], san: [{ dns: rpId }] }));
}

/** An agent client certificate (clientAuth), the workload identity in the SPIFFE URI SAN (MIP-PROTO-7). */
export function clientCertificate(ca, subjectPoint, spiffeId, now) {
  const subjectKey = { point: subjectPoint.point, spki: subjectPoint.spki };
  const cn = spiffeId.split('/').at(-1).slice(0, 64);
  const der = buildCertificate({ serial: serial(), issuer: CA_NAME, subject: name([ORG, [OIDS.cn, cn]]), notBefore: now - 60, notAfter: now + LEAF_VALIDITY, subjectKey, issuerKey: ca, ca: false, eku: [OIDS.clientAuth], san: [{ uri: spiffeId }] });
  return toPem(der);
}

export const sha256Hex = (b) => createHash('sha256').update(b).digest('hex');
