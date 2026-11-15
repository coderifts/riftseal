// Deterministic X.509 v3 certificate (RFC 5280) with a P-256 key and ecdsa-with-SHA256 signature (RFC 6979), for test
// material only: the test CA, the TLS certificates (MIP-PROTO-7) and the synthetic WebAuthn attestation (MIP-SOLO-1).
import { createHash, createPrivateKey } from 'node:crypto';
import { seq, setOf, ctx, int, oid, octet, tlv, bitString, utf8, bool, utcTime } from './der-write.js';
import { signP256, p1363ToDer, publicPoint, scalarTo32 } from './ecdsa-p256.js';

export const OIDS = Object.freeze({
  ecPublicKey: '1.2.840.10045.2.1', prime256v1: '1.2.840.10045.3.1.7', ecdsaWithSha256: '1.2.840.10045.4.3.2',
  cn: '2.5.4.3', o: '2.5.4.10', ou: '2.5.4.11', c: '2.5.4.6',
  basicConstraints: '2.5.29.19', keyUsage: '2.5.29.15', extKeyUsage: '2.5.29.37', subjectAltName: '2.5.29.17',
  subjectKeyIdentifier: '2.5.29.14', authorityKeyIdentifier: '2.5.29.35',
  serverAuth: '1.3.6.1.5.5.7.3.1', clientAuth: '1.3.6.1.5.5.7.3.2', timeStamping: '1.3.6.1.5.5.7.3.8',
  fidoAaguid: '1.3.6.1.4.1.45724.1.1.4', // id-fido-gen-ce-aaguid (WebAuthn L3 §8.2.1)
});

const b64u = (b) => Buffer.from(b).toString('base64url');
const sha1 = (b) => new Uint8Array(createHash('sha1').update(b).digest());

/** P-256 key material from the scalar: the point, the SPKI, the node KeyObject and the PKCS#8 PEM. */
export function keyMaterial(d) {
  const { x, y } = publicPoint(d);
  const point = new Uint8Array([0x04, ...x, ...y]);
  const spki = seq(seq(oid(OIDS.ecPublicKey), oid(OIDS.prime256v1)), bitString(point));
  const privateKey = createPrivateKey({ key: { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y), d: b64u(scalarTo32(d)) }, format: 'jwk' });
  return { d, x, y, point, spki, privateKey, pem: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

/** Public-only P-256 key (e.g. the TPM EK) as the certificate subject: the point and the SPKI. */
export function publicKeyMaterial(x, y) {
  const point = new Uint8Array([0x04, ...x, ...y]);
  return { point, spki: seq(seq(oid(OIDS.ecPublicKey), oid(OIDS.prime256v1)), bitString(point)) };
}

/** Name: [[type OID, value]] → RDNSequence, one attribute per RDN. */
export const name = (attrs) => seq(...attrs.map(([o, v]) => setOf(seq(oid(o), utf8(v)))));

const ext = (o, critical, value) => (critical ? seq(oid(o), bool(true), octet(value)) : seq(oid(o), octet(value)));

/**
 * @param o { serial, issuer (DER Name), subject (DER Name), notBefore, notAfter (s), subjectKey, issuerKey,
 *   ca: bool, pathLen?, eku?: OID[], san?: [{ dns } | { ip } | { uri }], extra?: [{ oid, critical, value }] }
 */
export function buildCertificate(o) {
  const exts = [];
  exts.push(ext(OIDS.basicConstraints, true, o.ca ? seq(bool(true), ...(o.pathLen !== undefined ? [int(o.pathLen)] : [])) : seq()));
  // DER BIT STRING with minimal padding: CA keyCertSign | cRLSign (1 padding bit), leaf digitalSignature (7 padding bits)
  exts.push(ext(OIDS.keyUsage, true, o.ca ? tlv(0x03, Uint8Array.of(0x01, 0x06)) : tlv(0x03, Uint8Array.of(0x07, 0x80))));
  exts.push(ext(OIDS.subjectKeyIdentifier, false, octet(sha1(o.subjectKey.point))));
  exts.push(ext(OIDS.authorityKeyIdentifier, false, seq(ctx(0, sha1(o.issuerKey.point), false))));
  if (o.eku) exts.push(ext(OIDS.extKeyUsage, Boolean(o.ekuCritical), seq(...o.eku.map(oid))));
  if (o.san && o.san.length) {
    const names = o.san.map((n) => {
      if (n.dns) return tlv(0x82, new Uint8Array(Buffer.from(n.dns, 'latin1')));
      if (n.uri) return tlv(0x86, new Uint8Array(Buffer.from(n.uri, 'latin1')));
      return tlv(0x87, Uint8Array.from(n.ip.split('.').map(Number)));
    });
    exts.push(ext(OIDS.subjectAltName, false, seq(...names)));
  }
  for (const e of o.extra ?? []) exts.push(ext(e.oid, e.critical, e.value));
  const algo = seq(oid(OIDS.ecdsaWithSha256));
  const tbs = seq(
    ctx(0, int(2)), int(o.serial), algo, o.issuer, seq(utcTime(o.notBefore), utcTime(o.notAfter)), o.subject,
    o.subjectKey.spki, ctx(3, seq(...exts)),
  );
  const sig = p1363ToDer(signP256(o.issuerKey.d, tbs));
  return seq(tbs, algo, bitString(sig));
}

export function toPem(der, label = 'CERTIFICATE') {
  const b64 = Buffer.from(der).toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}
