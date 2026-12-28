// semakor-b-2 (MIP-DEF-23): the minimal X.509 reading of an RFC 3161 token's certificate (RFC 5280 §4.1), with the src/der.js
// reader: the tbsCertificate's serialNumber, issuer Name and subjectPublicKeyInfo, and the COSE_Key of that key. Nothing else
// of the certificate is read: its signature, validity, extensions (the extended key usage included) and chain are not checked
// (the pinned key model of MIP-DEF-23). python/riftseal_verifier/x509_min.py is the byte-parity pair.
import { sequence, expect, integer, oid, bitString, DerError, TAG } from './der.js';
import { KTY, CRV } from './thumbprint.js';

export const SPKI_OID = Object.freeze({
  ecPublicKey: '1.2.840.10045.2.1',
  p256: '1.2.840.10045.3.1.7',
  p384: '1.3.132.0.34',
  ed25519: '1.3.101.112',
});

/**
 * The parts of a Certificate (DER node) the TSA reader matches on: { serial (the INTEGER content bytes), issuer (the DER of the
 * issuer Name), spki (the subjectPublicKeyInfo node) }. A structure that is not a Certificate is a DerError.
 */
export function certificateParts(cert) {
  const c = sequence(cert);
  if (c.length !== 3) throw new DerError('E_DER_UNEXPECTED', 'x509: a Certificate is tbsCertificate, signatureAlgorithm, signatureValue');
  const tbs = sequence(c[0]);
  // tbsCertificate: [0] EXPLICIT version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, …
  const at = tbs[0] && tbs[0].cls === 'context' && tbs[0].tag === 0 ? 1 : 0;
  if (tbs.length < at + 6) throw new DerError('E_DER_UNEXPECTED', 'x509: tbsCertificate is missing a field');
  integer(tbs[at]);
  expect(tbs[at + 1], TAG.SEQUENCE);
  const issuer = expect(tbs[at + 2], TAG.SEQUENCE);
  expect(tbs[at + 3], TAG.SEQUENCE);
  expect(tbs[at + 4], TAG.SEQUENCE);
  const spki = expect(tbs[at + 5], TAG.SEQUENCE);
  return { serial: tbs[at].value, issuer: issuer.bytes, spki };
}

/**
 * fix-041: the short Weierstrass curves of the TSA key (y^2 = x^3 - 3x + b mod p; SEC 2 §2.4.2 and §2.5.1, FIPS 186-4 D.1.2.3 and
 * D.1.2.4), so that the point of an EC subjectPublicKeyInfo is checked to lie on its curve: x and y below p, and the equation holds.
 */
const CURVES = Object.freeze({
  32: { p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn, b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn },
  48: { p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn, b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn },
});
const big = (bytes) => BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
/** fix-041: whether (x, y) of `len`-byte coordinates is a point of that curve. */
export function onCurve(len, x, y) {
  const c = CURVES[len];
  const X = big(x); const Y = big(y);
  if (!c || X >= c.p || Y >= c.p) return false;
  return (Y * Y - (X * X * X - 3n * X + c.b)) % c.p === 0n;
}

/** The COSE_Key (Map) of a subjectPublicKeyInfo: EC2 P-256, EC2 P-384 (uncompressed point) or OKP Ed25519; null for any other key. */
export function coseKeyFromSpki(spki) {
  const s = sequence(spki);
  if (s.length !== 2) throw new DerError('E_DER_UNEXPECTED', 'x509: subjectPublicKeyInfo is algorithm and subjectPublicKey');
  const alg = sequence(s[0]);
  const key = bitString(s[1]);
  if (key.unused !== 0 || alg.length < 1) return null;
  const algOid = oid(alg[0]);
  if (algOid === SPKI_OID.ed25519 && alg.length === 1 && key.bytes.length === 32) {
    return new Map([[1, KTY.OKP], [-1, CRV.Ed25519], [-2, new Uint8Array(key.bytes)]]);
  }
  if (algOid !== SPKI_OID.ecPublicKey || alg.length !== 2 || !(alg[1].cls === 'universal' && alg[1].tag === TAG.OID)) return null;
  const curve = oid(alg[1]);
  const len = curve === SPKI_OID.p256 ? 32 : curve === SPKI_OID.p384 ? 48 : 0;
  if (!len) return null;
  // fix-050 (review-041): another form of the point (0x00 the point at infinity, 0x02 or 0x03 compressed, another length) is the
  // subjectPublicKeyInfo's format error as well, as a point off its curve is (E_ANCHOR_FORMAT in the token reader)
  if (key.bytes.length !== 1 + 2 * len || key.bytes[0] !== 0x04) throw new DerError('E_DER_UNEXPECTED', `x509: the subjectPublicKey point is not the uncompressed form (0x04 and two coordinates of ${len} bytes)`);
  const x = key.bytes.subarray(1, 1 + len); const y = key.bytes.subarray(1 + len);
  // fix-041: a point off its curve is the subjectPublicKeyInfo's format error (E_ANCHOR_FORMAT in the token reader)
  if (!onCurve(len, x, y)) throw new DerError('E_DER_UNEXPECTED', 'x509: the subjectPublicKey point is not on its curve');
  return new Map([[1, KTY.EC2], [-1, len === 32 ? CRV.P256 : CRV.P384], [-2, new Uint8Array(x)], [-3, new Uint8Array(y)]]);
}
