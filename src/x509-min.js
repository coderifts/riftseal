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
  if (!len || key.bytes.length !== 1 + 2 * len || key.bytes[0] !== 0x04) return null;
  return new Map([[1, KTY.EC2], [-1, len === 32 ? CRV.P256 : CRV.P384], [-2, new Uint8Array(key.bytes.subarray(1, 1 + len))], [-3, new Uint8Array(key.bytes.subarray(1 + len))]]);
}
