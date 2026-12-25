// The fixture RFC 3161 TimeStampToken (RFC 3161 §2.4.2, RFC 5652): TSTInfo with the SHA-256 imprint of the receipt signature
// field, SignedData with one SignerInfo (sid: the RFC 9679 thumbprint of the TSA key as subjectKeyIdentifier;
// signedAttrs: content-type and message-digest), ecdsa-with-SHA256 (RFC 6979, deterministic) or Ed25519 (RFC 8419).
// semakor-b-2 (MIP-DEF-23): an issuerAndSerialNumber sid with the token's `certificates` set, and the P-384 signer
// (ecdsa-with-SHA512, SHA-512, RFC 6979 deterministic) of the TSA test key conformance/keys/ca/tsa-p384.key.pem.
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { seq, setOf, octet, ctx, int, oid, genTime, tlv } from './der-write.js';
import { p1363ToDer } from './ecdsa-p256.js';
import { signP384, scalarFromJwk384, p1363ToDer384 } from './ecdsa-p384.js';
import { anchorLeafData } from '../verifier/anchor.js';
import { OID } from '../anchor-tsa.js';
import { parse } from '../der.js';
import { certificateParts } from '../x509-min.js';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { fixed } from './build.js';

const hash = (alg, b) => new Uint8Array(createHash(alg).update(b).digest());
const CA = new URL('../../conformance/keys/ca/', import.meta.url);
const cat = (parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

/** The DER of a PEM certificate file under conformance/keys/ca/ (a leading comment line is skipped). */
export function caCertificate(file) {
  const pem = readFileSync(new URL(file, CA), 'utf8');
  const b64 = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(pem)[1].replace(/\s/g, '');
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/** semakor-b-2: the P-384 TSA test signer { kid, coseKey, publicKey, curve, signRaw(message, hash), certificate } (TEST ONLY). */
export function p384TsaSigner() {
  const privateKey = createPrivateKey(readFileSync(new URL('tsa-p384.key.pem', CA)));
  const publicKey = createPublicKey(privateKey);
  const coseKey = coseKeyFromKeyObject(publicKey);
  const d = scalarFromJwk384(privateKey.export({ format: 'jwk' }));
  return { kid: thumbprint(coseKey), coseKey, publicKey, curve: 'P-384', signRaw: (m, h = 'sha512') => signP384(d, m, h), certificate: caCertificate('tsa-p384.cert.pem') };
}

/** semakor-b-2: the issuerAndSerialNumber sid of a certificate (DER): its issuer Name and serialNumber, the serial `serialDelta` off. */
function issuerAndSerial(certificate, serialDelta = 0) {
  const p = certificateParts(parse(certificate));
  if (!serialDelta) return seq(p.issuer, tlv(0x02, p.serial));
  return seq(p.issuer, int(BigInt(`0x${Buffer.from(p.serial).toString('hex')}`) + BigInt(serialDelta)));
}

/**
 * @param o { genTime, signer?, imprint?: Uint8Array, badSignature?: boolean, malformedAttrs?: boolean, serial?, nonce? (semakor-a-4: the
 *   TSTInfo nonce of RFC 3161 §2.4.2, after genTime; absent by default, so the golden tokens keep their bytes),
 *   semakor-b-2: signerKey? (a signer object in place of keys[signer], p384TsaSigner()), sid? ('ski' default, or 'ias': the
 *   issuerAndSerialNumber of `iasCertificate`), iasCertificate? (DER), serialDelta?, certificates? ([DER]: the SignedData
 *   `certificates` set, absent by default), sigHash? (the P-384 signature over another hash than its profile's),
 *   semakor-b-3b: hash? (the P-384 profile: 'sha512' default, ecdsa-with-SHA512; 'sha384', ecdsa-with-SHA384 and SHA-384), digestHash?
 *   (the digestAlgorithms, SignerInfo digestAlgorithm and message-digest hash in place of the profile's), sigOid? (the
 *   signatureAlgorithm OID in place of the profile's) }
 */
export function buildTsaToken(keys, receiptSignatureField, o) {
  const key = o.signerKey ?? keys[o.signer ?? 'anchorTsa'];
  const p384 = key.curve === 'P-384';
  const ed = !p384 && key.doc.jwk.kty === 'OKP';
  const imprint = o.imprint ?? anchorLeafData(receiptSignatureField);
  const tst = seq(int(1), oid('2.999.1'), seq(seq(oid(OID.sha256)), octet(imprint)), int(o.serial ?? 1), genTime(o.genTime), ...(o.nonce !== undefined ? [int(o.nonce)] : []));
  const profileHash = p384 ? (o.hash ?? 'sha512') : ed ? 'sha512' : 'sha256';
  const digestHash = o.digestHash ?? profileHash;
  const digestOid = OID[digestHash];
  const attrs = [
    seq(oid(OID.contentType), setOf(oid(OID.tstInfo))),
    seq(oid(OID.messageDigest), setOf(octet(hash(digestHash, tst)))),
  ];
  if (o.malformedAttrs) attrs.push(setOf(octet(new Uint8Array(3)))); // non-SEQUENCE element in signedAttrs
  const signedAttrs = setOf(...attrs); // RFC 5652 §5.4: the signature input is the SET OF (0x31) form
  let sig = p384 ? p1363ToDer384(key.signRaw(signedAttrs, o.sigHash ?? profileHash)) : ed ? key.signRaw(signedAttrs) : p1363ToDer(key.signRaw(signedAttrs));
  if (o.badSignature) { sig = Uint8Array.from(sig); sig[sig.length - 1] ^= 0x01; }
  const implicitAttrs = Uint8Array.from(signedAttrs); implicitAttrs[0] = 0xa0; // [0] IMPLICIT
  const ias = o.sid === 'ias';
  const sid = ias ? issuerAndSerial(o.iasCertificate, o.serialDelta) : ctx(0, key.kid, false);
  const sigOid = o.sigOid ?? (p384 ? (profileHash === 'sha384' ? OID.ecdsaWithSha384 : OID.ecdsaWithSha512) : ed ? OID.ed25519 : OID.ecdsaWithSha256);
  // RFC 5652 §5.3: SignerInfo version 1 with an issuerAndSerialNumber, 3 with a subjectKeyIdentifier
  const signerInfo = seq(int(ias ? 1 : 3), sid, seq(oid(digestOid)), implicitAttrs, seq(oid(sigOid)), octet(sig));
  // RFC 5652 §5.1: certificates [0] IMPLICIT CertificateSet (a SET OF: DER order of the encodings)
  const certificates = o.certificates ? [tlv(0xa0, cat([...o.certificates].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))))] : [];
  const signedData = seq(int(3), setOf(seq(oid(digestOid))), seq(oid(OID.tstInfo), ctx(0, octet(tst))), ...certificates, setOf(signerInfo));
  return seq(oid(OID.signedData), ctx(0, signedData));
}

export const otherImprint = () => fixed('other-receipt-signature', 32);
