// The fixture RFC 3161 TimeStampToken (RFC 3161 §2.4.2, RFC 5652): TSTInfo with the SHA-256 imprint of the receipt signature
// field, SignedData with one SignerInfo (sid: the RFC 9679 thumbprint of the TSA key as subjectKeyIdentifier;
// signedAttrs: content-type and message-digest), ecdsa-with-SHA256 (RFC 6979, deterministic) or Ed25519 (RFC 8419).
import { createHash } from 'node:crypto';
import { seq, setOf, octet, ctx, int, oid, genTime } from './der-write.js';
import { p1363ToDer } from './ecdsa-p256.js';
import { anchorLeafData } from '../verifier/anchor.js';
import { OID } from '../anchor-tsa.js';
import { fixed } from './build.js';

const hash = (alg, b) => new Uint8Array(createHash(alg).update(b).digest());

/**
 * @param o { genTime, signer?, imprint?: Uint8Array, badSignature?: boolean, malformedAttrs?: boolean, serial?, nonce? (semakor-a-4: the
 *   TSTInfo nonce of RFC 3161 §2.4.2, after genTime; absent by default, so the golden tokens keep their bytes) }
 */
export function buildTsaToken(keys, receiptSignatureField, o) {
  const key = keys[o.signer ?? 'anchorTsa'];
  const ed = key.doc.jwk.kty === 'OKP';
  const imprint = o.imprint ?? anchorLeafData(receiptSignatureField);
  const tst = seq(int(1), oid('2.999.1'), seq(seq(oid(OID.sha256)), octet(imprint)), int(o.serial ?? 1), genTime(o.genTime), ...(o.nonce !== undefined ? [int(o.nonce)] : []));
  const digestOid = ed ? OID.sha512 : OID.sha256;
  const attrs = [
    seq(oid(OID.contentType), setOf(oid(OID.tstInfo))),
    seq(oid(OID.messageDigest), setOf(octet(hash(ed ? 'sha512' : 'sha256', tst)))),
  ];
  if (o.malformedAttrs) attrs.push(setOf(octet(new Uint8Array(3)))); // non-SEQUENCE element in signedAttrs
  const signedAttrs = setOf(...attrs); // RFC 5652 §5.4: the signature input is the SET OF (0x31) form
  let sig = ed ? key.signRaw(signedAttrs) : p1363ToDer(key.signRaw(signedAttrs));
  if (o.badSignature) { sig = Uint8Array.from(sig); sig[sig.length - 1] ^= 0x01; }
  const implicitAttrs = Uint8Array.from(signedAttrs); implicitAttrs[0] = 0xa0; // [0] IMPLICIT
  const signerInfo = seq(int(3), ctx(0, key.kid, false), seq(oid(digestOid)), implicitAttrs, seq(oid(ed ? OID.ed25519 : OID.ecdsaWithSha256)), octet(sig));
  const signedData = seq(int(3), setOf(seq(oid(digestOid))), seq(oid(OID.tstInfo), ctx(0, octet(tst))), setOf(signerInfo));
  return seq(oid(OID.signedData), ctx(0, signedData));
}

export const otherImprint = () => fixed('other-receipt-signature', 32);
