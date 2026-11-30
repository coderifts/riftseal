// MIP-OBJ-28 RFC 3161 anchor: TimeStampToken (RFC 3161 §2.4.2) = ContentInfo { id-signedData, SignedData (RFC 5652) },
// the encapContentInfo is id-ct-TSTInfo, the eContent is the DER of the TSTInfo. The messageImprint is SHA-256 over the
// CBOR-encoded signature field of the receipt COSE_Sign1 (MIP-OBJ-28, RFC 9921 §3.1); the genTime is the anchor time. The
// signer is the key of the policy `anchor_sources` `kind: tsa` entry, with a direct key pin: the SignerInfo `sid` is the
// RFC 9679 thumbprint of the key as subjectKeyIdentifier. P1 simplification: the TSA certificate chain, ESSCertIDv2 (RFC 5816)
// and id-kp-timeStamping are not checked (see the P1-4 report). Signer: ecdsa-with-SHA256 (ESP256 key) or
// Ed25519 (RFC 8419: digestAlgorithm id-sha512, message-digest SHA-512 over the eContent).
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { parse, sequence, set, explicit, expect, integer, oid, octets, time, DerError, TAG } from './der.js';
import { keyEntry, sameBytes } from './verifier/keys.js';
import { AnchorError, anchorLeafData } from './verifier/anchor.js';

export const OID = Object.freeze({
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha512: '2.16.840.1.101.3.4.2.3',
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  ed25519: '1.3.101.112',
});

const hash = (alg, b) => new Uint8Array(createHash(alg).update(b).digest());
const fail = (code, message) => { throw new AnchorError(code, message); };

function algId(n) {
  const c = sequence(n);
  if (c.length < 1 || c.length > 2) fail('E_ANCHOR_FORMAT', 'AlgorithmIdentifier');
  if (c.length === 2 && !(c[1].cls === 'universal' && c[1].tag === TAG.NULL && c[1].value.length === 0)) fail('E_ANCHOR_FORMAT', 'AlgorithmIdentifier parameters: only NULL or absent');
  return { oid: oid(c[0]), params: c.length === 2 };
}

/** RFC 3161 §2.4.2 TSTInfo: version 1, policy, messageImprint, serialNumber, genTime (the other fields are optional). */
export function tstInfo(bytes) {
  const c = sequence(parse(bytes));
  if (c.length < 5) fail('E_ANCHOR_FORMAT', 'TSTInfo: missing required field');
  if (integer(c[0]) !== 1n) fail('E_ANCHOR_FORMAT', 'TSTInfo version ≠ 1');
  const policy = oid(c[1]);
  const mi = sequence(c[2]);
  if (mi.length !== 2) fail('E_ANCHOR_FORMAT', 'MessageImprint');
  const hashAlg = algId(mi[0]);
  const hashed = octets(mi[1]);
  integer(c[3]);
  const genTime = time(c[4]);
  if (c[4].tag !== TAG.GeneralizedTime) fail('E_ANCHOR_FORMAT', 'genTime must be a GeneralizedTime');
  return { policy, hashAlg: hashAlg.oid, hashed, genTime };
}

export function attributes(signedAttrsNode) {
  const out = new Map();
  for (const a of signedAttrsNode.children) {
    // audit-5 (H11): an Attribute is SEQUENCE { attrType, attrValues } (RFC 5652 §5.3), exactly two elements; a third is no
    // longer ignored, and none or one is this format error on both sides (the Python verifier raised an unpacking error)
    const c = sequence(a);
    if (c.length !== 2) fail('E_ANCHOR_FORMAT', 'signedAttrs: an Attribute is a SEQUENCE of attrType and attrValues (RFC 5652 §5.3)');
    const [t, vals] = c;
    const values = set(vals);
    const type = oid(t);
    if (out.has(type) || values.length !== 1) fail('E_ANCHOR_FORMAT', `signedAttrs: ${type} exactly once, with one value`);
    out.set(type, values[0]);
  }
  return out;
}

/** The token structure; `sidAny`: the interop profile (src/anchor/interop-tsa.js) also accepts an issuerAndSerialNumber sid. */
export function parseToken(token, { sidAny = false } = {}) {
  const ci = sequence(parse(token));
  if (ci.length !== 2 || oid(ci[0]) !== OID.signedData) fail('E_ANCHOR_FORMAT', 'ContentInfo: id-signedData required');
  const sd = sequence(explicit(ci[1], 0));
  // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
  const signerInfos = set(sd[sd.length - 1]);
  if (signerInfos.length !== 1) fail('E_ANCHOR_FORMAT', 'exactly one SignerInfo (the TSA signature, RFC 3161 §2.4.2)');
  const eci = sequence(sd[2]);
  if (eci.length !== 2 || oid(eci[0]) !== OID.tstInfo) fail('E_ANCHOR_FORMAT', 'eContentType ≠ id-ct-TSTInfo');
  const eContent = octets(explicit(eci[1], 0));
  const si = sequence(signerInfos[0]);
  // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1] unsignedAttrs?
  if (si.length < 6) fail('E_ANCHOR_FORMAT', 'SignerInfo: signedAttrs required');
  const sid = si[1];
  if (!sidAny && !(sid.cls === 'context' && sid.tag === 0 && !sid.constructed)) fail('E_ANCHOR_FORMAT', 'sid must be a subjectKeyIdentifier ([0]) (key pin)');
  const digestAlg = algId(si[2]).oid;
  const signedAttrs = expect(si[3], 0, { cls: 'context', constructed: true });
  const sigAlg = algId(si[4]);
  const signature = octets(si[5]);
  return { eContent, kid: sid.value, digestAlg, signedAttrs, sigAlg, signature };
}

/**
 * Verifies the RFC 3161 token against the receipt signature field and the policy `anchor_sources` list.
 * @returns {{ kind: 'tsa', time: number, source: string, token: Uint8Array }}
 */
export function verifyTsaToken(token, receiptSignatureField, anchorSources) {
  let t; let info;
  try {
    t = parseToken(token);
    info = tstInfo(t.eContent);
  } catch (e) {
    if (e instanceof DerError) fail('E_ANCHOR_FORMAT', `DER: ${e.message}`);
    throw e;
  }
  if (info.hashAlg !== OID.sha256 || !sameBytes(info.hashed, anchorLeafData(receiptSignatureField))) {
    fail('E_TSA_IMPRINT', 'the messageImprint is not SHA-256 over the receipt signature field (MIP-OBJ-28)');
  }
  // audit-5 (H11): a source list that is not a list is no source (E_ANCHOR_SOURCE), as in the Python verifier, not a TypeError
  const src = (Array.isArray(anchorSources) ? anchorSources : []).filter((s) => s instanceof Map && s.get('kind') === 'tsa')
    .map((s) => ({ name: s.get('name'), entry: keyEntry(s.get('public_key')) }))
    .find((s) => s.entry && sameBytes(s.entry.kid, t.kid));
  if (!src) fail('E_ANCHOR_SOURCE', 'the token was not issued by a TSA on the policy anchor_sources list');
  // a DER error in signedAttrs is also a format error, not an exception (P1b: caught by the Python parity check)
  let md;
  try {
    const attrs = attributes(t.signedAttrs);
    const ct = attrs.get(OID.contentType);
    if (!ct || oid(ct) !== OID.tstInfo) fail('E_ANCHOR_FORMAT', 'content-type attribute ≠ id-ct-TSTInfo (RFC 5652 §11.1)');
    md = attrs.get(OID.messageDigest);
    if (md) md = octets(md);
  } catch (e) {
    if (e instanceof DerError) fail('E_ANCHOR_FORMAT', `DER: ${e.message}`);
    throw e;
  }
  const keyType = src.entry.key.asymmetricKeyType;
  const ed = t.sigAlg.oid === OID.ed25519;
  if (ed ? keyType !== 'ed25519' || t.digestAlg !== OID.sha512 || t.sigAlg.params : t.sigAlg.oid !== OID.ecdsaWithSha256 || keyType !== 'ec' || t.digestAlg !== OID.sha256) {
    fail('E_ANCHOR_FORMAT', 'unsupported signer: ecdsa-with-SHA256 + SHA-256, or Ed25519 + SHA-512 (RFC 8419 §3.1)');
  }
  if (!md || !sameBytes(md, hash(ed ? 'sha512' : 'sha256', t.eContent))) fail('E_ANCHOR_FORMAT', 'the message-digest attribute is not the hash of the eContent (RFC 5652 §11.2)');
  // RFC 5652 §5.4: the signature input is the DER of signedAttrs with the EXPLICIT SET OF tag (0x31), not the IMPLICIT [0]
  const tbs = new Uint8Array(t.signedAttrs.bytes); tbs[0] = 0x31;
  const ok = ed ? cryptoVerify(null, tbs, src.entry.key, t.signature) : cryptoVerify('sha256', tbs, src.entry.key, t.signature);
  if (!ok) fail('E_ANCHOR_SIGNATURE', 'the TSA signature is invalid');
  return { kind: 'tsa', time: info.genTime, source: src.name, token };
}
