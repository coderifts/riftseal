// MIP-OBJ-28 RFC 3161 horgony: TimeStampToken (RFC 3161 §2.4.2) = ContentInfo { id-signedData, SignedData (RFC 5652) },
// az encapContentInfo id-ct-TSTInfo, az eContent a TSTInfo DER-je. A messageImprint SHA-256 a receipt COSE_Sign1
// CBOR-kódolt signature mezőjén (MIP-OBJ-28, RFC 9921 §3.1), a genTime a horgony ideje. Az aláíró a policy
// `anchor_sources` `kind: tsa` bejegyzésének kulcsa, közvetlen kulcs-pinnel: a SignerInfo `sid`-je a kulcs RFC 9679
// thumbprintje mint subjectKeyIdentifier. P1-egyszerűsítés: TSA-tanúsítványlánc, ESSCertIDv2 (RFC 5816) és
// id-kp-timeStamping nincs ellenőrizve (lásd a P1-4 riportot). Aláíró: ecdsa-with-SHA256 (ESP256 kulcs) vagy
// Ed25519 (RFC 8419: a digestAlgorithm id-sha512, a message-digest SHA-512 az eContent-en).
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
  if (c.length === 2 && !(c[1].cls === 'universal' && c[1].tag === TAG.NULL && c[1].value.length === 0)) fail('E_ANCHOR_FORMAT', 'AlgorithmIdentifier paraméter: csak NULL vagy hiány');
  return { oid: oid(c[0]), params: c.length === 2 };
}

/** RFC 3161 §2.4.2 TSTInfo: version 1, policy, messageImprint, serialNumber, genTime (a többi mező opcionális). */
export function tstInfo(bytes) {
  const c = sequence(parse(bytes));
  if (c.length < 5) fail('E_ANCHOR_FORMAT', 'TSTInfo: hiányzó kötelező mező');
  if (integer(c[0]) !== 1n) fail('E_ANCHOR_FORMAT', 'TSTInfo version ≠ 1');
  const policy = oid(c[1]);
  const mi = sequence(c[2]);
  if (mi.length !== 2) fail('E_ANCHOR_FORMAT', 'MessageImprint');
  const hashAlg = algId(mi[0]);
  const hashed = octets(mi[1]);
  integer(c[3]);
  const genTime = time(c[4]);
  if (c[4].tag !== TAG.GeneralizedTime) fail('E_ANCHOR_FORMAT', 'a genTime GeneralizedTime');
  return { policy, hashAlg: hashAlg.oid, hashed, genTime };
}

export function attributes(signedAttrsNode) {
  const out = new Map();
  for (const a of signedAttrsNode.children) {
    const [t, vals] = sequence(a);
    const values = set(vals);
    const type = oid(t);
    if (out.has(type) || values.length !== 1) fail('E_ANCHOR_FORMAT', `signedAttrs: ${type} pontosan egyszer, egy értékkel`);
    out.set(type, values[0]);
  }
  return out;
}

/** A token szerkezete; `sidAny`: az interop-profil (src/anchor/interop-tsa.js) az issuerAndSerialNumber sid-et is átengedi. */
export function parseToken(token, { sidAny = false } = {}) {
  const ci = sequence(parse(token));
  if (ci.length !== 2 || oid(ci[0]) !== OID.signedData) fail('E_ANCHOR_FORMAT', 'ContentInfo: id-signedData kell');
  const sd = sequence(explicit(ci[1], 0));
  // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
  const signerInfos = set(sd[sd.length - 1]);
  if (signerInfos.length !== 1) fail('E_ANCHOR_FORMAT', 'pontosan egy SignerInfo (a TSA aláírása, RFC 3161 §2.4.2)');
  const eci = sequence(sd[2]);
  if (eci.length !== 2 || oid(eci[0]) !== OID.tstInfo) fail('E_ANCHOR_FORMAT', 'eContentType ≠ id-ct-TSTInfo');
  const eContent = octets(explicit(eci[1], 0));
  const si = sequence(signerInfos[0]);
  // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1] unsignedAttrs?
  if (si.length < 6) fail('E_ANCHOR_FORMAT', 'SignerInfo: signedAttrs kötelező');
  const sid = si[1];
  if (!sidAny && !(sid.cls === 'context' && sid.tag === 0 && !sid.constructed)) fail('E_ANCHOR_FORMAT', 'a sid subjectKeyIdentifier ([0]) kell (kulcs-pin)');
  const digestAlg = algId(si[2]).oid;
  const signedAttrs = expect(si[3], 0, { cls: 'context', constructed: true });
  const sigAlg = algId(si[4]);
  const signature = octets(si[5]);
  return { eContent, kid: sid.value, digestAlg, signedAttrs, sigAlg, signature };
}

/**
 * Az RFC 3161 token ellenőrzése a receipt signature mezőjéhez és a policy `anchor_sources` listájához.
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
    fail('E_TSA_IMPRINT', 'a messageImprint nem SHA-256 a receipt signature mezőjén (MIP-OBJ-28)');
  }
  const src = (anchorSources || []).filter((s) => s instanceof Map && s.get('kind') === 'tsa')
    .map((s) => ({ name: s.get('name'), entry: keyEntry(s.get('public_key')) }))
    .find((s) => s.entry && sameBytes(s.entry.kid, t.kid));
  if (!src) fail('E_ANCHOR_SOURCE', 'a tokent nem a policy anchor_sources listáján álló TSA adta');
  // a signedAttrs DER-hibája is formátumhiba, nem kivétel (P1b: a Python-paritás fogta meg)
  let md;
  try {
    const attrs = attributes(t.signedAttrs);
    const ct = attrs.get(OID.contentType);
    if (!ct || oid(ct) !== OID.tstInfo) fail('E_ANCHOR_FORMAT', 'content-type attribútum ≠ id-ct-TSTInfo (RFC 5652 §11.1)');
    md = attrs.get(OID.messageDigest);
    if (md) md = octets(md);
  } catch (e) {
    if (e instanceof DerError) fail('E_ANCHOR_FORMAT', `DER: ${e.message}`);
    throw e;
  }
  const keyType = src.entry.key.asymmetricKeyType;
  const ed = t.sigAlg.oid === OID.ed25519;
  if (ed ? keyType !== 'ed25519' || t.digestAlg !== OID.sha512 || t.sigAlg.params : t.sigAlg.oid !== OID.ecdsaWithSha256 || keyType !== 'ec' || t.digestAlg !== OID.sha256) {
    fail('E_ANCHOR_FORMAT', 'nem támogatott aláíró: ecdsa-with-SHA256 + SHA-256, vagy Ed25519 + SHA-512 (RFC 8419 §3.1)');
  }
  if (!md || !sameBytes(md, hash(ed ? 'sha512' : 'sha256', t.eContent))) fail('E_ANCHOR_FORMAT', 'a message-digest attribútum nem az eContent hashe (RFC 5652 §11.2)');
  // RFC 5652 §5.4: az aláírás bemenete a signedAttrs DER-je EXPLICIT SET OF taggel (0x31), nem az IMPLICIT [0]-val
  const tbs = new Uint8Array(t.signedAttrs.bytes); tbs[0] = 0x31;
  const ok = ed ? cryptoVerify(null, tbs, src.entry.key, t.signature) : cryptoVerify('sha256', tbs, src.entry.key, t.signature);
  if (!ok) fail('E_ANCHOR_SIGNATURE', 'a TSA aláírása érvénytelen');
  return { kind: 'tsa', time: info.genTime, source: src.name, token };
}
