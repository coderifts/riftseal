// TPMS_ATTEST (Part 2 Table 154) értelmezése és az NV_Certify-tanúsítvány ellenőrzése (MIP-PROTO-19): a magic
// TPM_GENERATED_VALUE, a type TPM_ST_ATTEST_NV, a qualifiedSigner a regisztrált AK Qualified Name-je, az extraData a képlet
// szerinti qualifyingData, az attested TPMS_NV_CERTIFY_INFO {indexName, offset, nvContents}, és az aláírás az AK kulcsával
// (ECDSA P-256 / SHA-256, a Part 2 TPMT_SIGNATURE r, s mezőiből).
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { Reader, ST, GENERATED_VALUE, ALG } from './marshal.js';

export function parseAttest(bytes) {
  const r = new Reader(bytes);
  const magic = r.u32(); const type = r.u16();
  const qualifiedSigner = r.tpm2b(); const extraData = r.tpm2b();
  const clockInfo = { clock: r.u64(), resetCount: r.u32(), restartCount: r.u32(), safe: r.u8() };
  const firmwareVersion = r.u64();
  let nv = null;
  if (type === ST.ATTEST_NV) nv = { indexName: r.tpm2b(), offset: r.u16(), nvContents: r.tpm2b() };
  return { magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, nv };
}

const pad32 = (b) => Buffer.concat([Buffer.alloc(Math.max(0, 32 - b.length)), Buffer.from(b)]);

/** Az AK nyilvános kulcsa (ECC x, y) node KeyObject-ként. */
export function akKey({ x, y }) {
  const b64 = (v) => Buffer.from(v).toString('base64url');
  return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64(pad32(x)), y: b64(pad32(y)) }, format: 'jwk' });
}

export function verifyAttestSignature(attest, signature, key) {
  if (!signature || signature.alg !== ALG.ECDSA || signature.hash !== ALG.SHA256) return false;
  const sig = Buffer.concat([pad32(signature.r), pad32(signature.s)]);
  return cryptoVerify('sha256', Buffer.from(attest), { key, dsaEncoding: 'ieee-p1363' }, sig);
}

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/**
 * Egy NV_Certify-tanúsítvány ellenőrzése; hibánál az ok szövege, különben { attest }.
 * @param o { attest, signature, key, qualifiedName (AK QN), extraData (elvárt), indexName (elvárt), size }
 */
export function checkNvCertify({ attest, signature, key, qualifiedName, extraData, indexName }) {
  let a;
  try { a = parseAttest(attest); } catch { return { error: 'a TPMS_ATTEST nem értelmezhető' }; }
  if (a.magic !== GENERATED_VALUE) return { error: 'a TPMS_ATTEST magic-je nem TPM_GENERATED_VALUE' };
  if (a.type !== ST.ATTEST_NV || !a.nv) return { error: 'a tanúsítvány nem TPM_ST_ATTEST_NV' };
  if (a.qualifiedSigner.length === 0 || a.extraData.length === 0) return { error: 'üres qualifiedSigner vagy extraData (ECDAA vagy hiányzó qualifyingData, MIP-PROTO-19)' };
  if (!same(a.qualifiedSigner, qualifiedName)) return { error: 'a qualifiedSigner nem a regisztrált AK Qualified Name-je' };
  if (!same(a.extraData, extraData)) return { error: 'az extraData nem a képlet szerinti qualifyingData (MIP-PROTO-19)' };
  if (indexName && !same(a.nv.indexName, indexName)) return { error: 'az indexName nem a regisztrált index Name-je' };
  if (a.nv.offset !== 0) return { error: 'a tanúsított offset nem 0' };
  if (!verifyAttestSignature(attest, signature, key)) return { error: 'érvénytelen AK-aláírás' };
  return { attest: a };
}
