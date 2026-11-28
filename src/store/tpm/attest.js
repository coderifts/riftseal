// Parsing of TPMS_ATTEST (Part 2 Table 154) and verification of the NV_Certify certificate (MIP-PROTO-19): magic is
// TPM_GENERATED_VALUE, type is TPM_ST_ATTEST_NV, qualifiedSigner is the Qualified Name of the registered AK, extraData is the
// qualifyingData per the formula, attested is TPMS_NV_CERTIFY_INFO {indexName, offset, nvContents}, and the signature is by
// the AK key (ECDSA P-256 / SHA-256, from the r, s fields of the Part 2 TPMT_SIGNATURE).
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { Reader, ST, GENERATED_VALUE, ALG } from './marshal.js';

export function parseAttest(bytes) {
  const r = new Reader(bytes);
  const magic = r.u32(); const type = r.u16();
  const qualifiedSigner = r.tpm2b(); const extraData = r.tpm2b();
  const clockInfo = { clock: r.u64(), resetCount: r.u32(), restartCount: r.u32(), safe: r.u8() };
  const firmwareVersion = r.u64();
  let nv = null;
  if (type === ST.ATTEST_NV) {
    nv = { indexName: r.tpm2b(), offset: r.u16(), nvContents: r.tpm2b() };
    // issuer-sweep-1 (13): the NV certificate is the whole structure; a byte after it is not certified content, it is refused
    if (!r.done) throw new Error(`TPMS_ATTEST: ${r.b.length - r.i} byte(s) after the structure`);
  }
  return { magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, nv };
}

const pad32 = (b) => Buffer.concat([Buffer.alloc(Math.max(0, 32 - b.length)), Buffer.from(b)]);

/** The AK public key (ECC x, y) as a node KeyObject. */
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
 * Verifies an NV_Certify certificate; on failure the reason text, otherwise { attest }.
 * @param o { attest, signature, key, qualifiedName (AK QN), extraData (expected), indexName (expected), size }
 */
export function checkNvCertify({ attest, signature, key, qualifiedName, extraData, indexName }) {
  let a;
  try { a = parseAttest(attest); } catch (e) { return { error: `TPMS_ATTEST cannot be parsed (${e.message})` }; }
  if (a.magic !== GENERATED_VALUE) return { error: 'the TPMS_ATTEST magic is not TPM_GENERATED_VALUE' };
  if (a.type !== ST.ATTEST_NV || !a.nv) return { error: 'the certificate is not TPM_ST_ATTEST_NV' };
  if (a.qualifiedSigner.length === 0 || a.extraData.length === 0) return { error: 'empty qualifiedSigner or extraData (ECDAA or missing qualifyingData, MIP-PROTO-19)' };
  if (!same(a.qualifiedSigner, qualifiedName)) return { error: 'qualifiedSigner is not the Qualified Name of the registered AK' };
  if (!same(a.extraData, extraData)) return { error: 'extraData is not the qualifyingData per the formula (MIP-PROTO-19)' };
  if (indexName && !same(a.nv.indexName, indexName)) return { error: 'indexName is not the Name of the registered index' };
  if (a.nv.offset !== 0) return { error: 'the certified offset is not 0' };
  if (!verifyAttestSignature(attest, signature, key)) return { error: 'invalid AK signature' };
  return { attest: a };
}
