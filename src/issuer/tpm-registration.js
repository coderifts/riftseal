// Registration of an attesting (TPM) store and checking of its heads (MIP-PROTO-19, MIP-PROTO-44, MIP-DIV-17). Two steps:
// (1) challenge: the EK certificate chain up to a policy `tpm_vendor_roots` root, not revoked, and its key is the EK; the AK is
// restricted, sign, fixedTPM, fixedParent, with an ECDSA scheme (not ECDAA), in the Endorsement hierarchy (from the Qualified
// Name); the issuer (the credential provider) runs MakeCredential for the EK and the AK Name; (2) registration: the returned
// secret, the publicArea of the two NV indexes (type, nameAlg, size, ORDERLY / CLEAR_STCLEAR CLEAR, WRITTEN SET), and the two
// post-provisioning TPM2_NV_Certify over the registration nonce; `counter_id` and `chain_id` come from the certified indexNames.
import { X509Certificate, createHash, randomBytes } from 'node:crypto';
import { makeCredential } from '../store/tpm/credential.js';
import { checkNvCertify, akKey, parseAttest } from '../store/tpm/attest.js';
import { parseEccPublic, parseNvPublic, nvName, objectName, qualifiedName, hierarchyQn } from '../store/tpm/tpm2.js';
import { RH, NV, NT, OBJ, ALG, ntOf } from '../store/tpm/marshal.js';
import { E0 } from '../store/soft/soft-tpm.js';
import { qualifyingData } from '../store/soft/head.js';

const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const REQUIRED_AK = OBJ.restricted | OBJ.sign | OBJ.fixedTPM | OBJ.fixedParent | OBJ.sensitiveDataOrigin;

export class TpmRegistrationError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'TpmRegistrationError';
    this.code = code;
  }
}

const fail = (code, msg) => { throw new TpmRegistrationError(code, msg); };

function checkEkCertificate(iss, ekCert, ekPoint) {
  if (!ekCert) fail('E_EK_CERT', 'a TPM without an EK certificate (software TPM) is not accepted (MIP-PROTO-19)');
  let cert;
  try { cert = new X509Certificate(Buffer.from(ekCert)); } catch { fail('E_EK_CERT', 'the EK certificate is not X.509'); }
  const roots = iss.policy.payload.get('tpm_vendor_roots').map((d) => new X509Certificate(Buffer.from(d)));
  if (!roots.some((r) => cert.checkIssued(r) && cert.verify(r.publicKey))) fail('E_EK_CHAIN', 'the EK certificate chain does not reach a policy tpm_vendor_roots root');
  // MIP 1.2ao PROTO-19: the source is the `tpm_ek_revoked_serials` field of the owner-signed policy (the DER INTEGER content bytes)
  const norm = (h) => h.toLowerCase().replace(/^0+(?=.)/, '');
  const revoked = (iss.policy.payload.get('tpm_ek_revoked_serials') ?? []).map((b) => norm(Buffer.from(b).toString('hex')));
  if (revoked.includes(norm(cert.serialNumber))) fail('E_EK_REVOKED', 'revoked EK certificate (policy tpm_ek_revoked_serials)');
  const jwk = cert.publicKey.export({ format: 'jwk' });
  if (!same(new Uint8Array(Buffer.from(jwk.x, 'base64url')), ekPoint.x) || !same(new Uint8Array(Buffer.from(jwk.y, 'base64url')), ekPoint.y)) {
    fail('E_EK_KEY', 'the EK certificate key is not the presented EK');
  }
}

function checkAk(akPublic, akQualifiedName) {
  const p = parseEccPublic(akPublic);
  if ((p.attributes & REQUIRED_AK) !== REQUIRED_AK || (p.attributes & OBJ.decrypt)) fail('E_AK_ATTRIBUTES', 'the AK is not a restricted, sign, fixedTPM, fixedParent, sensitiveDataOrigin key (MIP-PROTO-19)');
  if (p.scheme === ALG.ECDAA) fail('E_AK_ECDAA', 'an AK with the ECDAA scheme is not accepted (extraData and qualifiedSigner are an Empty Buffer, MIP-PROTO-19)');
  if (p.scheme !== ALG.ECDSA || p.schemeHash !== ALG.SHA256) fail('E_AK_SCHEME', 'the AK scheme must be ECDSA / SHA-256');
  const name = objectName(akPublic);
  if (!same(akQualifiedName, qualifiedName(hierarchyQn(RH.ENDORSEMENT), name))) fail('E_AK_HIERARCHY', 'the AK is not in the Endorsement hierarchy (the clockInfo of a Storage hierarchy key is obfuscated, MIP-DIV-17)');
  return { name, point: { x: p.x, y: p.y } };
}

/** (1) challenge: MakeCredential for the EK and the AK Name, and the registration nonce. */
export function tpmChallenge(iss, { storeId, ekPublic, ekCert, akPublic, akQualifiedName }) {
  const ek = parseEccPublic(ekPublic);
  checkEkCertificate(iss, ekCert, ek);
  const ak = checkAk(akPublic, akQualifiedName);
  const mc = makeCredential({ ek: { x: ek.x, y: ek.y }, name: ak.name });
  const nonce = new Uint8Array(randomBytes(32));
  iss.tpmPending.set(storeId, { ekPublic, akPublic, akQualifiedName, akName: ak.name, akPoint: ak.point, credential: mc.credential, nonce });
  return { credentialBlob: mc.credentialBlob, secret: mc.secret, nonce };
}

function checkNvPublics(counterPublic, chainPublic) {
  const c = parseNvPublic(counterPublic); const e = parseNvPublic(chainPublic);
  if (ntOf(c.attributes) !== NT.COUNTER || c.nameAlg !== ALG.SHA256 || c.size !== 8) fail('E_NV_COUNTER', 'the counter is not TPM_NT_COUNTER, SHA-256, 8 octets');
  if (c.attributes & NV.ORDERLY) fail('E_NV_ORDERLY', 'the counter has TPMA_NV_ORDERLY SET (hybrid counter, MIP-PROTO-19)');
  if (ntOf(e.attributes) !== NT.EXTEND || e.nameAlg !== ALG.SHA256 || e.size !== 32) fail('E_NV_CHAIN', 'the head chain is not TPM_NT_EXTEND, SHA-256, 32 bytes');
  if (e.attributes & (NV.ORDERLY | NV.CLEAR_STCLEAR)) fail('E_NV_CHAIN_ATTRS', 'the head chain has TPMA_NV_ORDERLY or TPMA_NV_CLEAR_STCLEAR SET (MIP-PROTO-19)');
  if (!(c.attributes & NV.WRITTEN)) fail('E_NO_PROVISIONING_INCREMENT', 'counter without a provisioning increment (TPMA_NV_WRITTEN CLEAR)');
  if (!(e.attributes & NV.WRITTEN)) fail('E_NO_PROVISIONING_EXTEND', 'head chain without a provisioning extend (TPMA_NV_WRITTEN CLEAR)');
}

/**
 * (2) registration. @param o { storeId, reattestation, epoch, credential (the ActivateCredential secret), counterPublic,
 *   chainPublic, certify: { counter: { attest, signature }, chain: { … } } }
 */
export function registerTpmStore(iss, o) {
  const p = iss.tpmPending.get(o.storeId);
  if (!p) fail('E_NO_CHALLENGE', 'registration must be preceded by a challenge');
  if (!same(o.credential, p.credential)) fail('E_AK_BINDING', 'the AK is not bound to the certified EK through TPM2_MakeCredential / TPM2_ActivateCredential');
  checkNvPublics(o.counterPublic, o.chainPublic);
  const key = akKey(p.akPoint);
  const out = {};
  for (const [k, pub] of [['counter', o.counterPublic], ['chain', o.chainPublic]]) {
    if (!o.certify?.[k]) fail('E_NO_CERTIFY', `the certification of the ${k} index is missing (a TPMA_NV_WRITTEN CLEAR index cannot be certified)`);
    const r = checkNvCertify({ ...o.certify[k], key, qualifiedName: p.akQualifiedName, extraData: p.nonce, indexName: nvName(pub) });
    if (r.error) fail('E_CERTIFY', r.error);
    out[k] = r.attest;
  }
  if (!same(out.chain.nv.nvContents, E0)) fail('E_NO_PROVISIONING_EXTEND', 'the head chain is not E_0 after the provisioning extend');
  const counterId = sha256(nvName(o.counterPublic), p.ekPublic);
  const chainId = sha256(nvName(o.chainPublic), p.ekPublic);
  const st = iss.registerStore({ storeId: o.storeId, reattestation: o.reattestation, backend: 'tpm', epoch: o.epoch });
  if (!same(st.counterId, counterId) || !same(st.chainId, chainId)) {
    iss.stores.delete(o.storeId);
    fail('E_REATTESTATION_IDS', 'the owner reattestation does not name the counter_id / chain_id computed from the certified indexes');
  }
  Object.assign(st, { ekPublic: p.ekPublic, akKey: key, akQualifiedName: p.akQualifiedName, lastClock: out.counter.clockInfo });
  iss.tpmPending.delete(o.storeId);
  return st;
}

/** Checks a TPM head (MIP-PROTO-19, -44): the two certifications, the extraData formula, the IDs computed from indexName, the clock. */
export function checkTpmHead(st, head, { nonce = null } = {}) {
  if (head.attestation !== 'tpm' || !head.tpm) return 'the head is signed with the executor software key, without TPM2_NV_Certify; not accepted for an attesting store (MIP-PROTO-19)';
  const qd = qualifyingData({ storeRoot: head.storeRoot, counter: head.counter, writerEpoch: head.writerEpoch, prevChain: head.prevChain, nonce });
  const parsed = {};
  for (const k of ['counter', 'chain']) {
    const r = checkNvCertify({ ...head.tpm[k], key: st.akKey, qualifiedName: st.akQualifiedName, extraData: qd });
    if (r.error) return r.error;
    const id = sha256(r.attest.nv.indexName, st.ekPublic);
    if (!same(id, k === 'counter' ? st.counterId : st.chainId)) return `the ${k}_id recomputed from indexName is not the registered one (MIP-PROTO-19)`;
    parsed[k] = r.attest;
  }
  const c = Number(Buffer.from(parsed.counter.nv.nvContents).readBigUInt64BE());
  if (c !== head.counter || !same(parsed.chain.nv.nvContents, head.chain)) return 'the certified nvContents is not the head C_k / E_k value';
  const ci = parsed.counter.clockInfo; const last = st.lastClock;
  if (ci.resetCount < last.resetCount || (ci.resetCount === last.resetCount && ci.clock < last.clock)) return 'resetCount decreases, or clock decreases without a resetCount increase (MIP-DIV-17)';
  st.lastClock = ci;
  return null;
}

export { parseAttest };
