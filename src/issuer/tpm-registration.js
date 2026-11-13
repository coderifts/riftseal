// Az attesztáló (TPM) tár regisztrálása és fejeinek ellenőrzése (MIP-PROTO-19, MIP-PROTO-44, MIP-DIV-17). Két lépés:
// (1) kihívás: az EK-tanúsítvány lánca a policy `tpm_vendor_roots` gyökeréig, nem visszavont, és a kulcsa az EK; az AK
// restricted, sign, fixedTPM, fixedParent, ECDSA-sémájú (ECDAA nem), az Endorsement hierarchiában (a Qualified Name-ből);
// a kibocsátó (a credential provider) MakeCredential-t ad az EK-ra és az AK Name-jére; (2) regisztráció: a visszaadott titok,
// a két NV-index publicArea-ja (típus, nameAlg, méret, ORDERLY / CLEAR_STCLEAR CLEAR, WRITTEN SET), és a provisioning utáni
// két TPM2_NV_Certify a regisztrációs nonce-ra; a `counter_id` és a `chain_id` a tanúsított indexName-ekből.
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
  if (!ekCert) fail('E_EK_CERT', 'EK-tanúsítvány nélküli (szoftveres) TPM nem fogadható (MIP-PROTO-19)');
  let cert;
  try { cert = new X509Certificate(Buffer.from(ekCert)); } catch { fail('E_EK_CERT', 'az EK-tanúsítvány nem X.509'); }
  const roots = iss.policy.payload.get('tpm_vendor_roots').map((d) => new X509Certificate(Buffer.from(d)));
  if (!roots.some((r) => cert.checkIssued(r) && cert.verify(r.publicKey))) fail('E_EK_CHAIN', 'az EK-tanúsítvány lánca nem a policy tpm_vendor_roots gyökeréig ér');
  // MIP 1.2ao PROTO-19: a forrás a tulajdonos által aláírt policy `tpm_ek_revoked_serials` mezője (a DER INTEGER tartalom-bájtjai)
  const norm = (h) => h.toLowerCase().replace(/^0+(?=.)/, '');
  const revoked = (iss.policy.payload.get('tpm_ek_revoked_serials') ?? []).map((b) => norm(Buffer.from(b).toString('hex')));
  if (revoked.includes(norm(cert.serialNumber))) fail('E_EK_REVOKED', 'visszavont EK-tanúsítvány (a policy tpm_ek_revoked_serials-e)');
  const jwk = cert.publicKey.export({ format: 'jwk' });
  if (!same(new Uint8Array(Buffer.from(jwk.x, 'base64url')), ekPoint.x) || !same(new Uint8Array(Buffer.from(jwk.y, 'base64url')), ekPoint.y)) {
    fail('E_EK_KEY', 'az EK-tanúsítvány kulcsa nem a bemutatott EK');
  }
}

function checkAk(akPublic, akQualifiedName) {
  const p = parseEccPublic(akPublic);
  if ((p.attributes & REQUIRED_AK) !== REQUIRED_AK || (p.attributes & OBJ.decrypt)) fail('E_AK_ATTRIBUTES', 'az AK nem restricted, sign, fixedTPM, fixedParent, sensitiveDataOrigin kulcs (MIP-PROTO-19)');
  if (p.scheme === ALG.ECDAA) fail('E_AK_ECDAA', 'ECDAA-sémájú AK nem fogadható (az extraData és a qualifiedSigner Empty Buffer, MIP-PROTO-19)');
  if (p.scheme !== ALG.ECDSA || p.schemeHash !== ALG.SHA256) fail('E_AK_SCHEME', 'az AK sémája ECDSA / SHA-256');
  const name = objectName(akPublic);
  if (!same(akQualifiedName, qualifiedName(hierarchyQn(RH.ENDORSEMENT), name))) fail('E_AK_HIERARCHY', 'az AK nem az Endorsement hierarchiában áll (a Storage-hierarchiás kulcs clockInfo-ja obfuszkált, MIP-DIV-17)');
  return { name, point: { x: p.x, y: p.y } };
}

/** (1) kihívás: MakeCredential az EK-ra és az AK Name-jére, és a regisztrációs nonce. */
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
  if (ntOf(c.attributes) !== NT.COUNTER || c.nameAlg !== ALG.SHA256 || c.size !== 8) fail('E_NV_COUNTER', 'a számláló nem TPM_NT_COUNTER, SHA-256, 8 oktett');
  if (c.attributes & NV.ORDERLY) fail('E_NV_ORDERLY', 'a számláló TPMA_NV_ORDERLY SET (hibrid számláló, MIP-PROTO-19)');
  if (ntOf(e.attributes) !== NT.EXTEND || e.nameAlg !== ALG.SHA256 || e.size !== 32) fail('E_NV_CHAIN', 'a fejlánc nem TPM_NT_EXTEND, SHA-256, 32 bájt');
  if (e.attributes & (NV.ORDERLY | NV.CLEAR_STCLEAR)) fail('E_NV_CHAIN_ATTRS', 'a fejlánc TPMA_NV_ORDERLY vagy TPMA_NV_CLEAR_STCLEAR SET (MIP-PROTO-19)');
  if (!(c.attributes & NV.WRITTEN)) fail('E_NO_PROVISIONING_INCREMENT', 'provisioning-léptetés nélküli számláló (TPMA_NV_WRITTEN CLEAR)');
  if (!(e.attributes & NV.WRITTEN)) fail('E_NO_PROVISIONING_EXTEND', 'provisioning-extend nélküli fejlánc (TPMA_NV_WRITTEN CLEAR)');
}

/**
 * (2) regisztráció. @param o { storeId, reattestation, epoch, credential (az ActivateCredential titka), counterPublic,
 *   chainPublic, certify: { counter: { attest, signature }, chain: { … } } }
 */
export function registerTpmStore(iss, o) {
  const p = iss.tpmPending.get(o.storeId);
  if (!p) fail('E_NO_CHALLENGE', 'a regisztrációt kihívás előzi meg');
  if (!same(o.credential, p.credential)) fail('E_AK_BINDING', 'az AK a TPM2_MakeCredential / TPM2_ActivateCredential úton nem a tanúsított EK-hoz kötött');
  checkNvPublics(o.counterPublic, o.chainPublic);
  const key = akKey(p.akPoint);
  const out = {};
  for (const [k, pub] of [['counter', o.counterPublic], ['chain', o.chainPublic]]) {
    if (!o.certify?.[k]) fail('E_NO_CERTIFY', `a(z) ${k} index tanúsítása hiányzik (a TPMA_NV_WRITTEN CLEAR index nem tanúsítható)`);
    const r = checkNvCertify({ ...o.certify[k], key, qualifiedName: p.akQualifiedName, extraData: p.nonce, indexName: nvName(pub) });
    if (r.error) fail('E_CERTIFY', r.error);
    out[k] = r.attest;
  }
  if (!same(out.chain.nv.nvContents, E0)) fail('E_NO_PROVISIONING_EXTEND', 'a fejlánc nem a provisioning-extend utáni E_0');
  const counterId = sha256(nvName(o.counterPublic), p.ekPublic);
  const chainId = sha256(nvName(o.chainPublic), p.ekPublic);
  const st = iss.registerStore({ storeId: o.storeId, reattestation: o.reattestation, backend: 'tpm', epoch: o.epoch });
  if (!same(st.counterId, counterId) || !same(st.chainId, chainId)) {
    iss.stores.delete(o.storeId);
    fail('E_REATTESTATION_IDS', 'a tulajdonosi újraattesztálás nem a tanúsított indexekből számolt counter_id / chain_id-t nevezi');
  }
  Object.assign(st, { ekPublic: p.ekPublic, akKey: key, akQualifiedName: p.akQualifiedName, lastClock: out.counter.clockInfo });
  iss.tpmPending.delete(o.storeId);
  return st;
}

/** A TPM-fej ellenőrzése (MIP-PROTO-19, -44): a két tanúsítvány, az extraData képlete, az indexName-ből számolt azonosítók, a clock. */
export function checkTpmHead(st, head, { nonce = null } = {}) {
  if (head.attestation !== 'tpm' || !head.tpm) return 'a fej a végrehajtói szoftverkulccsal aláírt, TPM2_NV_Certify nélkül; attesztáló tárnál nem fogadható (MIP-PROTO-19)';
  const qd = qualifyingData({ storeRoot: head.storeRoot, counter: head.counter, writerEpoch: head.writerEpoch, prevChain: head.prevChain, nonce });
  const parsed = {};
  for (const k of ['counter', 'chain']) {
    const r = checkNvCertify({ ...head.tpm[k], key: st.akKey, qualifiedName: st.akQualifiedName, extraData: qd });
    if (r.error) return r.error;
    const id = sha256(r.attest.nv.indexName, st.ekPublic);
    if (!same(id, k === 'counter' ? st.counterId : st.chainId)) return `az indexName-ből újraszámolt ${k}_id nem a regisztrált (MIP-PROTO-19)`;
    parsed[k] = r.attest;
  }
  const c = Number(Buffer.from(parsed.counter.nv.nvContents).readBigUInt64BE());
  if (c !== head.counter || !same(parsed.chain.nv.nvContents, head.chain)) return 'a tanúsított nvContents nem a fej C_k / E_k értéke';
  const ci = parsed.counter.clockInfo; const last = st.lastClock;
  if (ci.resetCount < last.resetCount || (ci.resetCount === last.resetCount && ci.clock < last.clock)) return 'a resetCount csökken, vagy a clock csökken a resetCount növekedése nélkül (MIP-DIV-17)';
  st.lastClock = ci;
  return null;
}

export { parseAttest };
