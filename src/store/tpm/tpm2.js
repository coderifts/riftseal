// The TPM2 commands the store needs (TCG TPM 2.0 Library Part 3) over the synchronous transport: Startup / Shutdown,
// CreatePrimary (EK, AK), ReadPublic, NV_DefineSpace / UndefineSpace, NV_Increment, NV_Extend, NV_Read, NV_ReadPublic,
// NV_Certify, StartAuthSession + PolicySecret + ActivateCredential (the AK–EK binding), Clear, FlushContext.
import { createHash, randomBytes } from 'node:crypto';
import { CC, RH, ALG, ECC_NIST_P256, SU, SE, Writer, Reader, command, response, pw } from './marshal.js';

const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());
const EMPTY = new Uint8Array(0);

/** TPMS_NV_PUBLIC (Part 2 Table 235). */
export function nvPublic({ index, attributes, size, nameAlg = ALG.SHA256, authPolicy = EMPTY }) {
  return new Writer().u32(index).u16(nameAlg).u32(attributes).tpm2b(authPolicy).u16(size).bytes();
}

export function parseNvPublic(b) {
  const r = new Reader(b);
  return { index: r.u32(), nameAlg: r.u16(), attributes: r.u32(), authPolicy: r.tpm2b(), size: r.u16() };
}

/** NV Name = nameAlg ‖ H(TPMS_NV_PUBLIC) (Part 1 §16, Table 9). */
export const nvName = (pub) => new Uint8Array([0x00, 0x0b, ...sha256(pub)]);
/** Object Name = nameAlg ‖ H(TPMT_PUBLIC). */
export const objectName = (pub) => new Uint8Array([0x00, 0x0b, ...sha256(pub)]);
/** Qualified Name = nameAlg ‖ H(QN(parent) ‖ Name); the QN of a hierarchy is its 4-byte handle (Part 1 §16). */
export function qualifiedName(parentQn, name) { return new Uint8Array([0x00, 0x0b, ...sha256(parentQn, name)]); }
export const hierarchyQn = (handle) => new Uint8Array(new Writer().u32(handle).bytes());

/** ECC TPMT_PUBLIC (Part 2 Table 191): template for restricted / sign / decrypt keys. */
export function eccTemplate({ attributes, authPolicy = EMPTY, symmetric = null, scheme = { alg: ALG.NULL }, kdf = ALG.NULL }) {
  const w = new Writer().u16(ALG.ECC).u16(ALG.SHA256).u32(attributes).tpm2b(authPolicy);
  if (symmetric) w.u16(ALG.AES).u16(128).u16(ALG.CFB); else w.u16(ALG.NULL);
  w.u16(scheme.alg);
  if (scheme.alg !== ALG.NULL) { w.u16(ALG.SHA256); if (scheme.alg === ALG.ECDAA) w.u16(scheme.count ?? 0); }
  w.u16(ECC_NIST_P256).u16(kdf);
  w.tpm2b(new Uint8Array(32)).tpm2b(new Uint8Array(32)); // the unique (x, y) field: the 32 + 32 zero bytes of the EK template
  return w.bytes();
}

/** Fields of TPMT_PUBLIC (ECC): attributes, scheme, curve, point. */
export function parseEccPublic(b) {
  const r = new Reader(b);
  const type = r.u16(); const nameAlg = r.u16(); const attributes = r.u32(); const authPolicy = r.tpm2b();
  const symAlg = r.u16(); if (symAlg !== ALG.NULL) { r.u16(); r.u16(); }
  const scheme = r.u16(); let schemeHash = null; if (scheme !== ALG.NULL) { schemeHash = r.u16(); if (scheme === ALG.ECDAA) r.u16(); }
  const curve = r.u16(); const kdf = r.u16(); if (kdf !== ALG.NULL) r.u16();
  const x = r.tpm2b(); const y = r.tpm2b();
  return { type, nameAlg, attributes, authPolicy, symAlg, scheme, schemeHash, curve, kdf, x, y };
}

export class Tpm2 {
  constructor(transport) { this.t = transport; }

  #run(cc, o = {}, rsp = {}) {
    const cmd = command(cc, o);
    return response(this.t.send(cmd), { cc, sessions: Boolean(o.sessions), ...rsp });
  }

  startup(su = SU.CLEAR) { try { this.#run(CC.Startup, { params: new Writer().u16(su).bytes() }); } catch (e) { if (e.rc !== 0x100) throw e; } }
  shutdown(su = SU.STATE) { this.#run(CC.Shutdown, { params: new Writer().u16(su).bytes() }); }
  flush(handle) { this.#run(CC.FlushContext, { params: new Writer().u32(handle).bytes() }); }
  clear() { this.#run(CC.Clear, { handles: [RH.PLATFORM], sessions: [pw()] }); }

  /** CreatePrimary in a hierarchy: { handle, public (TPMT_PUBLIC), name }. */
  createPrimary(hierarchy, template) {
    const sensitive = new Writer().u16(4).u16(0).u16(0).bytes();
    const params = new Writer().raw(sensitive).tpm2b(template).u16(0).u32(0).bytes();
    const { handles, params: p } = this.#run(CC.CreatePrimary, { handles: [hierarchy], sessions: [pw()], params }, { handleCount: 1 });
    const r = new Reader(p);
    const pub = r.tpm2b(); r.tpm2b(); r.tpm2b(); r.u16(); r.u32(); r.tpm2b();
    return { handle: handles[0], public: pub, name: r.tpm2b() };
  }

  readPublic(handle) {
    const { params } = this.#run(CC.ReadPublic, { handles: [handle] });
    const r = new Reader(params);
    return { public: r.tpm2b(), name: r.tpm2b(), qualifiedName: r.tpm2b() };
  }

  nvDefine(pub) {
    this.#run(CC.NV_DefineSpace, { handles: [RH.OWNER], sessions: [pw()], params: new Writer().tpm2b(EMPTY).tpm2b(pub).bytes() });
  }

  nvUndefine(index) { this.#run(CC.NV_UndefineSpace, { handles: [RH.OWNER, index], sessions: [pw()] }); }
  nvIncrement(index) { this.#run(CC.NV_Increment, { handles: [index, index], sessions: [pw()] }); }
  nvExtend(index, data) { this.#run(CC.NV_Extend, { handles: [index, index], sessions: [pw()], params: new Writer().tpm2b(data).bytes() }); }

  nvRead(index, size, offset = 0) {
    const { params } = this.#run(CC.NV_Read, { handles: [index, index], sessions: [pw()], params: new Writer().u16(size).u16(offset).bytes() });
    return new Reader(params).tpm2b();
  }

  nvReadPublic(index) {
    const { params } = this.#run(CC.NV_ReadPublic, { handles: [index] });
    const r = new Reader(params);
    const pub = r.tpm2b();
    return { public: pub, parsed: parseNvPublic(pub), name: r.tpm2b() };
  }

  /** NV_Certify (Part 3 §31.16): { attest (TPMS_ATTEST bytes), signature { alg, hash, r, s } }. */
  nvCertify(signHandle, index, qualifyingData, size, offset = 0) {
    const params = new Writer().tpm2b(qualifyingData).u16(ALG.NULL).u16(size).u16(offset).bytes();
    const { params: p } = this.#run(CC.NV_Certify, { handles: [signHandle, index, index], sessions: [pw(), pw()], params });
    const r = new Reader(p);
    const attest = r.tpm2b();
    const alg = r.u16();
    if (alg === ALG.NULL) return { attest, signature: null };
    return { attest, signature: { alg, hash: r.u16(), r: r.tpm2b(), s: r.tpm2b() } };
  }

  /** Policy session with PolicySecret(TPM_RH_ENDORSEMENT) (to use the EK, TCG EK Credential Profile). */
  endorsementPolicySession() {
    const params = new Writer().tpm2b(new Uint8Array(randomBytes(16))).tpm2b(EMPTY).u8(SE.POLICY).u16(ALG.NULL).u16(ALG.SHA256).bytes();
    const { handles, params: p } = this.#run(CC.StartAuthSession, { handles: [RH.NULL, RH.NULL], params }, { handleCount: 1 });
    const nonceTpm = new Reader(p).tpm2b();
    const ps = new Writer().tpm2b(nonceTpm).tpm2b(EMPTY).tpm2b(EMPTY).u32(0).bytes();
    this.#run(CC.PolicySecret, { handles: [RH.ENDORSEMENT, handles[0]], sessions: [pw()], params: ps });
    return handles[0];
  }

  /** ActivateCredential: binds the AK (activateHandle) and the EK (keyHandle); the returned secret is for the verifier's check. */
  activateCredential(akHandle, ekHandle, credentialBlob, secret) {
    const session = this.endorsementPolicySession();
    const params = new Writer().tpm2b(credentialBlob).tpm2b(secret).bytes();
    const { params: p } = this.#run(CC.ActivateCredential, { handles: [akHandle, ekHandle], sessions: [pw(), { handle: session }], params });
    return new Reader(p).tpm2b();
  }
}

export { RH, SU };
