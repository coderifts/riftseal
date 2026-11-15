// The TPM backend (MIP-PROTO-19): provides the "TPM" interface of the software store (src/store/soft/store.js) on a real
// TPM 2.0 (swtpm): the counter is a TPM_NT_COUNTER, the head chain a TPM_NT_EXTEND (nameAlg SHA-256, 32 bytes) NV index, the
// head is two TPM2_NV_Certify certificates (TPMS_ATTEST) with a restricted, fixedTPM, Endorsement-hierarchy ECDSA AK, and the
// AK is bound to the EK via TPM2_ActivateCredential. `counter_id` = SHA-256(counter NV Name ‖ EK-pub), `chain_id` =
// SHA-256(head chain NV Name ‖ EK-pub), where EK-pub is the TPMT_PUBLIC byte string of the EK.
import { createHash } from 'node:crypto';
import { Tpm2, nvPublic, nvName, eccTemplate, parseEccPublic } from './tpm2.js';
import { RH, NV, NT, OBJ, ALG, withNt } from './marshal.js';
import { PROVISIONING_CONSTANT } from '../soft/soft-tpm.js';

const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());
/** Digest of the TCG EK Credential Profile PolicySecret(TPM_RH_ENDORSEMENT) (the EK authPolicy). */
export const EK_POLICY = new Uint8Array(Buffer.from('837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa', 'hex'));
export const INDEX = Object.freeze({ counter: 0x01510001, chain: 0x01510002 });
export const COUNTER_ATTRS = withNt(NV.AUTHWRITE | NV.AUTHREAD | NV.NO_DA, NT.COUNTER);
export const CHAIN_ATTRS = withNt(NV.AUTHWRITE | NV.AUTHREAD | NV.NO_DA, NT.EXTEND);

export const EK_TEMPLATE = eccTemplate({
  attributes: OBJ.fixedTPM | OBJ.fixedParent | OBJ.sensitiveDataOrigin | OBJ.adminWithPolicy | OBJ.restricted | OBJ.decrypt,
  authPolicy: EK_POLICY, symmetric: true,
});
export const AK_ATTRS = OBJ.fixedTPM | OBJ.fixedParent | OBJ.sensitiveDataOrigin | OBJ.userWithAuth | OBJ.restricted | OBJ.sign;
export const akTemplate = ({ attributes = AK_ATTRS, scheme = { alg: ALG.ECDSA } } = {}) => eccTemplate({ attributes, scheme });

export class TpmBackend {
  /**
   * @param o { transport, index: { counter, chain }, akHierarchy (Endorsement by default), akTemplate }
   */
  constructor({ transport, index = INDEX, akHierarchy = RH.ENDORSEMENT, akTemplate: tpl = akTemplate() }) {
    this.transport = transport;
    this.tpm = new Tpm2(transport);
    this.index = index;
    this.akHierarchy = akHierarchy;
    this.akTpl = tpl;
    this.loadKeys();
  }

  /** The EK and the AK (primary keys: deterministic from the hierarchy seed, recreatable after a TPM reset). */
  loadKeys() {
    this.ek = this.tpm.createPrimary(RH.ENDORSEMENT, EK_TEMPLATE);
    this.ak = this.tpm.createPrimary(this.akHierarchy, this.akTpl);
    this.ak.qualifiedName = this.tpm.readPublic(this.ak.handle).qualifiedName;
    this.ekPoint = parseEccPublic(this.ek.public);
  }

  /** Defines the NV index pair (the fault injection tests use other attributes, type or size). */
  define({ counterAttrs = COUNTER_ATTRS, chainAttrs = CHAIN_ATTRS, chainSize = 32, chainNameAlg = ALG.SHA256 } = {}) {
    this.tpm.nvDefine(nvPublic({ index: this.index.counter, attributes: counterAttrs, size: 8 }));
    this.tpm.nvDefine(nvPublic({ index: this.index.chain, attributes: chainAttrs, size: chainSize, nameAlg: chainNameAlg }));
  }

  /** Provisioning (MIP-PROTO-19): one increment on the counter and the provisioning extend on the head chain. */
  provision({ skipIncrement = false, skipExtend = false } = {}) {
    if (!skipIncrement) this.tpm.nvIncrement(this.index.counter);
    if (!skipExtend) this.tpm.nvExtend(this.index.chain, PROVISIONING_CONSTANT);
  }

  increment() { this.tpm.nvIncrement(this.index.counter); return this.read().counter; }
  extend(d) { this.tpm.nvExtend(this.index.chain, d); return this.read().chain; }

  nvPublics() {
    return { counter: this.tpm.nvReadPublic(this.index.counter), chain: this.tpm.nvReadPublic(this.index.chain) };
  }

  #readIndex(index, size) {
    try { return this.tpm.nvRead(index, size); } catch (e) { if ((e.rc & 0xfff) === 0x14a) return null; throw e; } // TPM_RC_NV_UNINITIALIZED
  }

  read() {
    const p = this.nvPublics();
    const c = this.#readIndex(this.index.counter, 8);
    const e = this.#readIndex(this.index.chain, p.chain.parsed.size);
    return {
      counter: c ? Number(Buffer.from(c).readBigUInt64BE()) : 0, chain: e ?? new Uint8Array(32),
      counterId: sha256(p.counter.name, this.ek.public), chainId: sha256(p.chain.name, this.ek.public),
    };
  }

  /** The (wrong) ids computed from the publicArea without the WRITTEN bit: to detect the MIP-CONF-527 provisioning error. */
  idsBeforeWritten() {
    const p = this.nvPublics();
    const unwritten = (x) => nvName(nvPublic({ ...x.parsed, attributes: x.parsed.attributes & ~NV.WRITTEN }));
    return { counterId: sha256(unwritten(p.counter), this.ek.public), chainId: sha256(unwritten(p.chain), this.ek.public) };
  }

  get counterId() { return this.read().counterId; }
  get chainId() { return this.read().chainId; }

  /** Head attestation (MIP-PROTO-19 (4)): the two TPM2_NV_Certify with the same qualifyingData. */
  attest(qualifyingData) {
    const chainSize = this.nvPublics().chain.parsed.size;
    return {
      counter: this.tpm.nvCertify(this.ak.handle, this.index.counter, qualifyingData, 8),
      chain: this.tpm.nvCertify(this.ak.handle, this.index.chain, qualifyingData, chainSize),
    };
  }

  /** The AK–EK binding in response to the verifier's (the issuer's) MakeCredential. */
  activate({ credentialBlob, secret }) { return this.tpm.activateCredential(this.ak.handle, this.ek.handle, credentialBlob, secret); }

  /** Registration material: the public parts of the EK and the AK, the AK Qualified Name. */
  identity() {
    return { ekPublic: this.ek.public, ekPoint: { x: this.ekPoint.x, y: this.ekPoint.y }, akPublic: this.ak.public, akQualifiedName: this.ak.qualifiedName };
  }
}
