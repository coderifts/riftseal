// A TPM-backend (MIP-PROTO-19): a szoftveres tár (src/store/soft/store.js) „TPM”-felületét valódi TPM 2.0-n adja (swtpm):
// a számláló TPM_NT_COUNTER, a fejlánc TPM_NT_EXTEND (nameAlg SHA-256, 32 bájt) NV-index, a fej két TPM2_NV_Certify-tanúsítvány
// (TPMS_ATTEST) egy restricted, fixedTPM, Endorsement-hierarchiás ECDSA AK-val, és az AK az EK-hoz TPM2_ActivateCredential úton
// kötött. A `counter_id` = SHA-256(a számláló NV Name-je ‖ EK-pub), a `chain_id` = SHA-256(a fejlánc NV Name-je ‖ EK-pub), ahol
// az EK-pub az EK TPMT_PUBLIC bájtsora.
import { createHash } from 'node:crypto';
import { Tpm2, nvPublic, nvName, eccTemplate, parseEccPublic } from './tpm2.js';
import { RH, NV, NT, OBJ, ALG, withNt } from './marshal.js';
import { PROVISIONING_CONSTANT } from '../soft/soft-tpm.js';

const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());
/** A TCG EK Credential Profile PolicySecret(TPM_RH_ENDORSEMENT) digestje (az EK authPolicy-ja). */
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
   * @param o { transport, index: { counter, chain }, akHierarchy (alapból Endorsement), akTemplate }
   */
  constructor({ transport, index = INDEX, akHierarchy = RH.ENDORSEMENT, akTemplate: tpl = akTemplate() }) {
    this.transport = transport;
    this.tpm = new Tpm2(transport);
    this.index = index;
    this.akHierarchy = akHierarchy;
    this.akTpl = tpl;
    this.loadKeys();
  }

  /** Az EK és az AK (primary kulcsok: a hierarchia seedjéből determinisztikusak, a TPM-reset után újra létrehozhatók). */
  loadKeys() {
    this.ek = this.tpm.createPrimary(RH.ENDORSEMENT, EK_TEMPLATE);
    this.ak = this.tpm.createPrimary(this.akHierarchy, this.akTpl);
    this.ak.qualifiedName = this.tpm.readPublic(this.ak.handle).qualifiedName;
    this.ekPoint = parseEccPublic(this.ek.public);
  }

  /** Az NV-indexpár definiálása (a hibainjektáló tesztek más attribútummal, típussal vagy mérettel). */
  define({ counterAttrs = COUNTER_ATTRS, chainAttrs = CHAIN_ATTRS, chainSize = 32, chainNameAlg = ALG.SHA256 } = {}) {
    this.tpm.nvDefine(nvPublic({ index: this.index.counter, attributes: counterAttrs, size: 8 }));
    this.tpm.nvDefine(nvPublic({ index: this.index.chain, attributes: chainAttrs, size: chainSize, nameAlg: chainNameAlg }));
  }

  /** Provisioning (MIP-PROTO-19): egy léptetés a számlálón és a provisioning-extend a fejláncon. */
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

  /** A WRITTEN bit nélküli publicArea-ból számolt (hibás) azonosítók: a MIP-CONF-527 provisioning-hibájának felismeréséhez. */
  idsBeforeWritten() {
    const p = this.nvPublics();
    const unwritten = (x) => nvName(nvPublic({ ...x.parsed, attributes: x.parsed.attributes & ~NV.WRITTEN }));
    return { counterId: sha256(unwritten(p.counter), this.ek.public), chainId: sha256(unwritten(p.chain), this.ek.public) };
  }

  get counterId() { return this.read().counterId; }
  get chainId() { return this.read().chainId; }

  /** A fej-attesztáció (MIP-PROTO-19 (4)): a két TPM2_NV_Certify azonos qualifyingData-val. */
  attest(qualifyingData) {
    const chainSize = this.nvPublics().chain.parsed.size;
    return {
      counter: this.tpm.nvCertify(this.ak.handle, this.index.counter, qualifyingData, 8),
      chain: this.tpm.nvCertify(this.ak.handle, this.index.chain, qualifyingData, chainSize),
    };
  }

  /** Az AK–EK kötés a hitelesítő (a kibocsátó) MakeCredential-jére. */
  activate({ credentialBlob, secret }) { return this.tpm.activateCredential(this.ak.handle, this.ek.handle, credentialBlob, secret); }

  /** A regisztráció anyaga: az EK és az AK nyilvános része, az AK Qualified Name-je. */
  identity() {
    return { ekPublic: this.ek.public, ekPoint: { x: this.ekPoint.x, y: this.ekPoint.y }, akPublic: this.ak.public, akQualifiedName: this.ak.qualifiedName };
  }
}
