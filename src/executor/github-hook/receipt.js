// A hosztolt check receiptje (MIP-GIT-17, MIP-GIT-26, MIP-DIV-8): TPM nélküli tárból `enforcement: observe` (a verifier
// szabálya szerint ekkor `new_tip_oid: null`), TPM-tárból, egy-PR-es merge groupra, clean leltárral `required_check_post` a
// merge-eredmény commit OID-jával. Több PR-t tartalmazó group commitjára `required_check_post` séma-hiba (MIP-DIV-8).
import { observeReceiptPayload, enforcedReceiptPayload } from '../receipt.js';

export class HostedReceiptError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'HostedReceiptError'; this.code = code; }
}

/** @param o az observe/enforced receipt mezői, és { enforcement: 'observe' | 'required_check_post', newTipOid (20 bájt), prCount } */
export function hostedReceiptPayload(o) {
  // MIP 1.2ao DIV-8: a receipt hordozza a merge group PR-számát (`merge_group_size`); observe mellett is
  if (o.enforcement === 'observe') return observeReceiptPayload({ ...o, mergeGroupSize: o.prCount ?? null });
  if (o.enforcement !== 'required_check_post') throw new HostedReceiptError('E_ENFORCEMENT', 'a hosztolt check enforcement-je observe vagy required_check_post (MIP-GIT-26)');
  if (o.prCount !== 1) throw new HostedReceiptError('E_MERGE_GROUP_PRS', `több PR-t (${o.prCount}) tartalmazó merge group commitjára nem írható required_check_post (MIP-DIV-8, MIP-GIT-17)`);
  if (!(o.newTipOid instanceof Uint8Array && o.newTipOid.length === 20)) throw new HostedReceiptError('E_NEW_TIP_OID', 'a merge-eredmény commit OID-ja 20 bájt (MIP-OBJ-23)');
  return new Map([...enforcedReceiptPayload({ ...o, mergeGroupSize: o.prCount }), ['new_tip_oid', o.newTipOid]]);
}
