// The hosted check's receipt (MIP-GIT-17, MIP-GIT-26, MIP-DIV-8): from a store without TPM `enforcement: observe` (per the verifier
// rule then `new_tip_oid: null`); from a TPM store, for a single-PR merge group with a clean inventory, `required_check_post` with the
// merge result commit OID. `required_check_post` on the commit of a group with several PRs is a schema error (MIP-DIV-8).
import { observeReceiptPayload, enforcedReceiptPayload } from '../receipt.js';

export class HostedReceiptError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'HostedReceiptError'; this.code = code; }
}

/** audit-7-f1: the error of a new tip that is not the 20-byte OID: the receipt writer's, and the observer's for a group head (one place). */
export const newTipError = (detail) => new HostedReceiptError('E_NEW_TIP_OID', detail);

/**
 * @param o the observe/enforced receipt fields, and { enforcement: 'observe' | 'required_check_post', newTipOid (20 bytes), prCount,
 *   observedVia (schema-3: the signal that observed the transition, push | merge_group_destroyed | poll) }
 * schema-3 (1.2as U-198): with TRANSITION_OBSERVED the observed transition is the group head the ref reached (`observed_tip_oid`, the
 * same OID the hosted check hands over as `newTipOid`) and the signal; `new_tip_oid` stays null in observe (MIP-OBJ-23).
 */
export function hostedReceiptPayload(o) {
  const seen = o.outcome === 'TRANSITION_OBSERVED';
  o = { ...o, observedTipOid: seen ? o.newTipOid ?? null : null, observedVia: seen ? o.observedVia ?? null : null };
  // MIP 1.2ao DIV-8: the receipt carries the merge group PR count (`merge_group_size`), also with observe
  if (o.enforcement === 'observe') return observeReceiptPayload({ ...o, mergeGroupSize: o.prCount ?? null });
  if (o.enforcement !== 'required_check_post') throw new HostedReceiptError('E_ENFORCEMENT', 'the hosted check enforcement is observe or required_check_post (MIP-GIT-26)');
  if (o.prCount !== 1) throw new HostedReceiptError('E_MERGE_GROUP_PRS', `required_check_post cannot be written for the commit of a merge group with several PRs (${o.prCount}) (MIP-DIV-8, MIP-GIT-17)`);
  if (!(o.newTipOid instanceof Uint8Array && o.newTipOid.length === 20)) throw newTipError('the merge result commit OID is 20 bytes (MIP-OBJ-23)');
  return new Map([...enforcedReceiptPayload({ ...o, mergeGroupSize: o.prCount }), ['new_tip_oid', o.newTipOid]]);
}
