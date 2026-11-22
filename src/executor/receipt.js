// The receipt core (MIP-OBJ-23) in the executor stub, from a software store (last sentence of MIP-PROTO-19): `assurance_level:
// observe`, `enforcement: observe`, `proves: decision` (MIP-VER-16 (1)), `OBSERVE_ONLY`, never `ENFORCE_ACTIVE`; the
// `outcome` is the executor's observation (MIP-OBJ-39). Signer: the executor key (ESP256).
import { sign as coseSign, ALG } from '../cose.js';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';

export const RECEIPT_TYP = 'application/vnd.riftseal.receipt.v1+cwt';
export const ACTIVATION_EVIDENCE_TYP = 'application/vnd.riftseal.activation-evidence.v1+cwt';

const CLAIM_FOR = { REQUEST_DISPATCHED: 'REQUEST_DISPATCHED', TRANSITION_OBSERVED: 'TRANSITION_OBSERVED' };

/** The activation evidence (MIP-PROTO-42, 2.1 `activation-evidence`) with the `cnf` key. */
export function activationEvidence({ jti, aud, iat, packageDigest, consumptionPointId, targetScopeHash, nonce }, privateKey) {
  const payload = new Map([[7, jti], [3, aud], [6, iat], ['package_digest', packageDigest], ['consumption_point_id', consumptionPointId], ['target_scope_hash', targetScopeHash], ['nonce', nonce]]);
  return coseSign({ alg: ALG.ESP256, typ: ACTIVATION_EVIDENCE_TYP, payload: encode(payload) }, privateKey);
}

/**
 * @param o { permit (payload), outcome, iat, displayDigest, workloadId, keyStatusSnapshotId, storeId, writerEpoch,
 *   timeErrorBound, inventoryAtConsumption, receiptSeq, previousCoreDigest, decision, wireDigest (P5a, MIP-WIRE-10: the executor's
 *   signed claim on the request binding), inferenceEgressSummary (MIP-MCP-12), precondition, writersOutsideExecutor (agent-auth-2a:
 *   the hosted consumption point's writer count at consumption; absent on a path that does not count writers) }
 */
export function observeReceiptPayload(o) {
  const p = o.permit;
  const claims = ['EFFECT_PERMITTED'];
  if (CLAIM_FOR[o.outcome]) claims.push(CLAIM_FOR[o.outcome]);
  if (o.timeErrorBound <= (o.maxTimeErrorBound ?? 0)) claims.push('DELAY_BOUNDED');
  // agent-auth-2a (MIP-GIT-23): INVENTORY_CLEAN only with a clean inventory at issuance and at consumption and, where the consumption
  // point counts the writers (the hosted path), none outside the executor at consumption; an unread count (null) is not zero. The
  // receipt gets no new field: the count is in the runtime log and the check run summary (a receipt field is a 2.1 change)
  const writersClear = o.writersOutsideExecutor === undefined || o.writersOutsideExecutor === 0;
  if (p.get('inventory_state') === 'clean' && o.inventoryAtConsumption === 'clean' && writersClear) claims.push('INVENTORY_CLEAN');
  claims.push('OBSERVE_ONLY');
  const payload = new Map([
    [6, o.iat], ['package_digest', p.get('package_digest')], ['binding_index', p.get('binding_index')], ['decision', o.decision],
    ['permit_ref', new Map([['jti', p.get(7)], ['aud', p.get(3)], ['issued_at', p.get(6)], ['not_before', p.get(5)], ['not_after', p.get(4)]])],
    ['key_status_snapshot_id', o.keyStatusSnapshotId], ['outcome', o.outcome], ['new_generation', 8], ['assurance_level', 'observe'],
    ['isolation_profile', 'resource-profile'], ['ceiling_profile_digest', digest('input', new TextEncoder().encode('ceiling'))],
    ['attestation_result', new Map([['status', 'not_evaluated'], ['evidence_digest', null]])], ['attestation_profile', p.get('attestation_profile')],
    ['translator_digests', [digest('input', new TextEncoder().encode('translator-f1'))]], ['display_digest', o.displayDigest], ['workload_id', o.workloadId],
    ['egress_rule_version', '1'], ['inference_egress_summary', o.inferenceEgressSummary ?? new Map([['allowed', 0], ['blocked', 0], ['allowlist_digest', digest('input', encode([]))]])],
    ['revert_package_commitment', null], ['proves', 'decision'], ['enforcement', 'observe'],
    ['inventory_state_at_issuance', p.get('inventory_state')], ['inventory_state_at_consumption', o.inventoryAtConsumption], ['new_tip_oid', null], ['merge_group_size', o.mergeGroupSize ?? null],
    ['mip_version', p.get('mip_version')], ['projection_version', '1'], ['clock_source', 'nts'], ['time_error_bound', o.timeErrorBound],
    ['claims', claims], ['wire_digest', o.wireDigest ?? null], ['receipt_seq', o.receiptSeq], ['previous_receipt_core_digest', o.previousCoreDigest],
    ['precondition', o.precondition ?? 'atomic_on_write'], ['propagation_modeled', false], ['egress_closed', false], ['store_id', o.storeId], ['writer_epoch', o.writerEpoch],
  ]);
  // MIP 1.2aq U-164 (MIP-SOLO-8): in the solo profile the issuer's `solo` descriptor (optional field; absent in other profiles)
  if (o.solo) payload.set('solo', o.solo);
  return payload;
}

/**
 * Enforcing-mode receipt from an attesting (TPM) store (P2b): `enforcement` per the Permit (not observe), `assurance_level: L1`,
 * `attestation_result` is `pass` with the head attestation digest, `proves` is `request` per the row (MIP-VER-16), and
 * `ENFORCE_ACTIVE` in place of `OBSERVE_ONLY` (MIP-OBJ-41: exactly one of the two). agent-auth-2a (MIP-GIT-23): `ENFORCE_ACTIVE`
 * follows from the enforcement alone (the attesting store and the enforcing consumption point that call this), not from
 * `INVENTORY_CLEAN`: with writers outside the executor at consumption, or an unread count, the receipt keeps `ENFORCE_ACTIVE`
 * without `INVENTORY_CLEAN`.
 */
export function enforcedReceiptPayload(o) {
  const p = observeReceiptPayload(o);
  const claims = [...p.get('claims').filter((c) => c !== 'OBSERVE_ONLY'), 'ENFORCE_ACTIVE'];
  return new Map([...p,
    ['assurance_level', 'L1'], ['enforcement', o.permit.get('enforcement')], ['proves', 'request'],
    ['attestation_result', new Map([['status', 'pass'], ['evidence_digest', o.attestationDigest]])], ['claims', claims],
  ]);
}

export function signReceipt(payload, privateKey) {
  return coseSign({ alg: ALG.ESP256, typ: RECEIPT_TYP, payload: encode(payload) }, privateKey);
}
