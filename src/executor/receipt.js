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
 *   the hosted consumption point's writer count at consumption; absent or null on a path that does not count writers),
 *   observedTipOid and observedVia (the observed git transition, MIP-GIT-3), writerBaselineDigest (the 2.2 `input` digest of the
 *   owner-signed writer baseline the issuer used, MIP-GIT-18), translatorDigests (receipt-evidence-1: the registry digests of the
 *   translators that rendered the binding, src/xlt/registry.js translatorDigest; a caller that does not hold the render gives none,
 *   and the field keeps the stub's fixed value, the 2.2 `input` digest of the text `translator-f1`) }
 * schema-3 (table version 1.2as, U-198): the four fields are always written (required, nullable); a path that does not count writers
 * writes null, so it carries no INVENTORY_CLEAN (MIP-OBJ-41), and a path that does not observe a git transition writes null twice.
 */
export function observeReceiptPayload(o) {
  const p = o.permit;
  const claims = ['EFFECT_PERMITTED'];
  if (CLAIM_FOR[o.outcome]) claims.push(CLAIM_FOR[o.outcome]);
  if (o.timeErrorBound <= (o.maxTimeErrorBound ?? 0)) claims.push('DELAY_BOUNDED');
  // agent-auth-2a (MIP-GIT-23), schema-3 (1.2as U-198): INVENTORY_CLEAN only with a clean inventory at issuance and at consumption and
  // a measured count of 0 writers outside the executor at consumption (the receipt field); an unread or uncounted count (null) is not zero
  const writers = o.writersOutsideExecutor ?? null;
  if (p.get('inventory_state') === 'clean' && o.inventoryAtConsumption === 'clean' && writers === 0) claims.push('INVENTORY_CLEAN');
  claims.push('OBSERVE_ONLY');
  const payload = new Map([
    [6, o.iat], ['package_digest', p.get('package_digest')], ['binding_index', p.get('binding_index')], ['decision', o.decision],
    ['permit_ref', new Map([['jti', p.get(7)], ['aud', p.get(3)], ['issued_at', p.get(6)], ['not_before', p.get(5)], ['not_after', p.get(4)]])],
    ['key_status_snapshot_id', o.keyStatusSnapshotId], ['outcome', o.outcome], ['new_generation', 8], ['assurance_level', 'observe'],
    ['isolation_profile', 'resource-profile'], ['ceiling_profile_digest', digest('input', new TextEncoder().encode('ceiling'))],
    ['attestation_result', new Map([['status', 'not_evaluated'], ['evidence_digest', null]])], ['attestation_profile', p.get('attestation_profile')],
    ['translator_digests', o.translatorDigests ?? [digest('input', new TextEncoder().encode('translator-f1'))]], ['display_digest', o.displayDigest], ['workload_id', o.workloadId],
    ['egress_rule_version', '1'], ['inference_egress_summary', o.inferenceEgressSummary ?? new Map([['allowed', 0], ['blocked', 0], ['allowlist_digest', digest('input', encode([]))]])],
    ['revert_package_commitment', null], ['proves', 'decision'], ['enforcement', 'observe'],
    ['inventory_state_at_issuance', p.get('inventory_state')], ['inventory_state_at_consumption', o.inventoryAtConsumption], ['new_tip_oid', null], ['merge_group_size', o.mergeGroupSize ?? null],
    ['writers_outside_executor_at_consumption', writers], ['observed_tip_oid', o.observedTipOid ?? null], ['observed_via', o.observedVia ?? null],
    ['writer_baseline_digest', o.writerBaselineDigest ?? null],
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
