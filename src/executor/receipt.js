// A receipt-mag (MIP-OBJ-23) a végrehajtó-stubban, szoftveres tárból (MIP-PROTO-19 utolsó mondata): `assurance_level:
// observe`, `enforcement: observe`, `proves: decision` (MIP-VER-16 (1)), `OBSERVE_ONLY`, `ENFORCE_ACTIVE` soha; az
// `outcome` a végrehajtó megfigyelése (MIP-OBJ-39). Aláíró: a végrehajtói kulcs (ESP256).
import { sign as coseSign, ALG } from '../cose.js';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';

export const RECEIPT_TYP = 'application/vnd.riftseal.receipt.v1+cwt';
export const ACTIVATION_EVIDENCE_TYP = 'application/vnd.riftseal.activation-evidence.v1+cwt';

const CLAIM_FOR = { REQUEST_DISPATCHED: 'REQUEST_DISPATCHED', TRANSITION_OBSERVED: 'TRANSITION_OBSERVED' };

/** Az aktiválási bizonyíték (MIP-PROTO-42, 2.1 `activation-evidence`) a `cnf`-kulccsal. */
export function activationEvidence({ jti, aud, iat, packageDigest, consumptionPointId, targetScopeHash, nonce }, privateKey) {
  const payload = new Map([[7, jti], [3, aud], [6, iat], ['package_digest', packageDigest], ['consumption_point_id', consumptionPointId], ['target_scope_hash', targetScopeHash], ['nonce', nonce]]);
  return coseSign({ alg: ALG.ESP256, typ: ACTIVATION_EVIDENCE_TYP, payload: encode(payload) }, privateKey);
}

/**
 * @param o { permit (payload), outcome, iat, displayDigest, workloadId, keyStatusSnapshotId, storeId, writerEpoch,
 *   timeErrorBound, inventoryAtConsumption, receiptSeq, previousCoreDigest, decision, wireDigest (P5a, MIP-WIRE-10: a végrehajtó
 *   aláírt állítása a kérés-kötésen), inferenceEgressSummary (MIP-MCP-12), precondition }
 */
export function observeReceiptPayload(o) {
  const p = o.permit;
  const claims = ['EFFECT_PERMITTED'];
  if (CLAIM_FOR[o.outcome]) claims.push(CLAIM_FOR[o.outcome]);
  if (o.timeErrorBound <= (o.maxTimeErrorBound ?? 0)) claims.push('DELAY_BOUNDED');
  if (p.get('inventory_state') === 'clean' && o.inventoryAtConsumption === 'clean') claims.push('INVENTORY_CLEAN');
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
  // MIP 1.2aq U-164 (MIP-SOLO-8): szóló profilban a kibocsátó `solo`-leírója (opcionális mező; más profilban a mező nem áll)
  if (o.solo) payload.set('solo', o.solo);
  return payload;
}

/**
 * Végrehajtó módú receipt attesztáló (TPM) tárból (P2b): `enforcement` a Permit szerinti (nem observe), `assurance_level: L1`,
 * az `attestation_result` a fej-attesztáció digestjével `pass`, a `proves` a sor szerinti `request` (MIP-VER-16), és az
 * `ENFORCE_ACTIVE` csak clean/clean leltár mellett (MIP-OBJ-41).
 */
export function enforcedReceiptPayload(o) {
  const p = observeReceiptPayload(o);
  const claims = p.get('claims').filter((c) => c !== 'OBSERVE_ONLY');
  if (claims.includes('INVENTORY_CLEAN')) claims.push('ENFORCE_ACTIVE');
  return new Map([...p,
    ['assurance_level', 'L1'], ['enforcement', o.permit.get('enforcement')], ['proves', 'request'],
    ['attestation_result', new Map([['status', 'pass'], ['evidence_digest', o.attestationDigest]])], ['claims', claims],
  ]);
}

export function signReceipt(payload, privateKey) {
  return coseSign({ alg: ALG.ESP256, typ: RECEIPT_TYP, payload: encode(payload) }, privateKey);
}
