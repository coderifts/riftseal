// Content check of the receipt core (MIP-OBJ-23 enums and bindings, MIP-OBJ-41 claims, MIP-OBJ-34) and the
// row ceiling of the proves–outcome table (MIP-VER-16, MIP-VER-18). Every issue found here is a schema error: the receipt
// is unjudgeable (MALFORMED); an unknown MIP or projection version is UNKNOWN_PROFILE_VERSION (MIP-VER-21).
import {
  MIP_VERSIONS, PROJECTION_VERSIONS, PROVES, OUTCOMES, DECISIONS, ENFORCEMENT, GIT_ENFORCEMENT, INVENTORY,
  ATTESTATION_STATUS, CLAIMS, PRECONDITIONS, SOLO_SUBSTITUTES, OBSERVED_VIA, provesAbove,
} from './constants.js';
import { sameBytes } from './keys.js';

const issue = (code, message) => ({ object: 'receipt', code, message });
const WRITERS_FIELD = 'writers_outside_executor_at_consumption';
/** A git target (MIP-OBJ-40): both git forms of the Permit `target_scope` carry `ref`. */
export const isGitTarget = (permit) => permit?.get('target_scope') instanceof Map && permit.get('target_scope').has('ref');

/** UNKNOWN_PROFILE_VERSION issue or null (MIP-VER-21). */
export function versionIssue(payload, object, registered = MIP_VERSIONS) {
  if (!registered.includes(payload.get('mip_version'))) return { object, code: 'E_UNKNOWN_MIP_VERSION', message: `unknown mip_version: ${payload.get('mip_version')}` };
  if (object === 'receipt' && !PROJECTION_VERSIONS.includes(payload.get('projection_version'))) {
    return { object, code: 'E_UNKNOWN_PROJECTION_VERSION', message: `unknown projection_version: ${payload.get('projection_version')}` };
  }
  return null;
}

function enumIssues(r) {
  const out = [];
  const inEnum = (field, list) => { if (!list.includes(r.get(field))) out.push(issue('E_RECEIPT_ENUM', `${field} ∉ closed enum (${r.get(field)})`)); };
  inEnum('decision', DECISIONS); inEnum('outcome', OUTCOMES); inEnum('proves', PROVES); inEnum('enforcement', ENFORCEMENT);
  inEnum('inventory_state_at_issuance', INVENTORY); inEnum('inventory_state_at_consumption', INVENTORY);
  inEnum('precondition', PRECONDITIONS);
  if (r.get('clock_source') !== 'nts') out.push(issue('E_RECEIPT_ENUM', 'clock_source ≠ nts (MIP-OBJ-23)'));
  // schema-3 (table version 1.2as, U-198): the signal of the observed transition
  if (r.has('observed_via') && r.get('observed_via') !== null && !OBSERVED_VIA.includes(r.get('observed_via'))) out.push(issue('E_RECEIPT_ENUM', `observed_via ∉ closed enum (${r.get('observed_via')})`));
  // MIP 1.2aq U-164: the closed enums of the optional `solo` field (MIP-SOLO-8)
  const solo = r.get('solo');
  if (solo !== undefined && (solo.get('profile') !== 'solo' || !solo.get('substitutes').every((x) => SOLO_SUBSTITUTES.includes(x)))) {
    out.push(issue('E_RECEIPT_ENUM', 'solo.profile ∉ {solo} or solo.substitutes ∉ closed enum (MIP-SOLO-8)'));
  }
  const ar = r.get('attestation_result');
  if (ar.size !== 2 || !ATTESTATION_STATUS.includes(ar.get('status')) || !(ar.get('evidence_digest') === null || (ar.get('evidence_digest') instanceof Uint8Array && ar.get('evidence_digest').length === 32))) {
    out.push(issue('E_RECEIPT_FIELD', 'attestation_result {status, evidence_digest} (2.1)'));
  }
  const ie = r.get('inference_egress_summary');
  const u = (x) => Number.isSafeInteger(x) && x >= 0;
  if (ie.size !== 3 || !u(ie.get('allowed')) || !u(ie.get('blocked')) || !(ie.get('allowlist_digest') instanceof Uint8Array && ie.get('allowlist_digest').length === 32)) {
    out.push(issue('E_RECEIPT_FIELD', 'inference_egress_summary {allowed, blocked, allowlist_digest} (2.1)'));
  }
  return out;
}

function bindingIssues(r, permit) {
  const out = [];
  const iss = r.get('inventory_state_at_issuance'); const con = r.get('inventory_state_at_consumption');
  if (permit && iss !== permit.get('inventory_state')) out.push(issue('E_INVENTORY_ISSUANCE', 'inventory_state_at_issuance ≠ the Permit inventory_state (MIP-OBJ-23)'));
  if (INVENTORY.indexOf(con) < INVENTORY.indexOf(iss)) out.push(issue('E_INVENTORY_IMPROVED', 'the inventory at consumption is better than at issuance (MIP-OBJ-23)'));
  if (con !== 'clean' && r.get('enforcement') !== 'observe') out.push(issue('E_INVENTORY_ENFORCEMENT', 'a non-clean inventory at consumption requires enforcement: observe (MIP-OBJ-23)'));
  if (permit && ![permit.get('enforcement'), 'observe'].includes(r.get('enforcement'))) out.push(issue('E_ENFORCEMENT_ESCALATED', 'the enforcement exceeds the one signed in the Permit (MIP-OBJ-23)'));
  const tip = r.get('new_tip_oid');
  // audit-7 (U-217): the git OID is the 20-byte SHA-1 OID of the 2.2 exceptions (MIP-GIT-2, MIP-GIT-27); a 32-byte one is refused
  if (GIT_ENFORCEMENT.includes(r.get('enforcement')) ? !(tip instanceof Uint8Array && tip.length === 20) : tip !== null) {
    out.push(issue('E_NEW_TIP_OID', 'new_tip_oid is required in a git receipt and null elsewhere (MIP-OBJ-23)'));
  }
  // MIP 1.2ao DIV-8: the PR count of the hosted merge group; exactly 1 with required_check_post
  const mg = r.get('merge_group_size');
  if ((mg !== null && !(Number.isSafeInteger(mg) && mg >= 1)) || (r.get('enforcement') === 'required_check_post' && mg !== 1)) {
    out.push(issue('E_MERGE_GROUP_SIZE', 'required_check_post only for a single-PR merge group (merge_group_size 1; MIP-DIV-8, MIP-GIT-17)'));
  }
  // MIP 1.2ao OBJ-43: may not claim a stronger assurance_level or enforcement than the measured (attested) level of the store
  const attested = r.get('attestation_result').get('status') === 'pass';
  if (r.get('assurance_level') !== 'observe' && !attested) out.push(issue('E_ASSURANCE_ABOVE_STORE', 'non-observe assurance_level without an attested store (attestation_result: pass) (MIP-OBJ-43)'));
  if (r.get('enforcement') !== 'observe' && !attested) out.push(issue('E_ENFORCEMENT_ABOVE_STORE', 'non-observe enforcement without an attested store (attestation_result: pass) (MIP-OBJ-43)'));
  // schema-3 (1.2as U-198, MIP-OBJ-41): the observed transition is a git OID and a git signal, so the two fields are set only on a git
  // target; they come together, and only with TRANSITION_OBSERVED; on an enforce receipt (GIT_ENFORCEMENT) with new_tip_oid both name
  // the same tip (in observe a set new_tip_oid is E_NEW_TIP_OID alone, schema-3c). At most one E_RECEIPT_FIELD from these (schema-3b)
  if (r.has('observed_tip_oid')) {
    const tip = r.get('observed_tip_oid'); const tipSet = tip !== null; const viaSet = r.get('observed_via') !== null;
    const newTip = r.get('new_tip_oid');
    if ((tipSet || viaSet) && !isGitTarget(permit)) {
      out.push(issue('E_RECEIPT_FIELD', 'observed_tip_oid and observed_via are set only on a git target (a Permit target_scope with ref, MIP-OBJ-40, MIP-OBJ-41)'));
    } else if (tipSet !== viaSet || (tipSet && !r.get('claims').includes('TRANSITION_OBSERVED'))) {
      out.push(issue('E_RECEIPT_FIELD', 'observed_tip_oid and observed_via are both null or both set, and set only with TRANSITION_OBSERVED (MIP-OBJ-41)'));
    } else if (GIT_ENFORCEMENT.includes(r.get('enforcement')) && tip instanceof Uint8Array && newTip instanceof Uint8Array && !sameBytes(tip, newTip)) {
      out.push(issue('E_RECEIPT_FIELD', 'new_tip_oid and observed_tip_oid name different tips (MIP-OBJ-41)'));
    }
  }
  const seq = r.get('receipt_seq'); const prev = r.get('previous_receipt_core_digest');
  if ((seq === 0) !== (prev === null)) out.push(issue('E_RECEIPT_CHAIN', 'receipt_seq 0 ↔ previous_receipt_core_digest null (MIP-OBJ-23)'));
  return out;
}

/**
 * The basis of the claims (MIP-OBJ-41). `ctx`: { anchored, countersignaturePresent, policy }.
 * The evidence for NO_DISPATCH_PROVEN (MIP-WIRE-8 (b)) and STORE_ROOT_ANCHORED (MIP-PROTO-44) is not a verifier
 * input in this phase: these codes have no basis.
 */
function claimIssues(r, ctx) {
  const out = [];
  const claims = r.get('claims');
  const basis = {
    EFFECT_PERMITTED: () => ['approve', 'auto'].includes(r.get('decision')),
    // schema-3 (1.2as U-198): on a git target the basis is also the observed transition (observed_tip_oid); on an MCP/HTTP or DB
    // target it stays the outcome (row (6) of MIP-VER-16 needs the MIP-DEF-18 statement)
    TRANSITION_OBSERVED: () => r.get('outcome') === 'TRANSITION_OBSERVED' && !(r.has('observed_tip_oid') && ctx.gitTarget && r.get('observed_tip_oid') === null),
    REQUEST_DISPATCHED: () => r.get('outcome') === 'REQUEST_DISPATCHED',
    NO_DISPATCH_PROVEN: () => false,
    ANCHORED: () => ctx.anchored,
    COUNTERSIGNED: () => ctx.countersignaturePresent,
    STORE_ROOT_ANCHORED: () => false,
    // without policy content the code cannot be judged: not a schema error (a missing policy acts through the proves ceiling)
    DELAY_BOUNDED: () => !ctx.policy || r.get('time_error_bound') <= ctx.policy.get('max_time_error_bound'),
    // schema-3 (1.2as U-198): with the writer count field only a measured 0 (null is an unread count, not zero)
    INVENTORY_CLEAN: () => r.get('inventory_state_at_issuance') === 'clean' && r.get('inventory_state_at_consumption') === 'clean'
      && (!r.has(WRITERS_FIELD) || r.get(WRITERS_FIELD) === 0),
    ENFORCE_ACTIVE: () => r.get('enforcement') !== 'observe' && r.get('inventory_state_at_issuance') === 'clean'
      && r.get('inventory_state_at_consumption') === 'clean' && r.get('attestation_result').get('status') === 'pass',
    OBSERVE_ONLY: () => r.get('enforcement') === 'observe',
  };
  for (const c of claims) {
    if (!CLAIMS.includes(c)) { out.push(issue('E_CLAIM_UNKNOWN', `unknown claims code: ${c} (MIP-OBJ-41)`)); continue; }
    if (!basis[c]()) out.push(issue('E_CLAIM_BASIS', `claims code without basis: ${c} (MIP-OBJ-41)`));
  }
  if (new Set(claims).size !== claims.length) out.push(issue('E_CLAIM_DUPLICATE', 'duplicate claims code'));
  if (claims.filter((c) => c === 'ENFORCE_ACTIVE' || c === 'OBSERVE_ONLY').length !== 1) {
    out.push(issue('E_CLAIM_ENFORCE_PAIR', 'exactly one of ENFORCE_ACTIVE and OBSERVE_ONLY (MIP-OBJ-41)'));
  }
  return out;
}

/**
 * The row ceiling of the proves–outcome table from the receipt fields and the evidence (MIP-VER-16, MIP-VER-17, MIP-VER-18):
 * (1) observe → decision; (6) TRANSITION_OBSERVED with an atomic write (`precondition: atomic_on_write`) and a signed
 * statement of a trusted resource server (MIP-DEF-18) → resource_transition; (9) that plus `propagation_modeled`,
 * `egress_closed` and a valid anchor → complete_effect; every other row ((2)–(5), (7), (8)) → request.
 * @returns {{ value: string, code: string }}
 */
export function rowCeiling(r, { trustedTransition, anchored }) {
  if (r.get('assurance_level') === 'observe' || r.get('enforcement') === 'observe') return { value: 'decision', code: 'decision_observe' };
  const atomicTransition = r.get('outcome') === 'TRANSITION_OBSERVED' && r.get('precondition') === 'atomic_on_write' && trustedTransition;
  if (atomicTransition && r.get('propagation_modeled') === true && r.get('egress_closed') === true && anchored) return { value: 'complete_effect', code: 'complete_effect' };
  // MIP 1.2ap U-117 (MIP-VER-16 (6), MIP-OBJ-26): without an anchor the row (6) ceiling is `request`
  if (atomicTransition && !anchored) return { value: 'request', code: 'request_row' };
  if (atomicTransition) return { value: 'resource_transition', code: 'resource_transition_row' };
  return { value: 'request', code: 'request_row' };
}

/** All schema errors of the receipt (empty list: judgeable). */
export function receiptIssues(r, permit, ctx) {
  const out = [...enumIssues(r)];
  if (out.length) return out;
  out.push(...bindingIssues(r, permit), ...claimIssues(r, { ...ctx, gitTarget: isGitTarget(permit) }));
  return out;
}

/**
 * The receipt's own `proves` above the row ceiling (MIP-OBJ-38). MIP 1.2ao VER-29 precedence: MALFORMED only with an
 * accepting executor verdict, so the caller asks after the verdict.
 */
export function overclaimIssue(r, ctx) {
  const ceiling = rowCeiling(r, ctx);
  if (!provesAbove(r.get('proves'), ceiling.value)) return null;
  return issue('E_PROVES_CEILING', `proves: ${r.get('proves')} is above the row ceiling (${ceiling.value}) (MIP-VER-16, MIP-VER-18, MIP-OBJ-38)`);
}
