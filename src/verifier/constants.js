// The verifier's fixed name sets and limits (MIP 1.2ao).

// MIP 1.2ao 5.1: verifier_version is the version of the reference semantics (riftseal-verify/<version>); every conforming
// implementation writes the same value (MIP-VER-25)
export const VERIFIER_VERSION = 'riftseal-verify/0.1.0';

/** The registered MIP and projection versions (MIP-VER-21/22): the receipt `mip_version` is the identifier string of section 0. */
export const MIP_VERSIONS = Object.freeze(['riftseal-mip/1.0']);
export const PROJECTION_VERSIONS = Object.freeze(['1']);
/** MIP 1.2ao VER-23: per projection version, the receipt fields the issuer may mark as `issuer_verified` (countersignature field paths). */
export const PROJECTION_FIELDS = Object.freeze({ 1: Object.freeze(['new_tip_oid']) });

/** Verdict names (section 0; v5.6a §7 status table, UNKNOWN_PROFILE_VERSION, and the two active-key names of 5.1). */
export const V = Object.freeze({
  UNKNOWN_KEY_STATUS: 'UNKNOWN_KEY_STATUS',
  REVOKED_KEY: 'REVOKED_KEY',
  KEY_RETIRED_AFTER_SIGNING: 'KEY_RETIRED_AFTER_SIGNING',
  RETIRED_KEY_VALID_AT_ISSUE: 'RETIRED_KEY_VALID_AT_ISSUE',
  RETIRED_KEY_UNANCHORED: 'RETIRED_KEY_UNANCHORED',
  SIGNATURE_VALID: 'SIGNATURE_VALID',
  SIGNATURE_OR_PERMIT_INVALID: 'SIGNATURE_OR_PERMIT_INVALID',
  MALFORMED: 'MALFORMED',
  UNKNOWN_PROFILE_VERSION: 'UNKNOWN_PROFILE_VERSION',
});

/** The accepting verdicts per 5.1; every other signer verdict rejects. */
export const ACCEPTING = Object.freeze([V.SIGNATURE_VALID, V.RETIRED_KEY_VALID_AT_ISSUE]);

/** Exit codes (5.1). */
export const EXIT = Object.freeze({ VALID: 0, INVALID: 1, UNJUDGEABLE: 2, NO_AS_OF: 3 });

export const AS_OF_SOURCES = Object.freeze(['nts', 'anchored', 'self_asserted']);

/** MIP-OBJ-34 closed enums; the `proves` order defines "at most". */
export const PROVES = Object.freeze(['none', 'decision', 'request', 'resource_transition', 'complete_effect']);
/**
 * The closed 5.1 `proves_ceiling` list in precedence order (of several ceilings yielding the effective value, the first one applies).
 * semakor-a-3b (1.2av, MIP-VER-33): `decision_auto`, the ceiling of a 1.2av Permit with decision auto.
 */
export const PROVES_CEILINGS = Object.freeze([
  'none_unjudgeable', 'none_invalid_receipt', 'none_invalid_permit', 'decision_observe', 'decision_auto', 'decision_countersign', 'decision_policy',
  'decision_time_error_bound', 'decision_anchor_window', 'decision_grace', 'request_key_status', 'request_mandate', 'request_row',
  'resource_transition_row', 'complete_effect', 'receipt_claim',
]);
/** The 2.1 typ of the anchor: its 5.1 `inputs` identifier (the protected header does not carry it). */
export const ANCHOR_TYP = 'application/vnd.riftseal.anchor.v1+cbor';
export const OUTCOMES = Object.freeze(['APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED']);
export const DECISIONS = Object.freeze(['approve', 'auto', 'deny']);
export const ENFORCEMENT = Object.freeze(['server_hook', 'required_check_post', 'broker', 'db_adapter', 'observe']);
export const GIT_ENFORCEMENT = Object.freeze(['server_hook', 'required_check_post']);
/** schema-3 (1.2as U-198): the closed enum of the receipt `observed_via` (2.1). */
export const OBSERVED_VIA = Object.freeze(['push', 'merge_group_destroyed', 'poll']);
export const INVENTORY = Object.freeze(['clean', 'unknown', 'tainted']); // may only worsen: clean → unknown → tainted
/** MIP-OBJ-14 precondition (the receipt `precondition`, MIP-OBJ-23). */
export const PRECONDITIONS = Object.freeze(['atomic_on_write', 'read_only', 'none']);
export const ATTESTATION_STATUS = Object.freeze(['pass', 'fail', 'not_evaluated']);

/** MIP-OBJ-41 closed `claims` enum. */
// MIP 1.2aq U-164 (MIP-SOLO-8): the substitutes of the optional receipt `solo` field
export const SOLO_SUBSTITUTES = Object.freeze(['second_hardware_key', 'timelock', 'sampling']);
export const CLAIMS = Object.freeze([
  'EFFECT_PERMITTED', 'TRANSITION_OBSERVED', 'REQUEST_DISPATCHED', 'NO_DISPATCH_PROVEN', 'ANCHORED', 'COUNTERSIGNED',
  'STORE_ROOT_ANCHORED', 'DELAY_BOUNDED', 'INVENTORY_CLEAN', 'ENFORCE_ACTIVE', 'OBSERVE_ONLY',
]);

/** MIP-OBJ-4: the Permit TTL is at most 3600 s; the leeway between clocks is 30 s. */
export const PERMIT_MAX_TTL = 3600;
export const LEEWAY = 30;
/** MIP-PROTO-41: the upper limit of `max_time_error_bound` is MAXDIST = 1 s = 1000 ms. */
export const MAX_TIME_ERROR_BOUND = 1000;

export const minProves = (a, b) => (PROVES.indexOf(a) <= PROVES.indexOf(b) ? a : b);
export const provesAbove = (a, b) => PROVES.indexOf(a) > PROVES.indexOf(b);
