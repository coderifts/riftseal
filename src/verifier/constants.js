// A verifier rögzített névkészletei és határértékei (MIP 1.2ao).

// MIP 1.2ao 5.1: a verifier_version a referencia-szemantika verziója (riftseal-verify/<verzió>), minden megfelelő
// implementáció ugyanazt írja (MIP-VER-25)
export const VERIFIER_VERSION = 'riftseal-verify/0.1.0';

/** A regisztrált MIP- és vetület-verziók (MIP-VER-21/22): a receipt `mip_version`-je a 0. szakasz azonosító-karakterlánca. */
export const MIP_VERSIONS = Object.freeze(['riftseal-mip/1.0']);
export const PROJECTION_VERSIONS = Object.freeze(['1']);
/** MIP 1.2ao VER-23: vetület-verziónként a kibocsátó által `issuer_verified`-ként jelölhető receipt-mezők (az ellenjegyzés mezőútjai). */
export const PROJECTION_FIELDS = Object.freeze({ 1: Object.freeze(['new_tip_oid']) });

/** Verdikt-nevek (0. szakasz; v5.6a §7 státusz-tábla, UNKNOWN_PROFILE_VERSION, és az 5.1 két aktív-kulcs neve). */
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

/** Az 5.1 szerint elfogadó verdiktek; minden más aláírói verdikt elutasító. */
export const ACCEPTING = Object.freeze([V.SIGNATURE_VALID, V.RETIRED_KEY_VALID_AT_ISSUE]);

/** Exit kódok (5.1). */
export const EXIT = Object.freeze({ VALID: 0, INVALID: 1, UNJUDGEABLE: 2, NO_AS_OF: 3 });

export const AS_OF_SOURCES = Object.freeze(['nts', 'anchored', 'self_asserted']);

/** MIP-OBJ-34 zárt enumok; a `proves` sorrendje a „legfeljebb” értelmezéséhez. */
export const PROVES = Object.freeze(['none', 'decision', 'request', 'resource_transition', 'complete_effect']);
/** Az 5.1 `proves_ceiling` zárt listája, az elsőbbség sorrendjében (több, a hatályos értéket adó plafon közül az első áll). */
export const PROVES_CEILINGS = Object.freeze([
  'none_unjudgeable', 'none_invalid_receipt', 'none_invalid_permit', 'decision_observe', 'decision_countersign', 'decision_policy',
  'decision_time_error_bound', 'decision_anchor_window', 'decision_grace', 'request_key_status', 'request_mandate', 'request_row',
  'resource_transition_row', 'complete_effect', 'receipt_claim',
]);
/** A horgony 2.1 typ-ja: az 5.1 `inputs` azonosítója (a protected fejléc nem hordozza). */
export const ANCHOR_TYP = 'application/vnd.riftseal.anchor.v1+cbor';
export const OUTCOMES = Object.freeze(['APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED']);
export const DECISIONS = Object.freeze(['approve', 'auto', 'deny']);
export const ENFORCEMENT = Object.freeze(['server_hook', 'required_check_post', 'broker', 'db_adapter', 'observe']);
export const GIT_ENFORCEMENT = Object.freeze(['server_hook', 'required_check_post']);
export const INVENTORY = Object.freeze(['clean', 'unknown', 'tainted']); // csak romolhat: clean → unknown → tainted
/** MIP-OBJ-14 előfeltétel (a receipt `precondition`-je, MIP-OBJ-23). */
export const PRECONDITIONS = Object.freeze(['atomic_on_write', 'read_only', 'none']);
export const ATTESTATION_STATUS = Object.freeze(['pass', 'fail', 'not_evaluated']);

/** MIP-OBJ-41 zárt `claims` enum. */
// MIP 1.2aq U-164 (MIP-SOLO-8): a receipt opcionális `solo` mezőjének helyettesítői
export const SOLO_SUBSTITUTES = Object.freeze(['second_hardware_key', 'timelock', 'sampling']);
export const CLAIMS = Object.freeze([
  'EFFECT_PERMITTED', 'TRANSITION_OBSERVED', 'REQUEST_DISPATCHED', 'NO_DISPATCH_PROVEN', 'ANCHORED', 'COUNTERSIGNED',
  'STORE_ROOT_ANCHORED', 'DELAY_BOUNDED', 'INVENTORY_CLEAN', 'ENFORCE_ACTIVE', 'OBSERVE_ONLY',
]);

/** MIP-OBJ-4: a Permit TTL-je legfeljebb 3600 s, az órák közti leeway 30 s. */
export const PERMIT_MAX_TTL = 3600;
export const LEEWAY = 30;
/** MIP-PROTO-41: a `max_time_error_bound` felső határa a MAXDIST = 1 s = 1000 ms. */
export const MAX_TIME_ERROR_BOUND = 1000;

export const minProves = (a, b) => (PROVES.indexOf(a) <= PROVES.indexOf(b) ? a : b);
export const provesAbove = (a, b) => PROVES.indexOf(a) > PROVES.indexOf(b);
