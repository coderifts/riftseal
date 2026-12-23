"""The verifier's fixed name sets and limits (MIP 1.2ao sections 0, 5 and 5.1, MIP-OBJ-4/14/23/34/41)."""

# MIP 1.2ao 5.1: verifier_version is the version of the reference semantics (riftseal-verify/<version>); every conforming
# implementation writes the same value (MIP-VER-25)
VERIFIER_VERSION = "riftseal-verify/0.1.0"
MIP_VERSIONS = ("riftseal-mip/1.0",)
PROJECTION_VERSIONS = ("1",)
# MIP 1.2ao VER-23: per projection version, the receipt fields the issuer may mark as issuer_verified
PROJECTION_FIELDS = {"1": ("new_tip_oid",)}

UNKNOWN_KEY_STATUS = "UNKNOWN_KEY_STATUS"
REVOKED_KEY = "REVOKED_KEY"
KEY_RETIRED_AFTER_SIGNING = "KEY_RETIRED_AFTER_SIGNING"
RETIRED_KEY_VALID_AT_ISSUE = "RETIRED_KEY_VALID_AT_ISSUE"
RETIRED_KEY_UNANCHORED = "RETIRED_KEY_UNANCHORED"
SIGNATURE_VALID = "SIGNATURE_VALID"
SIGNATURE_OR_PERMIT_INVALID = "SIGNATURE_OR_PERMIT_INVALID"
MALFORMED = "MALFORMED"
UNKNOWN_PROFILE_VERSION = "UNKNOWN_PROFILE_VERSION"
ACCEPTING = (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE)

EXIT_VALID, EXIT_INVALID, EXIT_UNJUDGEABLE, EXIT_NO_AS_OF = 0, 1, 2, 3
AS_OF_SOURCES = ("nts", "anchored", "self_asserted")

PROVES = ("none", "decision", "request", "resource_transition", "complete_effect")
# semakor-a-3b (1.2av, MIP-VER-33): decision_auto, the ceiling of a 1.2av Permit with decision auto
PROVES_CEILINGS = (
    "none_unjudgeable", "none_invalid_receipt", "none_invalid_permit", "decision_observe", "decision_auto", "decision_countersign",
    "decision_policy", "decision_time_error_bound", "decision_anchor_window", "decision_grace", "request_key_status",
    "request_mandate", "request_row", "resource_transition_row", "complete_effect", "receipt_claim",
)
OUTCOMES = ("APPROVED_REQUEST", "REQUEST_DISPATCHED", "UNCERTAIN", "TRANSITION_OBSERVED")
DECISIONS = ("approve", "auto", "deny")
ENFORCEMENT = ("server_hook", "required_check_post", "broker", "db_adapter", "observe")
GIT_ENFORCEMENT = ("server_hook", "required_check_post")
# schema-3 (1.2as U-198): the closed enum of the receipt `observed_via` (2.1)
OBSERVED_VIA = ("push", "merge_group_destroyed", "poll")
INVENTORY = ("clean", "unknown", "tainted")
PRECONDITIONS = ("atomic_on_write", "read_only", "none")
ATTESTATION_STATUS = ("pass", "fail", "not_evaluated")
# MIP 1.2aq U-164 (MIP-SOLO-8): the substitutes of the optional receipt `solo` field
SOLO_SUBSTITUTES = ("second_hardware_key", "timelock", "sampling")
CLAIMS = (
    "EFFECT_PERMITTED", "TRANSITION_OBSERVED", "REQUEST_DISPATCHED", "NO_DISPATCH_PROVEN", "ANCHORED", "COUNTERSIGNED",
    "STORE_ROOT_ANCHORED", "DELAY_BOUNDED", "INVENTORY_CLEAN", "ENFORCE_ACTIVE", "OBSERVE_ONLY",
)
PERMIT_MAX_TTL = 3600
LEEWAY = 30
MAX_TIME_ERROR_BOUND = 1000
ANCHOR_TYP = "application/vnd.riftseal.anchor.v1+cbor"
RFC3161_CTT = 270
SAFE = (1 << 53) - 1


def min_proves(a, b):
    return a if PROVES.index(a) <= PROVES.index(b) else b


def proves_above(a, b):
    return PROVES.index(a) > PROVES.index(b)


def is_int(v):
    """An integer but not a bool (strict type check for values coming from CBOR)."""
    return isinstance(v, int) and not isinstance(v, bool)


def is_safe_uint(v):
    return is_int(v) and 0 <= v <= SAFE


# sweep-1: the reason texts of the JS verifier show values as a JS template literal does
MISSING = object()


def js(v=MISSING):
    """A value as a JS template literal shows it (`${v}`): null, true/false, a bstr as its comma-joined bytes, a missing key as undefined."""
    if v is MISSING:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, bytes):
        return ",".join(str(b) for b in v)
    if isinstance(v, list):
        return ",".join("" if x is None else js(x) for x in v)
    if isinstance(v, dict):
        return "[object Map]"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)
