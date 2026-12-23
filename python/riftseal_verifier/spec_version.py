"""schema-1 (D8, MIP 1.2as U-196): the spec version of a 2.1 object in its COSE protected header, must-understand by `crit`
(RFC 9052 §3.1). The same constants as the JS reference (src/spec-version.js): an object without it is read with the 1.2ar table;
an unknown version is E_SPEC_VERSION_UNSUPPORTED (the verdict UNKNOWN_PROFILE_VERSION, MIP-VER-21), not a schema error; the same
field in a bundle's pin.json versions the bundle format with the same rule."""
import json

SPEC_VERSION_LABEL = "spec_version"
CRIT_LABEL = 2
LEGACY_SPEC_VERSION = "1.2ar"
CURRENT_SPEC_VERSION = "1.2av"  # schema-3 (1.2as U-198); semakor-a-3b (1.2av, MIP-VER-33)
SPEC_VERSIONS = ("1.2ar", "1.2as", "1.2at", "1.2av")  # schema-4 (1.2at U-200): the key change row of MIP-DEF-22; 1.2av: the Permit decision
LATEST_SPEC_VERSION = "1.2av"
KEY_CHANGE_TYP = "application/vnd.riftseal.key-change.v1+cwt"
E_SPEC_VERSION_UNSUPPORTED = "E_SPEC_VERSION_UNSUPPORTED"
TABLE_TYPS = (
    "application/vnd.riftseal.permit.v1+cwt",
    "application/vnd.riftseal.receipt.v1+cwt",
    "application/vnd.riftseal.countersignature.v1+cwt",
    "application/vnd.riftseal.mandate.v1+cwt",
    "application/vnd.riftseal.policy.v1+cwt",
    "application/vnd.riftseal.revocation-snapshot.v1+cwt",
    "application/vnd.riftseal.key-register.v1+cwt",
    "application/vnd.riftseal.key-status-snapshot.v1+cwt",
    "application/vnd.riftseal.server-statement.v1+cwt",
    "application/vnd.riftseal.mandate-history.v1+cwt",
    KEY_CHANGE_TYP,
)


def unsupported_message(where, v):
    """The same text as the JS unsupportedMessage (JSON.stringify of the value)."""
    shown = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return (f"unsupported spec version {shown} in {where}: this verifier knows {', '.join(SPEC_VERSIONS)} "
            f"(and objects without the field, read as {LEGACY_SPEC_VERSION})")
