"""The 2.1 consume record check (schema-2, 1.2as U-197), counterpart of the JS src/consume-record.js: the field sets, closed enums and
types come from the generated consume_record21.py (the MIP 2.1 row, MIP-OBJ-26, MIP-OBJ-34); the order of the checks and the texts are
the JS ones, so both verifiers name the same first issue."""
from .consume_record21 import (CONSUME_RECORD_FIELDS, MUTATION_TYPES, STATES, REASONS, OUTCOMES, EVIDENCE_REASONS, JTI_KEYS,
                               CANARY_KEYS)

MAX_UINT = 2 ** 53 - 1  # 1.2an: the JS safe-integer bound of the store writer
_TYPE = {f["key"]["text"]: f["type"] for f in CONSUME_RECORD_FIELDS}
_UINT_KEYS = tuple(k for k in JTI_KEYS if _TYPE[k]["base"] == "uint")


def _bytes(v, n=None):
    return isinstance(v, bytes) and (n is None or len(v) == n)


def _uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_UINT


def _shown(v):
    """schema-3: a value named in a text, the same as the JS shownValue: a scalar as itself (null, true, false, the integer, the
    text), a bstr, an array or a map by its CBOR type name, not the host representation."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, bytes):
        return "bstr"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "map"
    return v if isinstance(v, str) else str(v)


def _id_issue(id_):
    if not isinstance(id_, list) or len(id_) != 3:
        return "the mutation id must be a three-element array"
    jti, type_, seq = id_
    if type_ not in MUTATION_TYPES:
        return f"unknown mutation_type: {_shown(type_)}"
    if not _bytes(seq, 8):
        return "the sequence number must be an 8-byte bstr"
    if (jti is not None) if type_ == "CANARY_IMPORT" else not _bytes(jti, _TYPE["jti"]["size"]):
        return "the jti must be 16 bytes, null for a canary import"
    return None


def _canary_issue(rec):
    if set(rec) != set(CANARY_KEYS):
        return "the CANARY_IMPORT leaf fields are: id, state, list_hash (it must not contain a raw entry hash)"
    if rec["state"] != "COMMITTED":
        return "the CANARY_IMPORT leaf state must be COMMITTED"
    if not _bytes(rec["list_hash"], _TYPE["list_hash"]["size"]):
        return "list_hash must be 32 bytes"
    return None


def _jti_record_issue(rec):
    if set(rec) != set(JTI_KEYS):
        return "the consume record field set must be the 2.1 row"
    jti, type_ = rec["id"][0], rec["id"][1]
    if not _bytes(rec["jti"], _TYPE["jti"]["size"]) or rec["jti"] != jti:
        return "the jti must match the jti of the mutation id"
    if not _bytes(rec["package_digest"], _TYPE["package_digest"]["size"]):
        return "package_digest must be 32 bytes"
    for k in _UINT_KEYS:
        if not _uint(rec[k]):
            return f"{k} must be a uint"
    state = rec["state"]
    if state not in STATES or state != type_:
        return "state must be from the MIP-OBJ-34 enum and match mutation_type"
    reason = rec["reason"]
    if (reason not in REASONS) if state == "REJECTED" else reason is not None:
        return f"reason must be from the closed enum with REJECTED, otherwise null ({_shown(reason)})"
    ev = rec["wire_evidence_hash"]
    if ev is not None and not (_bytes(ev, _TYPE["wire_evidence_hash"]["size"]) and state == "REJECTED" and reason in EVIDENCE_REASONS):
        return "wire_evidence_hash is only allowed on a wire_mismatch / cas_conflict REJECTED"
    outcome = rec["outcome"]
    if outcome is not None and outcome not in OUTCOMES:
        return f"unknown outcome: {_shown(outcome)}"
    return None


def consume_record_issue(rec):
    """The first schema issue of a 2.1 consume record (a decoded CBOR value), as text; None when the record follows the row."""
    if not isinstance(rec, dict):
        return "the record must be a CBOR map"
    issue = _id_issue(rec.get("id"))
    if issue:
        return issue
    return _canary_issue(rec) if rec["id"][1] == "CANARY_IMPORT" else _jti_record_issue(rec)
