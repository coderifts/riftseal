"""t6d-sidecar-verify (MIP 1.2ax MIP-VER-34): the optional evidence sidecar beside the bundle (riftseal-verify --sidecar), named in the
non-verdict `sidecar` output field; the verdict, `proves`, the other 5.1 fields and the exit code are those of the bundle without it
(counterpart of the JS src/verifier/sidecar.js, the same checks in the same order and the same codes)."""
from ..cbor import decode
from ..cose import verify, CoseError
from ..digest import digest

SIDECAR_TYP = "application/vnd.riftseal.sidecar.v1+cbor"
SIDECAR_FORMAT = "riftseal-sidecar/1"
EVIDENCE_FIELDS = ("pr_number", "pr_url", "pr_source", "pr_reason", "check_run_id", "head_oid", "pr_head_oid", "parent_oid", "tree_oid",
                   "other_checks", "writer_keys", "observed_at_ms", "time_error_bound")
E_SIDECAR = "E_SIDECAR"
_KEYS = ("format", "jti", "receipt_core_digest", "receipt_seq") + EVIDENCE_FIELDS
_SAFE = 2 ** 53 - 1


class _Unprojectable(Exception):
    pass


def _project(v):
    """The JSON projection of an evidence value (the JS project): a bstr, a non-tstr map key or an integer outside the safe range is not
    projectable."""
    if v is None or isinstance(v, (bool, str)):
        return v
    if isinstance(v, int):
        if -_SAFE <= v <= _SAFE:
            return v
        raise _Unprojectable()
    if isinstance(v, list):
        return [_project(x) for x in v]
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if not isinstance(k, str):
                raise _Unprojectable()
            out[k] = _project(x)
        return out
    raise _Unprojectable()


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _content_of(p, receipt):
    if not isinstance(p, dict) or len(p) != len(_KEYS) or not all(k in p for k in _KEYS):
        return None
    if p["format"] != SIDECAR_FORMAT:
        return None
    ref = receipt.payload.get("permit_ref")
    jti = ref.get("jti") if isinstance(ref, dict) else None
    if not isinstance(p["jti"], bytes) or not isinstance(jti, bytes) or p["jti"] != jti:
        return None
    if not isinstance(p["receipt_core_digest"], bytes) or p["receipt_core_digest"] != digest("receipt-core", receipt.payload_bytes):
        return None
    # fix-041 (MIP 1.2ay MIP-VER-34): both receipt_seq values are integers (a bool is not one, on either side) and equal (the JS sameSeq)
    seq = receipt.payload.get("receipt_seq")
    if not _is_int(p["receipt_seq"]) or not _is_int(seq) or p["receipt_seq"] != seq:
        return None
    try:
        return {k: _project(p[k]) for k in EVIDENCE_FIELDS}
    except _Unprojectable:
        return None


def sidecar_field(st, data, receipt):
    st.record(SIDECAR_TYP, data)
    d = st.inputs[-1]["digest"]

    def invalid(code):
        return {"digest": d, "status": "invalid", "code": code, "evidence": None}

    if receipt is None or receipt.structural or not isinstance(receipt.payload_bytes, bytes):
        return invalid(E_SIDECAR)
    if receipt.entry is None:
        return invalid("E_EXECUTOR_UNKNOWN")
    try:
        v = verify(data, receipt.entry.key, expected_typ=SIDECAR_TYP)
    except CoseError as e:
        return invalid(e.code)
    # fix-041 (MIP 1.2ay MIP-VER-34): every failure to decode the payload is E_SIDECAR, never an exception out of the verifier (the JS
    # catches every decode error as well)
    try:
        p = decode(v["payload"])
    except Exception:  # noqa: BLE001
        return invalid(E_SIDECAR)
    evidence = _content_of(p, receipt)
    return {"digest": d, "status": "valid", "code": None, "evidence": evidence} if evidence is not None else invalid(E_SIDECAR)
