"""The optional failure report of the bundle (MIP-GIT-17, P3b): the verifier recognizes it and names it in the non-verdict
`failure_report` output field; it does not affect the verdict, `proves` or the other 5.1 fields (counterpart of the JS src/verifier/failure-report.js)."""
from ..cbor import decode, CborError
from ..cose import verify, CoseError
from ..keys import find_by_kid
from .objects import peek, EnvelopeError

FAILURE_REPORT_TYP = "application/vnd.riftseal.failure-report.v1+cwt"


def _uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _shape_ok(p):
    return (isinstance(p, dict) and isinstance(p.get(7), bytes) and len(p.get(7)) == 16 and _uint(p.get(6))
            and isinstance(p.get("parent_oid"), bytes) and isinstance(p.get("measured_head_oid"), bytes) and isinstance(p.get("reason"), str))


def _decode_unverified(data):
    try:
        msg = decode(data)
        return decode(msg[2]) if isinstance(msg, list) and len(msg) == 4 and isinstance(msg[2], bytes) else None
    except (CborError, Exception):  # noqa: BLE001; an invalid byte sequence here is only "malformed"
        return None


def failure_report_field(st, data, reg_keys, receipt):
    st.record(FAILURE_REPORT_TYP, data)
    digest = st.inputs[-1]["digest"]

    def out(signature, p):
        jti = receipt.get("permit_ref", {}).get("jti") if isinstance(receipt, dict) and isinstance(receipt.get("permit_ref"), dict) else None
        return {"digest": digest, "signature": signature,
                "reason": p.get("reason") if isinstance(p, dict) and isinstance(p.get("reason"), str) else None,
                "jti_matches_receipt": bool(isinstance(p, dict) and isinstance(jti, bytes) and p.get(7) == jti)}

    try:
        head = peek(data)
    except EnvelopeError:
        return out("malformed", None)
    entry = find_by_kid(reg_keys, head["kid"])
    unverified = _decode_unverified(data)
    ok_shape = _shape_ok(unverified)
    if entry is None:
        return out("unknown_signer" if ok_shape else "malformed", unverified if ok_shape else None)
    try:
        p = decode(verify(data, entry.key, expected_typ=FAILURE_REPORT_TYP)["payload"])
    except (CoseError, CborError):
        return out("invalid" if ok_shape else "malformed", unverified if ok_shape else None)
    return out("valid", p) if _shape_ok(p) else out("malformed", None)
