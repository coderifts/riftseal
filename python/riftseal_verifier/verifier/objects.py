"""Opens the bundle objects: envelope (MIP-WIRE-15/16/17), payload, 2.1 schema; the signer is selected by kid from the
given key set. The 5.1 `inputs` records every opened input as {typ, input digest}."""
import base64

from ..cbor import decode, CborError
from ..cose import verify, CoseError, ALLOWED_ALGS, KID_LENGTH, HEADER_ALG, HEADER_KID, HEADER_TYP, _check_unprotected
from ..digest import digest
from ..keys import find_by_kid
from .schema import check_fields, SchemaError, typ_of
from .schema21 import SCHEMA21


class EnvelopeError(ValueError):
    def __init__(self, code, message, signature=False):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.signature = signature


class State:
    def __init__(self, as_of, mip_versions):
        self.as_of = as_of
        self.mip_versions = mip_versions
        self.reasons = []
        self.inputs = []

    def reason(self, obj, code, message=""):
        self.reasons.append({"object": obj, "code": code, "message": message})

    def record(self, typ, data):
        d = digest("input", data)
        self.inputs.append({"typ": typ, "digest": base64.urlsafe_b64encode(d).rstrip(b"=").decode("ascii"), "raw": d})


def peek(data):
    try:
        msg = decode(data)
    except CborError as e:
        raise EnvelopeError("E_CBOR", str(e)) from None
    if not isinstance(msg, list) or len(msg) != 4 or not isinstance(msg[0], bytes):
        raise EnvelopeError("E_STRUCTURE", "not a COSE_Sign1")
    try:
        ph = decode(msg[0])
    except CborError as e:
        raise EnvelopeError("E_CBOR", f"protected: {e}") from None
    if not isinstance(ph, dict):
        raise EnvelopeError("E_STRUCTURE", "the protected header must be a map")
    return {"kid": ph.get(HEADER_KID), "alg": ph.get(HEADER_ALG), "unprotected": msg[1], "signature_field": msg[3]}


def _payload(slug, payload_bytes):
    try:
        payload = decode(payload_bytes)
    except CborError as e:
        raise EnvelopeError(e.code, f"payload: {e}") from None
    try:
        check_fields(slug, payload, SCHEMA21[slug]["fields"])
    except SchemaError as e:
        raise EnvelopeError("E_SCHEMA", str(e)) from None
    return payload


def open_verified(data, slug, key):
    try:
        v = verify(data, key, expected_typ=typ_of(slug))
    except CoseError as e:
        raise EnvelopeError(e.code, str(e), signature=e.code == "E_SIGNATURE") from None
    return {"payload": _payload(slug, v["payload"]), "payload_bytes": v["payload"], "kid": v["kid"], "unprotected": v["unprotected"]}


def open_structure(data, slug):
    """Every structural condition of the envelope, without signature or key (for an unknown or bad signature)."""
    try:
        msg = decode(data)
    except CborError as e:
        raise EnvelopeError("E_CBOR", str(e)) from None
    if not isinstance(msg, list) or len(msg) != 4:
        raise EnvelopeError("E_STRUCTURE", "COSE_Sign1 must be a four-element array")
    protected, unprotected, payload, signature = msg
    if not isinstance(protected, bytes) or not protected:
        raise EnvelopeError("E_STRUCTURE", "the protected header must be a non-empty bstr")
    if payload is None:
        raise EnvelopeError("E_DETACHED", "detached payload not allowed")
    if not isinstance(payload, bytes):
        raise EnvelopeError("E_PAYLOAD", "the payload must be a bstr")
    if not isinstance(signature, bytes):
        raise EnvelopeError("E_STRUCTURE", "the signature must be a bstr")
    try:
        _check_unprotected(unprotected)
        ph = decode(protected)
    except CoseError as e:
        raise EnvelopeError(e.code, str(e)) from None
    except CborError as e:
        raise EnvelopeError("E_CBOR", f"protected: {e}") from None
    if not isinstance(ph, dict):
        raise EnvelopeError("E_STRUCTURE", "the protected header must be a map")
    if any(not (isinstance(k, int) and not isinstance(k, bool) and k in (HEADER_ALG, HEADER_KID, HEADER_TYP)) for k in ph):
        raise EnvelopeError("E_PROTECTED", "protected key not allowed")
    alg, kid, typ = ph.get(HEADER_ALG), ph.get(HEADER_KID), ph.get(HEADER_TYP)
    if not (isinstance(alg, int) and not isinstance(alg, bool) and alg in ALLOWED_ALGS):
        raise EnvelopeError("E_ALG", "alg not allowed")
    if not isinstance(kid, bytes) or len(kid) != KID_LENGTH:
        raise EnvelopeError("E_KID", "kid must be a 32-byte bstr")
    if not isinstance(typ, str) or not typ or typ != typ_of(slug):
        raise EnvelopeError("E_TYP", "missing or unexpected typ")
    return {"payload": _payload(slug, payload), "payload_bytes": payload}


class Opened:
    """The result of opening a signed input (with the fields of the JS openSigned)."""

    def __init__(self, **kw):
        self.ok = kw.get("ok", False)
        self.structural = kw.get("structural", False)
        self.sig_valid = kw.get("sig_valid", False)
        self.unknown_signer = kw.get("unknown_signer", False)
        self.payload = kw.get("payload")
        self.payload_bytes = kw.get("payload_bytes")
        self.kid = kw.get("kid")
        self.entry = kw.get("entry")
        self.unprotected = kw.get("unprotected")
        self.signature_field = kw.get("signature_field")


def open_signed(st, slug, data, candidates, obj=None, unknown_code="E_SIGNER_UNKNOWN"):
    obj = obj or slug
    st.record(typ_of(slug), data)
    try:
        head = peek(data)
    except EnvelopeError as e:
        st.reason(obj, e.code, str(e))
        return Opened(structural=True)
    entry = find_by_kid(candidates, head["kid"])
    base = {"kid": head["kid"], "entry": entry, "signature_field": head["signature_field"], "unprotected": head["unprotected"]}
    if entry is None:
        st.reason(obj, unknown_code, "the signer kid is not among the pinned / registered keys")
        try:
            s = open_structure(data, slug)
            return Opened(**base, unknown_signer=True, **s)
        except EnvelopeError as e:
            st.reason(obj, e.code, str(e))
            return Opened(**base, unknown_signer=True, structural=True)
    try:
        o = open_verified(data, slug, entry.key)
        return Opened(**{**base, **o}, ok=True, sig_valid=True)
    except EnvelopeError as e:
        st.reason(obj, e.code, str(e))
        if not e.signature:
            return Opened(**base, structural=True)
    try:
        s = open_structure(data, slug)
    except EnvelopeError as e:
        st.reason(obj, e.code, str(e))
        return Opened(**base, structural=True)
    return Opened(**base, **s)
