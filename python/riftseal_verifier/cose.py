"""Untagged COSE_Sign1 per the MIP (MIP-WIRE-15/16/17, MIP-OBJ-1, RFC 9052 §4.4).

[protected bstr, unprotected map, payload bstr, signature bstr]; protected = {1: alg, 4: kid, 16: typ}, and on a 2.1 table
object since MIP 1.2as U-196 also {2: ["spec_version"], "spec_version": tstr} (the spec version, must-understand by crit);
the unprotected header holds only the MIP-OBJ-28 anchor keys (270, 396); the payload is embedded; external_aad
is empty. alg: -19 Ed25519, -9 ESP256 (P-256, SHA-256, r ‖ s 64 bytes); everything else is rejected.
The error codes and the check order match the JS reference (the output depends on them).
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .cbor import encode, decode, CborError
from .thumbprint import thumbprint, cose_key_from_public
from .spec_version import CRIT_LABEL, SPEC_VERSION_LABEL, TABLE_TYPS

ALG_ED25519, ALG_ESP256 = -19, -9
ALLOWED_ALGS = (ALG_ED25519, ALG_ESP256)
HEADER_ALG, HEADER_KID, HEADER_TYP = 1, 4, 16
HEADER_CRIT, HEADER_SPEC_VERSION = CRIT_LABEL, SPEC_VERSION_LABEL
ANCHOR_UNPROTECTED_KEYS = (270, 396)
KID_LENGTH = 32


class CoseError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def sig_structure(protected, payload, external_aad=b""):
    return encode(["Signature1", protected, external_aad, payload])


def _check_alg(alg):
    if not (_is_int(alg) and alg in ALLOWED_ALGS):
        raise CoseError("E_ALG", f"alg not allowed: {alg!r}")


def _check_key_for_alg(alg, key):
    if alg == ALG_ED25519 and not isinstance(key, ed25519.Ed25519PublicKey):
        raise CoseError("E_KEY", "alg -19 requires an Ed25519 key")
    if alg == ALG_ESP256 and not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        raise CoseError("E_KEY", "alg -9 requires a P-256 key")


def raw_verify(alg, tbs, key, sig):
    if len(sig) != 64:
        return False
    try:
        if alg == ALG_ED25519:
            key.verify(sig, tbs)
        else:
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(der, tbs, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def _check_unprotected(u):
    if not isinstance(u, dict):
        raise CoseError("E_STRUCTURE", "the unprotected header must be a map")
    for k in u:
        if not (_is_int(k) and k in ANCHOR_UNPROTECTED_KEYS):
            raise CoseError("E_UNPROTECTED", f"foreign unprotected key: {k!r}")


def verify(data, public_key, expected_typ=None):
    """Verifies a COSE_Sign1; returns a dict: alg, kid, typ, unprotected, payload."""
    try:
        msg = decode(data)
    except CborError as e:
        raise CoseError("E_CBOR", str(e)) from None
    if not isinstance(msg, list) or len(msg) != 4:
        raise CoseError("E_STRUCTURE", "COSE_Sign1 must be a four-element array")
    protected, unprotected, payload, signature = msg
    if not isinstance(protected, bytes) or len(protected) == 0:
        raise CoseError("E_STRUCTURE", "the protected header must be a non-empty bstr")
    if payload is None:
        raise CoseError("E_DETACHED", "detached payload not allowed")
    if not isinstance(payload, bytes):
        raise CoseError("E_PAYLOAD", "the payload must be a bstr")
    if not isinstance(signature, bytes):
        raise CoseError("E_STRUCTURE", "the signature must be a bstr")
    _check_unprotected(unprotected)
    try:
        ph = decode(protected)
    except CborError as e:
        raise CoseError("E_CBOR", f"protected: {e}") from None
    if not isinstance(ph, dict):
        raise CoseError("E_STRUCTURE", "the protected header must be a map")
    spec_version = protected_spec_version(ph)
    alg, kid, typ = ph.get(HEADER_ALG), ph.get(HEADER_KID), ph.get(HEADER_TYP)
    _check_alg(alg)
    if not isinstance(kid, bytes) or len(kid) != KID_LENGTH:
        raise CoseError("E_KID", "kid must be a 32-byte bstr (RFC 9679 thumbprint)")
    if not isinstance(typ, str) or len(typ) == 0:
        raise CoseError("E_TYP", "typ is required and must be a non-empty tstr")
    if expected_typ is not None and typ != expected_typ:
        raise CoseError("E_TYP", f"unexpected typ: {typ}")
    if spec_version is not None and typ not in TABLE_TYPS:
        raise CoseError("E_PROTECTED", f"a spec version only on a 2.1 table object, not on {typ}")
    _check_key_for_alg(alg, public_key)
    if thumbprint(cose_key_from_public(public_key)) != kid:
        raise CoseError("E_KID", "kid is not the RFC 9679 thumbprint of the key")
    if not raw_verify(alg, sig_structure(protected, payload), public_key, signature):
        raise CoseError("E_SIGNATURE", "invalid signature")
    return {"alg": alg, "kid": kid, "typ": typ, "unprotected": unprotected, "payload": payload, "spec_version": spec_version}


def _label_ok(k):
    return (_is_int(k) and k in (HEADER_ALG, HEADER_CRIT, HEADER_KID, HEADER_TYP)) or k == HEADER_SPEC_VERSION


def protected_spec_version(ph):
    """U-196: the protected header's keys and its spec version, as the JS protectedSpecVersion: exactly {1, 4, 16} (None), or
    exactly {1, 2, 4, 16, "spec_version"} with crit == ["spec_version"] and a non-empty tstr spec version."""
    for k in ph:
        if not _label_ok(k):
            raise CoseError("E_PROTECTED", f"protected key not allowed: {k}")
    has_crit, has_spec = HEADER_CRIT in ph, HEADER_SPEC_VERSION in ph
    if not has_crit and not has_spec:
        return None
    if not has_crit or not has_spec:
        raise CoseError("E_PROTECTED", "the spec version and crit come together (RFC 9052 §3.1): " + ("crit is missing" if has_spec else "crit without a spec version"))
    crit = ph[HEADER_CRIT]
    if not isinstance(crit, list) or len(crit) != 1 or crit[0] != SPEC_VERSION_LABEL:
        raise CoseError("E_PROTECTED", f'crit must be exactly ["{SPEC_VERSION_LABEL}"]')
    v = ph[HEADER_SPEC_VERSION]
    if not isinstance(v, str) or not v:
        raise CoseError("E_PROTECTED", "the spec version must be a non-empty tstr")
    return v
