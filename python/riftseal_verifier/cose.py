"""Címkézetlen COSE_Sign1 a MIP szerint (MIP-WIRE-15/16/17, MIP-OBJ-1, RFC 9052 §4.4).

[protected bstr, unprotected map, payload bstr, signature bstr]; protected = {1: alg, 4: kid, 16: typ};
az unprotected fejlécben csak a MIP-OBJ-28 horgony-kulcsai (270, 396); a payload beágyazott; az external_aad
üres. alg: -19 Ed25519, -9 ESP256 (P-256, SHA-256, r ‖ s 64 bájt); minden más elutasítva.
A hibakódok és az ellenőrzés sorrendje a JS referenciáéval azonos (a kimenet ettől függ).
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .cbor import encode, decode, CborError
from .thumbprint import thumbprint, cose_key_from_public

ALG_ED25519, ALG_ESP256 = -19, -9
ALLOWED_ALGS = (ALG_ED25519, ALG_ESP256)
HEADER_ALG, HEADER_KID, HEADER_TYP = 1, 4, 16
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
        raise CoseError("E_ALG", f"nem engedett alg: {alg!r}")


def _check_key_for_alg(alg, key):
    if alg == ALG_ED25519 and not isinstance(key, ed25519.Ed25519PublicKey):
        raise CoseError("E_KEY", "a -19 alg Ed25519 kulcsot kér")
    if alg == ALG_ESP256 and not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        raise CoseError("E_KEY", "a -9 alg P-256 kulcsot kér")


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
        raise CoseError("E_STRUCTURE", "az unprotected fejléc map")
    for k in u:
        if not (_is_int(k) and k in ANCHOR_UNPROTECTED_KEYS):
            raise CoseError("E_UNPROTECTED", f"idegen unprotected kulcs: {k!r}")


def verify(data, public_key, expected_typ=None):
    """COSE_Sign1 ellenőrzése; eredmény dict: alg, kid, typ, unprotected, payload."""
    try:
        msg = decode(data)
    except CborError as e:
        raise CoseError("E_CBOR", str(e)) from None
    if not isinstance(msg, list) or len(msg) != 4:
        raise CoseError("E_STRUCTURE", "a COSE_Sign1 négy elemű tömb")
    protected, unprotected, payload, signature = msg
    if not isinstance(protected, bytes) or len(protected) == 0:
        raise CoseError("E_STRUCTURE", "a protected fejléc nem üres bstr")
    if payload is None:
        raise CoseError("E_DETACHED", "leválasztott payload nem engedett")
    if not isinstance(payload, bytes):
        raise CoseError("E_PAYLOAD", "a payload bstr")
    if not isinstance(signature, bytes):
        raise CoseError("E_STRUCTURE", "az aláírás bstr")
    _check_unprotected(unprotected)
    try:
        ph = decode(protected)
    except CborError as e:
        raise CoseError("E_CBOR", f"protected: {e}") from None
    if not isinstance(ph, dict):
        raise CoseError("E_STRUCTURE", "a protected fejléc map")
    for k in ph:
        if not (_is_int(k) and k in (HEADER_ALG, HEADER_KID, HEADER_TYP)):
            raise CoseError("E_PROTECTED", f"nem engedett protected kulcs: {k!r}")
    alg, kid, typ = ph.get(HEADER_ALG), ph.get(HEADER_KID), ph.get(HEADER_TYP)
    _check_alg(alg)
    if not isinstance(kid, bytes) or len(kid) != KID_LENGTH:
        raise CoseError("E_KID", "a kid 32 bájtos bstr (RFC 9679 thumbprint)")
    if not isinstance(typ, str) or len(typ) == 0:
        raise CoseError("E_TYP", "a typ kötelező, nem üres tstr")
    if expected_typ is not None and typ != expected_typ:
        raise CoseError("E_TYP", f"váratlan typ: {typ}")
    _check_key_for_alg(alg, public_key)
    if thumbprint(cose_key_from_public(public_key)) != kid:
        raise CoseError("E_KID", "a kid nem a kulcs RFC 9679 thumbprintje")
    if not raw_verify(alg, sig_structure(protected, payload), public_key, signature):
        raise CoseError("E_SIGNATURE", "érvénytelen aláírás")
    return {"alg": alg, "kid": kid, "typ": typ, "unprotected": unprotected, "payload": payload}
