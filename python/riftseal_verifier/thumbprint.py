"""RFC 9679 COSE Key Thumbprint (MIP-WIRE-16 kid): SHA-256 over the deterministic CBOR of the required parameters
(OKP: kty, crv, x; EC2: kty, crv, x, y)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import serialization

from .cbor import encode, CborError

KTY_OKP, KTY_EC2 = 1, 2
# semakor-b-2: P-384 (COSE crv 2) for the RFC 3161 TSA key only (keys.tsa_key_entry); the other key roles stay P-256 / Ed25519
CRV_P256, CRV_P384, CRV_ED25519 = 1, 2, 6


def _is(v, n):
    """Strict integer equality (bool is not an integer: the equivalent of JSON/JS `===`)."""
    return isinstance(v, int) and not isinstance(v, bool) and v == n


def _bstr(v, name):
    if not isinstance(v, bytes):
        raise CborError("E_KEY", f"the {name} parameter must be a bstr")
    return v


def required_params(cose_key):
    get = cose_key.get if isinstance(cose_key, dict) else (lambda _k: None)
    kty = get(1)
    if _is(kty, KTY_OKP):
        return {1: 1, -1: get(-1), -2: _bstr(get(-2), "x")}
    if _is(kty, KTY_EC2):
        y = get(-3)
        if isinstance(y, bool):
            raise CborError("E_KEY", "compressed EC point: RFC 9679 §4.2 requires the uncompressed form")
        return {1: 2, -1: get(-1), -2: _bstr(get(-2), "x"), -3: _bstr(y, "y")}
    raise CborError("E_KEY", f"unsupported kty: {kty}")


def thumbprint(cose_key):
    return hashlib.sha256(encode(required_params(cose_key))).digest()


def cose_key_from_public(key):
    """Public key (cryptography) to COSE_Key dict."""
    if isinstance(key, ed25519.Ed25519PublicKey):
        x = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {1: KTY_OKP, -1: CRV_ED25519, -2: x}
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        n = key.public_numbers()
        return {1: KTY_EC2, -1: CRV_P256, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP384R1):
        n = key.public_numbers()
        return {1: KTY_EC2, -1: CRV_P384, -2: n.x.to_bytes(48, "big"), -3: n.y.to_bytes(48, "big")}
    raise CborError("E_KEY", "unsupported key")


def public_key_from_cose(cose_key):
    """COSE_Key dict to public key (Ed25519 or P-256), or None."""
    if not isinstance(cose_key, dict):
        return None
    kty, crv, x, y = cose_key.get(1), cose_key.get(-1), cose_key.get(-2), cose_key.get(-3)
    try:
        if _is(kty, KTY_OKP) and _is(crv, CRV_ED25519) and isinstance(x, bytes) and len(x) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(x)
        if _is(kty, KTY_EC2) and _is(crv, CRV_P256) and isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32:
            return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError:
        return None
    return None


def tsa_public_key_from_cose(cose_key):
    """semakor-b-2 (MIP-DEF-23): the key of an RFC 3161 TSA: the keys of public_key_from_cose and, for this role only, EC2 P-384
    (crv 2, x and y 48 bytes each); the JS tsaKeyFromCose. No other key role reads it."""
    key = public_key_from_cose(cose_key)
    if key is not None or not isinstance(cose_key, dict):
        return key
    kty, crv, x, y = cose_key.get(1), cose_key.get(-1), cose_key.get(-2), cose_key.get(-3)
    try:
        if _is(kty, KTY_EC2) and _is(crv, CRV_P384) and isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 48 and len(y) == 48:
            return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP384R1()).public_key()
    except ValueError:
        return None
    return None
