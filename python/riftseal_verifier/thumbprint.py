"""RFC 9679 COSE Key Thumbprint (MIP-WIRE-16 kid): SHA-256 a kötelező paraméterek determinisztikus CBOR-ján
(OKP: kty, crv, x; EC2: kty, crv, x, y)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import serialization

from .cbor import encode, CborError

KTY_OKP, KTY_EC2 = 1, 2
CRV_P256, CRV_ED25519 = 1, 6


def _is(v, n):
    """Szigorú egész-egyenlőség (a bool nem egész: a JSON/JS `===` megfelelője)."""
    return isinstance(v, int) and not isinstance(v, bool) and v == n


def _bstr(v, name):
    if not isinstance(v, bytes):
        raise CborError("E_KEY", f"a(z) {name} paraméter bstr")
    return v


def required_params(cose_key):
    get = cose_key.get if isinstance(cose_key, dict) else (lambda _k: None)
    kty = get(1)
    if _is(kty, KTY_OKP):
        return {1: 1, -1: get(-1), -2: _bstr(get(-2), "x")}
    if _is(kty, KTY_EC2):
        y = get(-3)
        if isinstance(y, bool):
            raise CborError("E_KEY", "tömörített EC-pont: az RFC 9679 §4.2 a tömörítetlen alakot kéri")
        return {1: 2, -1: get(-1), -2: _bstr(get(-2), "x"), -3: _bstr(y, "y")}
    raise CborError("E_KEY", f"nem támogatott kty: {kty}")


def thumbprint(cose_key):
    return hashlib.sha256(encode(required_params(cose_key))).digest()


def cose_key_from_public(key):
    """Nyilvános kulcs (cryptography) → COSE_Key dict."""
    if isinstance(key, ed25519.Ed25519PublicKey):
        x = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {1: KTY_OKP, -1: CRV_ED25519, -2: x}
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        n = key.public_numbers()
        return {1: KTY_EC2, -1: CRV_P256, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
    raise CborError("E_KEY", "nem támogatott kulcs")


def public_key_from_cose(cose_key):
    """COSE_Key dict → nyilvános kulcs (Ed25519 vagy P-256), vagy None."""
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
