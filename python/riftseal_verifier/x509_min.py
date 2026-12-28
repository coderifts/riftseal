"""semakor-b-2 (MIP-DEF-23): the minimal X.509 reading of an RFC 3161 token's certificate (RFC 5280 §4.1) with the der.py reader:
the tbsCertificate's serialNumber, issuer Name and subjectPublicKeyInfo, and the COSE_Key of that key. Nothing else of the
certificate is read: its signature, validity, extensions (the extended key usage included) and chain are not checked (the pinned key
model of MIP-DEF-23). The byte-parity pair of src/x509-min.js (not the cryptography x509 objects)."""
from . import der
from .thumbprint import KTY_OKP, KTY_EC2, CRV_P256, CRV_P384, CRV_ED25519

OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_P384 = "1.3.132.0.34"
OID_ED25519 = "1.3.101.112"


def certificate_parts(cert):
    """{serial (the INTEGER content bytes), issuer (the DER of the issuer Name), spki (the subjectPublicKeyInfo node)}; a structure
    that is not a Certificate is a DerError (the JS certificateParts)."""
    c = der.sequence(cert)
    if len(c) != 3:
        raise der.DerError("E_DER_UNEXPECTED", "x509: a Certificate is tbsCertificate, signatureAlgorithm, signatureValue")
    tbs = der.sequence(c[0])
    at = 1 if tbs and tbs[0].cls == "context" and tbs[0].tag == 0 else 0
    if len(tbs) < at + 6:
        raise der.DerError("E_DER_UNEXPECTED", "x509: tbsCertificate is missing a field")
    der.integer(tbs[at])
    der.expect(tbs[at + 1], der.SEQUENCE)
    issuer = der.expect(tbs[at + 2], der.SEQUENCE)
    der.expect(tbs[at + 3], der.SEQUENCE)
    der.expect(tbs[at + 4], der.SEQUENCE)
    spki = der.expect(tbs[at + 5], der.SEQUENCE)
    return {"serial": tbs[at].value, "issuer": issuer.raw, "spki": spki}


# fix-041: the short Weierstrass curves of the TSA key (y^2 = x^3 - 3x + b mod p; SEC 2, FIPS 186-4 D.1.2.3 and D.1.2.4), the JS CURVES
_CURVES = {
    32: (0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff, 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b),
    48: (0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
         0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef),
}


def on_curve(n, x, y):
    """fix-041: whether (x, y) of n-byte coordinates is a point of that curve (the JS onCurve)."""
    if n not in _CURVES:
        return False
    p, b = _CURVES[n]
    X, Y = int.from_bytes(x, "big"), int.from_bytes(y, "big")
    if X >= p or Y >= p:
        return False
    return (Y * Y - (X * X * X - 3 * X + b)) % p == 0


def cose_key_from_spki(spki):
    """The COSE_Key (dict) of a subjectPublicKeyInfo: EC2 P-256, EC2 P-384 (uncompressed point) or OKP Ed25519; None otherwise."""
    s = der.sequence(spki)
    if len(s) != 2:
        raise der.DerError("E_DER_UNEXPECTED", "x509: subjectPublicKeyInfo is algorithm and subjectPublicKey")
    alg = der.sequence(s[0])
    unused, key = der.bit_string(s[1])
    if unused != 0 or len(alg) < 1:
        return None
    alg_oid = der.oid(alg[0])
    if alg_oid == OID_ED25519 and len(alg) == 1 and len(key) == 32:
        return {1: KTY_OKP, -1: CRV_ED25519, -2: bytes(key)}
    if alg_oid != OID_EC_PUBLIC_KEY or len(alg) != 2 or not (alg[1].cls == "universal" and alg[1].tag == der.OID):
        return None
    curve = der.oid(alg[1])
    n = 32 if curve == OID_P256 else 48 if curve == OID_P384 else 0
    if not n:
        return None
    # fix-050 (review-041): another form of the point (0x00 the point at infinity, 0x02 or 0x03 compressed, another length) is the
    # subjectPublicKeyInfo's format error as well, as a point off its curve is (E_ANCHOR_FORMAT in the token reader)
    if len(key) != 1 + 2 * n or key[0] != 0x04:
        raise der.DerError("E_DER_UNEXPECTED", f"x509: the subjectPublicKey point is not the uncompressed form (0x04 and two coordinates of {n} bytes)")
    x, y = bytes(key[1:1 + n]), bytes(key[1 + n:])
    # fix-041: a point off its curve is the subjectPublicKeyInfo's format error (E_ANCHOR_FORMAT in the token reader)
    if not on_curve(n, x, y):
        raise der.DerError("E_DER_UNEXPECTED", "x509: the subjectPublicKey point is not on its curve")
    return {1: KTY_EC2, -1: CRV_P256 if n == 32 else CRV_P384, -2: x, -3: y}
