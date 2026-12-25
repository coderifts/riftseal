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
    if not n or len(key) != 1 + 2 * n or key[0] != 0x04:
        return None
    return {1: KTY_EC2, -1: CRV_P256 if n == 32 else CRV_P384, -2: bytes(key[1:1 + n]), -3: bytes(key[1 + n:])}
