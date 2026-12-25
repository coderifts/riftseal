"""MIP-OBJ-28 RFC 3161 anchor: TimeStampToken (RFC 3161 §2.4.2) = ContentInfo {id-signedData, SignedData
(RFC 5652)}; the TSTInfo messageImprint is SHA-256 over the CBOR-encoded signature field of the receipt COSE_Sign1,
the genTime is the anchor time. Signer: the key of the policy `anchor_sources` `kind: tsa` entry (direct key pin: the
SignerInfo sid is the RFC 9679 thumbprint of the key as subjectKeyIdentifier; the TSA certificate chain is not checked
in P1). ecdsa-with-SHA256 + SHA-256, or Ed25519 + SHA-512 digest (RFC 8419 §3.1).
semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the sid is also an issuerAndSerialNumber, matched to exactly one certificate of the SignedData
`certificates` set (issuer Name byte-equal, serialNumber equal); the RFC 9679 thumbprint of that certificate's key is the token's kid
(x509_min.py; the certificate's signature, validity, extended key usage and chain are not checked). A third signer: ecdsa-with-SHA512
with a P-384 key and SHA-512 (the TSA key role only, keys.tsa_key_entry); the hashes follow the signer's OID (the JS anchor-tsa.js).
semakor-b-3b: a fourth signer, ecdsa-with-SHA384 with a P-384 key and SHA-384 (the same key role)."""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from . import der
from .anchor import AnchorError, anchor_leaf_data
from .keys import tsa_key_entry
from .thumbprint import thumbprint
from .x509_min import certificate_parts, cose_key_from_spki

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_ED25519 = "1.3.101.112"

# semakor-b-2: the signer profiles (sig OID, key, curve, digestAlgorithm, the hash), the JS SIGNERS
_SIGNERS = (
    (OID_ECDSA_SHA256, "ec", ec.SECP256R1, OID_SHA256, hashes.SHA256),
    (OID_ECDSA_SHA384, "ec", ec.SECP384R1, OID_SHA384, hashes.SHA384),  # semakor-b-3b
    (OID_ECDSA_SHA512, "ec", ec.SECP384R1, OID_SHA512, hashes.SHA512),
    (OID_ED25519, "ed25519", None, OID_SHA512, None),
)


def _fail(code: str, message: str):
    raise AnchorError(code, message)


def _alg_id(n):
    c = der.sequence(n)
    if not 1 <= len(c) <= 2:
        _fail("E_ANCHOR_FORMAT", "AlgorithmIdentifier")
    if len(c) == 2 and not (c[1].cls == "universal" and c[1].tag == der.NULL and len(c[1].value) == 0):
        _fail("E_ANCHOR_FORMAT", "AlgorithmIdentifier parameters: only NULL or absent")
    return der.oid(c[0]), len(c) == 2


def _tst_info(data: bytes):
    c = der.sequence(der.parse(data))
    if len(c) < 5:
        _fail("E_ANCHOR_FORMAT", "TSTInfo: missing required field")
    if der.integer(c[0]) != 1:
        _fail("E_ANCHOR_FORMAT", "TSTInfo version ≠ 1")
    der.oid(c[1])
    mi = der.sequence(c[2])
    if len(mi) != 2:
        _fail("E_ANCHOR_FORMAT", "MessageImprint")
    hash_alg, _ = _alg_id(mi[0])
    hashed = der.octets(mi[1])
    der.integer(c[3])
    gen_time = der.time(c[4])
    if c[4].tag != der.GENERALIZEDTIME:
        _fail("E_ANCHOR_FORMAT", "genTime must be a GeneralizedTime")
    return hash_alg, hashed, gen_time


def _attributes(signed_attrs):
    out = {}
    for a in signed_attrs.children:
        # audit-5 (H11): an Attribute is exactly two elements (RFC 5652 §5.3), the JS attributes(); before, a ValueError escaped
        c = der.sequence(a)
        if len(c) != 2:
            _fail("E_ANCHOR_FORMAT", "signedAttrs: an Attribute is a SEQUENCE of attrType and attrValues (RFC 5652 §5.3)")
        t, vals = c
        values = der.set_of(vals)
        typ = der.oid(t)
        if typ in out or len(values) != 1:
            _fail("E_ANCHOR_FORMAT", f"signedAttrs: {typ} exactly once, with one value")
        out[typ] = values[0]
    return out


def _at(children, i):
    """audit-5 (H11): the JS array read: an index outside the list is nothing (None), which the DER reader refuses as "got nothing"
    (a DerError, so E_ANCHOR_FORMAT), never an IndexError that escapes the verifier."""
    return children[i] if -len(children) <= i < len(children) else None


def _certificate_kid(sid, certificates):
    """semakor-b-2: the kid of an issuerAndSerialNumber sid (the JS certificateKid)."""
    ias = der.sequence(sid)
    if len(ias) != 2:
        _fail("E_ANCHOR_FORMAT", "issuerAndSerialNumber: issuer and serialNumber")
    issuer = der.expect(ias[0], der.SEQUENCE).raw
    der.integer(ias[1])
    serial = ias[1].value
    matches = []
    for c in certificates:
        p = certificate_parts(c)
        if p["issuer"] == issuer and p["serial"] == serial:
            matches.append(c)
    if len(matches) != 1:
        what = "more than one certificate" if matches else "no certificate"
        _fail("E_ANCHOR_FORMAT", f"issuerAndSerialNumber: {what} of the token has the sid's issuer and serialNumber (MIP-DEF-23)")
    cose_key = cose_key_from_spki(certificate_parts(matches[0])["spki"])
    return thumbprint(cose_key) if cose_key is not None else None


def _parse_token(token: bytes):
    ci = der.sequence(der.parse(token))
    if len(ci) != 2 or der.oid(ci[0]) != OID_SIGNED_DATA:
        _fail("E_ANCHOR_FORMAT", "ContentInfo: id-signedData required")
    sd = der.sequence(der.explicit(ci[1], 0))
    signer_infos = der.set_of(_at(sd, -1))
    if len(signer_infos) != 1:
        _fail("E_ANCHOR_FORMAT", "exactly one SignerInfo")
    eci = der.sequence(_at(sd, 2))
    if len(eci) != 2 or der.oid(eci[0]) != OID_TST_INFO:
        _fail("E_ANCHOR_FORMAT", "eContentType ≠ id-ct-TSTInfo")
    e_content = der.octets(der.explicit(eci[1], 0))
    si = der.sequence(signer_infos[0])
    if len(si) < 6:
        _fail("E_ANCHOR_FORMAT", "SignerInfo: signedAttrs required")
    sid = si[1]
    ski = sid.cls == "context" and sid.tag == 0 and not sid.constructed
    ias = sid.cls == "universal" and sid.tag == der.SEQUENCE and sid.constructed
    if not ski and not ias:
        _fail("E_ANCHOR_FORMAT", "sid must be a subjectKeyIdentifier ([0]) or an issuerAndSerialNumber (MIP-DEF-23)")
    kid = sid.value
    if ias:
        field = next((n for n in sd[3:-1] if n.cls == "context" and n.tag == 0 and n.constructed), None)
        certs = [n for n in (field.children if field is not None else []) if n.cls == "universal" and n.tag == der.SEQUENCE and n.constructed]
        kid = _certificate_kid(sid, certs)
    digest_alg, _ = _alg_id(si[2])
    signed_attrs = der.expect(si[3], 0, cls="context", constructed=True)
    sig_alg, sig_params = _alg_id(si[4])
    signature = der.octets(si[5])
    return e_content, kid, digest_alg, signed_attrs, sig_alg, sig_params, signature


def verify_tsa_token(token: bytes, receipt_signature_field: bytes, anchor_sources) -> dict:
    try:
        e_content, kid, digest_alg, signed_attrs, sig_alg, sig_params, signature = _parse_token(token)
        hash_alg, hashed, gen_time = _tst_info(e_content)
    except der.DerError as e:
        raise AnchorError("E_ANCHOR_FORMAT", f"DER: {e.message}") from None
    if hash_alg != OID_SHA256 or hashed != anchor_leaf_data(receipt_signature_field):
        _fail("E_TSA_IMPRINT", "the messageImprint is not SHA-256 over the receipt signature field (MIP-OBJ-28)")
    src = None
    for s in anchor_sources if isinstance(anchor_sources, list) else []:  # audit-5 (H11): the JS Array.isArray
        if isinstance(s, dict) and s.get("kind") == "tsa":
            e = tsa_key_entry(s.get("public_key"))
            if e is not None and e.kid == kid:
                src = (s.get("name"), e)
                break
    if src is None:
        _fail("E_ANCHOR_SOURCE", "the token was not issued by a TSA on the policy anchor_sources list")
    check_token_signature(signed_attrs, digest_alg, sig_alg, sig_params, signature, e_content, src[1].key)
    return {"kind": "tsa", "time": gen_time, "source": src[0], "token": token}


def check_token_signature(signed_attrs, digest_alg, sig_alg, sig_params, signature, e_content, key):
    """semakor-b-2: the signed attributes, the signer profile, the message-digest and the signature against the source's key (the
    JS checkTokenSignature)."""
    try:
        attrs = _attributes(signed_attrs)
        ct = attrs.get(OID_CONTENT_TYPE)
        if ct is None or der.oid(ct) != OID_TST_INFO:
            _fail("E_ANCHOR_FORMAT", "content-type attribute ≠ id-ct-TSTInfo")
        md = attrs.get(OID_MESSAGE_DIGEST)
        md_value = der.octets(md) if md is not None else None
    except der.DerError as e:
        raise AnchorError("E_ANCHOR_FORMAT", f"DER: {e.message}") from None
    signer = None
    for oid_, kind, curve, digest, hash_ in _SIGNERS:
        if oid_ != sig_alg or digest != digest_alg:
            continue
        if kind == "ed25519" and isinstance(key, ed25519.Ed25519PublicKey) and not sig_params:
            signer = (digest, None)
        elif kind == "ec" and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, curve):
            signer = (digest, hash_)
        break
    if signer is None:
        _fail("E_ANCHOR_FORMAT", "unsupported signer: ecdsa-with-SHA256 + SHA-256 (P-256), ecdsa-with-SHA384 + SHA-384 (P-384), ecdsa-with-SHA512 + SHA-512 (P-384), or Ed25519 + SHA-512 (RFC 8419 §3.1)")
    expected_md = {OID_SHA256: hashlib.sha256, OID_SHA384: hashlib.sha384, OID_SHA512: hashlib.sha512}[signer[0]](e_content).digest()
    if md_value != expected_md:
        _fail("E_ANCHOR_FORMAT", "the message-digest attribute is not the hash of the eContent (RFC 5652 §11.2)")
    tbs = b"\x31" + signed_attrs.raw[1:]  # RFC 5652 §5.4: EXPLICIT SET OF tag instead of IMPLICIT [0]
    try:
        if signer[1] is None:
            key.verify(signature, tbs)
        else:
            key.verify(signature, tbs, ec.ECDSA(signer[1]()))
    except (InvalidSignature, ValueError):
        _fail("E_ANCHOR_SIGNATURE", "the TSA signature is invalid")
