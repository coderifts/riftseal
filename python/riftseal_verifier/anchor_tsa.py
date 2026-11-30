"""MIP-OBJ-28 RFC 3161 anchor: TimeStampToken (RFC 3161 §2.4.2) = ContentInfo {id-signedData, SignedData
(RFC 5652)}; the TSTInfo messageImprint is SHA-256 over the CBOR-encoded signature field of the receipt COSE_Sign1,
the genTime is the anchor time. Signer: the key of the policy `anchor_sources` `kind: tsa` entry (direct key pin: the
SignerInfo sid is the RFC 9679 thumbprint of the key as subjectKeyIdentifier; the TSA certificate chain is not checked
in P1). ecdsa-with-SHA256 + SHA-256, or Ed25519 + SHA-512 digest (RFC 8419 §3.1)."""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from . import der
from .anchor import AnchorError, anchor_leaf_data
from .keys import key_entry

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ED25519 = "1.3.101.112"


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
    if not (sid.cls == "context" and sid.tag == 0 and not sid.constructed):
        _fail("E_ANCHOR_FORMAT", "sid must be a subjectKeyIdentifier ([0]) (key pin)")
    digest_alg, _ = _alg_id(si[2])
    signed_attrs = der.expect(si[3], 0, cls="context", constructed=True)
    sig_alg, sig_params = _alg_id(si[4])
    signature = der.octets(si[5])
    return e_content, sid.value, digest_alg, signed_attrs, sig_alg, sig_params, signature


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
            e = key_entry(s.get("public_key"))
            if e is not None and e.kid == kid:
                src = (s.get("name"), e)
                break
    if src is None:
        _fail("E_ANCHOR_SOURCE", "the token was not issued by a TSA on the policy anchor_sources list")
    try:
        attrs = _attributes(signed_attrs)
        ct = attrs.get(OID_CONTENT_TYPE)
        if ct is None or der.oid(ct) != OID_TST_INFO:
            _fail("E_ANCHOR_FORMAT", "content-type attribute ≠ id-ct-TSTInfo")
        md = attrs.get(OID_MESSAGE_DIGEST)
        md_value = der.octets(md) if md is not None else None
    except der.DerError as e:
        raise AnchorError("E_ANCHOR_FORMAT", f"DER: {e.message}") from None
    key = src[1].key
    is_ed = sig_alg == OID_ED25519
    if is_ed:
        supported = isinstance(key, ed25519.Ed25519PublicKey) and digest_alg == OID_SHA512 and not sig_params
    else:
        supported = sig_alg == OID_ECDSA_SHA256 and isinstance(key, ec.EllipticCurvePublicKey) and digest_alg == OID_SHA256
    if not supported:
        _fail("E_ANCHOR_FORMAT", "unsupported signer: ecdsa-with-SHA256 + SHA-256, or Ed25519 + SHA-512 (RFC 8419 §3.1)")
    expected_md = (hashlib.sha512 if is_ed else hashlib.sha256)(e_content).digest()
    if md_value != expected_md:
        _fail("E_ANCHOR_FORMAT", "the message-digest attribute is not the hash of the eContent (RFC 5652 §11.2)")
    tbs = b"\x31" + signed_attrs.raw[1:]  # RFC 5652 §5.4: EXPLICIT SET OF tag instead of IMPLICIT [0]
    try:
        if is_ed:
            key.verify(signature, tbs)
        else:
            key.verify(signature, tbs, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        _fail("E_ANCHOR_SIGNATURE", "the TSA signature is invalid")
    return {"kind": "tsa", "time": gen_time, "source": src[0], "token": token}
