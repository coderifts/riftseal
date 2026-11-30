"""MIP-OBJ-28 RFC 9942 anchor: Receipt_For_Inclusion = #6.18(COSE_Sign1), protected {1 alg, 4 kid, 15 {6 iat},
395: 1}, unprotected 396 vdp {-1: [+ bstr .cbor [tree_size, leaf_index, inclusion_path]]}, detached payload;
the leaf is SHA-256 over the CBOR encoding of the receipt signature field, the signature is over the computed Merkle root
(RFC 9942 §5.2.1); the log key is the one of the policy `anchor_sources` `kind: log` entry."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .cbor import decode, encode, CborError
from .cose import sig_structure, raw_verify
from .keys import key_entry
from .merkle import leaf_hash, root_from_inclusion

VDS, VDP, CWT_CLAIMS = 395, 396, 15
SAFE = (1 << 53) - 1


class AnchorError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message  # sweep-1: the text without the code (the JS AnchorError message)


def _is(v, n):
    return isinstance(v, int) and not isinstance(v, bool) and v == n


def anchor_leaf_data(receipt_signature_field):
    """SHA-256 over the CBOR encoding of the receipt signature field (MIP-OBJ-28, RFC 9921 §3.1)."""
    return hashlib.sha256(encode(receipt_signature_field)).digest()


def _parse(data):
    if not isinstance(data, bytes) or not data or data[0] != 0xD2:
        raise AnchorError("E_ANCHOR_FORMAT", "Receipt_For_Inclusion is a COSE_Sign1 tagged #6.18")
    try:
        msg = decode(data[1:])
    except CborError as e:
        raise AnchorError("E_ANCHOR_FORMAT", str(e)) from None
    if not isinstance(msg, list) or len(msg) != 4:
        raise AnchorError("E_ANCHOR_FORMAT", "not a COSE_Sign1")
    pb, u, payload, sig = msg
    if payload is not None:
        raise AnchorError("E_ANCHOR_FORMAT", "the payload must be detached (MIP-OBJ-28)")
    try:
        ph = decode(pb) if isinstance(pb, bytes) else None
    except CborError as e:
        raise AnchorError("E_ANCHOR_FORMAT", str(e)) from None
    if not isinstance(ph, dict) or not isinstance(u, dict) or not isinstance(sig, bytes):
        raise AnchorError("E_ANCHOR_FORMAT", "header structure")
    if not _is(ph.get(VDS), 1):
        raise AnchorError("E_ANCHOR_FORMAT", "vds ≠ 1 (RFC9162_SHA256)")
    claims = ph.get(CWT_CLAIMS)
    t = claims.get(6) if isinstance(claims, dict) else None
    if not (isinstance(t, int) and not isinstance(t, bool) and 0 <= t <= SAFE):
        raise AnchorError("E_ANCHOR_FORMAT", "the anchor time (15 → 6) is missing")
    vdp = u.get(VDP)
    proofs = vdp.get(-1) if isinstance(vdp, dict) else None
    if not isinstance(proofs, list) or not proofs:
        raise AnchorError("E_ANCHOR_FORMAT", "the inclusion-proof (-1) must be a non-empty array")
    return pb, ph, sig, t, vdp, proofs


def verify_anchor(data, receipt_signature_field, anchor_sources):
    pb, ph, sig, t, vdp, proofs = _parse(data)
    leaf = leaf_hash(anchor_leaf_data(receipt_signature_field))
    root, tree_size = None, None
    for p in proofs:
        try:
            arr = decode(p) if isinstance(p, bytes) else None
        except CborError:
            arr = None
        if not isinstance(arr, list) or len(arr) != 3 or not isinstance(arr[2], list):
            raise AnchorError("E_ANCHOR_PROOF", "inclusion proof: [tree_size, leaf_index, inclusion_path]")
        r = root_from_inclusion(leaf, arr[1], arr[0], arr[2])
        if r is None:
            raise AnchorError("E_ANCHOR_PROOF", "invalid inclusion proof")
        if root is not None and root != r:
            raise AnchorError("E_ANCHOR_PROOF", "the proofs yield different roots")
        root = r
        if tree_size is None:
            tree_size = arr[0]
    kid, alg = ph.get(4), ph.get(1)
    src = None
    for s in anchor_sources if isinstance(anchor_sources, list) else []:  # audit-5 (H11): the JS Array.isArray
        if isinstance(s, dict) and s.get("kind") == "log":
            e = key_entry(s.get("public_key"))
            if e is not None and e.kid == kid:
                src = (s.get("name"), e)
                break
    if src is None:
        raise AnchorError("E_ANCHOR_SOURCE", "the anchor was not issued by a log on the policy anchor_sources list")
    key = src[1].key
    ok = False
    if _is(alg, -19) and isinstance(key, ed25519.Ed25519PublicKey):
        ok = raw_verify(-19, sig_structure(pb, root), key, sig)
    elif _is(alg, -9) and isinstance(key, ec.EllipticCurvePublicKey):
        ok = raw_verify(-9, sig_structure(pb, root), key, sig)
    if not ok:
        raise AnchorError("E_ANCHOR_SIGNATURE", "the log signature over the computed root is invalid")
    return {"kind": "log", "time": t, "source": src[0], "vdp": vdp, "root": root, "tree_size": tree_size}
