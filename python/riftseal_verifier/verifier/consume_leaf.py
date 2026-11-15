"""A bundle opcionális consume-levele (MIP-VER-30, MIP 1.2ap U-116), a JS src/verifier/consume-leaf.js párja: a receipt
jti-jének horgonyzott consume-levele RFC 6962 inclusion prooffal; REJECTED levél mellett TRANSITION_OBSERVED vagy
resource_transition (complete_effect) séma-hiba; a levél `store_root`-ja az `anchor_inclusion` szerint a bundle ellenőrzött
napló-gyökerében (MIP-PROTO-44), különben séma-hiba (MIP-CONF-849)."""
from ..cbor import decode, encode, CborError
from ..merkle import leaf_hash, root_from_inclusion

CONSUME_LEAF_TYP = "application/vnd.riftseal.consume-leaf.v1+cbor"
STATES = ("ATTEMPTED", "COMMITTED", "REJECTED", "RECONCILING")


def _uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _bstr(v, n=None):
    return isinstance(v, bytes) and (n is None or len(v) == n)


def store_root_log_leaf_data(store_id, tree_size, store_root):
    """A tár-gyökér napló-levelének adata: a determinisztikus CBOR-tömb [store_id, tree_size, store_root]."""
    return encode([store_id, tree_size, store_root])


def _proof_ok(p):
    return isinstance(p, list) and len(p) == 3 and _uint(p[0]) and _uint(p[1]) and isinstance(p[2], list) and all(_bstr(x, 32) for x in p[2])


def consume_leaf_issues(st, data, receipt, log_anchor):
    """A séma-hibák kódjainak listája (üres: rendben)."""
    st.record(CONSUME_LEAF_TYP, data)
    try:
        e = decode(data)
        rec = decode(e["record"]) if isinstance(e, dict) and _bstr(e.get("record")) else None
    except CborError:
        return ["E_CONSUME_LEAF_FORMAT"]
    keys_ok = (isinstance(e, dict) and len(e) == 7 and isinstance(e.get("store_id"), str) and _uint(e.get("leaf_index")) and _uint(e.get("tree_size"))
               and _bstr(e.get("store_root"), 32) and isinstance(e.get("inclusion_path"), list) and all(_bstr(p, 32) for p in e["inclusion_path"])
               and _proof_ok(e.get("anchor_inclusion")))
    if not keys_ok or not isinstance(rec, dict) or not _bstr(rec.get("jti"), 16) or rec.get("state") not in STATES:
        return ["E_CONSUME_LEAF_FORMAT"]
    ref = receipt.get("permit_ref")
    if not isinstance(ref, dict) or rec["jti"] != ref.get("jti"):
        return ["E_CONSUME_LEAF_JTI"]
    if e["store_id"] != receipt.get("store_id"):
        return ["E_CONSUME_LEAF_STORE"]
    if e["leaf_index"] >= e["tree_size"]:
        return ["E_CONSUME_LEAF_PROOF"]
    root = root_from_inclusion(leaf_hash(e["record"]), e["leaf_index"], e["tree_size"], e["inclusion_path"])
    if root is None or root != e["store_root"]:
        return ["E_CONSUME_LEAF_PROOF"]
    if log_anchor is None:
        return ["E_CONSUME_LEAF_ANCHOR"]
    log_size, log_index, log_path = e["anchor_inclusion"]
    log_root = root_from_inclusion(leaf_hash(store_root_log_leaf_data(e["store_id"], e["tree_size"], e["store_root"])), log_index, log_size, log_path) if log_index < log_size else None
    if log_size != log_anchor["tree_size"] or log_root is None or log_root != log_anchor["root"]:
        return ["E_CONSUME_LEAF_ANCHOR"]
    if rec["state"] == "REJECTED" and (receipt.get("outcome") == "TRANSITION_OBSERVED" or receipt.get("proves") in ("resource_transition", "complete_effect")):
        return ["E_CONSUME_LEAF_REJECTED"]
    return []
