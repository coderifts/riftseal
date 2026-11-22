"""The optional consume leaf of the bundle (MIP-VER-30, MIP 1.2ap U-116), counterpart of the JS src/verifier/consume-leaf.js: the
anchored consume leaf of the receipt jti with an RFC 6962 inclusion proof; with a REJECTED leaf, TRANSITION_OBSERVED or
resource_transition (complete_effect) is a schema error; the leaf `store_root` must be in the verified log root of the bundle
per `anchor_inclusion` (MIP-PROTO-44), otherwise a schema error (MIP-CONF-849). The `record` is the 2.1 consume record (the generated
consume_record21.py table, the checks of consume_record.py), otherwise E_CONSUME_LEAF_SCHEMA, before the proofs (schema-2, 1.2as U-197,
MIP-CONF-868)."""
from ..cbor import decode, encode, CborError
from ..merkle import leaf_hash, root_from_inclusion
from .consume_record import consume_record_issue

CONSUME_LEAF_TYP = "application/vnd.riftseal.consume-leaf.v1+cbor"


def _uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _bstr(v, n=None):
    return isinstance(v, bytes) and (n is None or len(v) == n)


def store_root_log_leaf_data(store_id, tree_size, store_root):
    """The data of the store-root log leaf: the deterministic CBOR array [store_id, tree_size, store_root]."""
    return encode([store_id, tree_size, store_root])


def _proof_ok(p):
    return isinstance(p, list) and len(p) == 3 and _uint(p[0]) and _uint(p[1]) and isinstance(p[2], list) and all(_bstr(x, 32) for x in p[2])


def consume_leaf_issues(st, data, receipt, log_anchor):
    """The list of schema error codes (empty: OK)."""
    st.record(CONSUME_LEAF_TYP, data)
    try:
        e = decode(data)
        rec = decode(e["record"]) if isinstance(e, dict) and _bstr(e.get("record")) else None
    except CborError:
        return ["E_CONSUME_LEAF_FORMAT"]
    keys_ok = (isinstance(e, dict) and len(e) == 7 and isinstance(e.get("store_id"), str) and _uint(e.get("leaf_index")) and _uint(e.get("tree_size"))
               and _bstr(e.get("store_root"), 32) and isinstance(e.get("inclusion_path"), list) and all(_bstr(p, 32) for p in e["inclusion_path"])
               and _proof_ok(e.get("anchor_inclusion")))
    if not keys_ok or not isinstance(rec, dict):
        return ["E_CONSUME_LEAF_FORMAT"]
    if consume_record_issue(rec):
        return ["E_CONSUME_LEAF_SCHEMA"]
    ref = receipt.get("permit_ref")
    if not isinstance(ref, dict) or not _bstr(rec.get("jti")) or rec["jti"] != ref.get("jti"):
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
