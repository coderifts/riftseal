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


def _issue(code, message):
    return {"object": "consume-leaf", "code": code, "message": message}


def consume_leaf_issues(st, data, receipt, log_anchor):
    """The list of schema errors, {object, code, message} as the JS src/verifier/consume-leaf.js gives them (empty: OK)."""
    st.record(CONSUME_LEAF_TYP, data)
    try:
        e = decode(data)
        rec = decode(e["record"]) if isinstance(e, dict) and _bstr(e.get("record")) else None
    except CborError:
        return [_issue("E_CONSUME_LEAF_FORMAT", "the consume leaf is not deterministic CBOR (MIP-VER-30)")]
    keys_ok = (isinstance(e, dict) and len(e) == 7 and isinstance(e.get("store_id"), str) and _uint(e.get("leaf_index")) and _uint(e.get("tree_size"))
               and _bstr(e.get("store_root"), 32) and isinstance(e.get("inclusion_path"), list) and all(_bstr(p, 32) for p in e["inclusion_path"])
               and _proof_ok(e.get("anchor_inclusion")))
    if not keys_ok or not isinstance(rec, dict):
        return [_issue("E_CONSUME_LEAF_FORMAT", "the consume leaf must follow the 2.1 element row: {record, store_id, leaf_index, tree_size, store_root, inclusion_path, anchor_inclusion} (MIP-VER-30)")]
    record_issue = consume_record_issue(rec)
    if record_issue:
        return [_issue("E_CONSUME_LEAF_SCHEMA", f"the consume leaf record is not the 2.1 consume record: {record_issue} (MIP-VER-30, MIP-OBJ-26)")]
    ref = receipt.get("permit_ref")
    if not isinstance(ref, dict) or not _bstr(rec.get("jti")) or rec["jti"] != ref.get("jti"):
        return [_issue("E_CONSUME_LEAF_JTI", "the consume leaf does not belong to the receipt jti (MIP-VER-30)")]
    if e["store_id"] != receipt.get("store_id"):
        return [_issue("E_CONSUME_LEAF_STORE", "the consume leaf store is not the receipt `store_id` (MIP-VER-30)")]
    if e["leaf_index"] >= e["tree_size"]:
        return [_issue("E_CONSUME_LEAF_PROOF", "the leaf index is outside the tree size (MIP-VER-30)")]
    root = root_from_inclusion(leaf_hash(e["record"]), e["leaf_index"], e["tree_size"], e["inclusion_path"])
    if root is None or root != e["store_root"]:
        return [_issue("E_CONSUME_LEAF_PROOF", "the inclusion proof does not yield `store_root` (RFC 6962, MIP-VER-30)")]
    if log_anchor is None:
        return [_issue("E_CONSUME_LEAF_ANCHOR", "no verified log anchor accompanies the consume leaf; the leaf is not evidence (MIP-VER-30)")]
    log_size, log_index, log_path = e["anchor_inclusion"]
    log_root = root_from_inclusion(leaf_hash(store_root_log_leaf_data(e["store_id"], e["tree_size"], e["store_root"])), log_index, log_size, log_path) if log_index < log_size else None
    if log_size != log_anchor["tree_size"] or log_root is None or log_root != log_anchor["root"]:
        return [_issue("E_CONSUME_LEAF_ANCHOR", "the consume leaf `store_root` is not the anchored root of the bundle (MIP-VER-30, MIP-PROTO-44)")]
    if rec["state"] == "REJECTED" and (receipt.get("outcome") == "TRANSITION_OBSERVED" or receipt.get("proves") in ("resource_transition", "complete_effect")):
        return [_issue("E_CONSUME_LEAF_REJECTED", "with a REJECTED consume leaf the receipt claims TRANSITION_OBSERVED or resource_transition (MIP-VER-30, MIP-PROTO-14)")]
    return []


def consume_leaf_attempted_at(data):
    """mip-window-1 (MIP 1.2at U-205): the attempted_at of a consume leaf that passed consume_leaf_issues (the 2.1 consume record)."""
    return decode(decode(data)["record"])["attempted_at"]
