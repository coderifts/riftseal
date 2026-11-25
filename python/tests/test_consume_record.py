"""MIP-CONF-799 and MIP-CONF-868 (schema-2, 1.2as U-197) on the Python side: the five records of the full-record golden leaf vector
(conformance/vectors/consume-record.v1.leaves.json) pass the consume leaf record check (consume_record.py over the generated
consume_record21.py), and their leaves, roots and head chain recompute; the three record changes of the proof-consistent golden bundles
are refused with the texts of the JS store writer (src/consume-record.js; test/consume-record-rule.test.js pins the same strings)."""
import hashlib

import pytest

from conftest import load_json, path
from riftseal_verifier.cbor import decode, encode
from riftseal_verifier.merkle import leaf_hash, node_hash
from riftseal_verifier.verifier.consume_record import consume_record_issue
from riftseal_verifier.verifier.consume_leaf import consume_leaf_issues
from riftseal_verifier.verifier.bundle import load_bundle_dir

V = load_json("conformance", "vectors", "consume-record.v1.leaves.json")


def _mth(leaves):
    """RFC 6962 §2.1 MTH over the leaf data."""
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def test_the_five_records_pass_the_record_check_and_recompute():
    data = [bytes.fromhex(r["cbor_hex"]) for r in V["records"]]
    assert len(data) == 5
    for i, (r, b) in enumerate(zip(V["records"], data)):
        rec = decode(b)
        assert encode(rec) == b
        assert consume_record_issue(rec) is None, r["seq"]
        assert hashlib.sha256(b"\x00" + b).hexdigest() == r["leaf"], r["seq"]
        assert _mth(data[: i + 1]).hex() == r["store_root_after"], r["seq"]
    assert V["store_root"] == V["records"][-1]["store_root_after"]
    p = hashlib.sha256(b"MIP head-chain provisioning v1").digest()
    e = hashlib.sha256(bytes(32) + p).digest()
    assert e.hex() == V["head_chain"][0]["chain"]
    epoch = V["writer_epoch"].to_bytes(8, "big")
    for h in V["head_chain"][1:]:
        e = hashlib.sha256(e + hashlib.sha256(bytes.fromhex(h["store_root"]) + epoch).digest()).digest()
        assert e.hex() == h["chain"]
    assert [r["state"] for r in V["records"]] == ["ATTEMPTED", "COMMITTED", "ATTEMPTED", "REJECTED", "COMMITTED"]
    assert decode(data[4])["id"][1] == "CANARY_IMPORT"


def _record(name):
    return decode(decode(load_bundle_dir(path("conformance", "bundles", name))["consume_leaf"])["record"])


@pytest.mark.parametrize("name,text", [
    ("consume-leaf-record-extra-key", "the consume record field set must be the 2.1 row"),
    ("consume-leaf-record-missing-outcome", "the consume record field set must be the 2.1 row"),
    ("consume-leaf-record-reason-not-in-enum", "reason must be from the closed enum with REJECTED, otherwise null (not_in_enum)"),
])
def test_the_golden_record_changes_are_refused_with_the_store_writer_text(name, text):
    assert consume_record_issue(_record(name)) == text


def test_the_committed_golden_record_passes():
    assert consume_record_issue(_record("consume-leaf-committed")) is None


@pytest.mark.parametrize("change,text", [
    (lambda r: {**r, "id": r["id"][:2]}, "the mutation id must be a three-element array"),
    (lambda r: {**r, "id": [r["id"][0], "BOGUS", r["id"][2]]}, "unknown mutation_type: BOGUS"),
    (lambda r: {**r, "writer_epoch": -1}, "writer_epoch must be a uint"),
    (lambda r: {**r, "writer_epoch": 2 ** 53}, "writer_epoch must be a uint"),
    (lambda r: {**r, "reason": "other"}, "reason must be from the closed enum with REJECTED, otherwise null (other)"),
    (lambda r: {**r, "wire_evidence_hash": bytes(32)}, "wire_evidence_hash is only allowed on a wire_mismatch / cas_conflict REJECTED"),
    (lambda r: {**r, "outcome": "DONE"}, "unknown outcome: DONE"),
    (lambda r: {**r, "state": "REJECTED"}, "state must be from the MIP-OBJ-34 enum and match mutation_type"),
])
def test_the_rule_texts(change, text):
    assert consume_record_issue(change(_record("consume-leaf-committed"))) == text


def test_a_canary_leaf_is_the_canary_row_and_not_a_jti_leaf():
    canary = decode(bytes.fromhex(V["records"][4]["cbor_hex"]))
    assert consume_record_issue(canary) is None
    assert consume_record_issue({**canary, "jti": bytes(16)}).startswith("the CANARY_IMPORT leaf fields are")


def test_the_leaf_check_returns_the_schema_code_before_the_proofs():
    class St:
        def record(self, typ, data):
            pass
    leaf = load_bundle_dir(path("conformance", "bundles", "consume-leaf-record-extra-key"))["consume_leaf"]
    assert [x["code"] for x in consume_leaf_issues(St(), leaf, {}, None)] == ["E_CONSUME_LEAF_SCHEMA"]


def _base(type_):
    jti = bytes([1]) * 16
    return {"id": [jti, type_, (1).to_bytes(8, "big")], "jti": jti, "package_digest": bytes(32), "binding_index": 0, "writer_epoch": 1,
            "state": type_, "attempted_at": 10, "time_error_bound": 120, "reason": "other" if type_ == "REJECTED" else None,
            "wire_evidence_hash": None, "outcome": None}


def _with_id(t):
    r = _base("COMMITTED")
    return {**r, "id": [r["jti"], t, bytes(8)]}


@pytest.mark.parametrize("name,rec,text", [
    ("type-unknown-bstr", _with_id(b"\t\t"), "unknown mutation_type: bstr"),
    ("type-unknown-array", _with_id([1, 2]), "unknown mutation_type: array"),
    ("type-unknown-map", _with_id({"a": 1}), "unknown mutation_type: map"),
    ("reason-rejected-bstr", {**_base("REJECTED"), "reason": b"\x03\x03"}, "reason must be from the closed enum with REJECTED, otherwise null (bstr)"),
    ("reason-rejected-array", {**_base("REJECTED"), "reason": [1, 2]}, "reason must be from the closed enum with REJECTED, otherwise null (array)"),
    ("outcome-bstr", {**_base("COMMITTED"), "outcome": b"\x05\x05"}, "unknown outcome: bstr"),
    ("outcome-array", {**_base("COMMITTED"), "outcome": [1, 2]}, "unknown outcome: array"),
    ("outcome-map", {**_base("COMMITTED"), "outcome": {"a": 1}}, "unknown outcome: map"),
    ("outcome-int", {**_base("COMMITTED"), "outcome": 7}, "unknown outcome: 7"),
    ("outcome-bool", {**_base("COMMITTED"), "outcome": True}, "unknown outcome: true"),
    ("reason-text", {**_base("COMMITTED"), "reason": "x"}, "reason must be from the closed enum with REJECTED, otherwise null (x)"),
], ids=lambda x: x if isinstance(x, str) and "-" in x and " " not in x else None)
def test_the_value_a_text_names_is_the_type_name_or_the_scalar(name, rec, text):
    # schema-3: the eight branches of the Grok schema-2 review, and three scalars (test/consume-record-rule.test.js pins the same)
    assert consume_record_issue(rec) == text, name
