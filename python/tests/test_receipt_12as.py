"""MIP-CONF-869 (schema-3, D8, MIP 1.2as U-198) on the Python side, counterpart of test/receipt-12as.test.js: the golden 1.2as
bundles give exactly their reason codes, a 1.2as receipt field in a 1.2ar receipt is a schema error, the git target, the observed fields
and the writer-baseline element."""
import pytest

from conftest import path
from riftseal_verifier.cbor import decode
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle
from riftseal_verifier.verifier import rules


def codes(issues):
    """The codes of the rule reasons (sweep-1: the rules give {object, code, message}, as the JS)."""
    return [x["code"] for x in issues]


def _bundle(name):
    return load_bundle_dir(path("conformance", "bundles", name))


@pytest.mark.parametrize("name,exit_code,codes", [
    ("receipt-1.2as-enforce", 0, []), ("receipt-1.2as-observe", 0, []), ("receipt-1.2as-baseline-absent", 0, []),
    ("receipt-1.2as-missing-field", 2, ["E_SCHEMA"]),
    ("receipt-1.2as-inventory-clean-writers", 2, ["E_CLAIM_BASIS"]),
    ("receipt-1.2as-inventory-clean-unread", 2, ["E_CLAIM_BASIS"]),
    ("receipt-1.2as-transition-null-tip", 2, ["E_CLAIM_BASIS"]),
    ("receipt-1.2as-observed-without-pair", 2, ["E_RECEIPT_FIELD"]),
    ("receipt-1.2as-baseline-digest-mismatch", 2, ["E_WRITER_BASELINE_DIGEST"]),
    ("receipt-1.2as-observed-on-mcp-target", 2, ["E_RECEIPT_FIELD"]),
    ("receipt-1.2as-enforce-tip-mismatch", 2, ["E_RECEIPT_FIELD"]),
])
def test_golden_12as_bundles(name, exit_code, codes):
    r = verify_bundle(_bundle(name))
    assert r["exit_code"] == exit_code
    assert [x["code"] for x in r["reasons"]] == codes


def test_writer_baseline_is_an_input_only_when_present():
    typs = lambda n: [i["typ"] for i in verify_bundle(_bundle(n))["output"]["inputs"]]  # noqa: E731
    assert "application/vnd.riftseal.writer-baseline.v1+cwt" in typs("receipt-1.2as-enforce")
    assert "application/vnd.riftseal.writer-baseline.v1+cwt" not in typs("receipt-1.2as-baseline-absent")


def test_rules_git_target_and_observed_fields():
    b = _bundle("receipt-1.2as-enforce")
    r, p = decode(decode(b["receipt"])[2]), decode(decode(b["permit"])[2])
    http = {**p, "target_scope": {"provider": "github", "host": "api.github.com", "route_template": "/x"}}
    assert rules.is_git_target(p) and not rules.is_git_target(http)
    ctx = {"anchored": False, "countersignature_present": False, "policy": None, "trusted_transition": False}
    null_tip = {**r, "observed_tip_oid": None, "observed_via": None}
    assert codes(rules.receipt_issues(null_tip, p, ctx)) == ["E_CLAIM_BASIS"]
    assert "E_CLAIM_BASIS" not in codes(rules.receipt_issues(null_tip, http, ctx))
    assert codes(rules.receipt_issues({**r, "observed_via": "webhook"}, p, ctx)) == ["E_RECEIPT_ENUM"]
    no_transition = {**r, "outcome": "REQUEST_DISPATCHED",
                     "claims": ["REQUEST_DISPATCHED" if c == "TRANSITION_OBSERVED" else c for c in r["claims"]]}
    assert codes(rules.receipt_issues(no_transition, p, ctx)) == ["E_RECEIPT_FIELD"]
    assert codes(rules.receipt_issues({**r, "writers_outside_executor_at_consumption": 2}, p, ctx)) == ["E_CLAIM_BASIS"]


def test_off_git_target_tip_mismatch_and_a_bool_count():
    # schema-3b, the JS test/receipt-12as.test.js counterpart
    b = _bundle("receipt-1.2as-enforce")
    r, p = decode(decode(b["receipt"])[2]), decode(decode(b["permit"])[2])
    http = {**p, "target_scope": {"provider": "github", "host": "api.github.com", "route_template": "/x"}}
    ctx = {"anchored": False, "countersignature_present": False, "policy": None, "trusted_transition": False}
    for permit in (http, None):
        assert codes(rules.receipt_issues(r, permit, ctx)) == ["E_RECEIPT_FIELD"]
        assert codes(rules.receipt_issues({**r, "observed_tip_oid": None}, permit, ctx)) == ["E_RECEIPT_FIELD"]
    assert codes(rules.receipt_issues({**r, "new_tip_oid": bytes([3]) * 20}, p, ctx)) == ["E_RECEIPT_FIELD"]
    # a bool count is not zero in the rule (is_int), the same as the JS; the schema refuses it first (E_SCHEMA)
    assert codes(rules.receipt_issues({**r, "writers_outside_executor_at_consumption": False}, p, ctx)) == ["E_CLAIM_BASIS"]
    from riftseal_verifier.verifier.schema import check_fields, SchemaError
    from riftseal_verifier.verifier.schema21 import SCHEMA21_BY_VERSION
    with pytest.raises(SchemaError) as e:
        check_fields("receipt", {**r, "writers_outside_executor_at_consumption": False}, SCHEMA21_BY_VERSION["1.2as"]["receipt"]["fields"])
    assert e.value.code == "E_SCHEMA"


def test_tip_match_is_an_enforce_rule():
    # schema-3c, the JS test/receipt-12as.test.js counterpart
    p = decode(decode(_bundle("receipt-1.2as-enforce")["permit"])[2])
    enforce = decode(decode(_bundle("receipt-1.2as-enforce")["receipt"])[2])
    observe = decode(decode(_bundle("receipt-1.2as-observe")["receipt"])[2])
    ctx = {"anchored": False, "countersignature_present": False, "policy": None, "trusted_transition": False}
    other = bytes([3]) * 20
    assert codes(rules.receipt_issues({**observe, "new_tip_oid": other}, p, ctx)) == ["E_NEW_TIP_OID"]
    assert codes(rules.receipt_issues({**enforce, "new_tip_oid": other}, p, ctx)) == ["E_RECEIPT_FIELD"]
    assert enforce["new_tip_oid"] == enforce["observed_tip_oid"]
    assert codes(rules.receipt_issues(enforce, p, ctx)) == []
