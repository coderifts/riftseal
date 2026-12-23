"""semakor-a-2 (MIP 1.2av, MIP-VER-32; the JS test/chain-head.test.js): the receipt placed against the pinned receipt chain head in the
Python verifier: the relation and membership of the 5.1 field, a contradiction is E_RECEIPT_CHAIN_HEAD (exit 1), as_of is not
compared, and a pin without the head reads as before (the expected output of valid-request.v1)."""
import copy

from conftest import load_json, path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle


def _bundle(name):
    return load_bundle_dir(path("conformance", "bundles", name))


def test_relations():
    want = {"chain-head-at-head": ("at_head", "proven"), "chain-head-below": ("below_head", "unproven"),
            "chain-head-beyond": ("beyond_head", "unproven")}
    for name, (relation, membership) in want.items():
        r = verify_bundle(_bundle(name))
        assert r["exit_code"] == 0, name
        assert r["output"]["receipt_chain_head"] == {"relation": relation, "membership": membership}, name


def test_mismatch_and_bad_shape():
    r = verify_bundle(_bundle("chain-head-mismatch"))
    assert r["exit_code"] == 1 and "receipt_chain_head" not in r["output"]
    assert any(x["code"] == "E_RECEIPT_CHAIN_HEAD" for x in r["reasons"])
    r = verify_bundle(_bundle("chain-head-bad-shape"))
    assert r["exit_code"] == 2
    assert [x for x in r["reasons"] if x["code"] == "E_PIN"] == [{"object": "pin", "code": "E_PIN", "message": "pin: receipt_chain_head.receipt_seq is not an integer from 0 to 2^53 − 1"}]


def test_as_of_not_compared_and_pin_without_head():
    b = _bundle("chain-head-below")
    r = verify_bundle(b)
    other = copy.deepcopy(b)
    other["pin"]["receipt_chain_head"]["as_of"] = 0
    assert verify_bundle(other)["json"] == r["json"]
    b = _bundle("chain-head-at-head")
    del b["pin"]["receipt_chain_head"]
    exp = load_json("conformance", "expected-outputs", "valid-request.v1.json")
    r = verify_bundle(b)
    assert (r["exit_code"], r["json"]) == (exp["exit_code"], exp["output_jcs"])
