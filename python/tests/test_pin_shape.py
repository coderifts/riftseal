"""verifier-sweep-1 (MIP-VER-20, MIP-DEF-21): a pin list of another shape (log_checkpoints, mandate_history, key_status_snapshots) is
E_PIN with the field's path, MALFORMED, exit 2, with the JS texts (test/pin-shape-cases.js has the same list); the pin as the bundle
carries it keeps its verdict (the JS expected output)."""
import copy

import pytest

from conftest import load_json, path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle

LOG = "conformance/bundles/log-consistency-bad-proof"
HIST = "conformance/bundles/rotation-planned-1"
HEAD = "conformance/bundles/valid-request.v1"  # semakor-a-2 (MIP 1.2av, MIP-VER-32): the receipt_chain_head element
HEAD_OK = {"receipt_seq": 0, "receipt_digest": "00" * 32, "as_of": 0}


def _with(field, value):
    def f(own):
        p = copy.deepcopy(own)
        p[field] = value(own) if callable(value) else value
        return p
    return f


CASES = [
    ("log_checkpoints [null]", LOG, _with("log_checkpoints", [None]), "pin: log_checkpoints[0] is not an object with log, tree_size and root"),
    ("log_checkpoints root a number", LOG, _with("log_checkpoints", [{"log": "log-test", "tree_size": 2, "root": 5}]), "pin: log_checkpoints[0].root is not 64 hex digits"),
    ("log_checkpoints an object", LOG, _with("log_checkpoints", {"a": 1}), "pin: log_checkpoints is not a list"),
    ("log_checkpoints null", LOG, _with("log_checkpoints", None), "pin: log_checkpoints is not a list"),
    ("log_checkpoints tree_size -1", LOG, _with("log_checkpoints", [{"log": "log-test", "tree_size": -1, "root": "00" * 32}]), "pin: log_checkpoints[0].tree_size is not an integer from 0 to 2^53 − 1"),
    ("log_checkpoints log a number", LOG, _with("log_checkpoints", [{"log": 7, "tree_size": 2, "root": "00" * 32}]), "pin: log_checkpoints[0].log is not a text"),
    ("log_checkpoints an extra key", LOG, _with("log_checkpoints", lambda own: [{**own["log_checkpoints"][0], "extra": 1}]), "pin: log_checkpoints[0] is not an object with log, tree_size and root"),
    ("mandate_history not hex", HIST, _with("mandate_history", ["zz"]), "pin: mandate_history[0] is not a hex string of whole bytes"),
    ("mandate_history an odd length", HIST, _with("mandate_history", lambda own: [own["mandate_history"][0][:-1]]), "pin: mandate_history[0] is not a hex string of whole bytes"),
    ("mandate_history a string", HIST, _with("mandate_history", "abcd"), "pin: mandate_history is not a list"),
    ("mandate_history [5]", HIST, _with("mandate_history", [5]), "pin: mandate_history[0] is not a hex string of whole bytes"),
    ("key_status_snapshots not hex", HIST, _with("key_status_snapshots", ["zz"]), "pin: key_status_snapshots[0] is not a hex string of whole bytes"),
    ("key_status_snapshots an object", HIST, _with("key_status_snapshots", {"a": 1}), "pin: key_status_snapshots is not a list"),
    ("receipt_chain_head null", HEAD, _with("receipt_chain_head", None), "pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq"),
    ("receipt_chain_head without as_of", HEAD, _with("receipt_chain_head", {"receipt_seq": 0, "receipt_digest": "00" * 32}), "pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq"),
    ("receipt_chain_head an extra key", HEAD, _with("receipt_chain_head", {**HEAD_OK, "extra": 1}), "pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq"),
    ("receipt_chain_head receipt_seq 1.5", HEAD, _with("receipt_chain_head", {**HEAD_OK, "receipt_seq": 1.5}), "pin: receipt_chain_head.receipt_seq is not an integer from 0 to 2^53 − 1"),
    ("receipt_chain_head receipt_digest uppercase", HEAD, _with("receipt_chain_head", {**HEAD_OK, "receipt_digest": "AA" * 32}), "pin: receipt_chain_head.receipt_digest is not 64 lowercase hex digits"),
    ("receipt_chain_head as_of a text", HEAD, _with("receipt_chain_head", {**HEAD_OK, "as_of": "0"}), "pin: receipt_chain_head.as_of is not an integer from 0 to 2^53 − 1"),
]


@pytest.mark.parametrize("name,bundle,pin,message", CASES, ids=[c[0] for c in CASES])
def test_pin_shape(name, bundle, pin, message):
    b = load_bundle_dir(path(*bundle.split("/")))
    b["pin"] = pin(b["pin"])
    r = verify_bundle(b)
    assert r["exit_code"] == 2 and r["output"]["receipt_verdict"] == "MALFORMED"
    assert [x for x in r["reasons"] if x["code"] == "E_PIN"] == [{"object": "pin", "code": "E_PIN", "message": message}]


def test_own_pins_keep_their_verdict():
    for bundle in (LOG, HIST, HEAD):
        exp = load_json("conformance", "expected-outputs", f"{bundle.split('/')[-1]}.json")
        r = verify_bundle(load_bundle_dir(path(*bundle.split("/"))))
        assert (r["exit_code"], r["json"]) == (exp["exit_code"], exp["output_jcs"])
