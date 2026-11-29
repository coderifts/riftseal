"""MIP-CONF-893 and MIP-CONF-894 (mip-window-1, MIP 1.2at U-205, U-206) on the Python side: the Permit window on the consume leaf
record's attempted_at and attempted_at <= iat (E_ATTEMPTED_AFTER_IAT), and merge_group_size null as not measured; the same exit codes and
reasons as the JS (test/mip-window.test.js pins the same values; test_parity.py the byte-for-byte output of every bundle)."""
import pytest

from conftest import path
from riftseal_verifier.cbor import decode
from riftseal_verifier.verifier import rules
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle

CASES = {
    "consume-leaf-attempted-before-window": (1, ["permit:E_PERMIT_NOT_YET"]),
    "consume-leaf-attempted-after-window": (1, ["permit:E_PERMIT_EXPIRED"]),
    "consume-leaf-attempted-after-iat": (1, ["permit:E_ATTEMPTED_AFTER_IAT"]),
    "consume-leaf-iat-after-window": (0, []),
    "receipt-merge-group-size-null-observe": (0, []),
    "receipt-merge-group-size-text": (2, ["receipt:E_SCHEMA"]),
    "receipt-merge-group-size-zero": (2, ["receipt:E_MERGE_GROUP_SIZE"]),
}


def _reasons(r):
    return [f'{x["object"]}:{x["code"]}' for x in r["reasons"]]


@pytest.mark.parametrize("name", sorted(CASES))
def test_window_and_size_bundles(name):
    r = verify_bundle(load_bundle_dir(path("conformance", "bundles", name)))
    assert (r["exit_code"], _reasons(r)) == CASES[name]


def test_window_rule_without_and_with_the_leaf():
    b = load_bundle_dir(path("conformance", "bundles", "valid-request.v1"))
    permit = decode(decode(b["permit"])[2])
    receipt = decode(decode(b["receipt"])[2])
    nb, na = permit[5], permit[4]

    def codes(iat, at):
        return [x["code"] for x in rules.permit_binding(permit, {**receipt, 6: iat}, None, at) if x["code"] != "E_CNF"]

    assert codes(na + 31, None) == ["E_PERMIT_EXPIRED"]
    assert codes(na + 31, na) == []
    assert codes(nb + 10, nb - 31) == ["E_PERMIT_NOT_YET"]
    assert codes(nb + 10, nb + 10) == []
    assert codes(nb + 10, nb + 11) == ["E_ATTEMPTED_AFTER_IAT"]
