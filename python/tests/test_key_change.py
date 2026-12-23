"""MIP-CONF-871…MIP-CONF-881 (schema-4, MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46) on the Python side, counterpart of
test/key-change.test.js: the golden rotation bundles give exactly their chain reasons and exit codes, the 1.2at table carries the key
change row (the other rows are the 1.2as ones, the receipt keeps its 46 fields), and the recovery key is read from a pin of format 1.2at."""
import pytest

from conftest import path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle
from riftseal_verifier.verifier.schema21 import SCHEMA21_BY_VERSION
from riftseal_verifier.spec_version import SPEC_VERSIONS


def _codes(name):
    r = verify_bundle(load_bundle_dir(path("conformance", "bundles", name)))
    found = []
    for x in r["reasons"]:
        if x["code"] not in found:
            found.append(x["code"])
    return r["exit_code"], found


CHAIN = lambda codes: [c for c in codes if c.startswith("E_KEY_CHANGE") or c == "E_SCHEMA"]  # noqa: E731


@pytest.mark.parametrize("name,exit_code,chain", [
    ("rotation-planned-1", 0, []), ("rotation-planned-old-receipt", 0, []), ("rotation-planned-2", 0, []), ("rotation-compromise", 0, []),
    ("rotation-generation-skipped", 1, ["E_KEY_CHANGE_GENERATION"]),
    ("rotation-planned-foreign-signer", 1, ["E_KEY_CHANGE_SIGNER"]),
    ("rotation-compromise-old-owner", 1, ["E_KEY_CHANGE_REASON_SIGNER"]),
    ("rotation-planned-recovery-signer", 1, ["E_KEY_CHANGE_REASON_SIGNER"]),
    ("rotation-digest-break", 1, ["E_KEY_CHANGE_DIGEST"]),
    ("rotation-generation-0-digest", 1, ["E_KEY_CHANGE_DIGEST"]),
    ("rotation-compromise-no-recovery", 1, ["E_KEY_CHANGE_RECOVERY_MISSING"]),
    ("rotation-history-outgoing-after-head", 1, ["E_KEY_CHANGE_ERA"]),
    ("rotation-head-unknown", 1, ["E_KEY_CHANGE_ERA", "E_KEY_CHANGE_HEAD"]),
    ("rotation-new-key-without-change", 1, []),
    ("rotation-key-change-without-spec-version", 1, ["E_SCHEMA"]),
    ("rotation-key-change-reason-not-in-enum", 1, ["E_SCHEMA"]),
    ("rotation-history-tail", 1, ["E_KEY_CHANGE_ERA", "E_KEY_CHANGE_HEAD"]),
])
def test_golden_rotation_bundles(name, exit_code, chain):
    got_exit, codes = _codes(name)
    assert got_exit == exit_code
    assert sorted(CHAIN(codes)) == sorted(chain)
    if exit_code:
        assert chain or "E_MANDATE_SIGNER" in codes


@pytest.mark.parametrize("name", ["rotation-pin-two-owner-keys", "rotation-recovery-equals-owner"])
def test_the_1_2at_pin(name):
    # schema-4b: in the bundle format 1.2at owner_keys holds one key and the recovery key is not it, else E_PIN (exit 2)
    assert _codes(name) == (2, ["E_PIN"])


def test_the_1_2at_table():
    assert SPEC_VERSIONS == ("1.2ar", "1.2as", "1.2at", "1.2av")
    assert [("key-change" in SCHEMA21_BY_VERSION[v]) for v in SPEC_VERSIONS] == [False, False, True, True]
    assert [f["path"] for f in SCHEMA21_BY_VERSION["1.2at"]["key-change"]["fields"]] == [
        "iat", "generation", "previous_change_digest", "successor_public_key", "reason", "mandate_history_head"]
    for slug, row in SCHEMA21_BY_VERSION["1.2as"].items():
        assert SCHEMA21_BY_VERSION["1.2at"][slug] == row, slug
    assert len(SCHEMA21_BY_VERSION["1.2at"]["receipt"]["fields"]) == 46
