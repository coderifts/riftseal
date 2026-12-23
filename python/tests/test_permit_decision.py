"""semakor-a-3b (MIP 1.2av, MIP-VER-33; the JS test/permit-decision.test.js): the Permit decision of table version 1.2av in the
Python verifier: the reason codes of the six golden bundles, the decision_auto ceiling, and the check of the decision only for a 1.2av
Permit."""
import pytest

from conftest import path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle
from riftseal_verifier.verifier.decision import reads_decision


def _verify(name):
    return verify_bundle(load_bundle_dir(path("conformance", "bundles", name)))


def test_auto_listed_proves_decision():
    r = _verify("auto-listed-decision-only")
    assert r["exit_code"] == 0
    assert (r["output"]["proves"], r["output"]["proves_ceiling"]) == ("decision", "decision_auto")


@pytest.mark.parametrize("name,code", [
    ("auto-pattern-unlisted", "E_PERMIT_AUTO"), ("auto-pattern-flags-missing", "E_PERMIT_AUTO"),
    ("permit-decision-missing", "E_PERMIT_DECISION"), ("human-with-auto-pattern", "E_PERMIT_DECISION"),
    ("receipt-decision-mismatch", "E_PERMIT_DECISION"),
])
def test_invalid(name, code):
    r = _verify(name)
    assert r["exit_code"] == 1
    assert [x["code"] for x in r["reasons"] if x["code"].startswith("E_PERMIT_")] == [code]
    assert r["output"]["signers"]["issuer"] == "SIGNATURE_OR_PERMIT_INVALID"


def test_reads_decision_from_1_2av():
    assert [reads_decision(v) for v in (None, "1.2ar", "1.2as", "1.2at", "1.2av", "9.9zz")] == [False, False, False, False, True, False]
