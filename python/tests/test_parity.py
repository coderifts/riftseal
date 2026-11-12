"""(b), (c) MIP-VER-25: a Python referencia-verifier minden conformance/bundles/<név>/ bundle-re bájtra ugyanazt a
JCS-kimenetet és exit kódot adja, mint a JS (conformance/expected-outputs/<név>.json, a JS generálja); a
verifier-output.v1.json arany fájl bájtra egyezik."""
import os

import pytest

from conftest import load_json, path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle

BUNDLES = sorted(os.listdir(path("conformance", "bundles")))


def test_bundle_set_matches_expected_outputs():
    expected = sorted(f[:-5] for f in os.listdir(path("conformance", "expected-outputs")) if f.endswith(".json"))
    assert BUNDLES == expected
    assert len(BUNDLES) >= 143


@pytest.mark.parametrize("name", BUNDLES)
def test_bundle_parity(name):
    exp = load_json("conformance", "expected-outputs", f"{name}.json")
    r = verify_bundle(load_bundle_dir(path("conformance", "bundles", name)))
    assert r["exit_code"] == exp["exit_code"]
    assert r["json"] == exp["output_jcs"]


def test_verifier_output_golden():
    g = load_json("conformance", "vectors", "verifier-output.v1.json")
    r = verify_bundle(load_bundle_dir(path(*g["bundle"].split("/"))))
    assert (r["exit_code"], r["json"]) == (g["exit_code"], g["output_jcs"])
    assert r["json"].encode("utf-8") == g["output_jcs"].encode("utf-8")
