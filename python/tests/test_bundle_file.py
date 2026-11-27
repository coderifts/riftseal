"""MIP-CONF-888, MIP-CONF-889 (receipt-ref-2, D10, MIP 1.2at U-201) on the Python side, counterpart of test/bundle-file.test.js: every
directory bundle gives the same bundle and the same verifier output in the one-file form (bundle.cbor); the golden copies
(conformance/bundle-files) give their directory bundle's expected output, also through the CLI; the format is closed."""
import os
import subprocess
import sys

import pytest

from conftest import load_json, path
from riftseal_verifier.cbor import encode
from riftseal_verifier.verifier.bundle import FILES, BundleFileError, _list_patterns, load_bundle_dir, load_bundle_file
from riftseal_verifier.verifier.core import verify_bundle

BUNDLES = sorted(os.listdir(path("conformance", "bundles")))
GOLDEN = sorted(f[: -len(".bundle.cbor")] for f in os.listdir(path("conformance", "bundle-files")))


def _files(name):
    """The bundle files of a directory (the names the directory loader reads; others, such as expect.json, are not bundle files)."""
    d = path("conformance", "bundles", name)
    out = {}
    known = lambda f: f in FILES.values() or any(rx.match(f) for _, rx in _list_patterns())  # noqa: E731
    for f in sorted(os.listdir(d)):
        if known(f):
            with open(os.path.join(d, f), "rb") as fh:
                out[f] = fh.read()
    return out


@pytest.mark.parametrize("name", BUNDLES)
def test_the_one_file_form_is_the_directory(name):
    one = load_bundle_file(encode(_files(name)))
    d = load_bundle_dir(path("conformance", "bundles", name))
    assert one == d
    assert verify_bundle(one)["json"] == verify_bundle(d)["json"]


def test_the_golden_copies():
    assert GOLDEN == sorted(["valid-request.v1", "receipt-1.2as-baseline-digest-mismatch", "rotation-planned-foreign-signer", "consume-leaf-record-extra-key"])
    for name in GOLDEN:
        exp = load_json("conformance", "expected-outputs", f"{name}.json")
        f = path("conformance", "bundle-files", f"{name}.bundle.cbor")
        r = verify_bundle(load_bundle_file(f))
        assert (r["exit_code"], r["json"]) == (exp["exit_code"], exp["output_jcs"]), name
        with open(f, "rb") as fh:
            assert fh.read() == encode(_files(name)), name
        cli = subprocess.run([sys.executable, "-m", "riftseal_verifier.cli", "--bundle-file", f,
                              "--trust-bundle-pin"], capture_output=True, text=True,
                             env={**os.environ, "PYTHONPATH": path("python")}, cwd=path())
        assert (cli.returncode, cli.stdout) == (exp["exit_code"], exp["output_jcs"]), name


@pytest.mark.parametrize("change,text", [
    (lambda m: {**m, "expect.json": b"{}"}, "bundle.cbor: expect.json is not a bundle file name"),
    (lambda m: {**m, "receipt.cbor": "text"}, "bundle.cbor: the value of receipt.cbor is not a bstr"),
    (lambda m: {**m, "pin.json": b"{not json"}, "bundle.cbor: pin.json is not JSON"),
    (lambda m: [1, 2], "bundle.cbor is not a CBOR map of the bundle file names to their bytes"),
])
def test_the_format_is_closed(change, text):
    with pytest.raises(BundleFileError) as e:
        load_bundle_file(encode(change(_files("valid-request.v1"))))
    assert str(e.value) == text
