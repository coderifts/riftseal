"""audit-7 (MIP 1.2at U-217) on the Python side, counterpart of test/audit-7.test.js: the 20-byte git OID of the receipt and the
duplicate JSON key (the shared vectors are in test/vectors/audit-5-parity.json, json_keys)."""
import os
import shutil
import subprocess
import sys
import tempfile

from conftest import load_json, path
from riftseal_verifier.cbor import decode
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier import rules


def _payload(bundle, field):
    return decode(decode(bundle[field])[2])


def test_audit7_new_tip_oid_is_20_bytes():
    b = load_bundle_dir(path("conformance", "bundles", "receipt-1.2as-enforce"))
    p, r = _payload(b, "permit"), _payload(b, "receipt")
    ctx = {"policy": None}

    def codes(tip):
        return [x["code"] for x in rules.receipt_issues({**r, "new_tip_oid": tip, "observed_tip_oid": tip}, p, ctx)]

    assert {"oid32": codes(bytes([7]) * 32), "oid20": codes(bytes([7]) * 20)} == {"oid32": ["E_NEW_TIP_OID"], "oid20": []}


def test_audit7_cli_duplicate_key_pin():
    """The Python CLI on a pin.json with a duplicate key (the JS test/audit-7.test.js counterpart): exit 2, one stderr line naming
    nothing on standard output; the bundle's own pin.json names the duplicate key, a --pin file gets that branch's message (is not
    JSON), as the JS."""
    v = load_json("test", "vectors", "audit-5-parity.json")
    data = bytes.fromhex(v["pin_bytes"]["bytes"]["duplicate_key_root"])
    src = path("conformance", "bundles", v["pin_bytes"]["bundle"])
    env = {**os.environ, "PYTHONPATH": path("python")}

    def run(why, *args):
        r = subprocess.run([sys.executable, "-m", "riftseal_verifier.cli", *args], capture_output=True, text=True, env=env, cwd=path())
        return [r.returncode, r.stdout, len(r.stderr.strip().split("\n")), r.stderr.strip().endswith(why)]

    with tempfile.TemporaryDirectory(prefix="rs-a7-dup-") as tmp:
        d = os.path.join(tmp, "bundle")
        shutil.copytree(src, d)
        with open(os.path.join(d, "pin.json"), "wb") as f:
            f.write(data)
        pf = os.path.join(tmp, "pin.json")
        with open(pf, "wb") as f:
            f.write(data)
        got = {"bundle": run("pin.json: duplicate key", "--bundle", d, "--trust-bundle-pin"),
               "configured": run("pin.json is not JSON", "--bundle", src, "--pin", pf)}
    assert got == {"bundle": [2, "", 1, True], "configured": [2, "", 1, True]}
