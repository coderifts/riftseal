"""The Python CLI (riftseal-verify): --help, --bundle, individual flags, --as-of, --out and the 5.1 exit codes. recovery-pin-1b (U-203):
the conformance bundles are published test material judged with their own pin.json, so the bundle runs pass --trust-bundle-pin."""
import os
import subprocess
import sys

from conftest import load_json, path

GOLDEN = load_json("conformance", "vectors", "verifier-output.v1.json")


def run(*args):
    env = {**os.environ, "PYTHONPATH": path("python")}
    return subprocess.run([sys.executable, "-m", "riftseal_verifier.cli", *args], capture_output=True, text=True, env=env, cwd=path())


def bundle(name):
    return path("conformance", "bundles", name)


def test_help_lists_flags_and_exit_codes():
    r = run("--help")
    assert r.returncode == 0
    for s in ("--bundle", "--receipt", "--as-of", "--out", "--pin", "--key-status-snapshot", "--log-consistency",
              "0  VALID", "1  INVALID", "2  not assessable", "3  —"):
        assert s in r.stdout, s


def test_bundle_valid_matches_golden():
    r = run("--bundle", bundle("valid.v1"), "--trust-bundle-pin")
    assert r.returncode == 0
    assert r.stdout == GOLDEN["output_jcs"]


def test_individual_flags_and_out(tmp_path):
    d = bundle("valid.v1")
    lists = []
    for prefix, flag in (("key-status-snapshot", "--key-status-snapshot"), ("server-statement", "--server-statement")):
        for n in sorted(x for x in os.listdir(d) if x.startswith(prefix + ".")):
            lists += [flag, os.path.join(d, n)]
    out = tmp_path / "out.json"
    r = run("--receipt", os.path.join(d, "receipt.cbor"), "--permit", os.path.join(d, "permit.cbor"),
            "--mandate", os.path.join(d, "mandate.cbor"), "--policy", os.path.join(d, "policy.cbor"),
            "--key-register", os.path.join(d, "key-register.cbor"), "--revocation-snapshot", os.path.join(d, "revocation-snapshot.cbor"),
            "--countersignature", os.path.join(d, "countersignature.cbor"), "--anchor", os.path.join(d, "anchor.cbor"),
            "--pin", os.path.join(d, "pin.json"), *lists, "--as-of", "1794355400:anchored", "--out", str(out))
    assert r.returncode == 0, r.stderr
    assert r.stdout == ""
    assert out.read_text(encoding="utf-8") == GOLDEN["output_jcs"]


def test_exit_codes():
    assert run("--bundle", bundle("issuer-key-revoked"), "--trust-bundle-pin").returncode == 1
    assert run("--bundle", bundle("receipt-tagged-cose"), "--trust-bundle-pin").returncode == 2
    r3 = run("--bundle", bundle("as-of-missing"), "--trust-bundle-pin")
    assert r3.returncode == 3 and r3.stdout == ""
    assert run("--bundle", bundle("valid.v1"), "--trust-bundle-pin", "--as-of", "yesterday").returncode == 2
    assert run("--no-such-flag").returncode == 2


def test_exit_2_for_what_is_not_a_verdict(monkeypatch, capsys):
    """verifier-sweep-1: exit 1 is the INVALID verdict alone; an --out that cannot be written and an exception that is not a verdict
    are exit 2 with one stderr line (the --out text the JS one), nothing on stdout."""
    assert run("--bundle", bundle("issuer-key-revoked"), "--trust-bundle-pin").returncode == 1
    out = run("--bundle", bundle("valid.v1"), "--trust-bundle-pin", "--out", "/nonexistent-riftseal-dir/out.json")
    assert (out.returncode, out.stdout) == (2, "")
    assert out.stderr.endswith("\nriftseal-verify: cannot write the output to /nonexistent-riftseal-dir/out.json (ENOENT)\n")
    from riftseal_verifier import cli

    def throws(*_a, **_k):
        raise TypeError("injected: the verdict throws")
    monkeypatch.setattr(cli, "judge_with_pin", throws)
    assert cli.main(["--bundle", bundle("valid.v1"), "--trust-bundle-pin"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.endswith("riftseal-verify: not assessable, an internal error (TypeError: injected: the verdict throws)\n")
