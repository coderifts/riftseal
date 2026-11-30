"""audit-5-parity (MIP 1.2at U-214): the Python verifier gives the verdicts of test/vectors/audit-5-parity.json, which the JS reference
gives too (test/audit-5-parity.test.js reads the same file): H11 the RFC 3161 token of receipt header 270 and the anchor source list,
M19 the pin key list hex and the JSON bytes of a pin, M20 the chain depth, and the JCS number form (RFC 8785 §3.2.2.3). The new
names are imported inside their tests, so that on a tree without them each test fails on its own value."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from conftest import load_json, path
from riftseal_verifier.anchor import AnchorError
from riftseal_verifier.anchor_tsa import verify_tsa_token
from riftseal_verifier.cbor import decode
from riftseal_verifier.jcs import canonicalize
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle
from riftseal_verifier.verifier.pin_source import judge_with_pin, load_with_pin
from riftseal_verifier.verifier.status import newest_of_chain

V = load_json("test", "vectors", "audit-5-parity.json")
_MISSING = object()


def _sha(s):
    return None if s is None else hashlib.sha256(s.encode("utf-8")).hexdigest()


def _verdict(bundle):
    try:
        r = verify_bundle(bundle)
    except Exception as e:  # noqa: BLE001 -- the escape is the measured value
        return {"escaped": type(e).__name__}
    return {"exit": r["exit_code"], "output_sha256": _sha(r["json"]),
            "reasons": [{"object": x["object"], "code": x["code"], "message": x["message"]} for x in r["reasons"]]}


def test_h11_tsa_token_and_source_list():
    tsa_dir = path("conformance", "bundles", V["tsa"]["bundle"])
    with open(os.path.join(tsa_dir, "policy.cbor"), "rb") as f:
        policy = decode(decode(f.read())[2])
    sources = {"policy": policy["anchor_sources"], "empty_list": [], "null": None, "missing": _MISSING, "map": {"kind": "tsa"},
               "text": "tsa", "integer": 7}
    assert list(sources) == V["tsa"]["sources"]
    sig = bytes.fromhex(V["tsa"]["signature_field_hex"])
    got = {}
    for tn, th in V["tsa"]["tokens"].items():
        for sn, sv in sources.items():
            try:
                verify_tsa_token(bytes.fromhex(th), sig, None if sv is _MISSING else sv)
                got[f"{tn}/{sn}"] = "ok"
            except AnchorError as e:
                got[f"{tn}/{sn}"] = e.code
            except Exception as e:  # noqa: BLE001 -- the escape is the measured value
                got[f"{tn}/{sn}"] = f"escaped {type(e).__name__}"
    assert got == V["tsa"]["direct"]


def test_h11_receipt_header_270_variants():
    tsa_dir = path("conformance", "bundles", V["tsa"]["bundle"])
    got = {name: _verdict({**load_bundle_dir(tsa_dir), "receipt": bytes.fromhex(h)}) for name, h in V["tsa"]["receipts"].items()}
    assert got == V["tsa"]["bundles"]


def test_m19_pin_key_list():
    d = path("conformance", "bundles", V["pins"]["bundle"])
    got = {}
    for name, e in V["pins"]["entries"].items():
        b = load_bundle_dir(d)
        lst = list(b["pin"][V["pins"]["field"]])
        lst[V["pins"]["index"]] = e
        got[name] = _verdict({**b, "pin": {**b["pin"], V["pins"]["field"]: lst}})
    assert got == V["pins"]["expected"]


def _one(directory, pin_path, trust):
    try:
        bundle, source = load_with_pin(directory, None, pin_path, trust)
    except (OSError, ValueError):
        return {"loaded": False}
    r = judge_with_pin(bundle, source)
    return {"loaded": True, "exit": r["exit_code"], "output_sha256": _sha(r["json"])}


def test_m19_pin_json_bytes():
    d = path("conformance", "bundles", V["pin_bytes"]["bundle"])
    tmp = tempfile.mkdtemp(prefix="rs-a5-pin-")
    try:
        got = {}
        for name, h in V["pin_bytes"]["bytes"].items():
            pf = os.path.join(tmp, f"{name}.json")
            with open(pf, "wb") as f:
                f.write(bytes.fromhex(h))
            dd = os.path.join(tmp, f"dir-{name}")
            shutil.copytree(d, dd)
            with open(os.path.join(dd, "pin.json"), "wb") as f:
                f.write(bytes.fromhex(h))
            got[name] = {"configured": _one(d, pf, False), "bundle": _one(dd, None, True)}
        assert got == V["pin_bytes"]["expected"]
    finally:
        shutil.rmtree(tmp)


def test_m19_json_nesting_bound():
    from riftseal_verifier.json_bytes import JSON_MAX_DEPTH, JsonBytesError, parse_json_bytes
    assert JSON_MAX_DEPTH == 512
    nested = lambda n: ("[" * n + "]" * n).encode()  # noqa: E731
    for n in (200000, 513):
        try:
            parse_json_bytes(nested(n))
            raise AssertionError(f"{n} deep was read")
        except JsonBytesError as e:
            assert "nested deeper than 512" in str(e)
    assert isinstance(parse_json_bytes(nested(512)), list)
    assert parse_json_bytes(b'{"a":"[[[["}') == {"a": "[[[["}


def _reference_depth(by_id, e):
    seen, n = set(), 0
    while e is not None and e["id"] not in seen:
        seen.add(e["id"])
        n += 1
        e = by_id.get(e["previous"]) if e["previous"] is not None else None
    return n


def test_m20_chain_shapes_and_random_graphs():
    from riftseal_verifier.verifier.status import chain_depths
    for name, c in V["chains"].items():
        newest, by_id = newest_of_chain(c["elements"])
        assert newest["id"] == c["newest"], name
        assert chain_depths(by_id) == c["depths"], name
    state = [20261130]

    def nxt(n):
        x = state[0]
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        state[0] = x
        return x % n
    for g in range(300):
        n = 1 + nxt(12)
        els = [{"id": f"n{i}", "previous": None if nxt(4) == 0 else f"n{nxt(n + 1)}", "own": nxt(3) == 0} for i in range(n)]
        by_id = {}
        for e in els:
            if e["id"] not in by_id or e["own"]:
                by_id[e["id"]] = e
        assert chain_depths(by_id) == {e["id"]: _reference_depth(by_id, e) for e in by_id.values()}, g


BOUND_S = 10


def test_m20_chain_of_100000_in_bounded_time():
    """In a child process with a timeout (the quadratic walk took 50 s at 20 000 elements, so it is stopped, not waited for)."""
    code = ("import sys, json; sys.path.insert(0, sys.argv[1]); from riftseal_verifier.verifier.status import newest_of_chain; "
            "n = int(sys.argv[2]); els = [{'id': f'e{i}', 'previous': None if i == 0 else f'e{i-1}', 'own': False} for i in range(n)]; "
            "print(newest_of_chain(els)[0]['id'])")
    n = V["chain_depth"]
    try:
        r = subprocess.run([sys.executable, "-c", code, path("python"), str(n)], capture_output=True, text=True, timeout=BOUND_S)
        got = r.stdout.strip() or r.stderr.strip().split("\n")[-1]
    except subprocess.TimeoutExpired:
        got = f"not done in {BOUND_S} s"
    assert got == f"e{n - 1}"


def test_jcs_number_sweep():
    def run(v, io):
        try:
            return canonicalize(v, integers_only=io)
        except ValueError as e:
            return {"error": getattr(e, "code", type(e).__name__)}
    for c in V["jcs"]:
        v = float(c["special"].lower().replace("infinity", "inf")) if "special" in c else json.loads(c["text"])
        assert {"strict": run(v, True), "full": run(v, False), "in_array": run([v], False)} == \
            {"strict": c["strict"], "full": c["full"], "in_array": c["in_array"]}, c["name"]
