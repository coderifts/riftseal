"""verifier-sweep-1 (MIP-VER-25): the mutation parity of the two verifiers. The same deterministic mutations as the JS
src/fixtures/mutation-parity.js (xorshift32 from the fixture's seed, every second conformance bundle, per_bundle byte mutations of
its signed objects); every one gives the JS exit code and 5.1 output (its sha256) of test/vectors/mutation-parity.json, within 60 s."""
import hashlib
import os
import time

from conftest import load_json, path
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle

FIXTURE = load_json("test", "vectors", "mutation-parity.json")
# the JS bundle keys and the Python loader's names
OBJECTS = (("receipt", "receipt"), ("permit", "permit"), ("mandate", "mandate"), ("policy", "policy"), ("keyRegister", "key_register"),
           ("countersignature", "countersignature"), ("anchor", "anchor"))
BOUND_S = 60


def generator(seed):
    """xorshift32 (the JS generator): next(n) → an integer from 0 to n − 1."""
    state = [seed & 0xFFFFFFFF]

    def nxt(n):
        x = state[0]
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        state[0] = x
        return x % n
    return nxt


def mutate(data, mode, pos, bit, value):
    if mode == 0:
        m = bytearray(data)
        m[pos] ^= 1 << bit
        return bytes(m)
    if mode == 1:
        return data[:pos]
    return data[:pos] + bytes([value]) + data[pos:]


def test_pinned_mutations():
    """The two mutations of the bug hunt (the receipt's evidence_digest key renamed): the JS verdict, MALFORMED (exit 2)."""
    py = dict(OBJECTS)
    assert [p["bundle"] for p in FIXTURE["pinned"]] == ["approval-short-nonce", "receipt-writer-epoch-revoked"]
    for p in FIXTURE["pinned"]:
        base = load_bundle_dir(path("conformance", "bundles", p["bundle"]))
        key = py[p["object"]]
        r = verify_bundle({**base, key: mutate(base[key], p["mode"], p["pos"], p["bit"], p["value"])})
        sha = None if r["json"] is None else hashlib.sha256(r["json"].encode("utf-8")).hexdigest()
        assert (r["exit_code"], sha) == (p["exit_code"], p["output_sha256"]) == (2, p["output_sha256"]), p["bundle"]


def test_mutation_parity():
    started = time.monotonic()
    nxt = generator(FIXTURE["seed"])
    names = [n for i, n in enumerate(sorted(os.listdir(path("conformance", "bundles")))) if i % 2 == 0]
    assert len(names) == FIXTURE["bundles"]
    got = []
    for name in names:
        base = load_bundle_dir(path("conformance", "bundles", name))
        present = [(js, py) for js, py in OBJECTS if isinstance(base.get(py), bytes) and base[py]]
        for _ in range(FIXTURE["per_bundle"]):
            js, py = present[nxt(len(present))]
            data = base[py]
            m = {"mode": nxt(3), "pos": nxt(len(data)), "bit": nxt(8), "value": nxt(256)}
            r = verify_bundle({**base, py: mutate(data, **m)})
            sha = None if r["json"] is None else hashlib.sha256(r["json"].encode("utf-8")).hexdigest()
            got.append({"bundle": name, "object": js, **m, "exit_code": r["exit_code"], "output_sha256": sha})
    elapsed = time.monotonic() - started
    assert len(got) == len(FIXTURE["mutations"]) >= 700
    diffs = [(g, f) for g, f in zip(got, FIXTURE["mutations"]) if g != f]
    assert diffs == [], diffs[:3]
    assert elapsed < BOUND_S, elapsed
