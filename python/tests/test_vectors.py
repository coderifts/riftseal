"""(a) The test/vectors (RFC 8949 Appendix A, RFC 8785), the RFC 9679 §6 example and the conformance/vectors golden
files, byte-for-byte: the Python layer decodes, encodes, verifies and rejects the same as the JS."""
import hashlib
import json
import os
import struct

import pytest

from conftest import load_json, path
from riftseal_verifier.cbor import decode, encode, CborError
from riftseal_verifier.cose import verify, CoseError
from riftseal_verifier.digest import digest, prefix
from riftseal_verifier.jcs import canonicalize, canonical_bytes, JcsError
from riftseal_verifier.thumbprint import thumbprint, required_params, public_key_from_cose
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle
from riftseal_verifier.anchor import verify_anchor, AnchorError

A = load_json("test", "vectors", "rfc8949-appendix-a.json")["rows"]


@pytest.mark.parametrize("row", [r for r in A if r["supported"]], ids=lambda r: r["diag"][:30])
def test_rfc8949_appendix_a_supported(row):
    b = bytes.fromhex(row["hex"])
    assert encode(decode(b)) == b


@pytest.mark.parametrize("row", [r for r in A if not r["supported"]], ids=lambda r: r["diag"][:30])
def test_rfc8949_appendix_a_rejected(row):
    with pytest.raises(CborError):
        decode(bytes.fromhex(row["hex"]))


def test_rfc8949_counts():
    assert (sum(r["supported"] for r in A), sum(not r["supported"] for r in A)) == (37, 44)


J = load_json("test", "vectors", "rfc8785-examples.json")


def test_rfc8785_sample_bytes_and_sorting():
    assert canonical_bytes(json.loads(J["sample"]["input_json"]), integers_only=False).hex() == J["utf8"]["hex"]
    text = canonicalize(J["sorting"]["values"], integers_only=False)
    pos = [text.index(json.dumps(s, ensure_ascii=False)) for s in J["sorting"]["expected_order"]]
    assert pos == sorted(pos)


@pytest.mark.parametrize("s", J["number_samples"], ids=lambda s: s["ieee754"])
def test_rfc8785_numbers(s):
    x = struct.unpack(">d", bytes.fromhex(s["ieee754"]))[0]
    if s["json"] is None:
        with pytest.raises(JcsError):
            canonicalize(x, integers_only=False)
    else:
        assert canonicalize(x, integers_only=False) == s["json"]


def test_jcs_strict_mode():
    assert canonicalize({"b": 1, "a": [0, 9007199254740991]}) == '{"a":[0,9007199254740991],"b":1}'
    for bad in (4.5, 9007199254740992, "\udead"):
        with pytest.raises(JcsError):
            canonicalize(bad)


def test_rfc9679_section6_example():
    # RFC 9679 §6 (https://www.rfc-editor.org/rfc/rfc9679.txt): the CBOR of the required parameters and the thumbprint
    x = bytes.fromhex("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d")
    y = bytes.fromhex("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")
    key = {1: 2, -1: 1, -2: x, -3: y, 2: bytes.fromhex("496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec")}
    assert encode(required_params(key)).hex().upper() == (
        "A40102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D"
        "2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C")
    assert thumbprint(key).hex() == "496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec"


def test_digest_prefix_vectors():
    v = load_json("conformance", "vectors", "digest-prefix.v1.json")
    for c in v["cases"]:
        assert prefix(c["kind"]).hex() == c["prefix_hex"]
        assert digest(c["kind"], bytes.fromhex(c["preimage_hex"])).hex() == c["digest_hex"]


# schema-2 (1.2as U-197): the same file list as the JS test/fixtures.test.js (every *.v1.json but the digest-prefix and verifier-output
# vectors) and the same cases: an unsigned file runs its valid re-encoding (its invalid cases are the sealer's), a signed file its valid
# case, its chain elements and every invalid case but the `hook` layer (the hook-config mode-switch rules, test/mip12ap-sealer-hook.test.js)
VECTORS = sorted(f for f in os.listdir(path("conformance", "vectors"))
                 if f.endswith(".v1.json") and f not in ("digest-prefix.v1.json", "verifier-output.v1.json"))
VECTOR_CASES = 247  # the JS test/fixtures.test.js VECTOR_CASES (schema-4: + the key change vector)


def _public(key_file):
    jwk = load_json(key_file)["jwk"]
    from base64 import urlsafe_b64decode as d
    def b(s):
        return d(s + "=" * (-len(s) % 4))
    if jwk["kty"] == "OKP":
        return public_key_from_cose({1: 1, -1: 6, -2: b(jwk["x"])})
    return public_key_from_cose({1: 2, -1: 1, -2: b(jwk["x"]), -3: b(jwk["y"])})


SLOT = {"policy": "policy", "mandate": "mandate", "key-register": "key_register", "revocation-snapshot": "revocation_snapshot",
        "permit": "permit", "receipt": "receipt", "countersignature": "countersignature"}


def _plan():
    """(file, kind, case) per vector case, in file order; kind: reencode, valid, chain, invalid."""
    out = []
    for f in VECTORS:
        doc = load_json("conformance", "vectors", f)
        if doc.get("form") == "anchor":  # schema-3 (1.2as U-198): the MIP-OBJ-28 anchor
            out.append((doc, "anchor", doc["valid"]))
            out.extend((doc, "anchor-invalid", c) for c in doc["invalid"])
            continue
        if doc.get("signed") is False:
            out.append((doc, "reencode", doc["valid"]))
            continue
        out.append((doc, "valid", doc["valid"]))
        out.extend((doc, "chain", c) for c in doc.get("chain", []))
        out.extend((doc, "invalid", c) for c in doc["invalid"] if c["expect"]["layer"] != "hook")
    return out


PLAN = _plan()


def test_vector_file_list_and_case_count():
    assert len(VECTORS) == 24
    assert len(PLAN) == VECTOR_CASES


@pytest.mark.parametrize("doc,kind,case", PLAN, ids=[f"{d['vector']}:{k}:{c['name']}" for d, k, c in PLAN])
def test_conformance_vector(doc, kind, case):
    if kind in ("anchor", "anchor-invalid"):
        src = doc["anchor_source"]
        sources = [{"kind": src["kind"], "name": src["name"], "public_key": decode(bytes.fromhex(src["cose_key_hex"]))}]
        sig = bytes.fromhex(doc["valid"]["receipt_signature_hex"])
        if kind == "anchor":
            a = verify_anchor(bytes.fromhex(case["hex"]), sig, sources)
            assert (a["root"].hex(), a["tree_size"], a["time"], a["source"]) == (case["root_hex"], case["tree_size"], case["time"], "log-test")
        else:
            with pytest.raises(AnchorError) as ex:
                verify_anchor(bytes.fromhex(case["hex"]), sig, sources)
            assert ex.value.code == case["expect"]["code"], case["name"]
        return
    if kind == "reencode":
        b = bytes.fromhex(case["hex"])
        assert encode(decode(b)) == b
        return
    key = _public(doc["signer"]["key_file"])
    if kind == "valid":
        v = verify(bytes.fromhex(case["hex"]), key, expected_typ=doc["typ"])
        assert v["payload"].hex() == case["payload_hex"]
        assert isinstance(decode(v["payload"]), dict)
        assert hashlib.sha256(prefix("input") + bytes.fromhex(case["hex"])).hexdigest() == case["digests"]["input"]
        return
    if kind == "chain":
        assert isinstance(decode(verify(bytes.fromhex(case["hex"]), key, expected_typ=doc["typ"])["payload"]), dict)
        return
    e = case["expect"]
    data = bytes.fromhex(case["hex"])
    k = _public(_key_file(e["verifyKey"])) if e.get("verifyKey") else key
    if e["layer"] == "cose":
        with pytest.raises(CoseError) as ex:
            verify(data, k, expected_typ=e.get("expectedTyp"))
        assert ex.value.code == e["code"], case["name"]
    elif e["layer"] == "cbor":
        payload = verify(data, k, expected_typ=doc["typ"])["payload"]
        with pytest.raises(CborError) as ex:
            decode(payload)
        assert ex.value.code == e["code"], case["name"]
    else:
        assert e["layer"] == "verifier"
        # schema-4 (1.2at U-200): a case may name its own bundle; the key change vector's bytes go into its key-change.0.cose
        bundle = load_bundle_dir(path("conformance", "bundles", e.get("bundle", "valid-request.v1")))
        if doc["vector"] == "key-status-snapshot":
            bundle["key_status_snapshots"] = [data] + bundle["key_status_snapshots"][1:]
        elif doc["vector"] == "key-change":
            bundle["key_changes"] = [data] + bundle["key_changes"][1:]
        else:
            bundle[SLOT[doc["vector"]]] = data
        r = verify_bundle(bundle)
        assert any(x["code"] == e["code"] for x in r["reasons"]), (case["name"], r["reasons"])
        assert r["exit_code"] == e["exit"], case["name"]


def _key_file(name):
    files = {"owner": "owner-signing.ed25519.json", "issuer": "issuer-signing.ed25519.json"}
    return f"conformance/keys/{files[name]}"
