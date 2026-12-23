"""MIP-CONF-867 (schema-1, MIP 1.2as U-196): the spec version in the COSE protected header, the Python side of test/spec-version.test.js.
The header forms of the COSE layer, the verifier's E_SPEC_VERSION_UNSUPPORTED (not E_SCHEMA, the verdict UNKNOWN_PROFILE_VERSION)
for an object and for the bundle format version, and the message text the JS verifier writes (the same string)."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from conftest import path
from riftseal_verifier.cbor import encode
from riftseal_verifier.cose import verify, sig_structure, CoseError
from riftseal_verifier.thumbprint import thumbprint, cose_key_from_public
from riftseal_verifier.spec_version import E_SPEC_VERSION_UNSUPPORTED, unsupported_message
from riftseal_verifier.verifier.bundle import load_bundle_dir
from riftseal_verifier.verifier.core import verify_bundle

KEY = ed25519.Ed25519PrivateKey.generate()
PUB = KEY.public_key()
KID = thumbprint(cose_key_from_public(PUB))
RECEIPT = "application/vnd.riftseal.receipt.v1+cwt"
OTHER = "application/vnd.riftseal.failure-report.v1+cwt"
PAYLOAD = encode({6: 1})


def raw(entries):
    pb = encode(dict(entries))
    return encode([pb, {}, PAYLOAD, KEY.sign(sig_structure(pb, PAYLOAD))])


def test_forms_accepted():
    assert verify(raw([(1, -19), (4, KID), (16, RECEIPT)]), PUB)["spec_version"] is None
    assert verify(raw([(1, -19), (2, ["spec_version"]), (4, KID), (16, RECEIPT), ("spec_version", "1.2ar")]), PUB)["spec_version"] == "1.2ar"
    assert verify(raw([(1, -19), (2, ["spec_version"]), (4, KID), (16, RECEIPT), ("spec_version", "9.9zz")]), PUB)["spec_version"] == "9.9zz"


@pytest.mark.parametrize("entries", [
    [(1, -19), (4, KID), (16, RECEIPT), ("spec_version", "1.2ar")],
    [(1, -19), (2, ["spec_version"]), (4, KID), (16, RECEIPT)],
    [(1, -19), (2, ["other"]), (4, KID), (16, RECEIPT), ("spec_version", "1.2ar")],
    [(1, -19), (2, ["spec_version", "other"]), (4, KID), (16, RECEIPT), ("spec_version", "1.2ar")],
    [(1, -19), (2, []), (4, KID), (16, RECEIPT), ("spec_version", "1.2ar")],
    [(1, -19), (2, ["spec_version"]), (4, KID), (16, RECEIPT), ("spec_version", 12)],
    [(1, -19), (2, ["spec_version"]), (4, KID), (16, RECEIPT), ("spec_version", "")],
    [(1, -19), (4, KID), (16, RECEIPT), ("other", "x")],
    [(1, -19), (2, ["spec_version"]), (4, KID), (16, OTHER), ("spec_version", "1.2ar")],
], ids=["no-crit", "crit-only", "crit-other", "crit-extra", "crit-empty", "not-tstr", "empty", "other-label", "other-object"])
def test_forms_refused(entries):
    with pytest.raises(CoseError) as e:
        verify(raw(entries), PUB)
    assert e.value.code == "E_PROTECTED"


@pytest.mark.parametrize("name,obj,where", [("spec-version-unknown-receipt", "receipt", "the receipt protected header"),
                                            ("spec-version-unknown-pin", "pin", "pin.json"),
                                            ("spec-version-unknown-server-statement", "server-statement", "the server-statement protected header")])
def test_unknown_version_is_unsupported_not_schema(name, obj, where):
    r = verify_bundle(load_bundle_dir(path("conformance", "bundles", name)))
    assert r["exit_code"] == 2 and r["output"]["receipt_verdict"] == "UNKNOWN_PROFILE_VERSION"
    hit = [x for x in r["reasons"] if x["code"] == E_SPEC_VERSION_UNSUPPORTED]
    assert hit and hit[0]["object"] == obj
    # the Python reason message carries the code prefix (its convention); the text after it is the JS message
    msg = hit[0]["message"]
    assert (msg.split(": ", 1)[1] if msg.startswith(E_SPEC_VERSION_UNSUPPORTED + ": ") else msg) == unsupported_message(where, "9.9zz")
    assert [x["code"] for x in r["reasons"]] == [E_SPEC_VERSION_UNSUPPORTED]


def test_shared_text():
    assert unsupported_message("the receipt protected header", "9.9zz") == (
        'unsupported spec version "9.9zz" in the receipt protected header: this verifier knows 1.2ar, 1.2as, 1.2at, 1.2av '
        "(and objects without the field, read as 1.2ar)")


@pytest.mark.parametrize("label,text", [("other", "protected key not allowed: other"), (7, "protected key not allowed: 7")])
def test_foreign_label_text(label, text):
    # the same text as the JS verifier (test/spec-version.test.js): no quotes around a tstr label
    with pytest.raises(CoseError) as e:
        verify(raw([(1, -19), (4, KID), (16, RECEIPT), (label, "x")]), PUB)
    assert e.value.code == "E_PROTECTED" and str(e.value).endswith(": " + text)
