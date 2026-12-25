"""semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the issuerAndSerialNumber sid and its certificate match, the P-384 TSA key and its role limit,
and the minimal X.509 reading (x509_min.py), the pair of the JS test/anchor-tsa.test.js cases MIP-CONF-915…922."""
import base64
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from riftseal_verifier import der
from riftseal_verifier.cbor import encode
from riftseal_verifier.keys import key_entry, pinned_keys, tsa_key_entry
from riftseal_verifier.thumbprint import cose_key_from_public, public_key_from_cose, thumbprint
from riftseal_verifier.x509_min import certificate_parts, cose_key_from_spki

ROOT = Path(__file__).resolve().parents[2]
CA = ROOT / "conformance" / "keys" / "ca"


def _cert_der(name):
    pem = (CA / name).read_text()
    b64 = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S).group(1)
    return base64.b64decode("".join(b64.split()))


def _anchor_tsa_kid():
    return bytes.fromhex(json.loads((ROOT / "conformance" / "keys" / "anchor-tsa.esp256.json").read_text())["kid_hex"])


def test_certificate_parts_and_spki_key():
    parts = certificate_parts(der.parse(_cert_der("anchor-tsa.cert.pem")))
    assert parts["serial"].hex() == "08"
    assert thumbprint(cose_key_from_spki(parts["spki"])) == _anchor_tsa_kid()
    p384 = certificate_parts(der.parse(_cert_der("tsa-p384.cert.pem")))
    key = cose_key_from_spki(p384["spki"])
    assert key[1] == 2 and key[-1] == 2 and len(key[-2]) == 48 and len(key[-3]) == 48
    # the issuer of both is the test CA's subject (byte-equal Names)
    assert parts["issuer"] == p384["issuer"]


def test_unsupported_spki_and_not_a_certificate():
    spki = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert cose_key_from_spki(der.parse(spki)) is None
    with pytest.raises(der.DerError):
        certificate_parts(der.parse(bytes([0x30, 0x03, 0x02, 0x01, 0x01])))


def test_p384_key_only_in_the_tsa_role():
    cose = cose_key_from_public(ec.generate_private_key(ec.SECP384R1()).public_key())
    assert public_key_from_cose(cose) is None
    assert key_entry(cose) is None
    assert tsa_key_entry(cose) is not None and tsa_key_entry(cose).kid == thumbprint(cose)
    with pytest.raises(ValueError, match=r"issuer_keys\[0\] is not a supported COSE_Key"):
        pinned_keys([{"kid": thumbprint(cose).hex(), "cose_key": encode(cose).hex()}], "issuer_keys")
