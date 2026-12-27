"""fix-041 (MIP 1.2ay MIP-DEF-23): the point of an EC subjectPublicKeyInfo lies on its curve (x509_min.on_curve), otherwise
cose_key_from_spki raises the DerError of the subjectPublicKeyInfo (E_ANCHOR_FORMAT in the token reader). The token-level case with
the same bytes in both verifiers is MIP-CONF-946 of test/fix-041-x509.test.js."""
import base64
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from riftseal_verifier import der
from riftseal_verifier.x509_min import certificate_parts, cose_key_from_spki, on_curve

CA = Path(__file__).resolve().parents[2] / "conformance" / "keys" / "ca"


def _cert_der(name):
    pem = (CA / name).read_text()
    return base64.b64decode("".join(re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S).group(1).split()))


@pytest.mark.parametrize("curve, n", [(ec.SECP256R1(), 32), (ec.SECP384R1(), 48)])
def test_on_curve(curve, n):
    nums = ec.generate_private_key(curve).public_key().public_numbers()
    x, y = nums.x.to_bytes(n, "big"), nums.y.to_bytes(n, "big")
    assert on_curve(n, x, y)
    assert not on_curve(n, x, y[:-1] + bytes([y[-1] ^ 1]))
    assert not on_curve(n, b"\xff" * n, y)
    assert not on_curve(16, x[:16], y[:16])


def test_an_off_curve_certificate_key_is_a_der_error():
    cert = _cert_der("anchor-tsa.cert.pem")
    key = cose_key_from_spki(certificate_parts(der.parse(cert))["spki"])
    point = b"\x04" + key[-2] + key[-3]
    at = cert.index(point)
    bad = cert[:at + len(point) - 1] + bytes([cert[at + len(point) - 1] ^ 1]) + cert[at + len(point):]
    with pytest.raises(der.DerError, match="not on its curve"):
        cose_key_from_spki(certificate_parts(der.parse(bad))["spki"])
