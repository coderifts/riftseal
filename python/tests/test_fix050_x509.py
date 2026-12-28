"""fix-050 (MIP 1.2ba MIP-DEF-23, review-041): an EC subjectPublicKeyInfo point that is not the uncompressed 0x04 form (0x00, 0x02,
0x03 with the full length) raises the DerError of the subjectPublicKeyInfo, as a point off its curve does (E_ANCHOR_FORMAT in the token
reader). The token-level case with the same bytes in both verifiers is MIP-CONF-967 of test/fix-050-review041.test.js."""
import base64
import re
from pathlib import Path

import pytest

from riftseal_verifier import der
from riftseal_verifier.x509_min import certificate_parts, cose_key_from_spki

CA = Path(__file__).resolve().parents[2] / "conformance" / "keys" / "ca"


def _cert_der(name):
    pem = (CA / name).read_text()
    return base64.b64decode("".join(re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S).group(1).split()))


@pytest.mark.parametrize("prefix", [0x00, 0x02, 0x03])
def test_a_point_not_in_the_uncompressed_form_is_a_der_error(prefix):
    cert = _cert_der("anchor-tsa.cert.pem")
    key = cose_key_from_spki(certificate_parts(der.parse(cert))["spki"])
    point = b"\x04" + key[-2] + key[-3]
    at = cert.index(point)
    bad = cert[:at] + bytes([prefix]) + cert[at + 1:]
    with pytest.raises(der.DerError, match="not the uncompressed form"):
        cose_key_from_spki(certificate_parts(der.parse(bad))["spki"])
