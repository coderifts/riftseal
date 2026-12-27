"""fix-041 (MIP 1.2ay MIP-VER-34): sidecar_field never raises out of the verifier. Every failure to decode the sidecar's payload is
E_SIDECAR, also an exception the CBOR decoder is not expected to raise (before fix-041 only CborError and ValueError were caught); and
a bool receipt_seq on the receipt's side is no integer (False and 0 matched before). The cross-language cases are MIP-CONF-942 and
MIP-CONF-943 of test/fix-041-sidecar.test.js, which runs this verifier on the same bytes."""
from types import SimpleNamespace

import pytest

from riftseal_verifier.cbor import encode
from riftseal_verifier.verifier import sidecar as S
from riftseal_verifier.verifier.objects import State

JTI = bytes(16)
RECEIPT_BYTES = b"\xa0"


def _receipt(seq):
    return SimpleNamespace(structural=False, entry=SimpleNamespace(key=None), payload={"permit_ref": {"jti": JTI}, "receipt_seq": seq},
                           payload_bytes=RECEIPT_BYTES)


def _payload(seq):
    p = {"format": S.SIDECAR_FORMAT, "jti": JTI, "receipt_core_digest": S.digest("receipt-core", RECEIPT_BYTES), "receipt_seq": seq}
    p.update({k: None for k in S.EVIDENCE_FIELDS})
    return encode(p)


@pytest.mark.parametrize("exc", [RecursionError, IndexError, TypeError, OverflowError, MemoryError, KeyError])
def test_every_decode_failure_of_the_payload_is_e_sidecar(monkeypatch, exc):
    monkeypatch.setattr(S, "verify", lambda data, key, expected_typ: {"payload": b"\x00"})

    def boom(_):
        raise exc("decoder")

    monkeypatch.setattr(S, "decode", boom)
    f = S.sidecar_field(State(None, None), b"sidecar", _receipt(0))
    assert (f["status"], f["code"], f["evidence"]) == ("invalid", "E_SIDECAR", None)


@pytest.mark.parametrize("receipt_seq, sidecar_seq, status", [
    (0, 0, "valid"), (False, 0, "invalid"), (0, False, "invalid"), (True, True, "invalid"), (True, 1, "invalid"), (1, True, "invalid"),
])
def test_receipt_seq_matches_only_as_integers(monkeypatch, receipt_seq, sidecar_seq, status):
    monkeypatch.setattr(S, "verify", lambda data, key, expected_typ: {"payload": _payload(sidecar_seq)})
    f = S.sidecar_field(State(None, None), b"sidecar", _receipt(receipt_seq))
    assert f["status"] == status
    assert f["code"] == (None if status == "valid" else "E_SIDECAR")
