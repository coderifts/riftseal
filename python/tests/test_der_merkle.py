"""The Python DER reader and Merkle layer: rejections matching the JS side's own vectors, and the consistency proof."""
import hashlib

import pytest

from riftseal_verifier import der
from riftseal_verifier.merkle import leaf_hash, node_hash, root_from_inclusion, verify_consistency


def h(s):
    return bytes.fromhex(s.replace(" ", ""))


@pytest.mark.parametrize("data,code", [
    ("3080020100 0000", "E_DER_INDEFINITE"), ("04810101", "E_DER_LENGTH"), ("0482000101", "E_DER_LENGTH"),
    ("02010000", "E_DER_TRAILING"), ("3004020100", "E_DER_TRUNCATED"), ("300402030101", "E_DER_TRUNCATED"),
])
def test_der_rejects_non_der(data, code):
    with pytest.raises(der.DerError) as e:
        der.parse(h(data))
    assert e.value.code == code


def _nested(levels):
    # release-021-1: `levels` nested SEQUENCEs (the outer one is level 1)
    b = b"\x30\x00"
    for _ in range(levels - 1):
        n = len(b)
        length = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        b = b"\x30" + length + b
    return b


def test_der_nesting_limit():
    assert der.MAX_DEPTH == 32
    n, depth = der.parse(_nested(32)), 1
    while n.children:
        n, depth = n.children[0], depth + 1
    assert depth == 32
    for levels in (33, 5000):
        with pytest.raises(der.DerError) as e:
            der.parse(_nested(levels))
        assert e.value.code == "E_DER_UNEXPECTED"
        assert "nesting deeper than 32 levels" in e.value.message


def test_der_values():
    assert der.integer(der.parse(h("0202ff7f"))) == -129
    with pytest.raises(der.DerError):
        der.integer(der.parse(h("0202007f")))
    assert der.oid(der.parse(h("06092a864886f70d010702"))) == "1.2.840.113549.1.7.2"
    assert der.boolean(der.parse(h("0101ff"))) is True
    assert der.time(der.parse(bytes([0x18, 15]) + b"20261111000000Z")) == 1794355200
    assert der.time(der.parse(bytes([0x17, 13]) + b"261111000000Z")) == 1794355200
    with pytest.raises(der.DerError):
        der.time(der.parse(bytes([0x18, 15]) + b"20260230000000Z"))


def _mth(leaves):
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _path(m, leaves[:k]) + [_mth(leaves[k:])] if m < k else _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


def _proof(m, leaves, b=True):
    if m == len(leaves):
        return [] if b else [_mth(leaves)]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _proof(m, leaves[:k], b) + [_mth(leaves[k:])] if m <= k else _proof(m - k, leaves[k:], False) + [_mth(leaves[:k])]


def test_merkle_inclusion_and_consistency_up_to_16():
    pairs = 0
    for n in range(1, 17):
        leaves = [hashlib.sha256(f"leaf-{i}".encode()).digest() for i in range(n)]
        root = _mth(leaves)
        for i in range(n):
            assert root_from_inclusion(leaf_hash(leaves[i]), i, n, _path(i, leaves)) == root
        for m in range(1, n):
            assert verify_consistency(m, n, _mth(leaves[:m]), root, _proof(m, leaves))
            pairs += 1
    assert pairs == 120
    leaves = [hashlib.sha256(f"leaf-{i}".encode()).digest() for i in range(7)]
    assert not verify_consistency(3, 7, _mth(leaves[:2]), _mth(leaves), _proof(3, leaves))
    assert not verify_consistency(3, 7, _mth(leaves[:3]), _mth(leaves), [])
