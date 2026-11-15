"""RFC 6962 / RFC 9162 SHA-256 Merkle tree: leaf = SHA-256(0x00 ‖ d), inner node = SHA-256(0x01 ‖ left ‖ right);
inclusion (RFC 9162 §2.1.3.2) and consistency (RFC 9162 §2.1.4.2) checks."""
import hashlib


def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


SAFE = (1 << 53) - 1  # the Number.isSafeInteger limit of the JS reference: a larger size is an invalid proof


def _is_uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= SAFE


def root_from_inclusion(leaf, leaf_index, tree_size, path):
    """The root from the leaf hash, the index, the size and the path; None for an invalid proof."""
    if not (_is_uint(leaf_index) and _is_uint(tree_size)) or leaf_index >= tree_size or not isinstance(path, list):
        return None
    fn, sn, r = leaf_index, tree_size - 1, leaf
    for p in path:
        if not isinstance(p, bytes) or len(p) != 32 or sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_consistency(first, second, first_hash, second_hash, path):
    """True if the tree of size `first` is a prefix of the tree of size `second` (RFC 9162 §2.1.4.2)."""
    if not (_is_uint(first) and _is_uint(second)) or first == 0 or first >= second:
        return False
    if not isinstance(path, list) or not path or not all(isinstance(p, bytes) and len(p) == 32 for p in path):
        return False
    p = [first_hash] + path if first & (first - 1) == 0 else list(path)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0
