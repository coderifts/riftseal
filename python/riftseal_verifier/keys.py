"""Kulcsbejegyzések: COSE_Key → nyilvános kulcs és RFC 9679 kid; a pin-fájl kulcslistái."""
from .cbor import decode
from .thumbprint import thumbprint, public_key_from_cose


class KeyEntry:
    __slots__ = ("kid", "cose_key", "key", "extra")

    def __init__(self, kid, cose_key, key, extra=None):
        self.kid, self.cose_key, self.key, self.extra = kid, cose_key, key, extra


def key_entry(cose_key, extra=None):
    key = public_key_from_cose(cose_key)
    if key is None:
        return None
    return KeyEntry(thumbprint(cose_key), cose_key, key, extra)


def pinned_keys(items, label):
    if not isinstance(items, list):
        raise ValueError(f"pin: a(z) {label} lista hiányzik")
    out = []
    for i, e in enumerate(items):
        entry = key_entry(decode(bytes.fromhex(e["cose_key"])))
        if entry is None:
            raise ValueError(f"pin: {label}[{i}] nem támogatott COSE_Key")
        if entry.kid.hex() != e["kid"]:
            raise ValueError(f"pin: {label}[{i}] a kid nem a kulcs RFC 9679 thumbprintje")
        out.append(entry)
    return out


def find_by_kid(entries, kid):
    if not isinstance(kid, bytes):
        return None
    return next((e for e in entries if e.kid == kid), None)
