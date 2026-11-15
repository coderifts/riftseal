"""Key entries: COSE_Key to public key and RFC 9679 kid; the key lists of the pin file."""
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
        raise ValueError(f"pin: the {label} list is missing")
    out = []
    for i, e in enumerate(items):
        entry = key_entry(decode(bytes.fromhex(e["cose_key"])))
        if entry is None:
            raise ValueError(f"pin: {label}[{i}] is not a supported COSE_Key")
        if entry.kid.hex() != e["kid"]:
            raise ValueError(f"pin: {label}[{i}] kid is not the RFC 9679 thumbprint of the key")
        out.append(entry)
    return out


def find_by_kid(entries, kid):
    if not isinstance(kid, bytes):
        return None
    return next((e for e in entries if e.kid == kid), None)
