"""Key entries: COSE_Key to public key and RFC 9679 kid; the key lists of the pin file."""
import re

from .cbor import decode
from .thumbprint import thumbprint, public_key_from_cose, tsa_public_key_from_cose


class KeyEntry:
    __slots__ = ("kid", "cose_key", "key", "extra")

    def __init__(self, kid, cose_key, key, extra=None):
        self.kid, self.cose_key, self.key, self.extra = kid, cose_key, key, extra


def key_entry(cose_key, extra=None):
    key = public_key_from_cose(cose_key)
    if key is None:
        return None
    return KeyEntry(thumbprint(cose_key), cose_key, key, extra)


def tsa_key_entry(cose_key):
    """semakor-b-2: the key entry of a TSA key (tsa_public_key_from_cose: also P-384), or None; the JS tsaKeyEntry."""
    key = tsa_public_key_from_cose(cose_key)
    if key is None:
        return None
    return KeyEntry(thumbprint(cose_key), cose_key, key)


# audit-5 (M19): a hex string of whole bytes, either case (the pin's hex list rule); no prefix, no whitespace, not empty
HEX_BYTES = re.compile(r"(?:[0-9a-fA-F]{2})+")


def pinned_keys(items, label):
    """The pin-file key list → key entries (the JS pinnedKeys): an entry is an object, its cose_key a HEX_BYTES string
    (bytes.fromhex alone would take whitespace), the kid the thumbprint; each refusal with the JS message."""
    if not isinstance(items, list):
        raise ValueError(f"pin: the {label} list is missing")
    out = []
    for i, e in enumerate(items):
        if not isinstance(e, dict):
            raise ValueError(f"pin: {label}[{i}] is not an object with kid and cose_key")
        if not isinstance(e.get("cose_key"), str) or not HEX_BYTES.fullmatch(e["cose_key"]):
            raise ValueError(f"pin: {label}[{i}].cose_key is not a hex string of whole bytes")
        entry = key_entry(decode(bytes.fromhex(e["cose_key"])))
        if entry is None:
            raise ValueError(f"pin: {label}[{i}] is not a supported COSE_Key")
        if entry.kid.hex() != e.get("kid"):
            raise ValueError(f"pin: {label}[{i}] kid is not the RFC 9679 thumbprint of the key")
        out.append(entry)
    return out


def find_by_kid(entries, kid):
    if not isinstance(kid, bytes):
        return None
    return next((e for e in entries if e.kid == kid), None)
