"""Loads a bundle: from a directory (fixed file names) or from individually given paths."""
import os
import re

from ..json_bytes import JsonBytesError, parse_json_bytes

FILES = {
    "receipt": "receipt.cbor", "permit": "permit.cbor", "mandate": "mandate.cbor", "policy": "policy.cbor",
    "key_register": "key-register.cbor", "revocation_snapshot": "revocation-snapshot.cbor",
    "countersignature": "countersignature.cbor", "anchor": "anchor.cbor", "log_consistency": "log-consistency.cbor",
    "failure_report": "failure-report.cbor",
    "consume_leaf": "consume-leaf.cbor",
    "writer_baseline": "writer-baseline.cose",  # schema-3 (1.2as U-198): optional owner-signed writer baseline
    "pin": "pin.json", "as_of": "as-of.json",
}
LISTS = {"key_status_snapshots": "key-status-snapshot", "server_statements": "server-statement", "mandate_history": "mandate-history",
         "key_changes": "key-change"}  # schema-4 (1.2at U-200): the owner key change objects, key-change.<generation>.cose
LIST_EXT = {"key_changes": "cose"}


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _json(path):
    """audit-5 (M19): pin.json and as-of.json by the strict reading of json_bytes (UTF-8, no NaN or Infinity), as the JS loader."""
    try:
        return parse_json_bytes(_read(path))
    except JsonBytesError as e:
        raise JsonBytesError(f"{path}: {e}") from None


_NO_PIN = object()


def load_bundle_dir(directory, pin=_NO_PIN):
    """recovery-pin-1b (U-203): with `pin` (the configured pin, the --pin file's content) that is the bundle's pin and the directory's
    pin.json is not read."""
    b = {} if pin is _NO_PIN else {"pin": pin}
    for k, name in FILES.items():
        if k == "pin" and pin is not _NO_PIN:
            continue
        p = os.path.join(directory, name)
        if os.path.exists(p):
            b[k] = _json(p) if name.endswith(".json") else _read(p)
    names = os.listdir(directory)
    for k, prefix in LISTS.items():
        rx = re.compile(rf"^{re.escape(prefix)}\.(\d+)\.{LIST_EXT.get(k, 'cbor')}$")
        hits = sorted(((int(m.group(1)), n) for n in names for m in [rx.match(n)] if m))
        b[k] = [_read(os.path.join(directory, n)) for _, n in hits]
    return b


def load_bundle_paths(paths):
    b = {}
    for k, v in paths.items():
        if v is None:
            continue
        if k in LISTS:
            b[k] = [_read(x) for x in v]
        else:
            b[k] = _json(v) if k in ("pin", "as_of") else _read(v)
    return b


# receipt-ref-2 (D10, MIP 1.2at U-201): the bundle as one file, bundle.cbor (the JS src/verifier/bundle-file.js): the deterministic CBOR
# map from the bundle directory's file names (tstr) to their bytes (bstr), pin.json and as-of.json as their bytes. load_bundle_file gives
# the same bundle as load_bundle_dir of the directory with the same files; a name outside the bundle's names, a value that is not a bstr,
# or a JSON element that is not JSON is refused (BundleFileError).
BUNDLE_FILE_NAME = "bundle.cbor"


class BundleFileError(ValueError):
    pass


def _list_patterns():
    return [(k, re.compile(rf"^{re.escape(prefix)}\.(\d+)\.{LIST_EXT.get(k, 'cbor')}$")) for k, prefix in LISTS.items()]


def load_bundle_file(data, pin=_NO_PIN):
    """The bundle from the bytes (or the path) of a bundle.cbor. recovery-pin-1b (U-203): with `pin` (the configured pin) that is the
    bundle's pin and the pin.json entry is not parsed."""
    from ..cbor import decode, CborError
    if isinstance(data, str):
        data = _read(data)
    try:
        m = decode(data)
    except CborError as e:
        raise BundleFileError(f"{BUNDLE_FILE_NAME} is not deterministic CBOR ({e})") from None
    if not isinstance(m, dict):
        raise BundleFileError(f"{BUNDLE_FILE_NAME} is not a CBOR map of the bundle file names to their bytes")
    fixed = {name: k for k, name in FILES.items()}
    patterns = _list_patterns()
    for name, value in m.items():
        if not isinstance(name, str) or not (name in fixed or any(rx.match(name) for _, rx in patterns)):
            raise BundleFileError(f"{BUNDLE_FILE_NAME}: {name if isinstance(name, str) else 'a key that is not a tstr'} is not a bundle file name")
        if not isinstance(value, bytes):
            raise BundleFileError(f"{BUNDLE_FILE_NAME}: the value of {name} is not a bstr")
    b = {} if pin is _NO_PIN else {"pin": pin}
    for name, value in m.items():
        if name in fixed:
            if fixed[name] == "pin" and pin is not _NO_PIN:
                continue
            if name.endswith(".json"):
                try:
                    b[fixed[name]] = parse_json_bytes(value)
                except JsonBytesError:
                    raise BundleFileError(f"{BUNDLE_FILE_NAME}: {name} is not JSON") from None
            else:
                b[fixed[name]] = value
    for k, rx in patterns:
        hits = sorted((int(mm.group(1)), v) for n, v in m.items() for mm in [rx.match(n)] if mm)
        b[k] = [v for _, v in hits]
    return b
