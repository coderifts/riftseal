"""Loads a bundle: from a directory (fixed file names) or from individually given paths."""
import json
import os
import re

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
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_bundle_dir(directory):
    b = {}
    for k, name in FILES.items():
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
