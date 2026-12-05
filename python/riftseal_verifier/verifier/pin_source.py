"""recovery-pin-1b (MIP 1.2at U-203, MIP-DEF-21; the JS src/verifier/pin-source.js): where the bundle verdict's pin comes from. With
--pin <pin.json> every field of that file decides and the bundle's own pin.json is not read for the verdict; only --trust-bundle-pin
makes the bundle's pin.json the pin. Neither, or both, is a usage error. The 5.1 output does not carry the pin source: the CLI says it in
one stderr line, byte-identical to the JS. A bundle valid under its own pin is self-consistent, not genuine."""
import hashlib
import json
import os

from ..cbor import decode
from ..json_bytes import JsonBytesError, parse_json_bytes
from .bundle import load_bundle_dir, load_bundle_file
from .core import verify_bundle

TRUST_ROOT_FIELDS = ("owner_keys", "issuer_keys", "recovery_keys")
PIN_USAGE_NONE = ("a bundle verdict needs the pin: --pin <pin.json> (the configured pin; the bundle's pin.json is not read) or "
                  "--trust-bundle-pin (the bundle's own pin.json, which makes the verdict self-consistency only)")
PIN_USAGE_BOTH = "--pin and --trust-bundle-pin exclude each other: one pin per run"
PIN_USAGE_NOT_BUNDLE = "--trust-bundle-pin is for --bundle and --bundle-file"
DIFFERING_ROOT = "the bundle carries a pin whose trust-root keys differ from the configured pin"


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _key_text(v):
    return v.lower() if isinstance(v, str) else json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def _field(pin, f):
    v = pin.get(f) if isinstance(pin, dict) else None
    return v if isinstance(v, list) else []


def _get(e, k):
    return e.get(k) if isinstance(e, dict) else None


def trust_root(pin):
    """The canonical trust root of a pin: spec_version and, per root field, the sorted (kid, key material) pairs; the kid and the COSE_Key
    hex compared case-insensitively, the order of the entries, of the JSON members and the whitespace do not count."""
    root = {"spec_version": pin.get("spec_version") if isinstance(pin, dict) else None}
    for f in TRUST_ROOT_FIELDS:
        root[f] = sorted(f"{_key_text(_get(e, 'kid'))} {_key_text(_get(e, 'cose_key'))}" for e in _field(pin, f))
    return json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _key_root(pin):
    root = json.loads(trust_root(pin))
    root["spec_version"] = None
    return json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compare_roots(a, b):
    """recovery-pin-1c: the comparison of two pins' trust roots, three states: "same"; "other" (a key field differs by kid or key
    material); "spec_version" (the three key fields are the same and only spec_version differs, or is absent on one side)."""
    if _key_root(a) != _key_root(b):
        return "other"
    return "same" if trust_root(a) == trust_root(b) else "spec_version"


COMPARED_TEXT = {"same": "same trust-root keys", "other": "other trust-root keys", "spec_version": "other spec_version only"}


def root_kids(pin):
    """The kids of the root fields, for the closing sentence: `owner_keys [..], issuer_keys [..], recovery_keys [..]`."""
    return ", ".join(f"{f} [{', '.join(sorted(_key_text(_get(e, 'kid')) for e in _field(pin, f)))}]" for f in TRUST_ROOT_FIELDS)


_NOT_JSON = object()


def _parse_json(data):
    """audit-5 (M19): the strict reading of json_bytes (UTF-8, no NaN or Infinity), the JS pin source's too."""
    try:
        return parse_json_bytes(data)
    except JsonBytesError:
        return _NOT_JSON


def _embedded_pin_bytes(directory, file):
    if directory:
        try:
            with open(os.path.join(directory, "pin.json"), "rb") as f:
                return f.read()
        except OSError:
            return None
    with open(file, "rb") as f:
        m = decode(f.read())
    v = m.get("pin.json") if isinstance(m, dict) else None
    return v if isinstance(v, bytes) else None


def load_with_pin(directory=None, file=None, pin_path=None, trust_bundle_pin=False):
    """Loads the bundle with its pin source. Result: (bundle, source)."""
    if trust_bundle_pin:
        bundle = load_bundle_dir(directory) if directory else load_bundle_file(file)
        raw = _embedded_pin_bytes(directory, file)
        return bundle, {"mode": "bundle", "bundle_sha": _sha256(raw) if raw is not None else None, "compared": None}
    with open(pin_path, "rb") as f:
        configured_bytes = f.read()
    # audit-7-f2: the reason of the strict reading (not UTF-8, nested deeper than 512, not JSON, duplicate key), as the bundle
    # directory's own pin.json names it (verifier/bundle.py), the JS pin source's text too
    try:
        configured = parse_json_bytes(configured_bytes)
    except JsonBytesError as e:
        raise JsonBytesError(f"{pin_path}: {e}") from None
    # the bundle's pin.json is not parsed for the verdict: the loader is given the configured pin in its place
    bundle = load_bundle_dir(directory, configured) if directory else load_bundle_file(file, configured)
    raw = _embedded_pin_bytes(directory, file)
    embedded = _parse_json(raw) if raw is not None else _NOT_JSON
    compared = None
    if raw is not None:
        compared = "other" if embedded is _NOT_JSON else compare_roots(configured, embedded)
    return bundle, {"mode": "configured", "configured_sha": _sha256(configured_bytes), "bundle_sha": _sha256(raw) if raw is not None else None,
                    "compared": compared, "configured": configured, "embedded": embedded}


def pin_line(s):
    """The one stderr line of a bundle verdict (byte-identical in the JS CLI)."""
    if s["mode"] == "bundle":
        part = f"bundle pin sha256 {s['bundle_sha']}" if s["bundle_sha"] else "bundle pin: none"
        return f"pin: bundle, trusted by --trust-bundle-pin, {part}; log_completeness and freshness rest on the bundle's own pin"
    part = f"bundle pin sha256 {s['bundle_sha']}; compared: {COMPARED_TEXT[s['compared']]}" if s["bundle_sha"] else "bundle pin: none"
    return f"pin: configured, sha256 {s['configured_sha']}; {part}"


def with_pin_note(reasons, exit_code, s):
    """The reasons with the closing sentence (an INVALID --pin verdict whose bundle carries a pin with other trust-root keys, not on a
    spec_version-only difference); a new list."""
    if s["mode"] != "configured" or s["compared"] != "other" or exit_code != 1:
        return reasons
    bundle_kids = "pin.json is not JSON" if s["embedded"] is _NOT_JSON else root_kids(s["embedded"])
    note = f"; {DIFFERING_ROOT} (configured: {root_kids(s['configured'])}; bundle: {bundle_kids})"
    return [{**x, "message": f"{x['message']}{note}"} for x in reasons]


def judge_with_pin(bundle, source):
    """The verdict of a loaded bundle with its pin source (None: the loose-file form): verify_bundle unchanged, and on the --pin path the
    reasons with the closing sentence. The 5.1 output is not touched."""
    r = verify_bundle(bundle)
    if source is None:
        return r
    return {**r, "reasons": with_pin_note(r["reasons"], r["exit_code"], source)}
