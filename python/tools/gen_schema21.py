"""Generates the verifier 2.1 payload schema (riftseal_verifier/verifier/schema21.py): one closed 2.1 table per spec version
(schema-1, MIP 1.2as U-196), each from the MIP release of that version (its own file, so the provenance is the actual source).

Run: python3 python/tools/gen_schema21.py (from the repo root or anywhere). tests/test_schema21.py checks
that the generated file matches the current content of the MIP.
"""
import os
import pprint
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# schema-1: the table version → its MIP file; the 1.2as 2.1 rows are the 1.2ar rows, so 1.2as objects use table version 1.2ar
TABLE_SOURCES = {"1.2ar": os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2ar.md")}
LEGACY_SPEC_VERSION = "1.2ar"
MIP = TABLE_SOURCES[LEGACY_SPEC_VERSION]
OUT = os.path.join(ROOT, "python", "riftseal_verifier", "verifier", "schema21.py")
OBJECTS = ("permit", "receipt", "countersignature", "mandate", "policy", "revocation-snapshot", "key-register",
           "key-status-snapshot", "server-statement", "mandate-history")

HEAD = re.compile(r"^\*\*(.+?)\*\* — `typ` `application/vnd\.riftseal\.([a-z-]+)\.v1\+cwt` — ")
ROW = re.compile(r"^\| `([^`]+)` \| (.+?) \| (.+?) \| (.*) \|$")


def parse_type(s):
    t = s.strip()
    # MIP 1.2ar: an optional field carries the `, optional` suffix; a closed enum (`tstr ∈ {…}`) does not go into the verifier payload schema
    optional = t.endswith(", optional")
    if optional:
        t = t[: -len(", optional")]
    out = _parse_base(t)
    if optional:
        out["optional"] = True
    return out


def _parse_base(s):
    t = s
    nullable = t.endswith(" / null")
    if nullable:
        t = t[: -len(" / null")]
    if re.fullmatch(r"tstr ∈ \{.+\}", t):
        return {"base": "tstr", "nullable": nullable}
    m = re.fullmatch(r"bstr(?:, (≥ )?(\d+))?", t)
    if m:
        out = {"base": "bstr", "nullable": nullable}
        if m.group(2):
            out["min" if m.group(1) else "size"] = int(m.group(2))
        return out
    m = re.fullmatch(r"array(?: \((.+)\))?", t)
    if m:
        out = {"base": "array", "nullable": nullable}
        if m.group(1):
            out["of"] = _parse_base(m.group(1))
        return out
    m = re.fullmatch(r"map \(tstr → (\w+)\)", t)
    if m:
        return {"base": "map", "values": m.group(1), "nullable": nullable}
    if t in ("tstr", "uint", "bool", "map"):
        return {"base": t, "nullable": nullable}
    raise ValueError(f"unknown 2.1 type: {s}")


def parse_key(s):
    m = re.match(r"^(-?\d+)", s.strip())
    if m:
        return {"int": int(m.group(1))}
    m = re.fullmatch(r"`([^`]+)` \(tstr\)", s.strip())
    if m:
        return {"text": m.group(1)}
    raise ValueError(f"unknown 2.1 key: {s}")


def read_table21(path=MIP):
    text = open(path, encoding="utf-8").read()
    sec = text[text.index("### 2.1"):text.index("### 2.2")]
    out, cur = {}, None
    for line in sec.split("\n"):
        if line.startswith("**"):
            h = HEAD.match(line)
            cur = out.setdefault(h.group(2), {"typ": f"application/vnd.riftseal.{h.group(2)}.v1+cwt", "fields": []}) if h else None
            continue
        if cur is None:
            continue
        r = ROW.match(line)
        if r and r.group(1) != "Field":
            cur["fields"].append({"path": r.group(1), "key": parse_key(r.group(2)), "type": parse_type(r.group(3))})
    return out


def read_tables():
    """{table version: the 2.1 table of that version's MIP file}."""
    return {v: read_table21(p) for v, p in TABLE_SOURCES.items()}


def render(tables):
    data = {v: {slug: t[slug] for slug in OBJECTS} for v, t in tables.items()}
    sources = "; ".join(f"{v} from the MIP {v} 2.1 field table (spec/mip/{os.path.basename(p)})" for v, p in TABLE_SOURCES.items())
    return ("# GENERATED FILE (python/tools/gen_schema21.py): the 2.1 field tables for the verifier payload check, one closed table per spec\n"
            f"# version (MIP 1.2as U-196): {sources}.\n"
            "# Table 2.1 is authoritative (MIP-SEAL-24); tests/test_schema21.py checks each table against its MIP file.\n"
            f"SCHEMA21_BY_VERSION = {pprint.pformat(data, width=118, sort_dicts=False)}\n"
            f"# The table of an object without a spec version ({LEGACY_SPEC_VERSION}); the typ of every object is the same in every version.\n"
            f"SCHEMA21 = SCHEMA21_BY_VERSION[{LEGACY_SPEC_VERSION!r}]\n")


if __name__ == "__main__":
    open(OUT, "w", encoding="utf-8").write(render(read_tables()))
    print(f"{OUT} written")
