"""Generates the verifier 2.1 payload schema (riftseal_verifier/verifier/schema21.py) from the MIP 1.2ar 2.1 field table.

Run: python3 python/tools/gen_schema21.py (from the repo root or anywhere). tests/test_schema21.py checks
that the generated file matches the current content of the MIP.
"""
import os
import pprint
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# MIP 1.2as: the 2.1 table is byte-identical to 1.2ar; the header of the generated file keeps naming the edition of the table (1.2ar)
MIP = os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2as.md")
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


def render(t21):
    data = {slug: t21[slug] for slug in OBJECTS}
    return ("# GENERATED FILE (python/tools/gen_schema21.py): the MIP 1.2ar 2.1 field table for the verifier payload check.\n"
            "# Table 2.1 is authoritative (MIP-SEAL-24); tests/test_schema21.py checks it against the MIP file.\n"
            f"SCHEMA21 = {pprint.pformat(data, width=118, sort_dicts=False)}\n")


if __name__ == "__main__":
    open(OUT, "w", encoding="utf-8").write(render(read_table21()))
    print(f"{OUT} written")
