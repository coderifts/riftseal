"""Generates the verifier 2.1 payload schema (riftseal_verifier/verifier/schema21.py): one closed 2.1 table per spec version
(schema-1, MIP 1.2as U-196), each from the MIP release of that version (its own file, so the provenance is the actual source).

schema-2 (1.2as U-197): also the 2.1 consume record (riftseal_verifier/verifier/consume_record21.py): its field rows, the field sets of a
jti record and of the CANARY_IMPORT leaf, and the closed enums its rule uses (MIP-OBJ-26, MIP-OBJ-34), read from the same MIP file.

Run: python3 python/tools/gen_schema21.py (from the repo root or anywhere). tests/test_schema21.py checks
that the generated files match the current content of the MIP.
"""
import os
import pprint
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# schema-1: the table version → its MIP file; schema-3 (1.2as U-198): 1.2as adds the four receipt rows of D8
# schema-4 (1.2at U-200): 1.2at adds the key change row of MIP-DEF-22
TABLE_SOURCES = {"1.2ar": os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2ar.md"),
                 "1.2as": os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2as.md"),
                 "1.2at": os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2at.md"),
                 # semakor-a-3b (1.2av, MIP-VER-33): the Permit rows decision and auto_pattern, the interactive pattern element
                 "1.2av": os.path.join(ROOT, "spec", "mip", "riftseal-mip-v1.2av.md")}
LEGACY_SPEC_VERSION = "1.2ar"
MIP = TABLE_SOURCES[LEGACY_SPEC_VERSION]
OUT = os.path.join(ROOT, "python", "riftseal_verifier", "verifier", "schema21.py")
OUT_CONSUME = os.path.join(ROOT, "python", "riftseal_verifier", "verifier", "consume_record21.py")
OBJECTS = ("permit", "receipt", "countersignature", "mandate", "policy", "revocation-snapshot", "key-register",
           "key-status-snapshot", "server-statement", "mandate-history", "key-change")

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
    # schema-4: an object without a row in a version (the key change before 1.2at) is not in that version's table
    data = {v: {slug: t[slug] for slug in OBJECTS if slug in t} for v, t in tables.items()}
    sources = "; ".join(f"{v} from the MIP {v} 2.1 field table (spec/mip/{os.path.basename(p)})" for v, p in TABLE_SOURCES.items())
    return ("# GENERATED FILE (python/tools/gen_schema21.py): the 2.1 field tables for the verifier payload check, one closed table per spec\n"
            f"# version (MIP 1.2as U-196): {sources}.\n"
            "# Table 2.1 is authoritative (MIP-SEAL-24); tests/test_schema21.py checks each table against its MIP file.\n"
            f"SCHEMA21_BY_VERSION = {pprint.pformat(data, width=118, sort_dicts=False)}\n"
            f"# The table of an object without a spec version ({LEGACY_SPEC_VERSION}); the typ of every object is the same in every version.\n"
            f"SCHEMA21 = SCHEMA21_BY_VERSION[{LEGACY_SPEC_VERSION!r}]\n")


CONSUME_HEAD = "**Consume record and store leaf (CBOR)**"


def _ticks(s):
    return [m.group(1) for m in re.finditer(r"`([^`]+)`", s)]


def _rule(text, rid):
    return next(line for line in text.split("\n") if line.startswith(f"| {rid} | MUST | "))


def read_consume_record(path=MIP):
    """The 2.1 consume record (MIP-OBJ-26, MIP-OBJ-34, MIP-PROTO-19): the field rows and the sets and enums of its rule."""
    text = open(path, encoding="utf-8").read()
    sec = text[text.index(CONSUME_HEAD):]
    sec = sec[:sec.index("\n**", len(CONSUME_HEAD))]
    rows, desc = [], {}
    for line in sec.split("\n"):
        r = ROW.match(line)
        if r and r.group(1) != "Field":
            key = parse_key(r.group(2))["text"]
            rows.append({"path": r.group(1), "key": {"text": key}, "type": parse_type(r.group(3))})
            desc[key] = r.group(4)
    canary = next(line for line in sec.split("\n") if line.startswith("The fields of the `CANARY_IMPORT` leaf:"))
    obj34, obj26 = _rule(text, "MIP-OBJ-34"), _rule(text, "MIP-OBJ-26")
    enum = lambda rx, s: _ticks(re.search(rx, s).group(1))  # noqa: E731
    return {
        "fields": rows,
        "jti_keys": [f["key"]["text"] for f in rows if f["key"]["text"] != "list_hash"],
        "canary_keys": _ticks(canary.split(":", 1)[1].split(";", 1)[0].split(", on the leaf")[0]),
        "mutation_types": enum(r"`mutation_type` ∈ \{([^}]*)\}", desc["id"]),
        "states": enum(r"the store state `state` ∈ \{([^}]*)\}", obj34),
        "outcomes": enum(r"the receipt `outcome` ∈ \{([^}]*)\}", obj34),
        "reasons": enum(r"the `reason` is from the closed \{([^}]*)\} enum", obj26),
        "evidence_reasons": enum(r"on the releasing leaf of (`[^`]+` and of `[^`]+`)", desc["wire_evidence_hash"]),
    }


def render_consume(c):
    src = f"spec/mip/{os.path.basename(MIP)}"
    names = (("MUTATION_TYPES", "mutation_types"), ("STATES", "states"), ("REASONS", "reasons"), ("OUTCOMES", "outcomes"),
             ("EVIDENCE_REASONS", "evidence_reasons"), ("JTI_KEYS", "jti_keys"), ("CANARY_KEYS", "canary_keys"))
    return ("# GENERATED FILE (python/tools/gen_schema21.py): the 2.1 consume record (MIP-OBJ-26, MIP-OBJ-34, MIP-PROTO-19) for the consume\n"
            f"# leaf check (schema-2, 1.2as U-197), from the MIP {LEGACY_SPEC_VERSION} file ({src}): the field rows, the field sets of a jti record and\n"
            "# of the CANARY_IMPORT leaf, and the closed enums of the rule; tests/test_schema21.py checks it against the MIP file.\n"
            f"CONSUME_RECORD_FIELDS = {pprint.pformat(c['fields'], width=118, sort_dicts=False)}\n"
            + "".join(f"{n} = {tuple(c[k])!r}\n" for n, k in names))


if __name__ == "__main__":
    open(OUT, "w", encoding="utf-8").write(render(read_tables()))
    print(f"{OUT} written")
    open(OUT_CONSUME, "w", encoding="utf-8").write(render_consume(read_consume_record()))
    print(f"{OUT_CONSUME} written")
