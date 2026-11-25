"""Payload schema per the 2.1 table (MIP-WIRE-15): the field list and the key type are fixed; a missing or extra field,
a text-keyed standard claim or an integer-keyed MIP field is a schema error."""
from .constants import is_int, SAFE, js
from .schema21 import SCHEMA21, SCHEMA21_BY_VERSION


class SchemaError(ValueError):
    code = "E_SCHEMA"


def _key(k):
    return k["int"] if "int" in k else k["text"]


def _children(fields, parent):
    out = []
    for f in fields:
        for sep in (".", "[]."):
            p = parent + sep
            if f["path"].startswith(p) and "." not in f["path"][len(p):]:
                out.append(f)
                break
    return out


def _check_type(path, t, v, fields, field_path):
    if v is None:
        if t.get("nullable"):
            return
        raise SchemaError(f"{path}: null not allowed")
    base = t["base"]
    if base == "tstr":
        if not isinstance(v, str):
            raise SchemaError(f"{path}: tstr expected")
    elif base == "uint":
        # MIP 1.2ao 2.1: the absolute value of every uint and int field is at most 2^53 − 1; a larger value is a schema error
        if not (is_int(v) and 0 <= v <= SAFE):
            raise SchemaError(f"{path}: uint expected")
    elif base == "bool":
        if not isinstance(v, bool):
            raise SchemaError(f"{path}: bool expected")
    elif base == "bstr":
        if not isinstance(v, bytes):
            raise SchemaError(f"{path}: bstr expected")
        if "size" in t and len(v) != t["size"]:
            raise SchemaError(f"{path}: {t['size']} bytes expected")
        if "min" in t and len(v) < t["min"]:
            raise SchemaError(f"{path}: at least {t['min']} bytes expected")
    elif base == "map":
        if not isinstance(v, dict):
            raise SchemaError(f"{path}: map expected")
        kids = _children(fields, field_path)
        if kids:
            _check_map(path, v, kids, fields)
        elif t.get("values"):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise SchemaError(f"{path}: tstr key expected")
                _check_type(f"{path}.{k}", {"base": t["values"]}, x, [], "")
    elif base == "array":
        if not isinstance(v, list):
            raise SchemaError(f"{path}: array expected")
        kids = _children(fields, field_path)
        for i, x in enumerate(v):
            if kids:
                if not isinstance(x, dict):
                    raise SchemaError(f"{path}[{i}]: map expected")
                _check_map(f"{path}[{i}]", x, kids, fields)
            elif t.get("of"):
                _check_type(f"{path}[{i}]", t["of"], x, [], "")
    else:
        raise SchemaError(f"{path}: unknown type {base}")


def _check_map(path, m, flds, fields):
    expected = {_key(f["key"]): f for f in flds}
    for k in m:
        if k not in expected or isinstance(k, str) != isinstance(_key(expected[k]["key"]), str):
            raise SchemaError(f"{path}: field or key type not in 2.1: {js(k)}")
    for k, f in expected.items():
        if k not in m:
            if f["type"].get("optional"):
                continue  # MIP 1.2aq: an optional field may be absent (marked optional in the 2.1 table)
            raise SchemaError(f"{path}: missing field: {f['path']} ({js(k)})")
        _check_type(f"{path}.{f['path'].split('.')[-1].replace('[]', '')}", f["type"], m[k], fields, f["path"])


def check_fields(slug, payload, fields):
    if not isinstance(payload, dict):
        raise SchemaError(f"{slug}: the payload must be a CWT claims map")
    _check_map(slug, payload, [f for f in fields if "." not in f["path"]], fields)


def typ_of(slug):
    # schema-4 (1.2at U-200): the typ of an object of any version (the key change has a row only since 1.2at)
    for table in SCHEMA21_BY_VERSION.values():
        if slug in table:
            return table[slug]["typ"]
    raise KeyError(slug)
