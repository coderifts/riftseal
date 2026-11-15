"""Payload-séma a 2.1 tábla szerint (MIP-WIRE-15): a mezőlista és a kulcstípus kötött; hiányzó vagy többlet mező,
szöveg-kulcsos szabványos claim vagy egész kulcsos MIP-mező séma-hiba."""
from .constants import is_int, SAFE
from .schema21 import SCHEMA21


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
        raise SchemaError(f"{path}: null nem engedett")
    base = t["base"]
    if base == "tstr":
        if not isinstance(v, str):
            raise SchemaError(f"{path}: tstr kell")
    elif base == "uint":
        # MIP 1.2ao 2.1: minden uint és int mező abszolút értéke legfeljebb 2^53 − 1; nagyobb érték séma-hiba
        if not (is_int(v) and 0 <= v <= SAFE):
            raise SchemaError(f"{path}: uint kell")
    elif base == "bool":
        if not isinstance(v, bool):
            raise SchemaError(f"{path}: bool kell")
    elif base == "bstr":
        if not isinstance(v, bytes):
            raise SchemaError(f"{path}: bstr kell")
        if "size" in t and len(v) != t["size"]:
            raise SchemaError(f"{path}: {t['size']} bájt kell")
        if "min" in t and len(v) < t["min"]:
            raise SchemaError(f"{path}: legalább {t['min']} bájt kell")
    elif base == "map":
        if not isinstance(v, dict):
            raise SchemaError(f"{path}: map kell")
        kids = _children(fields, field_path)
        if kids:
            _check_map(path, v, kids, fields)
        elif t.get("values"):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise SchemaError(f"{path}: tstr kulcs kell")
                _check_type(f"{path}.{k}", {"base": t["values"]}, x, [], "")
    elif base == "array":
        if not isinstance(v, list):
            raise SchemaError(f"{path}: array kell")
        kids = _children(fields, field_path)
        for i, x in enumerate(v):
            if kids:
                if not isinstance(x, dict):
                    raise SchemaError(f"{path}[{i}]: map kell")
                _check_map(f"{path}[{i}]", x, kids, fields)
            elif t.get("of"):
                _check_type(f"{path}[{i}]", t["of"], x, [], "")
    else:
        raise SchemaError(f"{path}: ismeretlen típus {base}")


def _check_map(path, m, flds, fields):
    expected = {_key(f["key"]): f for f in flds}
    for k in m:
        if k not in expected or isinstance(k, str) != isinstance(_key(expected[k]["key"]), str):
            raise SchemaError(f"{path}: a 2.1-ben nem szereplő mező vagy kulcstípus: {k!r}")
    for k, f in expected.items():
        if k not in m:
            if f["type"].get("optional"):
                continue  # MIP 1.2aq: az opcionális mező hiányozhat (a 2.1 `, opcionális` jelölése)
            raise SchemaError(f"{path}: hiányzó mező: {f['path']}")
        _check_type(f"{path}.{f['path'].split('.')[-1].replace('[]', '')}", f["type"], m[k], fields, f["path"])


def check_fields(slug, payload, fields):
    if not isinstance(payload, dict):
        raise SchemaError(f"{slug}: a payload CWT-claims map")
    _check_map(slug, payload, [f for f in fields if "." not in f["path"]], fields)


def typ_of(slug):
    return SCHEMA21[slug]["typ"]
