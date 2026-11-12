"""RFC 8785 (JCS) kanonikus JSON. A verifier-kimenet szigorú módban sorosít: szám csak biztonságos egész
(|n| ≤ 2^53 − 1). A teljes RFC 8785 számalak (integers_only=False) az ECMA-262 Number::toString szabályát
követi (RFC 8785 §3.2.2.3), csak a saját példák tesztjéhez."""
import math

SAFE = (1 << 53) - 1
_SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


class JcsError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _str(s):
    out = ['"']
    for ch in s:
        c = ord(ch)
        if 0xD800 <= c <= 0xDFFF:
            raise JcsError("E_SURROGATE", "magányos surrogate (RFC 8785 §3.2.2.2)")
        if c in _SHORT:
            out.append(_SHORT[c])
        elif c < 0x20:
            out.append(f"\\u{c:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _es_number(x):
    """ECMA-262 Number::toString (radix 10) a legrövidebb körbejárható jegyekből (Python repr)."""
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))
    mant, _, exp = r.partition("e")
    e = int(exp) if exp else 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    point = len(ip) + e  # a tizedesvessző helye a jegyekhez képest (n az ECMA-262-ben)
    lead = len(ip + fp) - len((ip + fp).lstrip("0"))
    point -= lead
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        es = n - 1
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if es >= 0 else "-") + str(abs(es))
    return sign + s


def _num(v, integers_only):
    if isinstance(v, float):
        if not math.isfinite(v):
            raise JcsError("E_NUMBER", "NaN és Infinity nem JSON-szám (RFC 8785 §3.2.2.3)")
        if integers_only:
            if not v.is_integer() or abs(v) > SAFE:
                raise JcsError("E_NUMBER", f"nem biztonságos egész: {v!r}")
            return str(int(v))
        return _es_number(v)
    if integers_only and abs(v) > SAFE:
        raise JcsError("E_NUMBER", f"nem biztonságos egész: {v}")
    return str(v)


def _utf16_key(s):
    return s.encode("utf-16-be")


def _ser(v, integers_only):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _num(v, integers_only)
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_ser(x, integers_only) for x in v) + "]"
    if isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise JcsError("E_TYPE", "JSON-objektum kulcsa szöveg")
        keys = sorted(v, key=_utf16_key)
        return "{" + ",".join(_str(k) + ":" + _ser(v[k], integers_only) for k in keys) + "}"
    raise JcsError("E_TYPE", f"nem JSON-érték: {type(v).__name__}")


def canonicalize(value, integers_only=True):
    return _ser(value, integers_only)


def canonical_bytes(value, integers_only=True):
    return canonicalize(value, integers_only).encode("utf-8")
