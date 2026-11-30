"""RFC 8785 (JCS) canonical JSON. The verifier output serializes in strict mode: numbers are safe integers only
(|n| ≤ 2^53 − 1). The full RFC 8785 number form (integers_only=False) follows the ECMA-262 Number::toString rule
(RFC 8785 §3.2.2.3), only for testing the RFC's own examples."""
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
            raise JcsError("E_SURROGATE", "lone surrogate (RFC 8785 §3.2.2.2)")
        if c in _SHORT:
            out.append(_SHORT[c])
        elif c < 0x20:
            out.append(f"\\u{c:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _es_number(x):
    """ECMA-262 Number::toString (radix 10) from the shortest round-trip digits (Python repr)."""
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
    point = len(ip) + e  # position of the decimal point relative to the digits (n in ECMA-262)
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
            raise JcsError("E_NUMBER", "NaN and Infinity are not JSON numbers (RFC 8785 §3.2.2.3)")
        if integers_only:
            if not v.is_integer() or abs(v) > SAFE:
                raise JcsError("E_NUMBER", f"not a safe integer: {v!r}")
            return str(int(v))
        return _es_number(v)
    if integers_only and abs(v) > SAFE:
        raise JcsError("E_NUMBER", f"not a safe integer: {v}")
    if integers_only:
        return str(v)
    # audit-5 (MIP 1.2at U-214): RFC 8785 §3.2.2.3 serializes the IEEE 754 double of the number, so an integer is rounded to its
    # double first (2^53 + 1 is 9007199254740992, 2^64 is 18446744073709552000, as in the JS JCS); one beyond the double range is
    # Infinity, which is no JSON number
    try:
        return _es_number(float(v))
    except OverflowError:
        raise JcsError("E_NUMBER", "NaN and Infinity are not JSON numbers (RFC 8785 §3.2.2.3)") from None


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
            raise JcsError("E_TYPE", "JSON object keys must be strings")
        keys = sorted(v, key=_utf16_key)
        return "{" + ",".join(_str(k) + ":" + _ser(v[k], integers_only) for k in keys) + "}"
    raise JcsError("E_TYPE", f"not a JSON value: {type(v).__name__}")


def canonicalize(value, integers_only=True):
    return _ser(value, integers_only)


def canonical_bytes(value, integers_only=True):
    return canonicalize(value, integers_only).encode("utf-8")
