"""Minimal DER reader (ITU-T X.690 DER) for the RFC 3161 / RFC 5652 timestamp token. Read-only; rejects
non-DER forms (indefinite length, non-minimal length or tag number, non-minimal INTEGER, BOOLEAN other than 00/FF,
leftover bytes)."""
import calendar
import re

CLASSES = ("universal", "application", "context", "private")
BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 1, 2, 3, 4, 5, 6
SEQUENCE, SET, UTCTIME, GENERALIZEDTIME = 16, 17, 23, 24


class DerError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message  # sweep-1: the text without the code (the JS DerError message)


class Node:
    __slots__ = ("cls", "constructed", "tag", "raw", "value", "children")

    def __init__(self, cls, constructed, tag, raw, value):
        self.cls, self.constructed, self.tag, self.raw, self.value = cls, constructed, tag, raw, value
        self.children = None


def _header(b, off, end):
    if off >= end:
        raise DerError("E_DER_TRUNCATED", "missing tag")
    first = b[off]
    cls, constructed, tag = CLASSES[first >> 6], bool(first & 0x20), first & 0x1F
    p = off + 1
    if tag == 0x1F:
        tag = 0
        if p >= end:
            raise DerError("E_DER_TRUNCATED", "missing tag number")
        if b[p] == 0x80:
            raise DerError("E_DER_TAG", "non-minimal tag number")
        while True:
            if p >= end:
                raise DerError("E_DER_TRUNCATED", "missing tag number")
            x = b[p]
            p += 1
            tag = tag * 128 + (x & 0x7F)
            if not x & 0x80:
                break
        if tag < 0x1F:
            raise DerError("E_DER_TAG", "short-form tag number in long form")
    if p >= end:
        raise DerError("E_DER_TRUNCATED", "missing length")
    length = b[p]
    p += 1
    if length == 0x80:
        raise DerError("E_DER_INDEFINITE", "indefinite length (forbidden in DER)")
    if length & 0x80:
        n = length & 0x7F
        if n > 6:
            raise DerError("E_DER_LENGTH", "length field too long")
        if p + n > end:
            raise DerError("E_DER_TRUNCATED", "truncated length field")
        if b[p] == 0:
            raise DerError("E_DER_LENGTH", "non-minimal length (leading zero)")
        length = int.from_bytes(b[p:p + n], "big")
        p += n
        if length < 0x80:
            raise DerError("E_DER_LENGTH", "non-minimal length (short form required)")
    if p + length > end:
        raise DerError("E_DER_TRUNCATED", "content overruns the input")
    return cls, constructed, tag, off, p, p + length


# release-021-1: the deepest nesting read (the outer element is level 1), as src/der.js: a deeper element is refused before it is
# read, so that nested constructed elements cannot reach the recursion limit
MAX_DEPTH = 32


def _node(b, h, depth):
    if depth > MAX_DEPTH:
        raise DerError("E_DER_UNEXPECTED", f"nesting deeper than {MAX_DEPTH} levels")
    cls, constructed, tag, start, vstart, end = h
    n = Node(cls, constructed, tag, b[start:end], b[vstart:end])
    if constructed:
        n.children = []
        off = vstart
        while off < end:
            ch = _header(b, off, end)
            n.children.append(_node(b, ch, depth + 1))
            off = ch[5]
    return n


def parse(data):
    b = bytes(data)
    h = _header(b, 0, len(b))
    if h[5] != len(b):
        raise DerError("E_DER_TRAILING", "bytes after the element")
    return _node(b, h, 1)


def expect(n, tag, cls="universal", constructed=None):
    if n is None or n.cls != cls or n.tag != tag:
        raise DerError("E_DER_UNEXPECTED", f"expected {cls} {tag}, got {f'{n.cls} {n.tag}' if n is not None else 'nothing'}")
    c = constructed if constructed is not None else (cls == "universal" and tag in (SEQUENCE, SET))
    if n.constructed != c:
        raise DerError("E_DER_UNEXPECTED", f"{cls} {tag}: {'constructed' if c else 'primitive'} form required")
    return n


def sequence(n):
    return expect(n, SEQUENCE).children


def set_of(n):
    return expect(n, SET).children


def explicit(n, number):
    expect(n, number, cls="context", constructed=True)
    if len(n.children) != 1:
        raise DerError("E_DER_UNEXPECTED", f"[{number}] EXPLICIT: exactly one element")
    return n.children[0]


def integer(n):
    v = expect(n, INTEGER).value
    if len(v) == 0:
        raise DerError("E_DER_INTEGER", "empty INTEGER")
    if len(v) > 1 and ((v[0] == 0x00 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80)):
        raise DerError("E_DER_INTEGER", "non-minimal INTEGER")
    return int.from_bytes(v, "big", signed=True)


def oid(n):
    v = expect(n, OID).value
    if len(v) == 0 or v[-1] & 0x80:
        raise DerError("E_DER_OID", "truncated OID")
    arcs, x, first = [], 0, True
    for byte in v:
        if x == 0 and byte == 0x80:
            raise DerError("E_DER_OID", "non-minimal OID arc")
        x = (x << 7) | (byte & 0x7F)
        if not byte & 0x80:
            if first:
                a = 0 if x < 40 else 1 if x < 80 else 2
                arcs += [a, x - 40 * a]
                first = False
            else:
                arcs.append(x)
            x = 0
    return ".".join(str(a) for a in arcs)


def octets(n):
    return expect(n, OCTET_STRING).value


def bit_string(n):
    v = expect(n, BIT_STRING).value
    if len(v) == 0 or v[0] > 7 or (len(v) == 1 and v[0] != 0):
        raise DerError("E_DER_BITSTRING", "malformed BIT STRING")
    if len(v) > 1 and v[0] and (v[-1] & ((1 << v[0]) - 1)):
        raise DerError("E_DER_BITSTRING", "padding bits are not zero")
    return v[0], v[1:]


def boolean(n):
    v = expect(n, BOOLEAN).value
    if len(v) != 1 or v[0] not in (0x00, 0xFF):
        raise DerError("E_DER_BOOLEAN", "a DER BOOLEAN must be 00 or FF")
    return v[0] == 0xFF


def null(n):
    if len(expect(n, NULL).value) != 0:
        raise DerError("E_DER_NULL", "non-empty NULL")
    return None


_GT = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$")
_UT = re.compile(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$")


def time(n):
    """GeneralizedTime or UTCTime to whole seconds (Unix)."""
    s = n.value.decode("latin-1")
    if n.cls == "universal" and n.tag == GENERALIZEDTIME and not n.constructed:
        m = _GT.match(s)
        parts = [int(x) for x in m.groups()[:6]] if m else None
    elif n.cls == "universal" and n.tag == UTCTIME and not n.constructed:
        m = _UT.match(s)
        parts = [int(x) for x in m.groups()] if m else None
        if parts:
            parts[0] = 1900 + parts[0] if parts[0] >= 50 else 2000 + parts[0]
    else:
        raise DerError("E_DER_UNEXPECTED", "GeneralizedTime or UTCTime required")
    if not parts:
        raise DerError("E_DER_TIME", f"not a DER time: {s}")
    y, mo, d, h, mi, se = parts
    if not (1 <= mo <= 12) or not (1 <= d <= calendar.monthrange(y, mo)[1]) or h > 23 or mi > 59 or se > 59:
        raise DerError("E_DER_TIME", f"invalid date: {s}")
    return calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0))
