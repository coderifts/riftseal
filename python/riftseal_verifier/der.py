"""Minimális DER-olvasó (ITU-T X.690 DER) az RFC 3161 / RFC 5652 időbélyeg-tokenhez. Csak olvasás; a nem DER
alakot (határozatlan hossz, nem minimális hossz vagy tag-szám, nem minimális INTEGER, nem 00/FF BOOLEAN,
maradék bájt) elutasítja."""
import calendar
import re

CLASSES = ("universal", "application", "context", "private")
BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 1, 2, 3, 4, 5, 6
SEQUENCE, SET, UTCTIME, GENERALIZEDTIME = 16, 17, 23, 24


class DerError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


class Node:
    __slots__ = ("cls", "constructed", "tag", "raw", "value", "children")

    def __init__(self, cls, constructed, tag, raw, value):
        self.cls, self.constructed, self.tag, self.raw, self.value = cls, constructed, tag, raw, value
        self.children = None


def _header(b, off, end):
    if off >= end:
        raise DerError("E_DER_TRUNCATED", "hiányzó tag")
    first = b[off]
    cls, constructed, tag = CLASSES[first >> 6], bool(first & 0x20), first & 0x1F
    p = off + 1
    if tag == 0x1F:
        tag = 0
        if p >= end:
            raise DerError("E_DER_TRUNCATED", "hiányzó tag-szám")
        if b[p] == 0x80:
            raise DerError("E_DER_TAG", "nem minimális tag-szám")
        while True:
            if p >= end:
                raise DerError("E_DER_TRUNCATED", "hiányzó tag-szám")
            x = b[p]
            p += 1
            tag = tag * 128 + (x & 0x7F)
            if not x & 0x80:
                break
        if tag < 0x1F:
            raise DerError("E_DER_TAG", "a rövid alakú tag-szám hosszú alakban")
    if p >= end:
        raise DerError("E_DER_TRUNCATED", "hiányzó hossz")
    length = b[p]
    p += 1
    if length == 0x80:
        raise DerError("E_DER_INDEFINITE", "határozatlan hossz (DER-ben tilos)")
    if length & 0x80:
        n = length & 0x7F
        if n > 6:
            raise DerError("E_DER_LENGTH", "túl hosszú hossz-mező")
        if p + n > end:
            raise DerError("E_DER_TRUNCATED", "csonka hossz-mező")
        if b[p] == 0:
            raise DerError("E_DER_LENGTH", "nem minimális hossz (vezető nulla)")
        length = int.from_bytes(b[p:p + n], "big")
        p += n
        if length < 0x80:
            raise DerError("E_DER_LENGTH", "nem minimális hossz (rövid alak kellett volna)")
    if p + length > end:
        raise DerError("E_DER_TRUNCATED", "a tartalom túlnyúlik")
    return cls, constructed, tag, off, p, p + length


def _node(b, h):
    cls, constructed, tag, start, vstart, end = h
    n = Node(cls, constructed, tag, b[start:end], b[vstart:end])
    if constructed:
        n.children = []
        off = vstart
        while off < end:
            ch = _header(b, off, end)
            n.children.append(_node(b, ch))
            off = ch[5]
    return n


def parse(data):
    b = bytes(data)
    h = _header(b, 0, len(b))
    if h[5] != len(b):
        raise DerError("E_DER_TRAILING", "bájtok az elem után")
    return _node(b, h)


def expect(n, tag, cls="universal", constructed=None):
    if n is None or n.cls != cls or n.tag != tag:
        raise DerError("E_DER_UNEXPECTED", f"várt {cls} {tag}")
    c = constructed if constructed is not None else (cls == "universal" and tag in (SEQUENCE, SET))
    if n.constructed != c:
        raise DerError("E_DER_UNEXPECTED", f"{cls} {tag}: rossz alak")
    return n


def sequence(n):
    return expect(n, SEQUENCE).children


def set_of(n):
    return expect(n, SET).children


def explicit(n, number):
    expect(n, number, cls="context", constructed=True)
    if len(n.children) != 1:
        raise DerError("E_DER_UNEXPECTED", f"[{number}] EXPLICIT: pontosan egy elem")
    return n.children[0]


def integer(n):
    v = expect(n, INTEGER).value
    if len(v) == 0:
        raise DerError("E_DER_INTEGER", "üres INTEGER")
    if len(v) > 1 and ((v[0] == 0x00 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80)):
        raise DerError("E_DER_INTEGER", "nem minimális INTEGER")
    return int.from_bytes(v, "big", signed=True)


def oid(n):
    v = expect(n, OID).value
    if len(v) == 0 or v[-1] & 0x80:
        raise DerError("E_DER_OID", "csonka OID")
    arcs, x, first = [], 0, True
    for byte in v:
        if x == 0 and byte == 0x80:
            raise DerError("E_DER_OID", "nem minimális OID-ív")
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
        raise DerError("E_DER_BITSTRING", "hibás BIT STRING")
    if len(v) > 1 and v[0] and (v[-1] & ((1 << v[0]) - 1)):
        raise DerError("E_DER_BITSTRING", "a kitöltő bitek nem nullák")
    return v[0], v[1:]


def boolean(n):
    v = expect(n, BOOLEAN).value
    if len(v) != 1 or v[0] not in (0x00, 0xFF):
        raise DerError("E_DER_BOOLEAN", "a DER BOOLEAN 00 vagy FF")
    return v[0] == 0xFF


def null(n):
    if len(expect(n, NULL).value) != 0:
        raise DerError("E_DER_NULL", "nem üres NULL")
    return None


_GT = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$")
_UT = re.compile(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$")


def time(n):
    """GeneralizedTime vagy UTCTime → egész másodperc (Unix)."""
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
        raise DerError("E_DER_UNEXPECTED", "GeneralizedTime vagy UTCTime kell")
    if not parts:
        raise DerError("E_DER_TIME", f"nem DER idő: {s}")
    y, mo, d, h, mi, se = parts
    if not (1 <= mo <= 12) or not (1 <= d <= calendar.monthrange(y, mo)[1]) or h > 23 or mi > 59 or se > 59:
        raise DerError("E_DER_TIME", f"érvénytelen dátum: {s}")
    return calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0))
