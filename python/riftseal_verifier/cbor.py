"""Determinisztikus CBOR (RFC 8949 §4.2.1) a MIP 2.1 típusaira.

Típusok: uint, negatív int, bstr (bytes), tstr (str), array (list), map (dict, egész és szöveg kulccsal),
bool, null (None). A kódoló a legrövidebb hosszat és a kódolt kulcsbájtok szerinti sorrendet állítja elő;
a dekódoló minden mást elutasít: tag, float, simple, undefined, határozatlan hossz, nem legrövidebb
hossz-kódolás, nem rendezett vagy ismétlődő map-kulcs, érvénytelen UTF-8, csonka bemenet, záró többletbájt.
A hibakódok azonosak a JS referencia-implementációéval.
"""

MAX_DEPTH = 64
UINT64_MAX = (1 << 64) - 1


class CborError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _head(major, value):
    mt = major << 5
    if value < 24:
        return bytes([mt | value])
    if value <= 0xFF:
        return bytes([mt | 24, value])
    if value <= 0xFFFF:
        return bytes([mt | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([mt | 26]) + value.to_bytes(4, "big")
    return bytes([mt | 27]) + value.to_bytes(8, "big")


def _encode_int(v):
    if v >= 0:
        if v > UINT64_MAX:
            raise CborError("E_RANGE", "az egész nagyobb 2^64 − 1-nél")
        return _head(0, v)
    n = -1 - v
    if n > UINT64_MAX:
        raise CborError("E_RANGE", "az egész kisebb −2^64-nél")
    return _head(1, n)


def _encode(v, depth):
    if depth > MAX_DEPTH:
        raise CborError("E_DEPTH", f"a beágyazás mélyebb {MAX_DEPTH}-nél")
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if _is_int(v):
        return _encode_int(v)
    if isinstance(v, str):
        try:
            b = v.encode("utf-8")
        except UnicodeEncodeError:
            raise CborError("E_UTF8", "a szöveg párosítatlan surrogate-ot tartalmaz") from None
        return _head(3, len(b)) + b
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return _head(2, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(_encode(x, depth + 1) for x in v)
    if isinstance(v, dict):
        enc = []
        for k, x in v.items():
            if not (isinstance(k, str) or _is_int(k)):
                raise CborError("E_KEY_TYPE", "map-kulcs csak egész vagy szöveg lehet")
            enc.append((_encode(k, depth + 1), x))
        enc.sort(key=lambda e: e[0])
        for i in range(1, len(enc)):
            if enc[i - 1][0] == enc[i][0]:
                raise CborError("E_DUPLICATE_KEY", "ismétlődő map-kulcs")
        return _head(5, len(enc)) + b"".join(kb + _encode(x, depth + 1) for kb, x in enc)
    if isinstance(v, float):
        raise CborError("E_TYPE", "csak egész szám kódolható (float nem)")
    raise CborError("E_TYPE", f"nem támogatott típus: {type(v).__name__}")


def encode(value):
    return _encode(value, 0)


class _Reader:
    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise CborError("E_INPUT", "a bemenet bájtsor")
        self.b = bytes(data)
        self.i = 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise CborError("E_TRUNCATED", "csonka bemenet")
        s = self.b[self.i:self.i + n]
        self.i += n
        return s


def _arg(r, ai):
    if ai < 24:
        return ai
    if ai == 31:
        raise CborError("E_INDEFINITE", "határozatlan hossz nem engedett")
    if ai >= 28:
        raise CborError("E_RESERVED", f"fenntartott kiegészítő érték: {ai}")
    length = 1 << (ai - 24)
    v = int.from_bytes(r.take(length), "big")
    minimum = 24 if ai == 24 else 1 << (8 * (length // 2))
    if v < minimum:
        raise CborError("E_NON_PREFERRED", "nem a legrövidebb hossz-kódolás")
    return v


def _read(r, depth):
    if depth > MAX_DEPTH:
        raise CborError("E_DEPTH", f"a beágyazás mélyebb {MAX_DEPTH}-nél")
    ib = r.take(1)[0]
    major, ai = ib >> 5, ib & 0x1F
    if major == 0:
        return _arg(r, ai)
    if major == 1:
        return -1 - _arg(r, ai)
    if major == 2:
        return r.take(_arg(r, ai))
    if major == 3:
        raw = r.take(_arg(r, ai))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CborError("E_UTF8", "érvénytelen UTF-8") from None
    if major == 4:
        n = _arg(r, ai)
        return [_read(r, depth + 1) for _ in range(n)]
    if major == 5:
        n = _arg(r, ai)
        out = {}
        prev = None
        for _ in range(n):
            start = r.i
            key = _read(r, depth + 1)
            if not (isinstance(key, str) or _is_int(key)):
                raise CborError("E_KEY_TYPE", "map-kulcs csak egész vagy szöveg lehet")
            kb = r.b[start:r.i]
            if prev is not None:
                if prev == kb:
                    raise CborError("E_DUPLICATE_KEY", "ismétlődő map-kulcs")
                if prev > kb:
                    raise CborError("E_KEY_ORDER", "a map-kulcsok nem bájtlexikografikus sorrendűek")
            prev = kb
            out[key] = _read(r, depth + 1)
        return out
    if major == 6:
        raise CborError("E_TAG", "CBOR-tag nem engedett")
    if ai == 20:
        return False
    if ai == 21:
        return True
    if ai == 22:
        return None
    if ai == 23:
        raise CborError("E_SIMPLE", "undefined nem engedett")
    if 25 <= ai <= 27:
        raise CborError("E_FLOAT", "lebegőpontos szám nem engedett")
    if ai == 31:
        raise CborError("E_INDEFINITE", "break-kód határozatlan hossz nélkül")
    raise CborError("E_SIMPLE", "simple érték nem engedett")


def decode(data):
    r = _Reader(data)
    value = _read(r, 0)
    if r.i != len(r.b):
        raise CborError("E_TRAILING", "záró többletbájt")
    return value
