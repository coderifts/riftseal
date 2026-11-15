"""Deterministic CBOR (RFC 8949 §4.2.1) for the MIP 2.1 types.

Types: uint, negative int, bstr (bytes), tstr (str), array (list), map (dict, integer and text keys),
bool, null (None). The encoder emits the shortest lengths and orders keys by their encoded bytes;
the decoder rejects everything else: tag, float, simple, undefined, indefinite length, non-shortest
length encoding, unsorted or duplicate map key, invalid UTF-8, truncated input, trailing bytes.
The error codes are the same as in the JS reference implementation.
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
            raise CborError("E_RANGE", "integer greater than 2^64 − 1")
        return _head(0, v)
    n = -1 - v
    if n > UINT64_MAX:
        raise CborError("E_RANGE", "integer less than −2^64")
    return _head(1, n)


def _encode(v, depth):
    if depth > MAX_DEPTH:
        raise CborError("E_DEPTH", f"nesting deeper than {MAX_DEPTH}")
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
            raise CborError("E_UTF8", "text contains an unpaired surrogate") from None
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
                raise CborError("E_KEY_TYPE", "map key must be an integer or a text string")
            enc.append((_encode(k, depth + 1), x))
        enc.sort(key=lambda e: e[0])
        for i in range(1, len(enc)):
            if enc[i - 1][0] == enc[i][0]:
                raise CborError("E_DUPLICATE_KEY", "duplicate map key")
        return _head(5, len(enc)) + b"".join(kb + _encode(x, depth + 1) for kb, x in enc)
    if isinstance(v, float):
        raise CborError("E_TYPE", "only integers can be encoded (no float)")
    raise CborError("E_TYPE", f"unsupported type: {type(v).__name__}")


def encode(value):
    return _encode(value, 0)


class _Reader:
    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise CborError("E_INPUT", "input must be bytes")
        self.b = bytes(data)
        self.i = 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise CborError("E_TRUNCATED", "truncated input")
        s = self.b[self.i:self.i + n]
        self.i += n
        return s


def _arg(r, ai):
    if ai < 24:
        return ai
    if ai == 31:
        raise CborError("E_INDEFINITE", "indefinite length not allowed")
    if ai >= 28:
        raise CborError("E_RESERVED", f"reserved additional information value: {ai}")
    length = 1 << (ai - 24)
    v = int.from_bytes(r.take(length), "big")
    minimum = 24 if ai == 24 else 1 << (8 * (length // 2))
    if v < minimum:
        raise CborError("E_NON_PREFERRED", "not the shortest length encoding")
    return v


def _read(r, depth):
    if depth > MAX_DEPTH:
        raise CborError("E_DEPTH", f"nesting deeper than {MAX_DEPTH}")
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
            raise CborError("E_UTF8", "invalid UTF-8") from None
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
                raise CborError("E_KEY_TYPE", "map key must be an integer or a text string")
            kb = r.b[start:r.i]
            if prev is not None:
                if prev == kb:
                    raise CborError("E_DUPLICATE_KEY", "duplicate map key")
                if prev > kb:
                    raise CborError("E_KEY_ORDER", "map keys are not in bytewise lexicographic order")
            prev = kb
            out[key] = _read(r, depth + 1)
        return out
    if major == 6:
        raise CborError("E_TAG", "CBOR tag not allowed")
    if ai == 20:
        return False
    if ai == 21:
        return True
    if ai == 22:
        return None
    if ai == 23:
        raise CborError("E_SIMPLE", "undefined not allowed")
    if 25 <= ai <= 27:
        raise CborError("E_FLOAT", "floating-point number not allowed")
    if ai == 31:
        raise CborError("E_INDEFINITE", "break code without indefinite length")
    raise CborError("E_SIMPLE", "simple value not allowed")


def decode(data):
    r = _Reader(data)
    value = _read(r, 0)
    if r.i != len(r.b):
        raise CborError("E_TRAILING", "trailing bytes")
    return value
