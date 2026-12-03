"""audit-5 (M19, MIP 1.2at U-214): the one JSON reading of the verifier's input bytes (pin.json, as-of.json, the --pin file, a JSON
entry of bundle.cbor, the WebAuthn clientDataJSON), the JS src/verifier/json-bytes.js. The bytes are UTF-8 (RFC 8259 §8.1): an
invalid sequence is no JSON, never a replacement character, and a byte order mark stays a character (so the text is no JSON
either). NaN, Infinity and -Infinity are no JSON numbers (RFC 8259 §6). The nesting of arrays and objects is at most
JSON_MAX_DEPTH: a deeper text is no JSON on both sides (this reader recurses)."""
import json

JSON_MAX_DEPTH = 512


class JsonBytesError(ValueError):
    pass


def json_depth(text):
    """The deepest nesting of `[` and `{` outside strings (the text need not be valid JSON)."""
    depth, top, in_string, i = 0, 0, False, 0
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            top = max(top, depth)
        elif c in "]}":
            depth -= 1
        i += 1
    return top


def _no_constant(name):
    raise JsonBytesError(f"{name} is not a JSON number")


def parse_json_bytes(data):
    """The JSON value of `data`; JsonBytesError for bytes that are not UTF-8, a text nested deeper than JSON_MAX_DEPTH, or a text
    that is not JSON."""
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise JsonBytesError("not UTF-8") from None
    if json_depth(text) > JSON_MAX_DEPTH:
        raise JsonBytesError(f"nested deeper than {JSON_MAX_DEPTH}")
    duplicate = []

    def pairs(items):
        # audit-7 (U-217): an object that names a key twice, at any depth (keys compared after the escapes are decoded,
        # case-sensitive); refused after the parse, so a text that is no JSON stays `not JSON`, as the JS reader orders it
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            duplicate.append(True)
        return dict(items)

    try:
        value = json.loads(text, parse_constant=_no_constant, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        raise JsonBytesError("not JSON") from None
    if duplicate:
        raise JsonBytesError("duplicate key")
    return value
