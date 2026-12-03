// audit-5 (M19, MIP 1.2at U-214): the one JSON reading of the verifier's input bytes (pin.json, as-of.json, the --pin file, a JSON
// entry of bundle.cbor, the WebAuthn clientDataJSON), byte-identical with python/riftseal_verifier/json_bytes.py. The bytes are
// UTF-8 (RFC 8259 §8.1): an invalid sequence is no JSON, never a replacement character, and a byte order mark stays a character
// (so the text is no JSON either). NaN, Infinity and -Infinity are no JSON numbers (RFC 8259 §6). The nesting of arrays and
// objects is at most JSON_MAX_DEPTH: a deeper text is no JSON on both sides (the Python reader recurses). audit-7 (U-217): an object
// that names a key twice, at any depth, is refused on both sides (`duplicate key`; RFC 8259 §4 leaves its value to the reader).

/** The deepest nesting of arrays and objects a JSON input may have. */
export const JSON_MAX_DEPTH = 512;

export class JsonBytesError extends Error {
  constructor(message) { super(message); this.name = 'JsonBytesError'; }
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** The deepest nesting of `[` and `{` outside strings (the text need not be valid JSON). */
export function jsonDepth(text) {
  let depth = 0; let max = 0; let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (inString) {
      if (c === '\\') i += 1;
      else if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === '[' || c === '{') { depth += 1; if (depth > max) max = depth; } else if (c === ']' || c === '}') depth -= 1;
  }
  return max;
}

/**
 * audit-7 (U-217): whether an object of a valid JSON `text` names a key twice, at any depth, compared after the escapes are decoded
 * (`"\u0061"` is `"a"`), case-sensitive (`alg` and `Alg` are two keys). A walk over the text, not a parser: the text is JSON already.
 */
export function hasDuplicateKey(text) {
  const open = []; // per container: null for an array, else { keys, expectKey }
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const top = open.at(-1);
      if (top && top.expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    } else if (c === '{') open.push({ keys: new Set(), expectKey: true });
    else if (c === '[') open.push(null);
    else if (c === '}' || c === ']') open.pop();
    else if (c === ',' && open.at(-1)) open.at(-1).expectKey = true;
  }
  return false;
}

/**
 * The JSON value of `bytes`. @throws JsonBytesError for bytes that are not UTF-8, a text nested deeper than JSON_MAX_DEPTH, a text
 * that is not JSON, or (audit-7, U-217) an object with a duplicate key at any depth (the message names which; the caller adds the
 * input's name). The order of the checks is the Python reader's.
 */
export function parseJsonBytes(bytes) {
  let text;
  try { text = strictUtf8.decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)); } catch { throw new JsonBytesError('not UTF-8'); }
  if (jsonDepth(text) > JSON_MAX_DEPTH) throw new JsonBytesError(`nested deeper than ${JSON_MAX_DEPTH}`);
  let value;
  try { value = JSON.parse(text); } catch { throw new JsonBytesError('not JSON'); }
  if (hasDuplicateKey(text)) throw new JsonBytesError('duplicate key');
  return value;
}
