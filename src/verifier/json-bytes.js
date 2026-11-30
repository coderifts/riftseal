// audit-5 (M19, MIP 1.2at U-214): the one JSON reading of the verifier's input bytes (pin.json, as-of.json, the --pin file, a JSON
// entry of bundle.cbor, the WebAuthn clientDataJSON), byte-identical with python/riftseal_verifier/json_bytes.py. The bytes are
// UTF-8 (RFC 8259 §8.1): an invalid sequence is no JSON, never a replacement character, and a byte order mark stays a character
// (so the text is no JSON either). NaN, Infinity and -Infinity are no JSON numbers (RFC 8259 §6). The nesting of arrays and
// objects is at most JSON_MAX_DEPTH: a deeper text is no JSON on both sides (the Python reader recurses).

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
 * The JSON value of `bytes`. @throws JsonBytesError for bytes that are not UTF-8, a text nested deeper than JSON_MAX_DEPTH, or a
 * text that is not JSON (the message names which; the caller adds the input's name)
 */
export function parseJsonBytes(bytes) {
  let text;
  try { text = strictUtf8.decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)); } catch { throw new JsonBytesError('not UTF-8'); }
  if (jsonDepth(text) > JSON_MAX_DEPTH) throw new JsonBytesError(`nested deeper than ${JSON_MAX_DEPTH}`);
  try { return JSON.parse(text); } catch { throw new JsonBytesError('not JSON'); }
}
