// RFC 8785 (JCS) canonical JSON. The verifier output (MIP-VER-29) serializes in strict mode: numbers are safe
// integers only (Number.isSafeInteger), following the JSON Schema projection rules (bstr to base64url text, integer key
// to decimal text; the caller does this, JCS only receives a JSON value). The `{ integersOnly: false }` mode gives the full
// RFC 8785 number form (ECMA-262 Number::toString, as RFC 8785 §3.2.2.3 states), only for testing the RFC's own examples.

export class JcsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'JcsError';
    this.code = code;
  }
}

// RFC 8785 §3.2.2.2: U+0000–U+001F as \uhhhh (lowercase), except \b \t \n \f \r; " and \ escaped; everything else as is.
const SHORT = { 0x08: '\\b', 0x09: '\\t', 0x0a: '\\n', 0x0c: '\\f', 0x0d: '\\r', 0x22: '\\"', 0x5c: '\\\\' };

function str(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new JcsError('E_SURROGATE', 'lone surrogate (RFC 8785 §3.2.2.2)');
      out += s[i] + s[i + 1];
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new JcsError('E_SURROGATE', 'lone surrogate (RFC 8785 §3.2.2.2)');
    if (SHORT[c]) out += SHORT[c];
    else if (c < 0x20) out += `\\u${c.toString(16).padStart(4, '0')}`;
    else out += s[i];
  }
  return `${out}"`;
}

function num(n, integersOnly) {
  if (!Number.isFinite(n)) throw new JcsError('E_NUMBER', 'NaN and Infinity are not JSON numbers (RFC 8785 §3.2.2.3)');
  if (integersOnly && !Number.isSafeInteger(n)) throw new JcsError('E_NUMBER', `not a safe integer: ${n}`);
  return Object.is(n, -0) ? '0' : String(n);
}

// RFC 8785 §3.2.3: property names sorted by their UTF-16 code units, compared as unsigned values.
function compareUtf16(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function ser(v, integersOnly) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') return num(v, integersOnly);
  if (typeof v === 'string') return str(v);
  if (Array.isArray(v)) return `[${v.map((x) => ser(x, integersOnly)).join(',')}]`;
  if (typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype) {
    const keys = Object.keys(v).sort(compareUtf16);
    return `{${keys.map((k) => `${str(k)}:${ser(v[k], integersOnly)}`).join(',')}}`;
  }
  throw new JcsError('E_TYPE', `not a JSON value: ${typeof v}`);
}

/** The RFC 8785 canonical text of a JSON value. */
export function canonicalize(value, { integersOnly = true } = {}) {
  return ser(value, integersOnly);
}

/** The UTF-8 bytes of the canonical text (RFC 8785 §3.2.4). */
export function canonicalBytes(value, opts) {
  return new Uint8Array(Buffer.from(canonicalize(value, opts), 'utf8'));
}
