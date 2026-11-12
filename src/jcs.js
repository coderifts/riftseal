// RFC 8785 (JCS) kanonikus JSON. A verifier-kimenet (MIP-VER-29) szigorú módban sorosít: szám csak biztonságos
// egész (Number.isSafeInteger), a JSON Schema-vetítés szabályai szerint (bstr → base64url szöveg, egész kulcs →
// decimális szöveg; ezt a hívó végzi, a JCS csak JSON-értéket kap). A `{ integersOnly: false }` mód a teljes RFC 8785
// számalakot adja (ECMA-262 Number::toString, ahogy az RFC 8785 §3.2.2.3 írja), csak a saját példák tesztjéhez.

export class JcsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'JcsError';
    this.code = code;
  }
}

// RFC 8785 §3.2.2.2: U+0000–U+001F \uhhhh (kisbetűs), kivéve \b \t \n \f \r; a " és a \ escape-elve; más „as is”.
const SHORT = { 0x08: '\\b', 0x09: '\\t', 0x0a: '\\n', 0x0c: '\\f', 0x0d: '\\r', 0x22: '\\"', 0x5c: '\\\\' };

function str(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new JcsError('E_SURROGATE', 'magányos surrogate (RFC 8785 §3.2.2.2)');
      out += s[i] + s[i + 1];
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new JcsError('E_SURROGATE', 'magányos surrogate (RFC 8785 §3.2.2.2)');
    if (SHORT[c]) out += SHORT[c];
    else if (c < 0x20) out += `\\u${c.toString(16).padStart(4, '0')}`;
    else out += s[i];
  }
  return `${out}"`;
}

function num(n, integersOnly) {
  if (!Number.isFinite(n)) throw new JcsError('E_NUMBER', 'NaN és Infinity nem JSON-szám (RFC 8785 §3.2.2.3)');
  if (integersOnly && !Number.isSafeInteger(n)) throw new JcsError('E_NUMBER', `nem biztonságos egész: ${n}`);
  return Object.is(n, -0) ? '0' : String(n);
}

// RFC 8785 §3.2.3: a tulajdonságnevek UTF-16 kódegységeik szerint, előjel nélküli összehasonlítással.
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
  throw new JcsError('E_TYPE', `nem JSON-érték: ${typeof v}`);
}

/** A JSON-érték RFC 8785 szerinti kanonikus szövege. */
export function canonicalize(value, { integersOnly = true } = {}) {
  return ser(value, integersOnly);
}

/** A kanonikus szöveg UTF-8 bájtjai (RFC 8785 §3.2.4). */
export function canonicalBytes(value, opts) {
  return new Uint8Array(Buffer.from(canonicalize(value, opts), 'utf8'));
}
