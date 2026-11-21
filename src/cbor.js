// Deterministic CBOR (RFC 8949 §4.2.1), restricted to the MIP 2.1 types:
// uint, negative int, bstr, tstr, array, map (integer and text keys), bool, null.
// The encoder emits only preferred (shortest) lengths and bytewise lexicographic key order;
// the decoder rejects everything else: tag, float, simple, undefined, indefinite length,
// non-shortest length encoding, unsorted or duplicate map key, invalid UTF-8,
// truncated input and trailing bytes.

export class CborError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'CborError';
    this.code = code;
  }
}

const MAX_DEPTH = 64;
const UINT64_MAX = (1n << 64n) - 1n;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

function isWellFormedString(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

// ---- encoder ----

function head(major, value) {
  // value: bigint, 0 ≤ value ≤ 2^64 − 1; the shortest form (preferred serialization)
  const mt = major << 5;
  if (value < 24n) return Uint8Array.of(mt | Number(value));
  if (value <= 0xffn) return Uint8Array.of(mt | 24, Number(value));
  if (value <= 0xffffn) return Uint8Array.of(mt | 25, Number(value >> 8n), Number(value & 0xffn));
  if (value <= 0xffffffffn) {
    const b = new Uint8Array(5); b[0] = mt | 26;
    new DataView(b.buffer).setUint32(1, Number(value));
    return b;
  }
  const b = new Uint8Array(9); b[0] = mt | 27;
  new DataView(b.buffer).setBigUint64(1, value);
  return b;
}

function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

function encodeInteger(v) {
  const big = typeof v === 'bigint' ? v : BigInt(v);
  if (big >= 0n) {
    if (big > UINT64_MAX) throw new CborError('E_RANGE', 'integer greater than 2^64 − 1');
    return head(0, big);
  }
  const n = -1n - big;
  if (n > UINT64_MAX) throw new CborError('E_RANGE', 'integer less than −2^64');
  return head(1, n);
}

function encodeKey(k) {
  if (typeof k === 'string' || typeof k === 'bigint' || (typeof k === 'number' && Number.isSafeInteger(k))) return encodeItem(k, 1);
  throw new CborError('E_KEY_TYPE', 'map key must be an integer or a text string');
}

function encodeMapEntries(entries, depth) {
  const enc = entries.map(([k, v]) => [encodeKey(k), v]);
  enc.sort((x, y) => compareBytes(x[0], y[0]));
  for (let i = 1; i < enc.length; i++) {
    if (compareBytes(enc[i - 1][0], enc[i][0]) === 0) throw new CborError('E_DUPLICATE_KEY', 'duplicate map key');
  }
  const parts = [head(5, BigInt(enc.length))];
  for (const [kb, v] of enc) { parts.push(kb, encodeItem(v, depth + 1)); }
  return concat(parts);
}

function encodeItem(v, depth) {
  if (depth > MAX_DEPTH) throw new CborError('E_DEPTH', `nesting deeper than ${MAX_DEPTH}`);
  if (v === null) return Uint8Array.of(0xf6);
  if (v === true) return Uint8Array.of(0xf5);
  if (v === false) return Uint8Array.of(0xf4);
  if (typeof v === 'bigint') return encodeInteger(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new CborError('E_TYPE', 'only safe integers can be encoded (no float)');
    return encodeInteger(v);
  }
  if (typeof v === 'string') {
    if (!isWellFormedString(v)) throw new CborError('E_UTF8', 'text contains an unpaired surrogate');
    const b = utf8Encoder.encode(v);
    return concat([head(3, BigInt(b.length)), b]);
  }
  if (v instanceof Uint8Array) return concat([head(2, BigInt(v.length)), v]);
  if (Array.isArray(v)) {
    const parts = [head(4, BigInt(v.length))];
    for (const x of v) parts.push(encodeItem(x, depth + 1));
    return concat(parts);
  }
  if (v instanceof Map) return encodeMapEntries([...v.entries()], depth);
  if (typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype) return encodeMapEntries(Object.entries(v), depth);
  throw new CborError('E_TYPE', `unsupported type: ${typeof v}`);
}

export function encode(value) {
  return encodeItem(value, 0);
}

// ---- decoder ----

class Reader {
  constructor(bytes) {
    if (!(bytes instanceof Uint8Array)) throw new CborError('E_INPUT', 'input must be a Uint8Array');
    this.b = bytes; this.i = 0;
  }
  need(n) { if (this.i + n > this.b.length) throw new CborError('E_TRUNCATED', 'truncated input'); }
  u8() { this.need(1); return this.b[this.i++]; }
  bytes(n) { this.need(n); const s = this.b.subarray(this.i, this.i + n); this.i += n; return s; }
}

function readArg(r, ai) {
  if (ai < 24) return BigInt(ai);
  if (ai === 31) throw new CborError('E_INDEFINITE', 'indefinite length not allowed');
  if (ai >= 28) throw new CborError('E_RESERVED', `reserved additional information value: ${ai}`);
  const len = 1 << (ai - 24);
  const s = r.bytes(len);
  let v = 0n;
  for (const x of s) v = (v << 8n) | BigInt(x);
  const min = ai === 24 ? 24n : 1n << BigInt(8 * (len / 2));
  if (v < min) throw new CborError('E_NON_PREFERRED', 'not the shortest length encoding');
  return v;
}

function toInt(big) {
  return big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
}

function readItem(r, depth) {
  if (depth > MAX_DEPTH) throw new CborError('E_DEPTH', `nesting deeper than ${MAX_DEPTH}`);
  const start = r.i;
  const ib = r.u8();
  const major = ib >> 5;
  const ai = ib & 0x1f;
  switch (major) {
    case 0: return { value: toInt(readArg(r, ai)), start };
    case 1: return { value: toInt(-1n - readArg(r, ai)), start };
    case 2: {
      const n = readArg(r, ai);
      return { value: Uint8Array.from(r.bytes(Number(n))), start };
    }
    case 3: {
      const n = readArg(r, ai);
      let s;
      try { s = utf8Decoder.decode(r.bytes(Number(n))); } catch { throw new CborError('E_UTF8', 'invalid UTF-8'); }
      return { value: s, start };
    }
    case 4: {
      const n = Number(readArg(r, ai));
      const arr = [];
      for (let k = 0; k < n; k++) arr.push(readItem(r, depth + 1).value);
      return { value: arr, start };
    }
    case 5: {
      const n = Number(readArg(r, ai));
      const m = new Map();
      let prevKey = null;
      for (let k = 0; k < n; k++) {
        const kStart = r.i;
        const key = readItem(r, depth + 1).value;
        if (!(typeof key === 'string' || typeof key === 'number' || typeof key === 'bigint')) {
          throw new CborError('E_KEY_TYPE', 'map key must be an integer or a text string');
        }
        const kb = r.b.subarray(kStart, r.i);
        if (prevKey) {
          const c = compareBytes(prevKey, kb);
          if (c === 0) throw new CborError('E_DUPLICATE_KEY', 'duplicate map key');
          if (c > 0) throw new CborError('E_KEY_ORDER', 'map keys are not in bytewise lexicographic order');
        }
        prevKey = kb;
        m.set(key, readItem(r, depth + 1).value);
      }
      return { value: m, start };
    }
    case 6: throw new CborError('E_TAG', 'CBOR tag not allowed');
    default: {
      if (ai === 20) return { value: false, start };
      if (ai === 21) return { value: true, start };
      if (ai === 22) return { value: null, start };
      if (ai === 23) throw new CborError('E_SIMPLE', 'undefined not allowed');
      if (ai >= 25 && ai <= 27) throw new CborError('E_FLOAT', 'floating-point number not allowed');
      if (ai === 31) throw new CborError('E_INDEFINITE', 'break code without indefinite length');
      throw new CborError('E_SIMPLE', 'simple value not allowed');
    }
  }
}

export function decode(bytes) {
  const r = new Reader(bytes);
  const { value } = readItem(r, 0);
  if (r.i !== r.b.length) throw new CborError('E_TRAILING', 'trailing bytes');
  return value;
}

/**
 * The first data item of `bytes` and its encoded length, without the trailing-bytes check of decode (approver-2: the COSE key inside
 * a WebAuthn authenticator data, which the authenticator extensions may follow). Every other rule of decode applies.
 */
export function decodePrefix(bytes) {
  const r = new Reader(bytes);
  const { value } = readItem(r, 0);
  return { value, length: r.i };
}
