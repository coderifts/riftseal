// The sealer's strict JSON parser (MIP-SEAL-1…9; RFC 8259 grammar, I-JSON): its own tokenizer, not JSON.parse, so that a
// duplicate key (compared after escape decoding, SEAL-1), an unpaired surrogate (SEAL-2), invalid UTF-8 (SEAL-3), a comment
// (SEAL-4), an integer above 2^53 − 1 (SEAL-5), a large-exponent integer outside the safe range (SEAL-6), a non-integer real
// number (SEAL-7), a non-finite number (SEAL-8) and nesting deeper than 64 (SEAL-9) are all visible. The MIP gives no code for
// these: the error code is the closest MIP-PROTO-8 code (E_PRECONDITION_FAILED, "other preconditions of the request"), `rule`
// is the exact MIP rule (or RFC 8259 for a plain grammar error: leading zero, raw control character, trailing comma, BOM),
// `offset` is the byte/character position. The default size limit is the mandate's `package_size_limit` (1 MiB in the fixture).
export const MAX_DEPTH = 64;
export const DEFAULT_MAX_BYTES = 1048576;
import { PreSealError } from './errors.js';

export class StrictJsonError extends PreSealError {
  constructor(rule, message, offset) {
    super(rule, offset !== undefined ? `@${offset}` : null, message);
    this.name = 'StrictJsonError';
    this.offset = offset;
  }
}

const WS = new Set([0x20, 0x09, 0x0a, 0x0d]);
const NUMBER = /^-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/;
const SHORT = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

function decodeUtf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch {
    throw new StrictJsonError('MIP-SEAL-3', 'invalid UTF-8');
  }
}

/** Pairing of the string's code units (SEAL-2): a low surrogate after a high one, a low one only after a high one. */
function checkSurrogates(s, at) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) throw new StrictJsonError('MIP-SEAL-2', 'unpaired high surrogate', at);
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new StrictJsonError('MIP-SEAL-2', 'unpaired low surrogate', at);
  }
}

class Parser {
  constructor(text, { maxDepth }) { this.t = text; this.i = 0; this.maxDepth = maxDepth; }

  fail(rule, msg) { throw new StrictJsonError(rule, msg, this.i); }

  ws() {
    for (;;) {
      const c = this.t.charCodeAt(this.i);
      if (WS.has(c)) { this.i += 1; continue; }
      if (c === 0x2f) this.fail('MIP-SEAL-4', 'comment in JSON');
      return;
    }
  }

  value(depth) {
    this.ws();
    const c = this.t[this.i];
    if (c === '{') return this.object(depth + 1);
    if (c === '[') return this.array(depth + 1);
    if (c === '"') return this.string();
    if (/^-?(NaN|Infinity)/.test(this.t.slice(this.i, this.i + 9))) this.fail('MIP-SEAL-8', 'non-finite number (NaN / Infinity)');
    if (c === '-' || (c >= '0' && c <= '9')) return this.number();
    for (const [word, v] of [['true', true], ['false', false], ['null', null]]) {
      if (this.t.startsWith(word, this.i)) { this.i += word.length; return v; }
    }
    return this.fail('RFC8259', `unexpected character: ${JSON.stringify(c ?? 'EOF')}`);
  }

  nest(depth) { if (depth > this.maxDepth) this.fail('MIP-SEAL-9', `nesting deeper than ${this.maxDepth}`); }

  object(depth) {
    this.nest(depth);
    this.i += 1;
    const out = {};
    const seen = new Set();
    this.ws();
    if (this.t[this.i] === '}') { this.i += 1; return out; }
    for (;;) {
      this.ws();
      if (this.t[this.i] !== '"') this.fail('RFC8259', 'member name must be a string');
      const keyAt = this.i;
      const key = this.string();
      if (seen.has(key)) throw new StrictJsonError('MIP-SEAL-1', `duplicate key (after escape decoding): ${JSON.stringify(key)}`, keyAt);
      seen.add(key);
      this.ws();
      if (this.t[this.i] !== ':') this.fail('RFC8259', 'missing colon');
      this.i += 1;
      Object.defineProperty(out, key, { value: this.value(depth), enumerable: true, writable: true, configurable: true });
      this.ws();
      if (this.t[this.i] === ',') { this.i += 1; this.ws(); if (this.t[this.i] === '}') this.fail('RFC8259', 'trailing comma'); continue; }
      if (this.t[this.i] === '}') { this.i += 1; return out; }
      this.fail('RFC8259', 'missing comma or closing brace');
    }
  }

  array(depth) {
    this.nest(depth);
    this.i += 1;
    const out = [];
    this.ws();
    if (this.t[this.i] === ']') { this.i += 1; return out; }
    for (;;) {
      out.push(this.value(depth));
      this.ws();
      if (this.t[this.i] === ',') { this.i += 1; this.ws(); if (this.t[this.i] === ']') this.fail('RFC8259', 'trailing comma'); continue; }
      if (this.t[this.i] === ']') { this.i += 1; return out; }
      this.fail('RFC8259', 'missing comma or closing bracket');
    }
  }

  string() {
    const at = this.i;
    this.i += 1;
    let s = '';
    for (;;) {
      if (this.i >= this.t.length) this.fail('RFC8259', 'unterminated string');
      const c = this.t[this.i];
      const code = c.charCodeAt(0);
      if (c === '"') { this.i += 1; break; }
      if (code < 0x20) this.fail('RFC8259', `raw control character in string (U+${code.toString(16).padStart(4, '0')})`);
      if (c !== '\\') { s += c; this.i += 1; continue; }
      const e = this.t[this.i + 1];
      if (e in SHORT) { s += SHORT[e]; this.i += 2; continue; }
      if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(this.t.slice(this.i + 2, this.i + 6))) { s += String.fromCharCode(parseInt(this.t.slice(this.i + 2, this.i + 6), 16)); this.i += 6; continue; }
      this.fail('RFC8259', 'invalid escape');
    }
    checkSurrogates(s, at);
    return s;
  }

  number() {
    const m = NUMBER.exec(this.t.slice(this.i));
    if (!m) this.fail('RFC8259', 'invalid number');
    const lit = m[0];
    const next = this.t[this.i + lit.length];
    if (next !== undefined && /[0-9.eE+-]/.test(next)) this.fail('RFC8259', `invalid number (leading zero or truncated form): ${lit}${next}`);
    this.i += lit.length;
    const v = Number(lit);
    if (!Number.isFinite(v)) this.fail('MIP-SEAL-8', `non-finite number: ${lit}`);
    if (!m[1] && !m[2]) {
      const big = BigInt(lit);
      if (big > BigInt(Number.MAX_SAFE_INTEGER) || big < -BigInt(Number.MAX_SAFE_INTEGER)) this.fail('MIP-SEAL-5', `|n| > 2^53 − 1: ${lit}`);
      return v === 0 ? 0 : v;
    }
    // an underflowing literal (1e-400 → 0) is not an integer: the decision uses the literal form, not its value
    if (!Number.isInteger(v) || (v === 0 && /[1-9]/.test(lit.split(/[eE]/)[0]))) this.fail('MIP-SEAL-7', `non-integer real number: ${lit}`);
    if (!Number.isSafeInteger(v)) this.fail('MIP-SEAL-6', `integer-valued number outside the safe range: ${lit}`);
    return v === 0 ? 0 : v;
  }
}

/**
 * @param input Uint8Array (UTF-8) or string
 * @param o { maxDepth, maxBytes }
 * @returns the JSON value (object: plain object, keys in source order)
 */
export function parseStrictJson(input, { maxDepth = MAX_DEPTH, maxBytes = DEFAULT_MAX_BYTES } = {}) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (!(bytes instanceof Uint8Array)) throw new StrictJsonError('RFC8259', 'the input must be a byte array or string');
  if (bytes.length > maxBytes) throw new StrictJsonError('package_size_limit', `the input exceeds the size limit (${bytes.length} > ${maxBytes} bytes)`);
  const text = decodeUtf8(bytes);
  if (text.charCodeAt(0) === 0xfeff) throw new StrictJsonError('RFC8259', 'BOM at the start of the JSON text (RFC 8259 §8.1)', 0);
  const p = new Parser(text, { maxDepth });
  const v = p.value(0);
  p.ws();
  if (p.i !== text.length) p.fail('RFC8259', 'trailing data after the JSON value');
  return v;
}
