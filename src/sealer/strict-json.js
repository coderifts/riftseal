// A lezáró szigorú JSON-parsere (MIP-SEAL-1…9; RFC 8259 nyelvtan, I-JSON): saját tokenizálóval, nem a JSON.parse-szal, hogy a
// duplikált kulcs (escape-dekódolás után összevetve, SEAL-1), a párosítatlan surrogate (SEAL-2), az érvénytelen UTF-8 (SEAL-3),
// a komment (SEAL-4), a 2^53 − 1 fölötti egész (SEAL-5), a biztonságos tartományon kívüli nagy exponensű egész (SEAL-6), a nem egész
// valós szám (SEAL-7), a nem véges szám (SEAL-8) és a 64-nél mélyebb beágyazás (SEAL-9) mind látható legyen. A MIP ezekhez kódot
// nem ad: a hiba kódja a MIP-PROTO-8 legközelebbi kódja (E_PRECONDITION_FAILED, „a kérés többi előfeltétele”), a `rule` a pontos
// MIP-szabály (vagy RFC 8259 a puszta nyelvtani hibára: vezető nulla, nyers vezérlőkarakter, záró vessző, BOM), a `offset` a
// bájt-/karakterhely. A méretkorlát alapértéke a mandátum `package_size_limit`-je (1 MiB a fixture-ben).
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
    throw new StrictJsonError('MIP-SEAL-3', 'érvénytelen UTF-8');
  }
}

/** A string kódegységeinek párosítottsága (SEAL-2): magas surrogate után alacsony, alacsony csak magas után. */
function checkSurrogates(s, at) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) throw new StrictJsonError('MIP-SEAL-2', 'párosítatlan magas surrogate', at);
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new StrictJsonError('MIP-SEAL-2', 'párosítatlan alacsony surrogate', at);
  }
}

class Parser {
  constructor(text, { maxDepth }) { this.t = text; this.i = 0; this.maxDepth = maxDepth; }

  fail(rule, msg) { throw new StrictJsonError(rule, msg, this.i); }

  ws() {
    for (;;) {
      const c = this.t.charCodeAt(this.i);
      if (WS.has(c)) { this.i += 1; continue; }
      if (c === 0x2f) this.fail('MIP-SEAL-4', 'komment a JSON-ban');
      return;
    }
  }

  value(depth) {
    this.ws();
    const c = this.t[this.i];
    if (c === '{') return this.object(depth + 1);
    if (c === '[') return this.array(depth + 1);
    if (c === '"') return this.string();
    if (/^-?(NaN|Infinity)/.test(this.t.slice(this.i, this.i + 9))) this.fail('MIP-SEAL-8', 'nem véges szám (NaN / Infinity)');
    if (c === '-' || (c >= '0' && c <= '9')) return this.number();
    for (const [word, v] of [['true', true], ['false', false], ['null', null]]) {
      if (this.t.startsWith(word, this.i)) { this.i += word.length; return v; }
    }
    return this.fail('RFC8259', `váratlan karakter: ${JSON.stringify(c ?? 'EOF')}`);
  }

  nest(depth) { if (depth > this.maxDepth) this.fail('MIP-SEAL-9', `a beágyazás mélyebb ${this.maxDepth}-nél`); }

  object(depth) {
    this.nest(depth);
    this.i += 1;
    const out = {};
    const seen = new Set();
    this.ws();
    if (this.t[this.i] === '}') { this.i += 1; return out; }
    for (;;) {
      this.ws();
      if (this.t[this.i] !== '"') this.fail('RFC8259', 'a tagnév string');
      const keyAt = this.i;
      const key = this.string();
      if (seen.has(key)) throw new StrictJsonError('MIP-SEAL-1', `duplikált kulcs (escape-dekódolás után): ${JSON.stringify(key)}`, keyAt);
      seen.add(key);
      this.ws();
      if (this.t[this.i] !== ':') this.fail('RFC8259', 'hiányzó kettőspont');
      this.i += 1;
      Object.defineProperty(out, key, { value: this.value(depth), enumerable: true, writable: true, configurable: true });
      this.ws();
      if (this.t[this.i] === ',') { this.i += 1; this.ws(); if (this.t[this.i] === '}') this.fail('RFC8259', 'záró vessző'); continue; }
      if (this.t[this.i] === '}') { this.i += 1; return out; }
      this.fail('RFC8259', 'hiányzó vessző vagy záró kapcsos zárójel');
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
      if (this.t[this.i] === ',') { this.i += 1; this.ws(); if (this.t[this.i] === ']') this.fail('RFC8259', 'záró vessző'); continue; }
      if (this.t[this.i] === ']') { this.i += 1; return out; }
      this.fail('RFC8259', 'hiányzó vessző vagy záró szögletes zárójel');
    }
  }

  string() {
    const at = this.i;
    this.i += 1;
    let s = '';
    for (;;) {
      if (this.i >= this.t.length) this.fail('RFC8259', 'lezáratlan string');
      const c = this.t[this.i];
      const code = c.charCodeAt(0);
      if (c === '"') { this.i += 1; break; }
      if (code < 0x20) this.fail('RFC8259', `nyers vezérlőkarakter a stringben (U+${code.toString(16).padStart(4, '0')})`);
      if (c !== '\\') { s += c; this.i += 1; continue; }
      const e = this.t[this.i + 1];
      if (e in SHORT) { s += SHORT[e]; this.i += 2; continue; }
      if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(this.t.slice(this.i + 2, this.i + 6))) { s += String.fromCharCode(parseInt(this.t.slice(this.i + 2, this.i + 6), 16)); this.i += 6; continue; }
      this.fail('RFC8259', 'érvénytelen escape');
    }
    checkSurrogates(s, at);
    return s;
  }

  number() {
    const m = NUMBER.exec(this.t.slice(this.i));
    if (!m) this.fail('RFC8259', 'érvénytelen szám');
    const lit = m[0];
    const next = this.t[this.i + lit.length];
    if (next !== undefined && /[0-9.eE+-]/.test(next)) this.fail('RFC8259', `érvénytelen szám (vezető nulla vagy csonka alak): ${lit}${next}`);
    this.i += lit.length;
    const v = Number(lit);
    if (!Number.isFinite(v)) this.fail('MIP-SEAL-8', `nem véges szám: ${lit}`);
    if (!m[1] && !m[2]) {
      const big = BigInt(lit);
      if (big > BigInt(Number.MAX_SAFE_INTEGER) || big < -BigInt(Number.MAX_SAFE_INTEGER)) this.fail('MIP-SEAL-5', `|n| > 2^53 − 1: ${lit}`);
      return v === 0 ? 0 : v;
    }
    // az alulcsorduló literál (1e-400 → 0) nem egész: a döntés a literál alakján, nem az értékén
    if (!Number.isInteger(v) || (v === 0 && /[1-9]/.test(lit.split(/[eE]/)[0]))) this.fail('MIP-SEAL-7', `nem egész valós szám: ${lit}`);
    if (!Number.isSafeInteger(v)) this.fail('MIP-SEAL-6', `egész értékű, de a biztonságos tartományon kívüli szám: ${lit}`);
    return v === 0 ? 0 : v;
  }
}

/**
 * @param input Uint8Array (UTF-8) vagy string
 * @param o { maxDepth, maxBytes }
 * @returns a JSON-érték (objektum: sima objektum, a kulcsok a forrás sorrendjében)
 */
export function parseStrictJson(input, { maxDepth = MAX_DEPTH, maxBytes = DEFAULT_MAX_BYTES } = {}) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (!(bytes instanceof Uint8Array)) throw new StrictJsonError('RFC8259', 'a bemenet bájtsor vagy string');
  if (bytes.length > maxBytes) throw new StrictJsonError('package_size_limit', `a bemenet nagyobb a méretkorlátnál (${bytes.length} > ${maxBytes} bájt)`);
  const text = decodeUtf8(bytes);
  if (text.charCodeAt(0) === 0xfeff) throw new StrictJsonError('RFC8259', 'BOM a JSON-szöveg elején (RFC 8259 §8.1)', 0);
  const p = new Parser(text, { maxDepth });
  const v = p.value(0);
  p.ws();
  if (p.i !== text.length) p.fail('RFC8259', 'maradék a JSON-érték után');
  return v;
}
