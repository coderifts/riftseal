// Minimal DER writer for the fixture generator only (to build the RFC 3161 test material). The verifier does not
// use it; the verifier side is the src/der.js reader.

const cat = (parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

function length(n) {
  if (n < 0x80) return Uint8Array.of(n);
  const bytes = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) bytes.unshift(x & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export const tlv = (tagByte, content) => cat([Uint8Array.of(tagByte), length(content.length), content]);
export const seq = (...items) => tlv(0x30, cat(items));
/** DER SET OF: elements sorted by their encoded bytes (X.690 §11.6). */
export const setOf = (...items) => tlv(0x31, cat([...items].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))));
export const octet = (b) => tlv(0x04, b);
export const nul = () => Uint8Array.of(0x05, 0x00);
export const ctx = (n, content, constructed = true) => tlv((constructed ? 0xa0 : 0x80) | n, content);

export function int(v) {
  let x = BigInt(v);
  if (x < 0n) throw new Error('negative INTEGER is not needed for the fixture');
  const bytes = [];
  do { bytes.unshift(Number(x & 0xffn)); x >>= 8n; } while (x > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Uint8Array.from(bytes));
}

export function oid(dotted) {
  const arcs = dotted.split('.').map(BigInt);
  const out = [];
  const push = (x) => {
    const tmp = [Number(x & 0x7fn)];
    for (x >>= 7n; x > 0n; x >>= 7n) tmp.unshift(Number(x & 0x7fn) | 0x80);
    out.push(...tmp);
  };
  push(arcs[0] * 40n + arcs[1]);
  for (const a of arcs.slice(2)) push(a);
  return tlv(0x06, Uint8Array.from(out));
}

/** GeneralizedTime in whole seconds: YYYYMMDDHHMMSSZ. */
export function genTime(seconds) {
  const d = new Date(seconds * 1000);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  const s = `${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tlv(0x18, new Uint8Array(Buffer.from(s, 'latin1')));
}

export const bitString = (b) => tlv(0x03, cat([Uint8Array.of(0), b]));
export const utf8 = (str) => tlv(0x0c, new Uint8Array(Buffer.from(str, 'utf8')));
export const bool = (v) => Uint8Array.of(0x01, 0x01, v ? 0xff : 0x00);

/** UTCTime in whole seconds (YYMMDDHHMMSSZ; RFC 5280 §4.1.2.5: UTCTime up to 2049). */
export function utcTime(seconds) {
  const d = new Date(seconds * 1000);
  const p = (n) => String(n).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tlv(0x17, new Uint8Array(Buffer.from(s, 'latin1')));
}
