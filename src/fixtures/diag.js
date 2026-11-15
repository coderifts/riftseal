// CBOR diagnostic notation (RFC 8949 §8) for the 2.1 types, for the readable fields of the golden files.
// Non-sorting CBOR encoder, only for the "wrong key order" mutation.
import { encode } from '../cbor.js';

export function diag(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number' || typeof v === 'bigint') return v.toString();
  if (typeof v === 'string') return JSON.stringify(v);
  if (v instanceof Uint8Array) return `h'${Buffer.from(v).toString('hex')}'`;
  if (Array.isArray(v)) return `[${v.map(diag).join(', ')}]`;
  if (v instanceof Map) return `{${[...v.entries()].map(([k, x]) => `${diag(k)}: ${diag(x)}`).join(', ')}}`;
  throw new Error(`diag: unsupported type ${typeof v}`);
}

/** Map entries in the given order (non-deterministic encoding; negative cases only). */
export function encodeMapUnsorted(entries) {
  const n = entries.length;
  if (n > 255) throw new Error('encodeMapUnsorted: at most 255 entries');
  const parts = [n < 24 ? Uint8Array.of(0xa0 | n) : Uint8Array.of(0xb8, n)];
  for (const [k, v] of entries) parts.push(encode(k), encode(v));
  return new Uint8Array(Buffer.concat(parts));
}
