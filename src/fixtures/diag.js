// CBOR diagnosztikai alak (RFC 8949 §8) a 2.1 típusaira, az arany fájlok olvasható mezőihez.
// Nem rendező CBOR-kódoló kizárólag a „rossz kulcssorrend” mutációhoz.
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
  throw new Error(`diag: nem támogatott típus ${typeof v}`);
}

/** A map elemei a megadott sorrendben (nem determinisztikus kódolás; csak negatív esetekhez). */
export function encodeMapUnsorted(entries) {
  const n = entries.length;
  if (n > 255) throw new Error('encodeMapUnsorted: legfeljebb 255 elem');
  const parts = [n < 24 ? Uint8Array.of(0xa0 | n) : Uint8Array.of(0xb8, n)];
  for (const [k, v] of entries) parts.push(encode(k), encode(v));
  return new Uint8Array(Buffer.concat(parts));
}
