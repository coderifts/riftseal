// RFC 6962 / RFC 9162 SHA-256 Merkle-fa: levél = SHA-256(0x00 ‖ d), belső csomópont = SHA-256(0x01 ‖ bal ‖ jobb)
// (a 2.2 kivétel-sora: prefix nélkül, a külső szabvány bájtsora); a gyökér az inclusion proofból az
// RFC 9162 §2.1.3.2 algoritmusával.
import { createHash } from 'node:crypto';

const h = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());

export const leafHash = (data) => h(Uint8Array.of(0x00), data);
export const nodeHash = (left, right) => h(Uint8Array.of(0x01), left, right);

/**
 * RFC 9162 §2.1.3.2: a gyökér a levél-hashből, a levél indexéből, a fa méretéből és az inclusion pathból.
 * Érvénytelen bizonyítéknál null.
 */
export function rootFromInclusion(leaf, leafIndex, treeSize, path) {
  if (!(Number.isSafeInteger(leafIndex) && Number.isSafeInteger(treeSize)) || leafIndex < 0 || leafIndex >= treeSize) return null;
  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize - 1);
  let r = leaf;
  for (const p of path) {
    if (!(p instanceof Uint8Array) || p.length !== 32) return null;
    if (sn === 0n) return null;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n ? r : null;
}
