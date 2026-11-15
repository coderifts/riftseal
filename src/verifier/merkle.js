// RFC 6962 / RFC 9162 SHA-256 Merkle tree: leaf = SHA-256(0x00 ‖ d), inner node = SHA-256(0x01 ‖ left ‖ right)
// (the 2.2 exception row: no prefix, the byte sequence of the external standard); the root is computed from the
// inclusion proof with the RFC 9162 §2.1.3.2 algorithm.
import { createHash } from 'node:crypto';

const h = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());

export const leafHash = (data) => h(Uint8Array.of(0x00), data);
export const nodeHash = (left, right) => h(Uint8Array.of(0x01), left, right);

/**
 * RFC 9162 §2.1.3.2: the root from the leaf hash, the leaf index, the tree size and the inclusion path.
 * Null for an invalid proof.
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

/**
 * RFC 9162 §2.1.4.2 (the RFC 6962 §2.1.2 consistency proof): true if the tree of size `first` with root `firstHash` is a
 * prefix of the tree of size `second` with root `secondHash`. False for an invalid or incomplete proof.
 */
export function verifyConsistency(first, second, firstHash, secondHash, path) {
  const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
  if (!(Number.isSafeInteger(first) && Number.isSafeInteger(second)) || first <= 0 || first >= second) return false;
  if (!Array.isArray(path) || path.length === 0 || !path.every((p) => p instanceof Uint8Array && p.length === 32)) return false;
  const p = (first & (first - 1)) === 0 ? [firstHash, ...path] : [...path];
  let fn = BigInt(first - 1);
  let sn = BigInt(second - 1);
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = p[0];
  let sr = p[0];
  for (const c of p.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if ((fn & 1n) === 0n) { while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; } }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return same(fr, firstHash) && same(sr, secondHash) && sn === 0n;
}
