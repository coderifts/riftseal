// The RFC 6962 §2.1 Merkle tree of `store_root` over the records' CBOR bytes (leaf = SHA-256(0x00 ‖ CBOR(record))), the
// empty tree's root is SHA-256(""); and generation of the RFC 6962 §2.1.2 consistency proof (verification is the verifier's
// RFC 9162 §2.1.4.2 algorithm, so the two sides are independent).
import { createHash } from 'node:crypto';
import { leafHash, nodeHash, verifyConsistency } from '../../verifier/merkle.js';

export const EMPTY_ROOT = new Uint8Array(createHash('sha256').digest());

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH over the leaf data (the records' CBOR bytes). */
export function mth(data) {
  if (data.length === 0) return EMPTY_ROOT;
  if (data.length === 1) return leafHash(data[0]);
  const k = split(data.length);
  return nodeHash(mth(data.slice(0, k)), mth(data.slice(k)));
}

/** PROOF(m, D[n]) per RFC 6962 §2.1.2. */
export function consistencyProof(m, data) {
  if (m === 0 || m >= data.length) return []; // empty old tree, or same size: no proof
  const sub = (mm, d, b) => {
    if (mm === d.length) return b ? [] : [mth(d)];
    const k = split(d.length);
    if (mm <= k) return [...sub(mm, d.slice(0, k), b), mth(d.slice(k))];
    return [...sub(mm - k, d.slice(k), false), mth(d.slice(0, k))];
  };
  return sub(m, data, true);
}

/**
 * Whether the old (size, root) tree is a prefix of the new one. For the same size the roots must match, for an empty old
 * tree always true (the empty tree is a prefix of every tree), otherwise the RFC 9162 §2.1.4.2 check.
 */
export function isConsistent(oldSize, oldRoot, newSize, newRoot, proof) {
  const same = Buffer.compare(Buffer.from(oldRoot), Buffer.from(newRoot)) === 0;
  if (oldSize === 0) return true;
  if (oldSize === newSize) return same;
  if (oldSize > newSize) return false;
  return verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof);
}
