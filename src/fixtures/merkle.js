// RFC 9162 §2.1.1 Merkle Tree Hash és §2.1.3.1 inclusion path a rekurzív definíció szerint (a fixture-horgonyhoz;
// a verifier az iteratív §2.1.3.2 ellenőrzést futtatja, így a két oldal független).
import { leafHash, nodeHash } from '../verifier/merkle.js';

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k; // a legnagyobb 2-hatvány, amely kisebb n-nél
}

export function mth(leaves) {
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = split(leaves.length);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

export function inclusionPath(m, leaves) {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (m < k) return [...inclusionPath(m, leaves.slice(0, k)), mth(leaves.slice(k))];
  return [...inclusionPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}

/** RFC 6962 §2.1.2 PROOF(m, D[n]) = SUBPROOF(m, D[n], true). */
export function consistencyProof(m, leaves) {
  const sub = (mm, d, b) => {
    if (mm === d.length) return b ? [] : [mth(d)];
    const k = split(d.length);
    if (mm <= k) return [...sub(mm, d.slice(0, k), b), mth(d.slice(k))];
    return [...sub(mm - k, d.slice(k), false), mth(d.slice(0, k))];
  };
  return sub(m, leaves, true);
}
