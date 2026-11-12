// A `store_root` RFC 6962 §2.1 Merkle-fája a rekordok CBOR-bájtjain (levél = SHA-256(0x00 ‖ CBOR(rekord))), az üres fa
// gyökere SHA-256(""); és az RFC 6962 §2.1.2 konzisztencia-bizonyíték előállítása (az ellenőrzés a verifier
// RFC 9162 §2.1.4.2 algoritmusa, így a két oldal független).
import { createHash } from 'node:crypto';
import { leafHash, nodeHash, verifyConsistency } from '../../verifier/merkle.js';

export const EMPTY_ROOT = new Uint8Array(createHash('sha256').digest());

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH a levél-adatokon (a rekordok CBOR-bájtjain). */
export function mth(data) {
  if (data.length === 0) return EMPTY_ROOT;
  if (data.length === 1) return leafHash(data[0]);
  const k = split(data.length);
  return nodeHash(mth(data.slice(0, k)), mth(data.slice(k)));
}

/** PROOF(m, D[n]) az RFC 6962 §2.1.2 szerint. */
export function consistencyProof(m, data) {
  if (m === 0 || m >= data.length) return []; // üres régi fa, illetve azonos méret: nincs bizonyíték
  const sub = (mm, d, b) => {
    if (mm === d.length) return b ? [] : [mth(d)];
    const k = split(d.length);
    if (mm <= k) return [...sub(mm, d.slice(0, k), b), mth(d.slice(k))];
    return [...sub(mm - k, d.slice(k), false), mth(d.slice(0, k))];
  };
  return sub(m, data, true);
}

/**
 * A régi (size, root) fa az új előtagja-e. Azonos méretnél a gyökerek egyezése, üres régi fánál mindig igaz
 * (az üres fa minden fa előtagja), egyébként az RFC 9162 §2.1.4.2 ellenőrzés.
 */
export function isConsistent(oldSize, oldRoot, newSize, newRoot, proof) {
  const same = Buffer.compare(Buffer.from(oldRoot), Buffer.from(newRoot)) === 0;
  if (oldSize === 0) return true;
  if (oldSize === newSize) return same;
  if (oldSize > newSize) return false;
  return verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof);
}
