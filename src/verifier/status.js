// The MIP-VER-1–8 verdict table per signer, and the MIP-VER-19 key-status snapshot chain (the newest of the verifier's own
// and the presented chain elements; an older chain element does not override a newer one).
import { V, ACCEPTING } from './constants.js';
import { sameBytes } from './keys.js';

/** The newest of the chain elements {id, previous, iat, payload, own} (the end of the longest chain; on a tie, the own one). */
export function newestOfChain(elements) {
  const byId = new Map();
  for (const e of elements) if (!byId.has(e.id) || e.own) byId.set(e.id, e);
  const depth = (e, seen = new Set()) => {
    if (seen.has(e.id)) return 0; // circular reference: not a chain
    seen.add(e.id);
    const p = e.previous !== null ? byId.get(e.previous) : undefined;
    return 1 + (p ? depth(p, seen) : 0);
  };
  let best = null; let bestDepth = -1;
  for (const e of byId.values()) {
    const d = depth(e);
    if (d > bestDepth || (d === bestDepth && e.own && !best.own)) { best = e; bestDepth = d; }
  }
  return { newest: best, byId };
}

/** True if `ancestorId` is the `from` chain element itself or its ancestor (via previous links). */
export function isAncestorOrSelf(byId, from, ancestorId) {
  const seen = new Set();
  for (let e = from; e && !seen.has(e.id); e = e.previous !== null ? byId.get(e.previous) : undefined) {
    if (e.id === ancestorId) return true;
    seen.add(e.id);
  }
  return false;
}

/** The snapshot `key_states` entry for the kid; null for a missing or repeated entry (unknown, fail-closed). */
export function keyState(snapshotPayload, kid) {
  const hits = snapshotPayload.get('key_states').filter((s) => s instanceof Map && sameBytes(s.get('kid'), kid));
  if (hits.length !== 1) return null;
  const s = hits[0];
  return { status: s.get('status'), retired_at: s.get('retired_at') ?? null, compromised_at: s.get('compromised_at') ?? null };
}

/**
 * The verdict table for one signer (the first matching row decides, MIP-VER-1).
 * @param state  {status, retired_at, compromised_at} | null (unknown) | 'not_evaluated'
 * @param signTime  the signing time (the iat of the COSE object)
 * @param anchorTime  the time of an independent time anchor, or null
 * @param sound  the signature and the Permit are valid (the condition of rows 6 and 4)
 */
export function verdictRow(state, signTime, anchorTime, sound) {
  if (state === 'not_evaluated') return sound ? V.SIGNATURE_VALID : V.SIGNATURE_OR_PERMIT_INVALID;
  if (!state || !['active', 'retired', 'revoked'].includes(state.status)) return V.UNKNOWN_KEY_STATUS; // row 1
  if (state.status === 'revoked' || state.compromised_at !== null) return V.REVOKED_KEY; // row 2
  if (state.status === 'retired' || state.retired_at !== null) {
    if (!Number.isSafeInteger(state.retired_at)) return V.UNKNOWN_KEY_STATUS;
    if (signTime > state.retired_at) return V.KEY_RETIRED_AFTER_SIGNING; // row 3
    if (anchorTime !== null && anchorTime <= state.retired_at) {
      return sound ? V.RETIRED_KEY_VALID_AT_ISSUE : V.SIGNATURE_OR_PERMIT_INVALID; // row 4
    }
    return V.RETIRED_KEY_UNANCHORED; // row 5
  }
  return sound ? V.SIGNATURE_VALID : V.SIGNATURE_OR_PERMIT_INVALID; // row 6
}

export const accepting = (verdict) => ACCEPTING.includes(verdict);
