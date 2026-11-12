// MIP-VER-1–8 verdikt-tábla aláírónként, és a MIP-VER-19 kulcsállapot-pillanatkép-lánc (a verifier saját és a
// bemutatott láncelemei közül a legújabb; korábbi láncelem nem írja felül az újabbat).
import { V, ACCEPTING } from './constants.js';
import { sameBytes } from './keys.js';

/** A láncelemek {id, previous, iat, payload, own} listájából a legújabb (a leghosszabb lánc vége; döntetlennél a saját). */
export function newestOfChain(elements) {
  const byId = new Map();
  for (const e of elements) if (!byId.has(e.id) || e.own) byId.set(e.id, e);
  const depth = (e, seen = new Set()) => {
    if (seen.has(e.id)) return 0; // körkörös hivatkozás: nem lánc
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

/** Igaz, ha `ancestorId` a `from` láncelem maga vagy annak (a previous-hivatkozásokon át) őse. */
export function isAncestorOrSelf(byId, from, ancestorId) {
  const seen = new Set();
  for (let e = from; e && !seen.has(e.id); e = e.previous !== null ? byId.get(e.previous) : undefined) {
    if (e.id === ancestorId) return true;
    seen.add(e.id);
  }
  return false;
}

/** A pillanatkép `key_states` bejegyzése a kid-re; hiányzó vagy többszörös bejegyzésnél null (ismeretlen, fail-closed). */
export function keyState(snapshotPayload, kid) {
  const hits = snapshotPayload.get('key_states').filter((s) => s instanceof Map && sameBytes(s.get('kid'), kid));
  if (hits.length !== 1) return null;
  const s = hits[0];
  return { status: s.get('status'), retired_at: s.get('retired_at') ?? null, compromised_at: s.get('compromised_at') ?? null };
}

/**
 * A verdikt-tábla egy aláíróra (az első illeszkedő sor dönt, MIP-VER-1).
 * @param state  {status, retired_at, compromised_at} | null (ismeretlen) | 'not_evaluated'
 * @param signTime  az aláírás ideje (a COSE-objektum iat-ja)
 * @param anchorTime  független időhorgony ideje, vagy null
 * @param sound  az aláírás és a Permit érvényes (a 6. sor és a 4. sor feltétele)
 */
export function verdictRow(state, signTime, anchorTime, sound) {
  if (state === 'not_evaluated') return sound ? V.SIGNATURE_VALID : V.SIGNATURE_OR_PERMIT_INVALID;
  if (!state || !['active', 'retired', 'revoked'].includes(state.status)) return V.UNKNOWN_KEY_STATUS; // 1. sor
  if (state.status === 'revoked' || state.compromised_at !== null) return V.REVOKED_KEY; // 2. sor
  if (state.status === 'retired' || state.retired_at !== null) {
    if (!Number.isSafeInteger(state.retired_at)) return V.UNKNOWN_KEY_STATUS;
    if (signTime > state.retired_at) return V.KEY_RETIRED_AFTER_SIGNING; // 3. sor
    if (anchorTime !== null && anchorTime <= state.retired_at) {
      return sound ? V.RETIRED_KEY_VALID_AT_ISSUE : V.SIGNATURE_OR_PERMIT_INVALID; // 4. sor
    }
    return V.RETIRED_KEY_UNANCHORED; // 5. sor
  }
  return sound ? V.SIGNATURE_VALID : V.SIGNATURE_OR_PERMIT_INVALID; // 6. sor
}

export const accepting = (verdict) => ACCEPTING.includes(verdict);
