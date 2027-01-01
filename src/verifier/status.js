// The MIP-VER-1–8 verdict table per signer, and the MIP-VER-19 key-status snapshot chain (the newest of the verifier's own
// and the presented chain elements; an older chain element does not override a newer one).
import { V, ACCEPTING } from './constants.js';
import { sameBytes } from './keys.js';

/**
 * audit-5 (M20, MIP 1.2at U-214): the depth of every chain element, the number of distinct elements on its `previous` walk (a
 * circular reference counted once: each element of a cycle has the cycle's length), without recursion and with each element
 * walked once: linear in the chain, no depth limit (a call-stack recursion stopped near 9 000 elements with a RangeError, and the
 * walk per element was quadratic). python/riftseal_verifier/verifier/status.py chain_depths is the same walk.
 */
export function chainDepths(byId) {
  const depth = new Map();
  for (const start of byId.values()) {
    if (depth.has(start.id)) continue;
    const path = []; const at = new Map();
    let e = start;
    while (e && !depth.has(e.id) && !at.has(e.id)) {
      at.set(e.id, path.length);
      path.push(e);
      e = e.previous !== null ? byId.get(e.previous) : undefined;
    }
    let base = e && depth.has(e.id) ? depth.get(e.id) : 0;
    let end = path.length;
    if (e && at.has(e.id)) { // the walk came back to itself: the elements from there on are the cycle
      end = at.get(e.id);
      base = path.length - end;
      for (let i = end; i < path.length; i += 1) depth.set(path[i].id, base);
    }
    for (let i = end - 1; i >= 0; i -= 1) { base += 1; depth.set(path[i].id, base); }
  }
  return depth;
}

/** The newest of the chain elements {id, previous, iat, payload, own} (the end of the longest chain; on a tie, the own one). */
export function newestOfChain(elements) {
  const byId = new Map();
  for (const e of elements) if (!byId.has(e.id) || e.own) byId.set(e.id, e);
  const depths = chainDepths(byId);
  let best = null; let bestDepth = -1;
  for (const e of byId.values()) {
    const d = depths.get(e.id);
    if (d > bestDepth || (d === bestDepth && e.own && !best.own)) { best = e; bestDepth = d; }
  }
  return { newest: best, byId };
}

/** The id of the first element of the chain each element is in (of a cycle: one element of it), each element walked once. */
function chainRoots(byId) {
  const roots = new Map();
  for (const start of byId.values()) {
    const path = []; const seen = new Set();
    let e = start; let root = null;
    while (root === null) {
      if (roots.has(e.id)) root = roots.get(e.id);
      else if (seen.has(e.id)) root = e.id;
      else {
        seen.add(e.id);
        path.push(e.id);
        const next = e.previous !== null ? byId.get(e.previous) : undefined;
        if (next) e = next; else root = e.id;
      }
    }
    for (const id of path) roots.set(id, root);
  }
  return roots;
}

/** True if the `previous` walk of an element comes back to itself; each element is walked once. */
function hasCycle(byId) {
  const done = new Set();
  for (const start of byId.values()) {
    const path = new Set();
    let e = start;
    while (e && !done.has(e.id)) {
      if (path.has(e.id)) return true;
      path.add(e.id);
      e = e.previous !== null ? byId.get(e.previous) : undefined;
    }
    for (const id of path) done.add(id);
  }
  return false;
}

const byIat = (a, b) => a.iat - b.iat;
const byOwn = (a, b) => Number(a.own) - Number(b.own);
const byName = (a, b) => Buffer.compare(Buffer.from(b.id), Buffer.from(a.id)); // the first in byte order is taken
/** The last of `list` by the first of the `orders` that tells two elements apart; null for none. Not dependent on the list's order. */
function last(list, orders) {
  let best = null;
  for (const e of list) if (!best || (orders.map((f) => f(e, best)).find((d) => d !== 0) ?? 0) > 0) best = e;
  return best;
}

const isRevocation = (s) => s.status === 'revoked' || s.compromised_at !== null;
const isRetirement = (s) => s.status === 'retired' || s.retired_at !== null;
/** A retirement's time; one that is no time counts as the earliest (unknown, fail-closed). */
const retiredAt = (v) => (Number.isSafeInteger(v) ? v : -Infinity);

/** What the snapshots say against keys: kid (hex) → the time from which the key is out, -Infinity for a revocation. One pass. */
function statementsAgainst(elements) {
  const against = new Map();
  for (const { payload } of elements) {
    const entries = payload.get('key_states').filter((s) => s instanceof Map && s.get('kid') instanceof Uint8Array);
    const byKid = Map.groupBy(entries, (s) => Buffer.from(s.get('kid')).toString('hex'));
    for (const [kid, hits] of byKid) {
      if (hits.length !== 1) continue; // a repeated entry says nothing (keyState)
      const s = stateOfEntry(hits[0]);
      if (!isRevocation(s) && !isRetirement(s)) continue;
      const from = isRevocation(s) ? -Infinity : retiredAt(s.retired_at);
      against.set(kid, Math.min(from, against.get(kid) ?? Infinity));
    }
  }
  return against;
}

/**
 * fix-084 (MIP 1.2bi, U-243, MIP-VER-19): the key status snapshots that are used. One signed by a key that another one gives as revoked
 * or compromised is left out: it has no place in a chain and says nothing. What a snapshot says of its own signer leaves none out.
 * `lost`: one that is left out gives a key as revoked, or as retired earlier, and none in use does: the holder of one issuer key could
 * take the revocations out that another one signed, so no key status is known (fail-closed). python/riftseal_verifier/verifier/status.py
 * acceptable_snapshots is the same rule.
 */
export function acceptableSnapshots(elements) {
  const signers = new Map(elements.map((e) => [Buffer.from(e.kid).toString('hex'), e.kid]));
  const out = new Set([...signers].filter(([, kid]) => revocationIn(elements.filter((e) => !sameBytes(e.kid, kid)), kid)).map(([k]) => k));
  const isOut = (e) => out.has(Buffer.from(e.kid).toString('hex'));
  const kept = elements.filter((e) => !isOut(e));
  const inUse = statementsAgainst(kept);
  const lost = [...statementsAgainst(elements.filter(isOut))].some(([kid, from]) => from < (inUse.get(kid) ?? Infinity));
  return { kept, lost };
}

/**
 * The key status snapshots by their id (MIP-VER-19). `fork` (fix-083 U-242, fix-084 U-243): two of them, pinned or presented, have one id
 * and are not the same (their payload bytes, `data`); the same bytes twice are one element, the verifier's own. `cycle`: the previous
 * links of one lead back to it. With either there is no order. python/riftseal_verifier/verifier/status.py snapshot_chains is the same.
 */
export function snapshotChains(elements) {
  const byId = new Map();
  for (const e of elements) if (!byId.has(e.id) || (e.own && !byId.get(e.id).own)) byId.set(e.id, e);
  const fork = elements.some((e) => !sameBytes(e.data, byId.get(e.id).data));
  return { byId, fork, cycle: !fork && hasCycle(byId) };
}

/**
 * The newest snapshot of chains without a fork or a cycle. Within one chain it is the end of the longest, at one length the one with the
 * later signed time; chains with no snapshot in common (one between them is missing, or the issuer started again) have no order by
 * length: the end with the later signed time (fix-083, U-242). Then the verifier's own, then the id's byte order (fix-084, U-243).
 */
export function newestSnapshot(byId) {
  const depths = chainDepths(byId);
  const roots = chainRoots(byId);
  const byDepth = (a, b) => depths.get(a.id) - depths.get(b.id);
  const chains = Map.groupBy(byId.values(), (e) => roots.get(e.id));
  return last([...chains.values()].map((c) => last(c, [byDepth, byIat, byOwn, byName])), [byIat, byOwn, byDepth, byName]);
}

/** fix-084 (U-243): the newest snapshot of the chain that the snapshot `id` is in: itself or one that leads to it; null without it. */
export function newestFrom(byId, id) {
  const depths = chainDepths(byId);
  const after = Map.groupBy(byId.values(), (e) => e.previous);
  const found = byId.has(id) ? [byId.get(id)] : [];
  for (let i = 0; i < found.length; i += 1) for (const e of after.get(found[i].id) ?? []) found.push(e);
  return last(found, [(a, b) => depths.get(a.id) - depths.get(b.id), byIat, byOwn, byName]);
}

/**
 * fix-083 (U-242): the revoked state if one of `elements` gives the kid as revoked or compromised, or null. A revocation the issuer
 * signed counts from every snapshot that is used, in the chain or outside it: no later snapshot hides or lifts it (fix-084, U-243).
 */
export function revocationIn(elements, kid) {
  for (const e of elements) {
    const s = keyState(e.payload, kid);
    if (s && isRevocation(s)) return { ...s, status: 'revoked' };
  }
  return null;
}

/**
 * fix-084 (U-243): the state of the kid by all of `elements`: a revocation, else what `newest` has, with the earliest retirement of any;
 * null: unknown. @param registered the register's `retired_at` of the key or null, the time of a retirement that gives none
 */
export function stateAcross(elements, newest, kid, registered) {
  const revoked = revocationIn(elements, kid);
  if (revoked) return revoked;
  const s = keyState(newest.payload, kid);
  if (!s || !['active', 'retired'].includes(s.status)) return s;
  return retirementIn(elements, kid, registered) ?? s;
}

/**
 * release-084-prep (U-244): the retired state with the earliest retirement that any of `elements` gives the kid, or null without one;
 * `registered` as above. It needs no newest snapshot, only a time that can be trusted (an anchored or an nts as_of).
 */
export function retirementIn(elements, kid, registered) {
  const times = elements.map((e) => keyState(e.payload, kid)).filter((x) => x && isRetirement(x)).map((x) => x.retired_at ?? registered);
  if (times.length === 0) return null;
  return { status: 'retired', retired_at: times.reduce((a, b) => (retiredAt(b) < retiredAt(a) ? b : a)), compromised_at: null };
}

const stateOfEntry = (s) => ({ status: s.get('status'), retired_at: s.get('retired_at') ?? null, compromised_at: s.get('compromised_at') ?? null });

/** The snapshot `key_states` entry for the kid; null for a missing or repeated entry (unknown, fail-closed). */
export function keyState(snapshotPayload, kid) {
  const hits = snapshotPayload.get('key_states').filter((s) => s instanceof Map && sameBytes(s.get('kid'), kid));
  if (hits.length !== 1) return null;
  return stateOfEntry(hits[0]);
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
