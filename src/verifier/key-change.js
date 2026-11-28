// schema-4 (MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): the owner key change chain. Its root is the pinned owner key (`owner_keys`);
// its elements are the bundle's key change objects (key-change.<generation>.cose, 2.1 table version 1.2at), taken by `generation`
// from 0. A `planned` key change is signed with the chain's current owner key, a `compromise` one with the pinned recovery key alone.
// The end of the valid chain is the current owner key (the policy and the writer baseline open with it). The mandate history is bound
// to the chain by position: the elements up to a key change's `mandate_history_head` are the outgoing key's, every later one the
// successor's; a mandate opens with the key of its own history element. Without a key change everything is as before.
import { digest } from '../digest.js';
import { KEY_CHANGE_TYP } from '../spec-version.js';
import { peek, open, openStructure, EnvelopeError } from './envelope.js';
import { recordInputTyp } from './inputs.js';
import { findByKid, keyEntry, sameBytes } from './keys.js';
import { newestOfChain } from './status.js';

export const KEY_CHANGE_REASONS = Object.freeze(['planned', 'compromise']);
const hex = (b) => Buffer.from(b).toString('hex');
const issue = (code, message, object = 'key-change') => ({ object, code, message });

/** The structurally valid key change elements { bytes, kid, payload }; a structural error is an issue (the element is left out). */
function parse(list, issues) {
  const out = [];
  for (const bytes of list) {
    try {
      const { kid } = peek(bytes);
      const { payload } = openStructure(bytes, 'key-change');
      if (!KEY_CHANGE_REASONS.includes(payload.get('reason'))) {
        issues.push(issue('E_SCHEMA', `key-change.reason: ${JSON.stringify(payload.get('reason'))} is not one of ${KEY_CHANGE_REASONS.join(', ')} (2.1)`));
        continue;
      }
      out.push({ bytes, kid, payload });
    } catch (e) {
      if (!(e instanceof EnvelopeError)) throw e;
      issues.push(issue(e.code, e.message));
    }
  }
  return out;
}

/** The signer issue of a key change: null when its signer is the one its reason requires (and the signature holds). */
function signerIssue(e, g, current, recovery) {
  const reason = e.payload.get('reason');
  if (reason === 'compromise' && recovery.length === 0) {
    return issue('E_KEY_CHANGE_RECOVERY_MISSING', `key change ${g} is a compromise key change, and the pin names no recovery key (recovery_keys, MIP-OBJ-46)`);
  }
  const want = reason === 'planned' ? current : recovery;
  const entry = findByKid(want, e.kid);
  if (!entry) {
    const other = findByKid(reason === 'planned' ? recovery : current, e.kid);
    return other
      ? issue('E_KEY_CHANGE_REASON_SIGNER', `key change ${g} (${reason}) is signed with the ${reason === 'planned' ? 'recovery key' : 'outgoing owner key'}; a ${reason} key change is signed with the ${reason === 'planned' ? 'outgoing owner key' : 'pinned recovery key alone'} (MIP-DEF-22, MIP-OBJ-46)`)
      : issue('E_KEY_CHANGE_SIGNER', `key change ${g} (${reason}) is signed with a key that is neither the chain's current owner key nor the pinned recovery key (MIP-OBJ-46)`);
  }
  try { open(e.bytes, 'key-change', entry.key); } catch (x) {
    if (!(x instanceof EnvelopeError)) throw x;
    return issue(x.code, `key change ${g}: ${x.message}`);
  }
  return null;
}

/**
 * The chain from the pinned owner keys. @param o { owners (pinned entries), recovery (pinned entries, 0 or 1), issuerKeys (the pinned
 * and registered issuer-operator keys, MIP-OBJ-44) } @returns { eras: [{ keys, head }] (era g: the keys of generation g, `head` the
 * hex mandate_digest its key change names, null on the last), end (the current owner keys), all (every chain key), issues }
 */
export function keyChain(st, list, { owners, recovery, issuerKeys }) {
  const issues = [];
  for (const bytes of list) recordInputTyp(st, KEY_CHANGE_TYP, bytes);
  const elements = parse(list, issues);
  const byGeneration = new Map();
  for (const e of elements) byGeneration.set(e.payload.get('generation'), [...(byGeneration.get(e.payload.get('generation')) ?? []), e]);
  const highest = Math.max(-1, ...byGeneration.keys());
  const eras = [{ keys: owners, head: null }];
  let previous = null;
  for (let g = 0; g <= highest; g += 1) {
    const at = byGeneration.get(g) ?? [];
    if (at.length !== 1) {
      issues.push(issue('E_KEY_CHANGE_GENERATION', at.length === 0 ? `the key change chain skips generation ${g} (MIP-OBJ-46)` : `generation ${g} is given ${at.length} times (MIP-OBJ-46)`));
      break;
    }
    const [e] = at;
    const prev = e.payload.get('previous_change_digest');
    if (g === 0 ? prev !== null : !sameBytes(prev, digest('input', previous))) {
      issues.push(issue('E_KEY_CHANGE_DIGEST', g === 0 ? 'key change 0 carries a previous_change_digest; it is null on generation 0 (MIP-OBJ-46)' : `key change ${g}: previous_change_digest is not the 2.2 input digest of key change ${g - 1} (MIP-OBJ-46)`));
      break;
    }
    const bad = signerIssue(e, g, eras[eras.length - 1].keys, recovery);
    if (bad) { issues.push(bad); break; }
    const successor = keyEntry(e.payload.get('successor_public_key'));
    // verifier-sweep-1 (1.2at U-204): the successor is neither the pinned recovery key nor the owner key it replaces, else the two
    // roles (the owner key and the recovery key of a compromise change) would no longer be separate
    const what = !successor ? 'not a supported COSE_Key'
      : issuerKeys.some((k) => sameBytes(k.kid, successor.kid)) ? 'an issuer-operator key (MIP-OBJ-44)'
        : recovery.some((k) => sameBytes(k.kid, successor.kid)) ? 'the pinned recovery key (1.2at U-204)'
          : eras[eras.length - 1].keys.some((k) => sameBytes(k.kid, successor.kid)) ? 'the owner key it replaces (1.2at U-204)' : null;
    if (what) {
      issues.push(issue('E_KEY_CHANGE_SUCCESSOR', `key change ${g}: successor_public_key is ${what} (MIP-OBJ-46)`));
      break;
    }
    eras[eras.length - 1] = { ...eras[eras.length - 1], head: hex(e.payload.get('mandate_history_head')) };
    eras.push({ keys: [successor], head: null });
    previous = e.bytes;
  }
  const all = eras.flatMap((x) => x.keys).filter((k, i, a) => a.findIndex((y) => sameBytes(y.kid, k.kid)) === i);
  return { eras, end: eras[eras.length - 1].keys, all, issues };
}

/**
 * The mandate history bound to the chain by position (MIP-OBJ-46): the era of every element of the history chain (from its newest
 * element back), its signer checked against the keys of that era. schema-4b: every key change's head is on that chain, in chain order
 * (the bundle or the pin carries the history up to the first head); a head it does not reach is E_KEY_CHANGE_HEAD.
 * @returns { issues, keysOf (mandate digest hex) → the era keys }
 */
export function bindHistory(history, eras) {
  const last = eras[eras.length - 1].keys;
  if (eras.length === 1) return { issues: [], keysOf: () => last };
  const { newest, byId } = newestOfChain(history);
  const chain = [];
  const seen = new Set();
  for (let e = newest; e && !seen.has(e.id); e = e.previous !== null ? byId.get(e.previous) : undefined) { chain.unshift(e); seen.add(e.id); }
  const heads = eras.slice(0, -1).map((x) => x.head);
  const issues = [];
  const eraOf = new Map();
  let era = 0;
  for (const e of chain) {
    eraOf.set(e.id, era);
    if (!findByKid(eras[era].keys, e.kid)) {
      issues.push(issue('E_KEY_CHANGE_ERA', `the mandate history element ${e.id} is signed with a key that is not the owner key of its place in the key change chain (key ${era}, MIP-OBJ-46)`, 'mandate-history'));
    }
    while (era < heads.length && e.id === heads[era]) era += 1;
  }
  if (era < heads.length) issues.push(issue('E_KEY_CHANGE_HEAD', `the mandate_history_head of key change ${era} names no element of the mandate history chain, in chain order (MIP-OBJ-46)`));
  return { issues, keysOf: (id) => (eraOf.has(id) ? eras[eraOf.get(id)].keys : last) };
}
