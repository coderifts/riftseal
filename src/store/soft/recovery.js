// Conditions of automatic resolution after a crash (MIP-PROTO-19 (a)–(d), MIP-PROTO-44 (i)–(v)). The function only decides:
// { ok, case, from } with the step to continue from, or { ok: false, reason } (the store is then RECONCILING until human resolution).
import { recordBytes, MUTATION_TYPES } from './record.js';
import { mth } from './merkle.js';
import { chainInput, extend } from './soft-tpm.js';

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const fail = (reason) => ({ ok: false, reason });

function sameId(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a[1] === b[1] && same(a[2], b[2])
    && ((a[0] === null && b[0] === null) || same(a[0], b[0]));
}

function wellFormedId(id) {
  return Array.isArray(id) && id.length === 3 && MUTATION_TYPES.includes(id[1]) && id[2] instanceof Uint8Array && id[2].length === 8;
}

/** Preconditions (i)–(v); on failure the reason text, otherwise null. */
function preconditions(s, id, own, prev, lease) {
  const d = s.disk;
  const t = s.tpm.read();
  if (!same(t.counterId, d.registered.counterId) || !same(t.chainId, d.registered.chainId)) return 'different counter_id or chain_id';
  const last = d.records.at(-1);
  if (!wellFormedId(id) || !last || !sameId(last.get('id'), id)) return 'the in_flight mutation id is malformed or does not name the last record of the store (MIP-PROTO-44 (iv))';
  if (last.get('writer_epoch') !== undefined && last.get('writer_epoch') !== d.epoch) return 'resolution of a head with an old writer_epoch (MIP-PROTO-44 (ii))';
  if (lease && lease.epoch !== d.epoch) return 'the resolution is not done by the writer of the current epoch (MIP-PROTO-44)';
  if (prev.counter < d.lastAnchor.counter) return 'the counter_value of the last certified head is lower than that of the last anchored head (MIP-PROTO-44 (v))';
  if (s.now() - d.lastAnchor.time > s.anchorInterval) return 'the head is not anchored within the anchoring interval (MIP-PROTO-44)';
  if (d.records.length !== prev.size + 1) return 'the difference between the last certified head and the new root is not exactly the in_flight leaf (MIP-PROTO-44 (iii))';
  if (!same(mth(d.records.slice(0, prev.size).map(recordBytes)), prev.storeRoot)) return 'the root of the certified head cannot be recomputed from the store (MIP-PROTO-44 (iii))';
  if (!s.consistentWithAnchor()) return 'the consistency proof to the last anchored root fails (MIP-PROTO-19)';
  return null;
}

export function checkResolution(s, { lease } = {}) {
  const d = s.disk;
  const id = d.inFlight;
  const own = d.heads.at(-1)?.inFlight && sameId(d.heads.at(-1).inFlight, id) ? d.heads.at(-1) : null;
  const prev = own ? d.heads.at(-2) : d.heads.at(-1);
  const bad = preconditions(s, id, own, prev, lease);
  if (bad) return fail(bad);
  const t = s.tpm.read();
  const root = s.root;
  const ek = extend(prev.chain, chainInput(root, d.epoch));
  if (own) {
    if (t.counter === own.counter && same(t.chain, own.chain) && same(own.storeRoot, root)) return { ok: true, case: 'd', from: 5 };
    return fail('the head after (4) does not match the counter, the head chain or the root');
  }
  if (t.counter === prev.counter && same(t.chain, prev.chain)) return { ok: true, case: 'c', from: 2 };
  if (t.counter === prev.counter && same(t.chain, ek)) return { ok: true, case: 'a', from: 3 };
  if (t.counter === prev.counter + 1 && same(t.chain, ek)) return { ok: true, case: 'b', from: 4 };
  return fail('the counter and the head chain are not a resolvable MIP-PROTO-19 (a)–(d) state (the head chain cannot be explained by the root recomputed from the store)');
}
