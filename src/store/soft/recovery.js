// Az összeomlás utáni automatikus feloldás feltételei (MIP-PROTO-19 (a)–(d), MIP-PROTO-44 (i)–(v)). A függvény csak dönt:
// { ok, case, from } a folytatás lépésével, vagy { ok: false, reason } (a tár ekkor RECONCILING, emberi feloldásig).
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

/** (i)–(v) előfeltételek; hibánál az ok szövege, különben null. */
function preconditions(s, id, own, prev, lease) {
  const d = s.disk;
  const t = s.tpm.read();
  if (!same(t.counterId, d.registered.counterId) || !same(t.chainId, d.registered.chainId)) return 'eltérő counter_id vagy chain_id';
  const last = d.records.at(-1);
  if (!wellFormedId(id) || !last || !sameId(last.get('id'), id)) return 'az in_flight mutáció-azonosítója hibás, vagy nem a tár utolsó rekordját nevezi (MIP-PROTO-44 (iv))';
  if (last.get('writer_epoch') !== undefined && last.get('writer_epoch') !== d.epoch) return 'régi writer_epoch-ú fej feloldása (MIP-PROTO-44 (ii))';
  if (lease && lease.epoch !== d.epoch) return 'a feloldást nem az aktuális epoch írója végzi (MIP-PROTO-44)';
  if (prev.counter < d.lastAnchor.counter) return 'az utolsó tanúsított fej counter_value-ja kisebb az utolsó horgonyzott fejénél (MIP-PROTO-44 (v))';
  if (s.now() - d.lastAnchor.time > s.anchorInterval) return 'a fej a horgonyzási intervallumon belül nincs horgonyozva (MIP-PROTO-44)';
  if (d.records.length !== prev.size + 1) return 'az utolsó tanúsított fej és az új gyökér közti különbség nem pontosan az in_flight levél (MIP-PROTO-44 (iii))';
  if (!same(mth(d.records.slice(0, prev.size).map(recordBytes)), prev.storeRoot)) return 'a tanúsított fej gyökere a tárból nem számolható újra (MIP-PROTO-44 (iii))';
  if (!s.consistentWithAnchor()) return 'a konzisztencia-bizonyíték az utolsó horgonyzott gyökérhez bukik (MIP-PROTO-19)';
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
    return fail('a (4) utáni fej nem egyezik a számlálóval, a fejlánccal vagy a gyökérrel');
  }
  if (t.counter === prev.counter && same(t.chain, prev.chain)) return { ok: true, case: 'c', from: 2 };
  if (t.counter === prev.counter && same(t.chain, ek)) return { ok: true, case: 'a', from: 3 };
  if (t.counter === prev.counter + 1 && same(t.chain, ek)) return { ok: true, case: 'b', from: 4 };
  return fail('a számláló és a fejlánc nem a MIP-PROTO-19 (a)–(d) feloldható helyzete (a fejlánc a tárból újraszámolt gyökérrel nem magyarázható)');
}
