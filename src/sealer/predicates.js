// MIP-OBJ-15, MIP-OBJ-16: a kötés `predicates` mapje nevezett tények a lezáráskor rögzített értékkel; az értéket a TCB számolja
// (a `fns` a TCB predikátum-függvényei név szerint), az ügynök csak a nevet kérheti. A végrehajtó a végrehajtás pillanatában
// ugyanazokkal a függvényekkel újraértékeli, és eltérésnél a kimenet `state: REJECTED`, `reason: predicate_mismatch`
// (a MIP-OBJ-26 zárt `reason`-enumja), a cél nem érintett.
import { encode } from '../cbor.js';
import { PreSealError } from './errors.js';

const same = (a, b) => Buffer.from(encode(a)).equals(Buffer.from(encode(b)));

/** A kért nevekhez a TCB-értékek mapje; ismeretlen név: nem támogatott predikátum (MIP-SEAL-17). */
export function computePredicates(names, fns, path) {
  return new Map(names.map((n) => {
    if (typeof fns?.[n] !== 'function') throw new PreSealError('MIP-SEAL-17', `${path}.${n}`, 'nem támogatott predikátum: a TCB-ben nincs hozzá függvény');
    return [n, fns[n]()];
  }));
}

/** Az ügynöktől érkező kötés nem hordozhat predikátum-értéket (MIP-OBJ-16). */
export function rejectAgentPredicates(binding, path) {
  const p = binding.get('predicates');
  if (p instanceof Map && p.size > 0) throw new PreSealError('MIP-OBJ-16', `${path}.predicates`, `az ügynök által deklarált predikátum-érték: ${[...p.keys()].join(', ')}`);
}

/** A végrehajtás előtti újraértékelés: null egyezésnél, különben az eltérő nevek. */
export function predicateDrift(binding, fns) {
  const drift = [...binding.get('predicates')].filter(([n, v]) => typeof fns?.[n] !== 'function' || !same(fns[n](), v)).map(([n]) => n);
  return drift.length ? drift : null;
}

/** A fogyasztási pont `effect`-je köré: eltérésnél a hatás nem fut, a kimenet REJECTED predicate_mismatch. */
export const guardEffect = (binding, fns, effect) => async () => {
  const drift = predicateDrift(binding, fns);
  if (drift) return { rejected: true, reason: 'predicate_mismatch', outcome: 'APPROVED_REQUEST', drift };
  return effect();
};
