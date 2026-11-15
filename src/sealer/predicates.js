// MIP-OBJ-15, MIP-OBJ-16: the binding's `predicates` map holds named facts with values recorded at sealing; the TCB computes
// the value (`fns` are the TCB predicate functions by name), the agent may only request the name. The executor re-evaluates
// with the same functions at execution time, and on a mismatch the output is `state: REJECTED`, `reason: predicate_mismatch`
// (the closed `reason` enum of MIP-OBJ-26); the target is not touched.
import { encode } from '../cbor.js';
import { PreSealError } from './errors.js';

const same = (a, b) => Buffer.from(encode(a)).equals(Buffer.from(encode(b)));

/** Map of TCB values for the requested names; unknown name: unsupported predicate (MIP-SEAL-17). */
export function computePredicates(names, fns, path) {
  return new Map(names.map((n) => {
    if (typeof fns?.[n] !== 'function') throw new PreSealError('MIP-SEAL-17', `${path}.${n}`, 'unsupported predicate: no function for it in the TCB');
    return [n, fns[n]()];
  }));
}

/** A binding coming from the agent must not carry predicate values (MIP-OBJ-16). */
export function rejectAgentPredicates(binding, path) {
  const p = binding.get('predicates');
  if (p instanceof Map && p.size > 0) throw new PreSealError('MIP-OBJ-16', `${path}.predicates`, `predicate value declared by the agent: ${[...p.keys()].join(', ')}`);
}

/** Re-evaluation before execution: null on match, otherwise the differing names. */
export function predicateDrift(binding, fns) {
  const drift = [...binding.get('predicates')].filter(([n, v]) => typeof fns?.[n] !== 'function' || !same(fns[n](), v)).map(([n]) => n);
  return drift.length ? drift : null;
}

/** Wraps the consumption point's `effect`: on a mismatch the effect does not run, the output is REJECTED predicate_mismatch. */
export const guardEffect = (binding, fns, effect) => async () => {
  const drift = predicateDrift(binding, fns);
  if (drift) return { rejected: true, reason: 'predicate_mismatch', outcome: 'APPROVED_REQUEST', drift };
  return effect();
};
