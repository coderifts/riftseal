// verifier-sweep-1: the mutation parity of the two verifiers (MIP-VER-25). From a fixed seed, a deterministic generator (xorshift32,
// the same in python/tests/test_mutation_parity.py) takes every second bundle of conformance/bundles (sorted) and makes PER_BUNDLE byte
// mutations of its signed objects: one bit flipped, the object cut at a position, or one byte inserted. test/vectors/mutation-parity.json
// holds each mutation and the JS verdict (the exit code and the sha256 of the 5.1 JCS output); the Python test makes the same mutations
// and compares its own verdict with it. `node src/fixtures/mutation-parity.js` writes it (after bundles.js).
import { createHash } from 'node:crypto';
import { readdirSync, writeFileSync } from 'node:fs';
import { loadBundleDir } from '../verifier/bundle.js';
import { verifyBundle } from '../verifier/index.js';

const ROOT = new URL('../../', import.meta.url);
export const MUTATION_FILE = 'test/vectors/mutation-parity.json';
export const SEED = 20261128;
export const PER_BUNDLE = 8;
/** The mutated objects, in this order (the bundle keys of the JS loader; the Python loader's names in python/tests). */
export const OBJECTS = Object.freeze(['receipt', 'permit', 'mandate', 'policy', 'keyRegister', 'countersignature', 'anchor']);

/**
 * The two mutations of the 2026-11-28 bug hunt, pinned: the receipt's `evidence_digest` key renamed (`ewidence_digest`, bit 0 of byte
 * 840 flipped) in two bundles; the Python verifier read the missing key as null before (INVALID against the JS MALFORMED).
 */
export const PINNED = Object.freeze([
  { bundle: 'approval-short-nonce', object: 'receipt', mode: 0, pos: 840, bit: 0, value: 0 },
  { bundle: 'receipt-writer-epoch-revoked', object: 'receipt', mode: 0, pos: 840, bit: 0, value: 0 },
]);

/** xorshift32 from `seed`: next(n) → an integer from 0 to n − 1. */
export function generator(seed) {
  let x = seed >>> 0;
  return (n) => {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5; x >>>= 0;
    return x % n;
  };
}

/** The bundles: every second one of conformance/bundles, sorted by name. */
export function mutationBundles() {
  return readdirSync(new URL('conformance/bundles/', ROOT)).sort().filter((_, i) => i % 2 === 0);
}

/** One mutation of `bytes`: mode 0 flips bit `bit` of byte `pos`, mode 1 cuts the object at `pos`, mode 2 inserts `value` at `pos`. */
export function mutate(bytes, { mode, pos, bit, value }) {
  if (mode === 0) { const m = new Uint8Array(bytes); m[pos] ^= 1 << bit; return m; }
  if (mode === 1) return bytes.slice(0, pos);
  const m = new Uint8Array(bytes.length + 1);
  m.set(bytes.slice(0, pos)); m[pos] = value; m.set(bytes.slice(pos), pos + 1);
  return m;
}

const verdict = (base, object, m) => {
  const r = verifyBundle({ ...base, [object]: mutate(base[object], m) });
  return { exit_code: r.exitCode, output_sha256: r.json === null ? null : createHash('sha256').update(r.json).digest('hex') };
};

/** The mutations and their JS verdicts (the pinned ones first). */
export function mutationParity() {
  const next = generator(SEED);
  const pinned = PINNED.map((p) => ({ ...p, ...verdict(loadBundleDir(new URL(`conformance/bundles/${p.bundle}/`, ROOT).pathname), p.object, p) }));
  const mutations = [];
  for (const name of mutationBundles()) {
    const base = loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname);
    const present = OBJECTS.filter((k) => base[k] instanceof Uint8Array && base[k].length > 0);
    for (let i = 0; i < PER_BUNDLE; i += 1) {
      const object = present[next(present.length)];
      const bytes = base[object];
      const m = { mode: next(3), pos: next(bytes.length), bit: next(8), value: next(256) };
      mutations.push({ bundle: name, object, ...m, ...verdict(base, object, m) });
    }
  }
  return { seed: SEED, per_bundle: PER_BUNDLE, bundles: mutationBundles().length, pinned, mutations };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const f = mutationParity();
  writeFileSync(new URL(MUTATION_FILE, ROOT), `${JSON.stringify(f, null, 1)}\n`);
  console.log(`${f.mutations.length} mutations of ${f.bundles} bundles written`);
}
