// verifier-sweep-1 (MIP-VER-25): the mutation parity of the two verifiers. test/vectors/mutation-parity.json is the generator's output
// (src/fixtures/mutation-parity.js: a fixed seed, every second conformance bundle, PER_BUNDLE byte mutations of its signed objects,
// each with the JS exit code and the sha256 of the 5.1 output); python/tests/test_mutation_parity.py makes the same mutations and
// gives the same exit codes and outputs. Here: the JS verdicts are the fixture's, within the time bound.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mutationParity, MUTATION_FILE, SEED, PER_BUNDLE } from '../src/fixtures/mutation-parity.js';

const BOUND_MS = 60000;

test(`verifier-sweep-1 mutation parity: seed ${SEED}, ${PER_BUNDLE} mutations of every second conformance bundle; the JS verdicts (exit code, the 5.1 output's sha256) are those of ${MUTATION_FILE}, which the Python verifier gives too`, () => {
  const started = Date.now();
  const now = mutationParity();
  const ms = Date.now() - started;
  const fixture = JSON.parse(readFileSync(new URL(`../${MUTATION_FILE}`, import.meta.url), 'utf8'));
  assert.equal(fixture.seed, SEED);
  assert.equal(fixture.mutations.length, fixture.bundles * PER_BUNDLE);
  assert.ok(fixture.mutations.length >= 700, `${fixture.mutations.length} mutations`);
  assert.deepEqual(now, fixture);
  // the two pinned mutations of the bug hunt (the receipt's evidence_digest key renamed): MALFORMED, exit 2
  assert.deepEqual(fixture.pinned.map((p) => [p.bundle, p.exit_code]), [['approval-short-nonce', 2], ['receipt-writer-epoch-revoked', 2]]);
  // a mutation of the receipt, the Permit or the mandate is never VALID (their signatures cover every byte that is read)
  assert.deepEqual(fixture.mutations.filter((m) => ['receipt', 'permit', 'mandate'].includes(m.object) && m.exit_code === 0), []);
  assert.ok(ms < BOUND_MS, `${ms} ms`);
});
