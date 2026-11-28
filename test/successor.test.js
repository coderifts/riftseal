// Covers: MIP-CONF-892 (verifier-sweep-1, MIP 1.2at U-204): an owner key change whose successor_public_key is the pinned recovery
// key, or the owner key the change replaces, is E_KEY_CHANGE_SUCCESSOR; the chain ends there. The bundles are built on the model of
// conformance/bundles/rotation-compromise (src/fixtures/successor.js, conformance/successor/); the Python verifier gives the same
// bytes (python/tests/test_successor.py).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { reasonsOf } from '../src/fixtures/expected-outputs.js';
import { successorFixtures, SUCCESSOR_DIR, SUCCESSOR_CASES } from '../src/fixtures/successor.js';

const ROOT = new URL('../', import.meta.url);
const at = (p) => new URL(p, ROOT).pathname;
const EXPECTED = JSON.parse(readFileSync(at(`${SUCCESSOR_DIR}/expected.json`), 'utf8'));

test('MIP-CONF-892 the successor fixtures are the generator output (conformance/successor: the two bundles and their expected outputs)', () => {
  const gen = successorFixtures();
  const onDisk = [`${SUCCESSOR_DIR}/expected.json`, ...SUCCESSOR_CASES.flatMap((c) => readdirSync(at(`${SUCCESSOR_DIR}/${c.name}`)).map((f) => `${SUCCESSOR_DIR}/${c.name}/${f}`))];
  assert.deepEqual(onDisk.sort(), Object.keys(gen).sort());
  for (const p of onDisk) assert.deepEqual(new Uint8Array(readFileSync(at(p))), new Uint8Array(Buffer.from(gen[p])), p);
});

test('MIP-CONF-892 a key change to the pinned recovery key and one to the owner key it replaces: E_KEY_CHANGE_SUCCESSOR, INVALID (exit 1), the CLI output the expected one', () => {
  const want = { 'rotation-successor-recovery': 'the pinned recovery key (1.2at U-204)', 'rotation-successor-outgoing': 'the owner key it replaces (1.2at U-204)' };
  for (const c of EXPECTED.cases) {
    const r = verifyBundle(loadBundleDir(at(`${SUCCESSOR_DIR}/${c.name}`)));
    assert.deepEqual([r.exitCode, r.json, reasonsOf(r)], [c.exit_code, c.output_jcs, c.reasons], c.name);
    assert.equal(r.exitCode, 1, c.name);
    assert.ok(c.reasons.some((x) => x.code === 'E_KEY_CHANGE_SUCCESSOR' && x.message === `key change 0: successor_public_key is ${want[c.name]} (MIP-OBJ-46)`), c.name);
    const cli = spawnSync(process.execPath, [at('bin/riftseal-verify.js'), '--bundle', at(`${SUCCESSOR_DIR}/${c.name}`), '--trust-bundle-pin'], { encoding: 'utf8' });
    assert.deepEqual([cli.status, cli.stdout], [1, c.output_jcs], `${c.name} (CLI)`);
  }
  // the base the cases are built on stays VALID: the successor alone makes the difference
  const base = JSON.parse(readFileSync(at('conformance/expected-outputs/rotation-compromise.json'), 'utf8'));
  assert.equal(base.exit_code, 0);
});
