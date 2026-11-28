// bin/riftseal-verify.js: --help, --bundle, individual options, --as-of, --out, and the 5.1 exit codes. recovery-pin-1b (U-203): the
// conformance bundles are published test material judged with their own pin.json, so the bundle runs pass --trust-bundle-pin.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { boundedAfter } from './bounded-after.js';

const ROOT = new URL('../', import.meta.url).pathname;
const BIN = join(ROOT, 'bin/riftseal-verify.js');
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', cwd: ROOT });
const bundle = (name) => join(ROOT, 'conformance/bundles', name);
const golden = JSON.parse(readFileSync(join(ROOT, 'conformance/vectors/verifier-output.v1.json'), 'utf8'));

test('cli: --help lists the options and the exit codes', () => {
  const r = run('--help');
  assert.equal(r.status, 0);
  for (const s of ['--bundle', '--receipt', '--as-of', '--out', '--pin', '--key-status-snapshot', '--log-consistency', '0  VALID', '1  INVALID', '2  not assessable', '3  —']) {
    assert.ok(r.stdout.includes(s), s);
  }
});

test('cli: --bundle valid.v1 → exit 0, the output is verifier-output.v1.json', () => {
  const r = run('--bundle', bundle('valid.v1'), '--trust-bundle-pin');
  assert.equal(r.status, 0);
  assert.equal(r.stdout, golden.output_jcs);
});

test('cli: individual options and --out give the same result', () => {
  const dir = bundle('valid.v1');
  const tmp = mkdtempSync(join(tmpdir(), 'riftseal-cli-'));
  try {
    const out = join(tmp, 'out.json');
    const lists = (prefix, flag) => readdirSync(dir).filter((n) => n.startsWith(`${prefix}.`)).sort().flatMap((n) => [flag, join(dir, n)]);
    const r = run(
      '--receipt', join(dir, 'receipt.cbor'), '--permit', join(dir, 'permit.cbor'), '--mandate', join(dir, 'mandate.cbor'),
      '--policy', join(dir, 'policy.cbor'), '--key-register', join(dir, 'key-register.cbor'),
      '--revocation-snapshot', join(dir, 'revocation-snapshot.cbor'), '--countersignature', join(dir, 'countersignature.cbor'),
      '--anchor', join(dir, 'anchor.cbor'), '--pin', join(dir, 'pin.json'), ...lists('key-status-snapshot', '--key-status-snapshot'), ...lists('server-statement', '--server-statement'),
      '--as-of', '1794355400:anchored', '--out', out,
    );
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, '');
    assert.equal(readFileSync(out, 'utf8'), golden.output_jcs);
  } finally {
    rmSync(tmp, { recursive: true });
  }
});

test('cli: exit 1 (rejecting verdict), 2 (not assessable), 3 (as_of missing)', () => {
  assert.equal(run('--bundle', bundle('issuer-key-revoked'), '--trust-bundle-pin').status, 1);
  assert.equal(run('--bundle', bundle('receipt-tagged-cose'), '--trust-bundle-pin').status, 2);
  assert.equal(run('--bundle', bundle('unknown-mip-version'), '--trust-bundle-pin').status, 2);
  const r3 = run('--bundle', bundle('as-of-missing'), '--trust-bundle-pin');
  assert.equal(r3.status, 3);
  assert.equal(r3.stdout, '');
});

test('cli: --as-of overrides the as-of.json of the bundle; malformed value → 2', () => {
  const r = run('--bundle', bundle('valid.v1'), '--trust-bundle-pin', '--as-of', '1794355400:self_asserted');
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).as_of.source, 'self_asserted');
  assert.equal(run('--bundle', bundle('valid.v1'), '--trust-bundle-pin', '--as-of', 'yesterday').status, 2);
  assert.equal(run('--no-such-option').status, 2);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
