// Covers: MIP-CONF-932…MIP-CONF-940 (t6d-sidecar-verify, MIP 1.2ax MIP-VER-34): the verifier's optional evidence sidecar beside the
// bundle (riftseal-verify --sidecar). Against the goldens of conformance/sidecar/ (src/fixtures/sidecar-vectors.js, beside the
// unchanged conformance/bundles/valid-request.v1): the JS CLI's exit code, stderr line and 5.1 output per case, in the directory and the
// bundle.cbor form; the non-verdict `sidecar` field (the 13 evidence fields of a valid sidecar; status invalid with the cose.js code or
// E_SIDECAR otherwise); the verdict, proves, the reasons and the exit code of the bundle unchanged; without --sidecar the bundle's
// expected output byte for byte, also with a sidecar file inside the bundle directory. The Python CLI: python/tests/test_sidecar.py.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bundleFileBytes } from '../src/verifier/bundle-file.js';
import { EVIDENCE_FIELDS, E_SIDECAR } from '../src/verifier/sidecar.js';
import { fixtureEvidence, sidecarCases, sidecarFiles, SIDECAR_BUNDLE, SIDECAR_DIR } from '../src/fixtures/sidecar-vectors.js';

const ROOT = new URL('../', import.meta.url).pathname;
const CLI = join(ROOT, 'bin/riftseal-verify.js');
const EXPECTED = JSON.parse(readFileSync(join(ROOT, SIDECAR_DIR, 'expected.json'), 'utf8'));
const GOLDEN = JSON.parse(readFileSync(join(ROOT, 'conformance/expected-outputs/valid-request.v1.json'), 'utf8'));
const caseOf = (name) => EXPECTED.cases.find((c) => c.name === name);
const cli = (args) => spawnSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: 'utf8' });
const sidecarOf = (c) => JSON.parse(c.output_jcs).sidecar;

/** The bundle as one file, in a temporary directory. */
function withBundleFile(fn) {
  const d = mkdtempSync(join(tmpdir(), 'rs-sidecar-'));
  try {
    const dir = join(ROOT, SIDECAR_BUNDLE);
    const files = Object.fromEntries(readdirSync(dir).filter((f) => f !== 'expect.json').sort().map((f) => [f, new Uint8Array(readFileSync(join(dir, f)))]));
    const file = join(d, 'bundle.cbor');
    writeFileSync(file, bundleFileBytes(files));
    return fn(file, d);
  } finally { rmSync(d, { recursive: true, force: true }); }
}

/** One case through the JS CLI in both forms: the golden exit code, stderr and output. */
function cliCase(name) {
  const c = caseOf(name);
  const r = cli(c.args);
  assert.deepEqual([r.status, r.stderr, r.stdout], [c.exit_code, c.stderr, c.output_jcs], `${name} --bundle`);
  withBundleFile((file) => {
    const f = cli(c.args.map((a) => (a === '--bundle' ? '--bundle-file' : a === SIDECAR_BUNDLE ? file : a)));
    assert.deepEqual([f.status, f.stdout], [c.exit_code, c.output_jcs], `${name} --bundle-file`);
  });
  // the bundle's own verdict, reasons and exit code (the sidecar is a non-verdict field)
  const out = JSON.parse(c.output_jcs); const golden = JSON.parse(GOLDEN.output_jcs);
  const { sidecar: _s, inputs, ...rest } = out; const { inputs: gInputs, ...gRest } = golden;
  assert.deepEqual(rest, gRest, `${name}: every other field is the bundle's`);
  assert.deepEqual(inputs.slice(0, -1), gInputs, `${name}: the bundle's inputs, then the sidecar's`);
  assert.deepEqual(inputs.at(-1).typ, 'application/vnd.riftseal.sidecar.v1+cbor');
  assert.deepEqual([c.exit_code, c.reasons], [GOLDEN.exit_code, GOLDEN.reasons]);
  return sidecarOf(c);
}

test('t6d-sidecar-verify the goldens are the current generator output (the sidecar files and the JS results)', () => {
  for (const [n, f] of Object.entries(sidecarFiles())) assert.deepEqual(readFileSync(join(ROOT, SIDECAR_DIR, `${n}.sidecar.cose`)), Buffer.from(f.bytes), n);
  assert.deepEqual(EXPECTED, JSON.parse(JSON.stringify({ bundle: SIDECAR_BUNDLE, cases: sidecarCases() })));
  assert.deepEqual(readdirSync(join(ROOT, SIDECAR_DIR)).sort(), ['expected.json', ...Object.keys(sidecarFiles()).map((n) => `${n}.sidecar.cose`)].sort());
});

test('MIP-CONF-932 a valid sidecar beside the bundle: the sidecar field carries the 13 evidence fields with their values (status valid, no code); the verdict, proves, the reasons and the exit code are the bundle\'s', () => {
  const s = cliCase('valid');
  assert.deepEqual([s.status, s.code], ['valid', null]);
  assert.deepEqual(Object.keys(s.evidence).sort(), [...EVIDENCE_FIELDS].sort());
  assert.deepEqual(s.evidence, fixtureEvidence());
  assert.match(s.digest, /^[A-Za-z0-9_-]{43}$/);
});

test('MIP-CONF-933 without a sidecar the output is byte for byte the bundle\'s expected output (no sidecar field, the inputs unchanged)', () => {
  const c = caseOf('none');
  assert.deepEqual([c.exit_code, c.output_jcs, c.reasons], [GOLDEN.exit_code, GOLDEN.output_jcs, GOLDEN.reasons]);
  const r = cli(c.args);
  assert.deepEqual([r.status, r.stdout], [GOLDEN.exit_code, GOLDEN.output_jcs]);
  assert.equal('sidecar' in JSON.parse(r.stdout), false);
});

test('MIP-CONF-934 a sidecar signed with another registered-format key (issuer2, P-256): status invalid, E_KID (the key of the receipt\'s signer, not any registered key); the bundle\'s verdict unchanged', () => {
  assert.deepEqual(cliCase('other-key'), { digest: sidecarOf(caseOf('other-key')).digest, status: 'invalid', code: 'E_KID', evidence: null });
});

test('MIP-CONF-935 a sidecar bound to another receipt\'s receipt-core digest: status invalid, E_SIDECAR; the bundle\'s verdict unchanged', () => {
  assert.deepEqual([cliCase('other-receipt').status, sidecarOf(caseOf('other-receipt')).code], ['invalid', E_SIDECAR]);
});

test('MIP-CONF-936 a sidecar with another typ: status invalid, E_TYP (the COSE-level code); the bundle\'s verdict unchanged', () => {
  assert.deepEqual([cliCase('wrong-typ').code, sidecarOf(caseOf('wrong-typ')).evidence], ['E_TYP', null]);
});

test('MIP-CONF-937 a sidecar with another format: status invalid, E_SIDECAR; the bundle\'s verdict unchanged', () => {
  assert.equal(cliCase('wrong-format').code, E_SIDECAR);
});

test('MIP-CONF-938 a sidecar with another jti: status invalid, E_SIDECAR; the bundle\'s verdict unchanged', () => {
  assert.equal(cliCase('wrong-jti').code, E_SIDECAR);
});

test('MIP-CONF-939 a sidecar without one evidence field (tree_oid): status invalid, E_SIDECAR; the bundle\'s verdict unchanged', () => {
  assert.equal(cliCase('missing-field').code, E_SIDECAR);
});

test('MIP-CONF-940 a sidecar file inside the bundle directory, without --sidecar: not read, the output is the bundle\'s expected output (the 0.3.1 output of the unchanged golden); --sidecar with a missing file is a usage stop', () => {
  const d = mkdtempSync(join(tmpdir(), 'rs-sidecar-dir-'));
  try {
    cpSync(join(ROOT, SIDECAR_BUNDLE), d, { recursive: true });
    copyFileSync(join(ROOT, SIDECAR_DIR, 'valid.sidecar.cose'), join(d, 'sidecar.cose'));
    const r = cli(['--bundle', d, '--trust-bundle-pin']);
    assert.deepEqual([r.status, r.stdout], [GOLDEN.exit_code, GOLDEN.output_jcs]);
    const missing = cli(['--bundle', d, '--trust-bundle-pin', '--sidecar', join(d, 'none.cose')]);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /^riftseal-verify: cannot read the input: ENOENT/);
    assert.equal(missing.stdout, '');
  } finally { rmSync(d, { recursive: true, force: true }); }
  // the help names the option
  assert.match(execFileSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' }), /--sidecar <sidecar\.cose>/);
});
