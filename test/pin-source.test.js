// Covers: MIP-CONF-891 (recovery-pin-1b, MIP 1.2at U-203, MIP-DEF-21): the bundle verdict's pin is the configured pin (--pin; the
// bundle's pin.json is not read for the verdict) or, only on the explicit --trust-bundle-pin, the bundle's own pin.json; neither is a
// usage error. One stderr line names the source and compares the trust-root keys canonically; an INVALID --pin verdict against a bundle
// pin with other trust-root keys ends every reason with the closing sentence and both sides' kids; the 5.1 output is unchanged. The
// Python CLI gives the same bytes (python/tests/test_pin_source.py).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { encode } from '../src/cbor.js';
import { bundleFileBytes } from '../src/verifier/bundle-file.js';
import { loadWithPin, judgeWithPin, trustRoot, compareRoots, pinLine, DIFFERING_ROOT } from '../src/verifier/pin-source.js';
import { pinSourceCases, otherRootPin, specOnlyPin, PIN_SOURCE_BUNDLE, OTHER_ROOT_PIN, SPEC_ONLY_PIN } from '../src/fixtures/pin-source.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { boundedAfter } from './bounded-after.js';

const ROOT = new URL('../', import.meta.url);
const at = (p) => new URL(p, ROOT).pathname;
const CLI = at('bin/riftseal-verify.js');
const EXPECTED = JSON.parse(readFileSync(at('conformance/pin-source/expected.json'), 'utf8'));
const BUNDLE_EXPECTED = JSON.parse(readFileSync(at('conformance/expected-outputs/rotation-compromise.json'), 'utf8'));
const cli = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', cwd: at('.') });
const hex = (b) => Buffer.from(b).toString('hex');

function withTmp(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-pin-source-'));
  try { return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** The bundle directory's files in the one-file form (expect.json is not a bundle file). */
function bundleCbor(dir, out) {
  const d = at(`${dir}/`);
  writeFileSync(out, bundleFileBytes(Object.fromEntries(readdirSync(d).filter((f) => f !== 'expect.json').map((f) => [f, new Uint8Array(readFileSync(join(d, f)))]))));
  return out;
}

test('MIP-CONF-891 the pin source fixtures are the generator output (other-root pin, the four runs)', () => {
  assert.equal(readFileSync(at(OTHER_ROOT_PIN), 'utf8'), `${JSON.stringify(otherRootPin(), null, 2)}\n`);
  assert.equal(readFileSync(at(SPEC_ONLY_PIN), 'utf8'), `${JSON.stringify(specOnlyPin(), null, 2)}\n`);
  assert.deepEqual(EXPECTED.cases, pinSourceCases());
});

test('MIP-CONF-891 the JS CLI, directory and bundle.cbor: --pin other root INVALID with the closing sentence, --trust-bundle-pin VALID, --pin same content VALID, neither exit 2', () => {
  withTmp((tmp) => {
    const file = bundleCbor(PIN_SOURCE_BUNDLE, join(tmp, 'bundle.cbor'));
    for (const c of EXPECTED.cases) {
      for (const args of [c.args, c.args.map((a) => (a === '--bundle' ? '--bundle-file' : a === PIN_SOURCE_BUNDLE ? file : a))]) {
        const r = cli(args);
        assert.equal(r.status, c.exit_code, `${c.name} ${args[0]}`);
        assert.equal(r.stderr, c.stderr, `${c.name} ${args[0]}: exactly one stderr line`);
        assert.equal(r.stdout, c.output_jcs ?? '', `${c.name} ${args[0]}`);
      }
    }
  });
  const [same, other, trusted, none] = EXPECTED.cases;
  assert.match(same.stderr, /compared: same trust-root keys\n$/);
  assert.match(other.stderr, /compared: other trust-root keys\n$/);
  assert.match(trusted.stderr, /^riftseal-verify: pin: bundle, trusted by --trust-bundle-pin, bundle pin sha256 [0-9a-f]{64}; log_completeness and freshness rest on the bundle's own pin\n$/);
  assert.equal(none.exit_code, 2);
  // the 5.1 output is unchanged: the bundle's expected output byte for byte on the two VALID paths
  assert.equal(same.output_jcs, BUNDLE_EXPECTED.output_jcs);
  assert.equal(trusted.output_jcs, BUNDLE_EXPECTED.output_jcs);
  assert.equal(BUNDLE_EXPECTED.exit_code, 0);
  // the --pin verdict is the external pin's: INVALID with its reason codes, each with the closing sentence and both sides' kids
  const keys = loadKeys();
  assert.equal(other.exit_code, 1);
  assert.ok(other.reasons.some((x) => x.code === 'E_MANDATE_SIGNER') && other.reasons.some((x) => x.code === 'E_KEY_CHANGE_SIGNER'));
  for (const x of other.reasons) {
    assert.ok(x.message.includes(`; ${DIFFERING_ROOT} (configured: owner_keys [${hex(keys.owner3.kid)}]`), x.code);
    assert.ok(x.message.includes(`recovery_keys [${hex(keys.rogueOwner.kid)}]; bundle: owner_keys [${hex(keys.owner.kid)}]`), x.code);
    assert.ok(x.message.endsWith(`recovery_keys [${hex(keys.recovery.kid)}])`), x.code);
  }
  assert.deepEqual(same.reasons, BUNDLE_EXPECTED.reasons);
});

test('MIP-CONF-891 usage: --pin and --trust-bundle-pin together, --trust-bundle-pin without a bundle: exit 2, no output', () => {
  const both = cli(['--bundle', PIN_SOURCE_BUNDLE, '--pin', OTHER_ROOT_PIN, '--trust-bundle-pin']);
  assert.deepEqual([both.status, both.stdout, both.stderr], [2, '', 'riftseal-verify: --pin and --trust-bundle-pin exclude each other: one pin per run (see --help)\n']);
  const loose = cli(['--receipt', `${PIN_SOURCE_BUNDLE}/receipt.cbor`, '--trust-bundle-pin']);
  assert.deepEqual([loose.status, loose.stdout, loose.stderr], [2, '', 'riftseal-verify: --trust-bundle-pin is for --bundle and --bundle-file (see --help)\n']);
});

test('MIP-CONF-891 --pin: the bundle\'s pin.json is not read for the verdict (a pin.json that is not JSON, or none, beside the configured pin)', () => {
  withTmp((tmp) => {
    const d = at(`${PIN_SOURCE_BUNDLE}/`);
    for (const f of readdirSync(d)) if (f !== 'pin.json') writeFileSync(join(tmp, f), readFileSync(join(d, f)));
    const pin = at(`${PIN_SOURCE_BUNDLE}/pin.json`);
    const none = cli(['--bundle', tmp, '--pin', pin]);
    assert.equal(none.status, 0);
    assert.equal(none.stdout, BUNDLE_EXPECTED.output_jcs);
    assert.match(none.stderr, /^riftseal-verify: pin: configured, sha256 [0-9a-f]{64}; bundle pin: none\n$/);
    writeFileSync(join(tmp, 'pin.json'), '{ not json');
    const broken = cli(['--bundle', tmp, '--pin', pin]);
    assert.equal(broken.status, 0);
    assert.match(broken.stderr, /compared: other trust-root keys\n$/);
    assert.equal(cli(['--bundle', tmp, '--trust-bundle-pin']).status, 2);
  });
});

test('MIP-CONF-891 canonical trust-root comparison: another member order and whitespace is the same root; one more issuer key is another, and the --pin verdict stays VALID', () => {
  const own = JSON.parse(readFileSync(at(`${PIN_SOURCE_BUNDLE}/pin.json`), 'utf8'));
  const reordered = Object.fromEntries(Object.entries(own).reverse().map(([k, v]) => [k, Array.isArray(v) ? [...v].reverse().map((e) => (e && typeof e === 'object' ? Object.fromEntries(Object.entries(e).reverse()) : e)) : v]));
  const extra = { ...own, issuer_keys: [...own.issuer_keys, { kid: hex(loadKeys().anchorLog.kid), cose_key: hex(encode(loadKeys().anchorLog.coseKey)) }] };
  assert.equal(trustRoot(reordered), trustRoot(own));
  assert.notEqual(trustRoot(extra), trustRoot(own));
  withTmp((tmp) => {
    const write = (name, text) => { const p = join(tmp, name); writeFileSync(p, text); return p; };
    const re = write('reordered.json', `${JSON.stringify(reordered, null, 7)}\n\n`);
    assert.notEqual(readFileSync(re, 'utf8'), readFileSync(at(`${PIN_SOURCE_BUNDLE}/pin.json`), 'utf8'));
    const r1 = cli(['--bundle', PIN_SOURCE_BUNDLE, '--pin', re]);
    assert.equal(r1.status, 0);
    assert.match(r1.stderr, /compared: same trust-root keys\n$/);
    assert.equal(r1.stdout, BUNDLE_EXPECTED.output_jcs);
    const ex = write('extra.json', JSON.stringify(extra));
    const r2 = cli(['--bundle', PIN_SOURCE_BUNDLE, '--pin', ex]);
    assert.equal(r2.status, 0, 'the receipt chains to known keys');
    assert.match(r2.stderr, /compared: other trust-root keys\n$/);
    const { bundle, source } = loadWithPin({ dir: at(PIN_SOURCE_BUNDLE), pinPath: ex });
    const v = judgeWithPin(bundle, source);
    assert.ok(v.detail.reasons.every((x) => !x.message.includes(DIFFERING_ROOT)), 'no closing sentence on a VALID verdict');
    assert.equal(`riftseal-verify: ${pinLine(source)}\n`, r2.stderr);
  });
});

test('MIP-CONF-891 recovery-pin-1c: the third comparison state, the same key fields and only spec_version other or absent: `other spec_version only`, no closing sentence', () => {
  const own = JSON.parse(readFileSync(at(`${PIN_SOURCE_BUNDLE}/pin.json`), 'utf8'));
  const spec = EXPECTED.cases.find((c) => c.name === 'pin-spec-version-only');
  assert.match(spec.stderr, /compared: other spec_version only\n$/);
  // without spec_version the pin is of the 1.2ar bundle format: its recovery_keys are not read, so the compromise key change fails
  assert.equal(spec.exit_code, 1);
  assert.ok(spec.reasons.some((x) => x.code === 'E_KEY_CHANGE_RECOVERY_MISSING'));
  assert.ok(spec.reasons.every((x) => !x.message.includes(DIFFERING_ROOT)), 'no closing sentence on a spec_version-only difference');
  assert.equal(compareRoots(specOnlyPin(), own), 'spec_version');
  assert.equal(compareRoots(own, specOnlyPin()), 'spec_version');
  assert.equal(compareRoots({ ...own, spec_version: '1.2as' }, own), 'spec_version');
  assert.equal(compareRoots(otherRootPin(), own), 'other');
  assert.equal(compareRoots(own, JSON.parse(JSON.stringify(own))), 'same');
  // a key difference together with a spec_version difference is `other trust-root keys`, with the closing sentence
  withTmp((tmp) => {
    const p = join(tmp, 'both.json');
    writeFileSync(p, JSON.stringify(Object.fromEntries(Object.entries(otherRootPin()).filter(([k]) => k !== 'spec_version'))));
    const r = cli(['--bundle', PIN_SOURCE_BUNDLE, '--pin', p]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /compared: other trust-root keys\n$/);
    const { bundle, source } = loadWithPin({ dir: at(PIN_SOURCE_BUNDLE), pinPath: p });
    assert.ok(judgeWithPin(bundle, source).detail.reasons.every((x) => x.message.includes(DIFFERING_ROOT)));
    assert.equal(`riftseal-verify: ${pinLine(source)}\n`, r.stderr);
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
