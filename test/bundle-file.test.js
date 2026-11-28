// Covers: MIP-CONF-888, MIP-CONF-889 (receipt-ref-2, D10, MIP 1.2at U-201): the bundle as one file, bundle.cbor. Every directory bundle of
// conformance/bundles gives the same bundle object and byte-identical verifier output in the one-file form; the golden copies
// (conformance/bundle-files) are the generator's output and give their directory bundle's expected output, also through the CLI and the
// Python verifier (python/tests/test_bundle_file.py); the format is closed (a name outside the bundle's names, a value that is not a
// bstr, a pin.json that is not JSON are refused).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { encode } from '../src/cbor.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { loadBundleFile, bundleFileBytes, bundleFiles, BundleFileError } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { generateBundleFiles, BUNDLE_FILE_GOLDEN } from '../src/fixtures/bundle-files.js';
import { pythonVerify } from '../src/selftest/python-verifier.js';
import { reasonsOf } from '../src/fixtures/expected-outputs.js';
import { boundedAfter } from './bounded-after.js';

const ROOT = new URL('../', import.meta.url);
const BUNDLES = readdirSync(new URL('conformance/bundles/', ROOT)).sort();
const filesOf = (name) => {
  const dir = new URL(`conformance/bundles/${name}/`, ROOT);
  return Object.fromEntries(readdirSync(dir).filter((f) => f !== 'expect.json').map((f) => [f, new Uint8Array(readFileSync(new URL(f, dir)))]));
};

test('MIP-CONF-888 every directory bundle in the one-file form: the same bundle object and byte-identical verifier output (also from the bundle object, the runtime\'s path)', () => {
  for (const name of BUNDLES) {
    const dir = loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname);
    const one = loadBundleFile(bundleFileBytes(filesOf(name)));
    assert.deepEqual(one, dir, name);
    assert.equal(verifyBundle(one).json, verifyBundle(dir).json, name);
    assert.equal(verifyBundle(loadBundleFile(bundleFileBytes(bundleFiles(dir)))).json, verifyBundle(dir).json, `${name} (from the object)`);
    // sweep-1: the one-file form gives the expected output with every reason (object, code, text), as the directory
    const exp = JSON.parse(readFileSync(new URL(`conformance/expected-outputs/${name}.json`, ROOT), 'utf8'));
    const r = verifyBundle(one);
    assert.deepEqual([r.exitCode, r.json, reasonsOf(r)], [exp.exit_code, exp.output_jcs, exp.reasons], `${name} (the reasons)`);
  }
});

test('MIP-CONF-888 the golden bundle.cbor copies: the generator output, and each gives its directory bundle\'s expected output (exit code and JCS); the JS CLI with --bundle-file the same', () => {
  const gen = generateBundleFiles();
  assert.deepEqual(Object.keys(gen).sort(), BUNDLE_FILE_GOLDEN.map((n) => `conformance/bundle-files/${n}.bundle.cbor`).sort());
  for (const name of BUNDLE_FILE_GOLDEN) {
    const path = `conformance/bundle-files/${name}.bundle.cbor`;
    assert.deepEqual(new Uint8Array(readFileSync(new URL(path, ROOT))), gen[path], path);
    const exp = JSON.parse(readFileSync(new URL(`conformance/expected-outputs/${name}.json`, ROOT), 'utf8'));
    const r = verifyBundle(loadBundleFile(new URL(path, ROOT).pathname));
    assert.deepEqual([r.exitCode, r.json], [exp.exit_code, exp.output_jcs], name);
    const cli = spawnSync(process.execPath, [new URL('bin/riftseal-verify.js', ROOT).pathname, '--bundle-file', new URL(path, ROOT).pathname, '--trust-bundle-pin'], { encoding: 'utf8' });
    assert.deepEqual([cli.status, cli.stdout], [exp.exit_code, exp.output_jcs], `${name} (CLI)`);
  }
  assert.ok(BUNDLE_FILE_GOLDEN.slice(1).every((n) => JSON.parse(readFileSync(new URL(`conformance/expected-outputs/${n}.json`, ROOT), 'utf8')).exit_code !== 0), 'three negatives');
});

test('MIP-CONF-889 the one-file format is closed: a name outside the bundle\'s names, a value that is not a bstr, a pin.json that is not JSON, a map that is not one are refused', () => {
  const files = filesOf('valid-request.v1');
  const refused = (m, re) => assert.throws(() => loadBundleFile(encode(m)), (e) => e instanceof BundleFileError && re.test(e.message), String(re));
  refused(new Map([...Object.entries(files), ['expect.json', new Uint8Array(2)]]), /^bundle\.cbor: expect\.json is not a bundle file name$/);
  refused(new Map([...Object.entries(files), ['receipt.cbor', 'text']]), /^bundle\.cbor: the value of receipt\.cbor is not a bstr$/);
  refused(new Map([...Object.entries(files), ['pin.json', new Uint8Array(Buffer.from('{not json'))]]), /^bundle\.cbor: pin\.json is not JSON$/);
  refused([1, 2], /^bundle\.cbor is not a CBOR map of the bundle file names to their bytes$/);
  assert.throws(() => loadBundleFile(new Uint8Array([0xa1, 0x61])), (e) => e instanceof BundleFileError && /is not deterministic CBOR/.test(e.message));
});

/** A Python interpreter with the verifier's dependency (RIFTSEAL_PYTHON, python3, /usr/bin/python3), or null. */
function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}

test('MIP-CONF-888 the self-test\'s Python check (src/selftest/python-verifier.js): the Python verifier on the golden bundle.cbor gives the JS exit code and output; an interpreter that cannot run it is "not run" with its reason', async (t) => {
  const python = capablePython();
  const dir = mkdtempSync(join(tmpdir(), 'rs-nopython-'));
  try {
    const missing = await pythonVerify(new Uint8Array(1), { python: join(dir, 'no-such-python') });
    assert.equal(missing.ran, false);
    assert.match(missing.reason, /no-such-python/);
    if (!python) { t.diagnostic('no Python with the cryptography module here: the run case is not measured'); return; }
    for (const name of BUNDLE_FILE_GOLDEN) {
      const bytes = new Uint8Array(readFileSync(new URL(`conformance/bundle-files/${name}.bundle.cbor`, ROOT)));
      const exp = JSON.parse(readFileSync(new URL(`conformance/expected-outputs/${name}.json`, ROOT), 'utf8'));
      const r = await pythonVerify(bytes, { python, trustBundlePin: true });
      assert.deepEqual([r.ran, r.exitCode, r.json], [true, exp.exit_code, exp.output_jcs], name);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
