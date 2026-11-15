// The JS reference verifier output for every bundle (conformance/expected-outputs/<bundle>.json): exit code and the
// JCS output. The parity test of the Python reference (MIP-VER-25) measures itself against these; test/verifier.test.js checks
// that the files match the current JS output. `node src/fixtures/expected-outputs.js` writes them.
import { readdirSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { verifyBundle } from '../verifier/index.js';
import { loadBundleDir } from '../verifier/bundle.js';

const ROOT = new URL('../../', import.meta.url);

export function generateExpectedOutputs() {
  const out = {};
  const dir = new URL('conformance/bundles/', ROOT);
  for (const name of readdirSync(dir).sort()) {
    const r = verifyBundle(loadBundleDir(new URL(`${name}/`, dir).pathname));
    out[`conformance/expected-outputs/${name}.json`] = JSON.stringify({ bundle: name, exit_code: r.exitCode, output_jcs: r.json }, null, 2) + '\n';
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateExpectedOutputs();
  const base = new URL('conformance/expected-outputs/', ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  mkdirSync(base, { recursive: true });
  for (const [p, c] of Object.entries(files)) writeFileSync(new URL(p, ROOT), c);
  console.log(`${Object.keys(files).length} expected outputs written`);
}
