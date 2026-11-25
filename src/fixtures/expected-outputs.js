// The JS reference verifier output for every bundle (conformance/expected-outputs/<bundle>.json): exit code, the JCS output and
// (sweep-1) every reason, in order, with its object, code and text. The parity test of the Python reference (MIP-VER-25) measures
// itself against these, in the directory and the one-file form; test/verifier.test.js checks that the files match the current JS
// output. `node src/fixtures/expected-outputs.js` writes them.
import { readdirSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { verifyBundle } from '../verifier/index.js';
import { loadBundleDir } from '../verifier/bundle.js';

const ROOT = new URL('../../', import.meta.url);
/** The reasons of a verifier result as the expected output carries them: object, code and text, in order. */
export const reasonsOf = (r) => r.detail.reasons.map((x) => ({ object: x.object, code: x.code, message: x.message }));

export function generateExpectedOutputs() {
  const out = {};
  const dir = new URL('conformance/bundles/', ROOT);
  for (const name of readdirSync(dir).sort()) {
    const b = loadBundleDir(new URL(`${name}/`, dir).pathname);
    const r = verifyBundle(b);
    // sweep-1: every reason of every bundle (schema-4b carried only the owner key chain reasons of the chain bundles)
    out[`conformance/expected-outputs/${name}.json`] = JSON.stringify({ bundle: name, exit_code: r.exitCode, output_jcs: r.json, reasons: reasonsOf(r) }, null, 2) + '\n';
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
