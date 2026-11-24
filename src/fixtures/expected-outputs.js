// The JS reference verifier output for every bundle (conformance/expected-outputs/<bundle>.json): exit code and the
// JCS output. The parity test of the Python reference (MIP-VER-25) measures itself against these; test/verifier.test.js checks
// that the files match the current JS output. `node src/fixtures/expected-outputs.js` writes them.
import { readdirSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { verifyBundle } from '../verifier/index.js';
import { loadBundleDir } from '../verifier/bundle.js';

const ROOT = new URL('../../', import.meta.url);
/**
 * schema-4b (1.2at U-200): the owner key chain reasons, which the Python parity test compares with object and text: every reason of the
 * key change and of the mandate history objects, and the mandate's signer reason (E_MANDATE_SIGNER, E_MANDATE_MISSING).
 */
export const OWNER_CHAIN_OBJECTS = Object.freeze(['key-change', 'mandate-history']);
export const isOwnerChainReason = (x) => OWNER_CHAIN_OBJECTS.includes(x.object) || (x.object === 'mandate' && ['E_MANDATE_SIGNER', 'E_MANDATE_MISSING'].includes(x.code));

export function generateExpectedOutputs() {
  const out = {};
  const dir = new URL('conformance/bundles/', ROOT);
  for (const name of readdirSync(dir).sort()) {
    const b = loadBundleDir(new URL(`${name}/`, dir).pathname);
    const r = verifyBundle(b);
    // schema-4b: a bundle of the owner key chain (a key change, or the bundle format 1.2at) also carries the reasons of the chain objects
    const chain = b.keyChanges.length > 0 || b.pin?.spec_version === '1.2at';
    const reasons = chain ? { owner_chain_reasons: r.detail.reasons.filter(isOwnerChainReason) } : {};
    out[`conformance/expected-outputs/${name}.json`] = JSON.stringify({ bundle: name, exit_code: r.exitCode, output_jcs: r.json, ...reasons }, null, 2) + '\n';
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
