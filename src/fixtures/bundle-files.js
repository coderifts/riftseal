// receipt-ref-2 (D10, MIP 1.2at U-201): golden bundle.cbor copies of four directory bundles (conformance/bundle-files/<name>.bundle.cbor):
// the bytes of every file of conformance/bundles/<name>/ (expect.json is not a bundle file) in the one-file form. Their verifier output
// is the directory bundle's expected output byte for byte (test/bundle-file.test.js, python/tests/test_bundle_file.py); the directory
// bundles are unchanged. `node src/fixtures/bundle-files.js` writes them (after bundles.js).
import { readdirSync, readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { bundleFileBytes } from '../verifier/bundle-file.js';

const ROOT = new URL('../../', import.meta.url);
/** The valid request bundle and three negatives: a writer-baseline element (.cose), a key change list (.cose), a consume leaf with its anchor. */
export const BUNDLE_FILE_GOLDEN = Object.freeze(['valid-request.v1', 'receipt-1.2as-baseline-digest-mismatch', 'rotation-planned-foreign-signer', 'consume-leaf-record-extra-key']);

export function generateBundleFiles() {
  const out = {};
  for (const name of BUNDLE_FILE_GOLDEN) {
    const dir = new URL(`conformance/bundles/${name}/`, ROOT);
    const files = Object.fromEntries(readdirSync(dir).filter((f) => f !== 'expect.json').sort().map((f) => [f, new Uint8Array(readFileSync(new URL(f, dir)))]));
    out[`conformance/bundle-files/${name}.bundle.cbor`] = bundleFileBytes(files);
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateBundleFiles();
  const base = new URL('conformance/bundle-files/', ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  mkdirSync(base, { recursive: true });
  for (const [p, c] of Object.entries(files)) writeFileSync(new URL(p, ROOT), c);
  console.log(`${Object.keys(files).length} bundle files written`);
}
