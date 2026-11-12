// A verifier-bundle-ök (conformance/bundles/<név>/) és a verifier-kimenet arany fájlja
// (conformance/vectors/verifier-output.v1.json) előállítása. `node src/fixtures/bundles.js` kiírja őket;
// a `generateBundles()` a fájlok tartalmát adja (a teszt a kétszeri futás bájt-azonosságát ezzel méri).
import { writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { loadKeys } from './keys.js';
import { buildBundle } from './bundle-build.js';
import { scenarios, bindKeys } from './scenarios.js';
import { verifyBundle } from '../verifier/index.js';
import { BUNDLE_FILES, BUNDLE_LISTS } from '../verifier/bundle.js';
import { MIP_SHA256 } from './build.js';

const ROOT = new URL('../../', import.meta.url);
const asText = (v) => (v instanceof Uint8Array ? v : JSON.stringify(v, null, 2) + '\n');

/** A bundle fájljaiból a verifier bemenete (ugyanaz a leképezés, mint a könyvtár-betöltőé). */
export function toBundle(files) {
  const b = {};
  for (const [k, f] of Object.entries(BUNDLE_FILES)) if (files[f] !== undefined) b[k] = files[f];
  for (const [k, prefix] of Object.entries(BUNDLE_LISTS)) {
    b[k] = Object.keys(files).filter((n) => n.startsWith(`${prefix}.`)).sort((x, y) => Number(x.split('.')[1]) - Number(y.split('.')[1])).map((n) => files[n]);
  }
  return b;
}

export function generateBundles() {
  const keys = loadKeys();
  bindKeys(keys);
  const out = {};
  for (const s of scenarios()) {
    const { files } = buildBundle(keys, s.opts);
    const dir = `conformance/bundles/${s.name}`;
    for (const [n, v] of Object.entries(files)) out[`${dir}/${n}`] = asText(v);
    out[`${dir}/expect.json`] = asText({ bundle: s.name, conf: s.conf, note: s.note, expect: s.expect });
    if (s.name === 'valid.v1') {
      const r = verifyBundle(toBundle(files));
      out['conformance/vectors/verifier-output.v1.json'] = asText({
        vector: 'verifier-output', version: 1, source: { mip: 'spec/mip/riftseal-mip-v1.2ak.md', sha256: MIP_SHA256 },
        bundle: dir, exit_code: r.exitCode, output_jcs: r.json,
      });
    }
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateBundles();
  const base = new URL('conformance/bundles/', ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  for (const [p, c] of Object.entries(files)) {
    const url = new URL(p, ROOT);
    mkdirSync(new URL('./', url), { recursive: true });
    writeFileSync(url, c);
  }
  console.log(`${Object.keys(files).length} fájl írva (${new Set(Object.keys(files).filter((p) => p.endsWith('expect.json'))).size} bundle)`);
}
