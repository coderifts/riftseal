// recovery-pin-1b (MIP-CONF-891, 1.2at U-203): the pin source cases of both CLIs on one bundle of the test world,
// conformance/bundles/rotation-compromise (unchanged): conformance/pin-source/other-root.pin.json, that bundle's pin.json with another
// owner root (owner-signing-3) and another recovery key (rogue-owner) and every other field the same; spec-version-only.pin.json
// (recovery-pin-1c), that pin.json without spec_version; and expected.json, the JS exit code, stderr line, 5.1 output and reasons of
// the five runs (--pin with the bundle's own pin.json, --pin with the other root, --trust-bundle-pin, neither, --pin without the
// spec_version). The Python CLI gives the same bytes (python/tests/test_pin_source.py). `node src/fixtures/pin-source.js` writes them
// (after bundles.js).
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { encode } from '../cbor.js';
import { loadKeys } from './keys.js';
import { loadWithPin, pinLine, judgeWithPin, PIN_USAGE_NONE } from '../verifier/pin-source.js';

const ROOT = new URL('../../', import.meta.url);
export const PIN_SOURCE_BUNDLE = 'conformance/bundles/rotation-compromise';
export const OTHER_ROOT_PIN = 'conformance/pin-source/other-root.pin.json';
/** recovery-pin-1c: the bundle's pin.json without spec_version, the keys the same (the third comparison state). */
export const SPEC_ONLY_PIN = 'conformance/pin-source/spec-version-only.pin.json';
const hex = (b) => Buffer.from(b).toString('hex');
const at = (p) => new URL(p, ROOT).pathname;

/** The other-root pin: the bundle's pin.json with owner_keys [owner3] and recovery_keys [rogueOwner]. */
export function otherRootPin() {
  const keys = loadKeys();
  const pinKey = (k) => ({ kid: hex(k.kid), cose_key: hex(encode(k.coseKey)) });
  const own = JSON.parse(readFileSync(at(`${PIN_SOURCE_BUNDLE}/pin.json`), 'utf8'));
  return { ...own, owner_keys: [pinKey(keys.owner3)], recovery_keys: [pinKey(keys.rogueOwner)] };
}

/** The spec_version-only pin: the bundle's pin.json without its spec_version (1.2at), every key field the same. */
export function specOnlyPin() {
  const own = JSON.parse(readFileSync(at(`${PIN_SOURCE_BUNDLE}/pin.json`), 'utf8'));
  return Object.fromEntries(Object.entries(own).filter(([k]) => k !== 'spec_version'));
}

/** The five runs: their arguments (relative to the repository root) and the JS result. */
export function pinSourceCases() {
  const run = (name, args, o) => {
    const { bundle, source } = loadWithPin({ dir: at(PIN_SOURCE_BUNDLE), ...o });
    const r = judgeWithPin(bundle, source);
    return { name, args, exit_code: r.exitCode, stderr: `riftseal-verify: ${pinLine(source)}\n`, output_jcs: r.json, reasons: r.detail.reasons.map(({ object, code, message }) => ({ object, code, message })) };
  };
  return [
    run('pin-same-content', ['--bundle', PIN_SOURCE_BUNDLE, '--pin', `${PIN_SOURCE_BUNDLE}/pin.json`], { pinPath: at(`${PIN_SOURCE_BUNDLE}/pin.json`) }),
    run('pin-other-root', ['--bundle', PIN_SOURCE_BUNDLE, '--pin', OTHER_ROOT_PIN], { pinPath: at(OTHER_ROOT_PIN) }),
    run('trust-bundle-pin', ['--bundle', PIN_SOURCE_BUNDLE, '--trust-bundle-pin'], { trustBundlePin: true }),
    { name: 'no-pin-switch', args: ['--bundle', PIN_SOURCE_BUNDLE], exit_code: 2, stderr: `riftseal-verify: ${PIN_USAGE_NONE} (see --help)\n`, output_jcs: null, reasons: [] },
    run('pin-spec-version-only', ['--bundle', PIN_SOURCE_BUNDLE, '--pin', SPEC_ONLY_PIN], { pinPath: at(SPEC_ONLY_PIN) }),
  ];
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const base = new URL('conformance/pin-source/', ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  mkdirSync(base, { recursive: true });
  writeFileSync(at(OTHER_ROOT_PIN), `${JSON.stringify(otherRootPin(), null, 2)}\n`);
  writeFileSync(at(SPEC_ONLY_PIN), `${JSON.stringify(specOnlyPin(), null, 2)}\n`);
  const cases = pinSourceCases();
  writeFileSync(at('conformance/pin-source/expected.json'), `${JSON.stringify({ bundle: PIN_SOURCE_BUNDLE, cases }, null, 2)}\n`);
  console.log(`${cases.length} pin source cases written`);
}
