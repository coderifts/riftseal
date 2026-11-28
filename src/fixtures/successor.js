// verifier-sweep-1 (MIP-CONF-892, 1.2at U-204): two owner key changes whose successor_public_key is a key whose role it may not take,
// on the model of conformance/bundles/rotation-compromise (a compromise key change signed with the pinned recovery key): the successor
// is the pinned recovery key, or the owner key the change replaces. Both are E_KEY_CHANGE_SUCCESSOR; the chain ends there, so the
// mandate and the policy signed with that successor do not open either. conformance/successor/<case>/ holds the bundle files and
// conformance/successor/expected.json the JS exit code, 5.1 output and reasons; the Python verifier gives the same bytes
// (python/tests/test_successor.py). The directory bundles (conformance/bundles) are unchanged. `node src/fixtures/successor.js`
// writes them (after bundles.js).
import { writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { loadKeys } from './keys.js';
import { buildBundle } from './bundle-build.js';
import { scenarios, bindKeys } from './scenarios.js';
import { toBundle } from './bundles.js';
import { verifyBundle } from '../verifier/index.js';

const ROOT = new URL('../../', import.meta.url);
export const SUCCESSOR_DIR = 'conformance/successor';
export const SUCCESSOR_BASE = 'rotation-compromise';
/** The two cases: the name and the key the compromise key change names as its successor. */
export const SUCCESSOR_CASES = Object.freeze([
  { name: 'rotation-successor-recovery', successor: 'recovery', note: 'the successor is the pinned recovery key' },
  { name: 'rotation-successor-outgoing', successor: 'owner', note: 'the successor is the owner key the change replaces' },
]);
const asText = (v) => (v instanceof Uint8Array ? v : `${JSON.stringify(v, null, 2)}\n`);

/** The bundle files of a case: rotation-compromise with the successor (and the signer of the mandate, policy and history) swapped. */
export function successorFiles(keys, successor) {
  const base = scenarios().find((s) => s.name === SUCCESSOR_BASE).opts;
  const own = base.history.own.map((h) => (h.signer === 'owner2' ? { ...h, signer: successor } : h));
  const opts = { ...base, keyChanges: base.keyChanges.map((c) => ({ ...c, successor })), mandateSigner: successor, policySigner: successor, history: { ...base.history, own } };
  return buildBundle(keys, opts).files;
}

/** The files and the expected outputs of both cases. */
export function successorFixtures() {
  const keys = loadKeys();
  bindKeys(keys);
  const out = {};
  const cases = [];
  for (const c of SUCCESSOR_CASES) {
    const files = successorFiles(keys, c.successor);
    for (const [n, v] of Object.entries(files)) out[`${SUCCESSOR_DIR}/${c.name}/${n}`] = asText(v);
    const r = verifyBundle(toBundle(files));
    cases.push({ name: c.name, note: c.note, exit_code: r.exitCode, output_jcs: r.json, reasons: r.detail.reasons.map(({ object, code, message }) => ({ object, code, message })) });
  }
  out[`${SUCCESSOR_DIR}/expected.json`] = asText({ base: SUCCESSOR_BASE, cases });
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = successorFixtures();
  const base = new URL(`${SUCCESSOR_DIR}/`, ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(new URL('.', new URL(p, ROOT)), { recursive: true });
    writeFileSync(new URL(p, ROOT), c);
  }
  console.log(`${SUCCESSOR_CASES.length} successor cases written`);
}
