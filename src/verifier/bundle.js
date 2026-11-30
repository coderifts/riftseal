// Loads a bundle from files: from a directory (fixed file names) or from individually given paths.
// The verifier does not read unknown files in the directory (for example expect.json).
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { parseJsonBytes, JsonBytesError } from './json-bytes.js';

export const BUNDLE_FILES = Object.freeze({
  receipt: 'receipt.cbor',
  permit: 'permit.cbor',
  mandate: 'mandate.cbor',
  policy: 'policy.cbor',
  keyRegister: 'key-register.cbor',
  revocationSnapshot: 'revocation-snapshot.cbor',
  countersignature: 'countersignature.cbor',
  anchor: 'anchor.cbor',
  logConsistency: 'log-consistency.cbor',
  failureReport: 'failure-report.cbor', // P3b: optional failure report (MIP-GIT-17); a non-verdict output field
  consumeLeaf: 'consume-leaf.cbor', // MIP 1.2ap U-116 (MIP-VER-30): optional anchored consume leaf
  writerBaseline: 'writer-baseline.cose', // schema-3 (1.2as U-198): optional owner-signed writer baseline (MIP-GIT-18)
  pin: 'pin.json',
  asOf: 'as-of.json',
});
/** Repeatable inputs: <prefix>.<n>.cbor, sorted by n. */
export const BUNDLE_LISTS = Object.freeze({
  keyStatusSnapshots: 'key-status-snapshot',
  serverStatements: 'server-statement',
  mandateHistory: 'mandate-history',
  keyChanges: 'key-change', // schema-4 (1.2at U-200): the owner key change objects, key-change.<generation>.cose (MIP-OBJ-46)
});
/** The file extension of a repeatable input (the key change is a COSE file, as the writer baseline; the others are .cbor). */
export const BUNDLE_LIST_EXT = Object.freeze({ keyChanges: 'cose' });

const bytes = (p) => new Uint8Array(readFileSync(p));
// audit-5 (M19): pin.json and as-of.json by the strict reading of json-bytes.js (UTF-8, no NaN or Infinity), as the Python loader
const json = (p) => { try { return parseJsonBytes(readFileSync(p)); } catch (e) { if (e instanceof JsonBytesError) throw new Error(`${p}: ${e.message}`); throw e; } };

/**
 * From a directory: the BUNDLE_FILES names and the BUNDLE_LISTS <prefix>.<n>.cbor files. recovery-pin-1b (U-203): with `pin` (the
 * configured pin, the --pin file's content) that is the bundle's pin and the directory's pin.json is not read.
 */
export function loadBundleDir(dir, { pin } = {}) {
  const b = pin === undefined ? {} : { pin };
  for (const [k, f] of Object.entries(BUNDLE_FILES)) {
    if (k === 'pin' && pin !== undefined) continue;
    const p = join(dir, f);
    if (!existsSync(p)) continue;
    b[k] = f.endsWith('.json') ? json(p) : bytes(p);
  }
  const names = readdirSync(dir);
  for (const [k, prefix] of Object.entries(BUNDLE_LISTS)) {
    const re = new RegExp(`^${prefix}\\.(\\d+)\\.${BUNDLE_LIST_EXT[k] ?? 'cbor'}$`);
    b[k] = names.map((n) => [n, re.exec(n)]).filter(([, m]) => m).sort((x, y) => Number(x[1][1]) - Number(y[1][1])).map(([n]) => bytes(join(dir, n)));
  }
  return b;
}

/** From individual paths: { receipt: 'a.cbor', keyStatusSnapshots: ['k1.cbor'], pin: 'pin.json', … }. */
export function loadBundlePaths(paths) {
  const b = {};
  for (const [k, v] of Object.entries(paths)) {
    if (v === undefined) continue;
    if (BUNDLE_LISTS[k]) b[k] = v.map(bytes);
    else b[k] = k === 'pin' || k === 'asOf' ? json(v) : bytes(v);
  }
  return b;
}
