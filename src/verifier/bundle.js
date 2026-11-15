// A bundle betöltése fájlokból: könyvtárból (rögzített fájlnevekkel) vagy egyenként megadott útvonalakból.
// A könyvtárban az ismeretlen fájlokat (például expect.json) a verifier nem olvassa.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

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
  failureReport: 'failure-report.cbor', // P3b: opcionális bukás-jelentés (MIP-GIT-17); nem-verdikt kimeneti mező
  consumeLeaf: 'consume-leaf.cbor', // MIP 1.2ap U-116 (MIP-VER-30): opcionális horgonyzott consume-levél
  pin: 'pin.json',
  asOf: 'as-of.json',
});
/** Ismételhető bemenetek: <előtag>.<n>.cbor, n szerint rendezve. */
export const BUNDLE_LISTS = Object.freeze({
  keyStatusSnapshots: 'key-status-snapshot',
  serverStatements: 'server-statement',
  mandateHistory: 'mandate-history',
});

const bytes = (p) => new Uint8Array(readFileSync(p));
const json = (p) => JSON.parse(readFileSync(p, 'utf8'));

/** Könyvtárból: a BUNDLE_FILES nevei és a BUNDLE_LISTS <előtag>.<n>.cbor fájljai. */
export function loadBundleDir(dir) {
  const b = {};
  for (const [k, f] of Object.entries(BUNDLE_FILES)) {
    const p = join(dir, f);
    if (!existsSync(p)) continue;
    b[k] = f.endsWith('.json') ? json(p) : bytes(p);
  }
  const names = readdirSync(dir);
  for (const [k, prefix] of Object.entries(BUNDLE_LISTS)) {
    const re = new RegExp(`^${prefix}\\.(\\d+)\\.cbor$`);
    b[k] = names.map((n) => [n, re.exec(n)]).filter(([, m]) => m).sort((x, y) => Number(x[1][1]) - Number(y[1][1])).map(([n]) => bytes(join(dir, n)));
  }
  return b;
}

/** Egyenkénti útvonalakból: { receipt: 'a.cbor', keyStatusSnapshots: ['k1.cbor'], pin: 'pin.json', … }. */
export function loadBundlePaths(paths) {
  const b = {};
  for (const [k, v] of Object.entries(paths)) {
    if (v === undefined) continue;
    if (BUNDLE_LISTS[k]) b[k] = v.map(bytes);
    else b[k] = k === 'pin' || k === 'asOf' ? json(v) : bytes(v);
  }
  return b;
}
