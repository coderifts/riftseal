// recovery-pin-1b (MIP 1.2at U-203, MIP-DEF-21): where the bundle verdict's pin comes from. The verifier pin is a value configured
// independently of the bundle: with --pin <pin.json> every field of that file decides (spec_version, owner_keys, issuer_keys,
// recovery_keys, mandate_history, key_status_snapshots, log_checkpoints) and the bundle's own pin.json is not read for the verdict; only
// --trust-bundle-pin makes the bundle's pin.json the pin (the earlier path). Neither, or both, is a usage error. The 5.1 output does
// not carry the pin source: the CLI says it in one stderr line. A bundle valid under its own pin is self-consistent, not genuine.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../cbor.js';
import { verifyBundle } from './index.js';
import { loadBundleDir } from './bundle.js';
import { loadBundleFile } from './bundle-file.js';
import { parseJsonBytes, JsonBytesError } from './json-bytes.js';

export const TRUST_ROOT_FIELDS = Object.freeze(['owner_keys', 'issuer_keys', 'recovery_keys']);
export const PIN_USAGE_NONE = 'a bundle verdict needs the pin: --pin <pin.json> (the configured pin; the bundle\'s pin.json is not read) or --trust-bundle-pin (the bundle\'s own pin.json, which makes the verdict self-consistency only)';
export const PIN_USAGE_BOTH = '--pin and --trust-bundle-pin exclude each other: one pin per run';
export const PIN_USAGE_NOT_BUNDLE = '--trust-bundle-pin is for --bundle and --bundle-file';
export const DIFFERING_ROOT = 'the bundle carries a pin whose trust-root keys differ from the configured pin';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const keyText = (v) => (typeof v === 'string' ? v.toLowerCase() : JSON.stringify(v ?? null));

/**
 * The canonical trust root of a pin: spec_version and, per root field, the sorted (kid, key material) pairs; the kid and the COSE_Key
 * hex compared case-insensitively, the order of the entries, of the JSON members and the whitespace do not count.
 */
export function trustRoot(pin) {
  const root = { spec_version: pin?.spec_version ?? null };
  for (const f of TRUST_ROOT_FIELDS) {
    const list = Array.isArray(pin?.[f]) ? pin[f] : [];
    root[f] = list.map((e) => [keyText(e?.kid), keyText(e?.cose_key)].join(' ')).sort();
  }
  return JSON.stringify(root);
}

/** The key fields of the trust root alone (owner_keys, issuer_keys, recovery_keys), canonical as in trustRoot. */
const keyRoot = (pin) => JSON.stringify({ ...JSON.parse(trustRoot(pin)), spec_version: null });

/**
 * recovery-pin-1c: the comparison of two pins' trust roots, three states: 'same'; 'other' (a key field differs by kid or key material);
 * 'spec_version' (the three key fields are the same and only spec_version differs, or is absent on one side).
 */
export function compareRoots(a, b) {
  if (keyRoot(a) !== keyRoot(b)) return 'other';
  return trustRoot(a) === trustRoot(b) ? 'same' : 'spec_version';
}

/** The stderr text of each comparison state. */
export const COMPARED_TEXT = Object.freeze({ same: 'same trust-root keys', other: 'other trust-root keys', spec_version: 'other spec_version only' });

/** The kids of the root fields, for the closing sentence: `owner_keys [..], issuer_keys [..], recovery_keys [..]`. */
export function rootKids(pin) {
  return TRUST_ROOT_FIELDS.map((f) => `${f} [${(Array.isArray(pin?.[f]) ? pin[f] : []).map((e) => keyText(e?.kid)).sort().join(', ')}]`).join(', ');
}

// audit-5 (M19): the strict reading of src/verifier/json-bytes.js (UTF-8, no NaN or Infinity), the Python pin source's too
const parseJson = (bytes) => { try { return parseJsonBytes(bytes); } catch { return undefined; } };

/** The raw bytes of the bundle's pin.json (directory or bundle.cbor form), or null. */
function embeddedPinBytes({ dir, file }) {
  if (dir) { try { return new Uint8Array(readFileSync(join(dir, 'pin.json'))); } catch { return null; } }
  const map = decode(new Uint8Array(readFileSync(file)));
  const v = map instanceof Map ? map.get('pin.json') : undefined;
  return v instanceof Uint8Array ? v : null;
}

/**
 * Loads the bundle with its pin source. @param o { dir | file, pinPath (the --pin file), trustBundlePin }
 * @returns { bundle, source: { mode: 'configured' | 'bundle', configuredSha, bundleSha, compared: 'same' | 'other' | null, configured, embedded } }
 */
export function loadWithPin({ dir, file, pinPath, trustBundlePin }) {
  if (trustBundlePin) {
    const bundle = dir ? loadBundleDir(dir) : loadBundleFile(file);
    const embeddedBytes = embeddedPinBytes({ dir, file });
    return { bundle, source: { mode: 'bundle', bundleSha: embeddedBytes ? sha256(embeddedBytes) : null, compared: null } };
  }
  const configuredBytes = new Uint8Array(readFileSync(pinPath));
  // audit-7-f2: the reason of the strict reading (not UTF-8, nested deeper than 512, not JSON, duplicate key), as the bundle
  // directory's own pin.json names it (src/verifier/bundle.js), the Python pin source's text too
  let configured;
  try { configured = parseJsonBytes(configuredBytes); } catch (e) {
    if (e instanceof JsonBytesError) throw new Error(`${pinPath}: ${e.message}`);
    throw e;
  }
  // the bundle's pin.json is not parsed for the verdict: the loader is given the configured pin in its place
  const bundle = dir ? loadBundleDir(dir, { pin: configured }) : loadBundleFile(file, { pin: configured });
  const embeddedBytes = embeddedPinBytes({ dir, file });
  const bundleSha = embeddedBytes ? sha256(embeddedBytes) : null;
  const embedded = embeddedBytes ? parseJson(embeddedBytes) : undefined;
  const compared = embeddedBytes ? (embedded === undefined ? 'other' : compareRoots(configured, embedded)) : null;
  return { bundle, source: { mode: 'configured', configuredSha: sha256(configuredBytes), bundleSha, compared, configured, embedded } };
}

/** The one stderr line of a bundle verdict (byte-identical in the Python CLI). */
export function pinLine(s) {
  if (s.mode === 'bundle') {
    return `pin: bundle, trusted by --trust-bundle-pin, ${s.bundleSha ? `bundle pin sha256 ${s.bundleSha}` : 'bundle pin: none'}; log_completeness and freshness rest on the bundle's own pin`;
  }
  const bundlePart = s.bundleSha ? `bundle pin sha256 ${s.bundleSha}; compared: ${COMPARED_TEXT[s.compared]}` : 'bundle pin: none';
  return `pin: configured, sha256 ${s.configuredSha}; ${bundlePart}`;
}

/**
 * The verdict's reasons with the closing sentence: on the --pin path, an INVALID verdict (exit 1) whose bundle carries a pin with other
 * trust-root keys (not on a spec_version-only difference); every reason's message ends with it and both sides' kids. A new list (the
 * verdict is not changed).
 */
export function withPinNote(reasons, exitCode, s) {
  if (s.mode !== 'configured' || s.compared !== 'other' || exitCode !== 1) return reasons;
  const bundleKids = s.embedded === undefined ? 'pin.json is not JSON' : rootKids(s.embedded);
  const note = `; ${DIFFERING_ROOT} (configured: ${rootKids(s.configured)}; bundle: ${bundleKids})`;
  return reasons.map((x) => ({ ...x, message: `${x.message}${note}` }));
}

/**
 * The verdict of a loaded bundle with its pin source (null: the loose-file form, whose pin is --pin itself): verifyBundle unchanged,
 * and on the --pin path the reasons with the closing sentence of withPinNote. The CLI's path; the 5.1 output is not touched.
 */
export function judgeWithPin(bundle, source) {
  const r = verifyBundle(bundle);
  if (!source) return r;
  return { ...r, detail: { ...r.detail, reasons: withPinNote(r.detail.reasons, r.exitCode, source) } };
}
