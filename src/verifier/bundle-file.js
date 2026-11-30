// receipt-ref-2 (D10, MIP 1.2at U-201): the bundle as one file, bundle.cbor: the deterministic CBOR map from the file names of the
// bundle directory (tstr: the BUNDLE_FILES names and the <prefix>.<n>.<ext> list names) to their bytes (bstr), pin.json and
// as-of.json included as their bytes. loadBundleFile gives the same bundle object as loadBundleDir of the directory with the same
// files, so the verifier output is byte-identical for the two forms. The format is closed: a name outside the bundle's names, a value
// that is not a bstr, or a JSON element that is not JSON is refused (BundleFileError); the directory loader stays as it is.
import { readFileSync } from 'node:fs';
import { decode, encode } from '../cbor.js';
import { BUNDLE_FILES, BUNDLE_LISTS, BUNDLE_LIST_EXT } from './bundle.js';
import { parseJsonBytes } from './json-bytes.js';

/** The name of the single-file form. */
export const BUNDLE_FILE_NAME = 'bundle.cbor';

export class BundleFileError extends Error {
  constructor(message) { super(message); this.name = 'BundleFileError'; }
}

const FIXED = new Map(Object.entries(BUNDLE_FILES).map(([k, f]) => [f, k]));
const LIST_RE = Object.entries(BUNDLE_LISTS).map(([k, prefix]) => [k, new RegExp(`^${prefix}\\.(\\d+)\\.${BUNDLE_LIST_EXT[k] ?? 'cbor'}$`)]);

/** The bundle object of a { name: bytes } map (the same mapping as loadBundleDir). */
function fromFiles(files, pin) {
  const b = pin === undefined ? {} : { pin };
  for (const [name, bytes] of files) {
    const key = FIXED.get(name);
    if (key === undefined || (key === 'pin' && pin !== undefined)) continue;
    if (name.endsWith('.json')) {
      try { b[key] = parseJsonBytes(bytes); } catch { throw new BundleFileError(`${BUNDLE_FILE_NAME}: ${name} is not JSON`); }
    } else b[key] = bytes;
  }
  for (const [k, re] of LIST_RE) {
    b[k] = [...files].map(([n, bytes]) => [re.exec(n), bytes]).filter(([m]) => m).sort((x, y) => Number(x[0][1]) - Number(y[0][1])).map(([, bytes]) => bytes);
  }
  return b;
}

/**
 * The bundle object from the bytes (or the path) of a bundle.cbor. recovery-pin-1b (U-203): with `pin` (the configured pin) that is the
 * bundle's pin and the pin.json entry is not parsed.
 */
export function loadBundleFile(input, { pin } = {}) {
  const bytes = typeof input === 'string' ? new Uint8Array(readFileSync(input)) : input;
  let map;
  try { map = decode(bytes); } catch (e) { throw new BundleFileError(`${BUNDLE_FILE_NAME} is not deterministic CBOR (${e.message})`); }
  if (!(map instanceof Map)) throw new BundleFileError(`${BUNDLE_FILE_NAME} is not a CBOR map of the bundle file names to their bytes`);
  for (const [name, value] of map) {
    if (typeof name !== 'string' || !(FIXED.has(name) || LIST_RE.some(([, re]) => re.test(name)))) throw new BundleFileError(`${BUNDLE_FILE_NAME}: ${typeof name === 'string' ? name : 'a key that is not a tstr'} is not a bundle file name`);
    if (!(value instanceof Uint8Array)) throw new BundleFileError(`${BUNDLE_FILE_NAME}: the value of ${name} is not a bstr`);
  }
  return fromFiles(map, pin);
}

/** bundle.cbor of a { name: bytes | JSON value } file set (the bundle directory's files; JSON values as their text, 2-space indent). */
export function bundleFileBytes(files) {
  const asBytes = (v) => (v instanceof Uint8Array ? v : new Uint8Array(Buffer.from(`${JSON.stringify(v, null, 2)}\n`, 'utf8')));
  return encode(new Map(Object.entries(files).filter(([n]) => FIXED.has(n) || LIST_RE.some(([, re]) => re.test(n))).map(([n, v]) => [n, asBytes(v)])));
}

/** The file set of a bundle object (the inverse of the loaders: list elements numbered from 1, the key changes from 0). */
export function bundleFiles(bundle) {
  const files = {};
  for (const [k, name] of Object.entries(BUNDLE_FILES)) if (bundle[k] !== undefined && bundle[k] !== null) files[name] = bundle[k];
  for (const [k, prefix] of Object.entries(BUNDLE_LISTS)) {
    const base = k === 'keyChanges' ? 0 : 1;
    (bundle[k] ?? []).forEach((bytes, i) => { files[`${prefix}.${i + base}.${BUNDLE_LIST_EXT[k] ?? 'cbor'}`] = bytes; });
  }
  return files;
}
