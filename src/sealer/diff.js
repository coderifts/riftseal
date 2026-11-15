// Checks on the diff to be sealed: the policy's hunk and file count threshold (MIP-SEAL-21: rejection when exceeded, with a
// request for chain-bound sub-packages), path collision (MIP-SEAL-22: case, NFC/NFD, `..`, outward-pointing symlink), files
// marked `privileged_exec_later` (MIP-SEAL-25) and secret or handle values found in the diff (MIP-SEAL-29); the last two
// exclude an automatic Permit (index.js applies the decision consequence).
import { posix } from 'node:path';
import { HANDLE_PREFIX } from '../broker/handles.js';
import { PreSealError } from './errors.js';

const fail = (rule, path, msg, extra) => { throw Object.assign(new PreSealError(rule, path, msg), extra); };
const policyGet = (policy, k) => (policy instanceof Map ? policy.get(k) : policy?.[k]);

/** MIP-SEAL-21 */
export function checkThresholds(diff, policy) {
  const files = diff.files.length;
  const hunks = diff.files.reduce((a, f) => a + (f.hunks ?? 0), 0);
  const maxFiles = policyGet(policy, 'split_threshold_files');
  const maxHunks = policyGet(policy, 'split_threshold_hunks');
  if (files > maxFiles || hunks > maxHunks) {
    fail('MIP-SEAL-21', '$.diff', `the package exceeds the policy threshold (${files}/${maxFiles} files, ${hunks}/${maxHunks} hunks): split it into chain-bound sub-packages`, { split: { files, hunks, maxFiles, maxHunks } });
  }
}

/** MIP-SEAL-22 */
export function checkPaths(diff) {
  const folded = new Map();
  diff.files.forEach((f, i) => {
    const at = `$.diff.files[${i}].path`;
    const p = f.path;
    if (typeof p !== 'string' || p === '' || p.startsWith('/') || p.includes('\\') || p.split('/').some((s) => s === '..' || s === '.' || s === '')) {
      fail('MIP-SEAL-22', at, `not a normal relative path (absolute, \`..\`, \`.\`, empty segment or backslash): ${JSON.stringify(p)}`);
    }
    const key = p.normalize('NFC').toLowerCase();
    if (folded.has(key)) fail('MIP-SEAL-22', at, `path collision (case or NFC/NFD): ${JSON.stringify(folded.get(key))} / ${JSON.stringify(p)}`);
    folded.set(key, p);
    if (f.symlinkTarget !== undefined) {
      const t = posix.normalize(posix.join(posix.dirname(p), String(f.symlinkTarget)));
      if (String(f.symlinkTarget).includes('\\') || posix.isAbsolute(f.symlinkTarget) || t === '..' || t.startsWith('../')) fail('MIP-SEAL-22', `$.diff.files[${i}].symlinkTarget`, `outward-pointing symlink: ${JSON.stringify(f.symlinkTarget)}`);
    }
  });
}

/** MIP-SEAL-25: paths of the marked files. */
export const privilegedFiles = (diff) => diff.files.filter((f) => f.privileged_exec_later === true).map((f) => f.path);

const HANDLE = new RegExp(`${HANDLE_PREFIX}[A-Za-z0-9_-]+`);
const PRIVATE_KEY = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;

/** MIP-SEAL-29: secret values (values of the broker's vault), the handle pattern and the PEM private key header in the diff content. */
export function secretsIn(diff, secretValues = []) {
  const hits = [];
  diff.files.forEach((f, i) => {
    const c = String(f.content ?? '');
    if (secretValues.some((s) => s && c.includes(s))) hits.push(`$.diff.files[${i}] (secret value)`);
    else if (HANDLE.test(c)) hits.push(`$.diff.files[${i}] (handle)`);
    else if (PRIVATE_KEY.test(c)) hits.push(`$.diff.files[${i}] (private key)`);
  });
  return hits;
}
