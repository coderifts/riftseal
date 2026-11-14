// A lezárandó diff ellenőrzései: a policy hunk- és fájlszám-küszöbe (MIP-SEAL-21: túllépésnél elutasítás és lánc-kötésű
// részcsomagok kérése), az útvonal-ütközés (MIP-SEAL-22: kis-nagybetű, NFC/NFD, `..`, kifelé mutató symlink), a
// `privileged_exec_later` jelölésű fájlok (MIP-SEAL-25) és a diffben talált titok- vagy handle-érték (MIP-SEAL-29); az utóbbi
// kettő az automatikus Permitet zárja ki (a döntési következményt az index.js adja).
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
    fail('MIP-SEAL-21', '$.diff', `a csomag túllépi a policy küszöbét (${files}/${maxFiles} fájl, ${hunks}/${maxHunks} hunk): lánc-kötésű részcsomagokra bontandó`, { split: { files, hunks, maxFiles, maxHunks } });
  }
}

/** MIP-SEAL-22 */
export function checkPaths(diff) {
  const folded = new Map();
  diff.files.forEach((f, i) => {
    const at = `$.diff.files[${i}].path`;
    const p = f.path;
    if (typeof p !== 'string' || p === '' || p.startsWith('/') || p.includes('\\') || p.split('/').some((s) => s === '..' || s === '.' || s === '')) {
      fail('MIP-SEAL-22', at, `nem normál relatív út (abszolút, \`..\`, \`.\`, üres szegmens vagy backslash): ${JSON.stringify(p)}`);
    }
    const key = p.normalize('NFC').toLowerCase();
    if (folded.has(key)) fail('MIP-SEAL-22', at, `útvonal-ütközés (kis-nagybetű vagy NFC/NFD): ${JSON.stringify(folded.get(key))} / ${JSON.stringify(p)}`);
    folded.set(key, p);
    if (f.symlinkTarget !== undefined) {
      const t = posix.normalize(posix.join(posix.dirname(p), String(f.symlinkTarget)));
      if (String(f.symlinkTarget).includes('\\') || posix.isAbsolute(f.symlinkTarget) || t === '..' || t.startsWith('../')) fail('MIP-SEAL-22', `$.diff.files[${i}].symlinkTarget`, `kifelé mutató symlink: ${JSON.stringify(f.symlinkTarget)}`);
    }
  });
}

/** MIP-SEAL-25: a jelölt fájlok útja. */
export const privilegedFiles = (diff) => diff.files.filter((f) => f.privileged_exec_later === true).map((f) => f.path);

const HANDLE = new RegExp(`${HANDLE_PREFIX}[A-Za-z0-9_-]+`);
const PRIVATE_KEY = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;

/** MIP-SEAL-29: a titok-értékek (a broker tárolójának értékei), a handle-minta és a PEM privát kulcs fejléce a diff tartalmában. */
export function secretsIn(diff, secretValues = []) {
  const hits = [];
  diff.files.forEach((f, i) => {
    const c = String(f.content ?? '');
    if (secretValues.some((s) => s && c.includes(s))) hits.push(`$.diff.files[${i}] (titok-érték)`);
    else if (HANDLE.test(c)) hits.push(`$.diff.files[${i}] (handle)`);
    else if (PRIVATE_KEY.test(c)) hits.push(`$.diff.files[${i}] (privát kulcs)`);
  });
  return hits;
}
