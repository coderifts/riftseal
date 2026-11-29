// mip-window-1 (MIP 1.2at U-208): the issuer's policy and mandate epochs (MIP-OBJ-5) persisted next to the store (`epochs.json` in
// the store directory, as sign-counts.json), so that a restart neither resets them nor steps them on the same policy and mandate.
// The file records, per kind, every epoch and the digest it stepped to, in order: { policy: [{ epoch, digest }], mandate: [...] }.
// A missing file is a new deployment (both epochs start at 0, the first load makes them 1, the file is written; mip-window-1b: by
// lstat, a dangling symlink or a directory in its place is not missing). A file that cannot
// be read, does not follow this form, or whose epochs do not step up by one stops the start by name (E_EPOCH_FILE); it never starts
// at 0 again. The file is written under a temporary name and renamed (complete or absent), before the service listens.
// audit-1 (H4): the file also carries `revoked_writer_epochs` [{ store_id, writer_epoch }] once there is one, the revoked writer
// epochs of the issuer's revocation snapshot (MIP-PROTO-9, MIP-OBJ-27): part of the same signed snapshot as the epochs, so the
// same file; the issuer writes it at each revocation, and a restart takes them back (the snapshot after it still names them).
import { lstatSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';

export const EPOCHS_FILE = 'epochs.json';
export const E_EPOCH_FILE = 'E_EPOCH_FILE';
const KINDS = Object.freeze(['policy', 'mandate']);
const DIGEST_RE = /^[0-9a-f]{64}$/;

export class EpochFileError extends Error {
  constructor(detail) { super(`${E_EPOCH_FILE}: ${detail}`); this.name = 'EpochFileError'; this.code = E_EPOCH_FILE; this.detail = detail; }
}

/** The history of one kind: a non-empty list of { epoch, digest }, the epochs exactly 1, 2, ... in order (a backward step or a jump is refused). */
function historyIssue(list) {
  if (!Array.isArray(list) || list.length === 0) return 'is not a non-empty list of { epoch, digest }';
  for (const [i, e] of list.entries()) {
    const keys = e && typeof e === 'object' && !Array.isArray(e) ? Object.keys(e).sort() : [];
    if (keys.join(',') !== 'digest,epoch' || !Number.isSafeInteger(e.epoch) || !DIGEST_RE.test(e.digest)) return `entry ${i} is not { epoch, digest } (a positive integer and a 32-byte hex digest)`;
    const want = i === 0 ? 1 : list[i - 1].epoch + 1;
    if (e.epoch !== want) return `entry ${i} steps the epoch from ${i === 0 ? 0 : list[i - 1].epoch} to ${e.epoch}, not up by one (an epoch never steps back)`;
  }
  return null;
}

/**
 * mip-window-1b (Grok 5): whether an issuer state file is there, by lstat: false only when the directory has no such entry; an entry
 * that is not a readable regular file (a dangling symlink, a directory) is E_EPOCH_FILE, never the new deployment's missing file.
 */
export function statIssuerFile(file, what) {
  try { lstatSync(file); } catch (e) {
    if (e.code === 'ENOENT') return false;
    throw new EpochFileError(`${file} cannot be examined (${e.code ?? e.message}); the ${what} is not taken as missing`);
  }
  let st = null;
  try { st = statSync(file); } catch { st = null; }
  if (!st?.isFile()) throw new EpochFileError(`${file} is not a readable regular file (${st ? 'not a file' : 'a link to nothing'}); the ${what} is not taken as missing`);
  return true;
}

/** audit-1 (H4): a revoked writer epoch of the issuer's revocation snapshot (MIP-PROTO-9, MIP-OBJ-27). */
const writerEpochOk = (e) => e && typeof e === 'object' && !Array.isArray(e) && Object.keys(e).sort().join(',') === 'store_id,writer_epoch'
  && typeof e.store_id === 'string' && e.store_id.length > 0 && Number.isSafeInteger(e.writer_epoch) && e.writer_epoch >= 0;

/** The persisted epochs, or null when the file is not there (a new deployment). */
export function readEpochs(file) {
  if (!statIssuerFile(file, 'epochs file')) return null;
  let doc;
  try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new EpochFileError(`${file} is not a readable epochs file (${e.message}); the epochs are not reset to 0`); }
  const keys = doc && typeof doc === 'object' && !Array.isArray(doc) ? Object.keys(doc).sort().join(',') : '';
  if (keys !== 'mandate,policy' && keys !== 'mandate,policy,revoked_writer_epochs') {
    throw new EpochFileError(`${file} is not { policy: [...], mandate: [...] } (and revoked_writer_epochs); the epochs are not reset to 0`);
  }
  for (const k of KINDS) {
    const issue = historyIssue(doc[k]);
    if (issue) throw new EpochFileError(`${file}: the ${k} history ${issue}; the epochs are not reset to 0`);
  }
  // audit-2 F1 (U-208): only a missing field is the empty list; null, like any other value that is not a list, is a damaged file
  const revoked = Object.hasOwn(doc, 'revoked_writer_epochs') ? doc.revoked_writer_epochs : [];
  if (!Array.isArray(revoked) || !revoked.every(writerEpochOk)) throw new EpochFileError(`${file}: revoked_writer_epochs is not a list of { store_id, writer_epoch }; it is not taken as empty`);
  return Object.freeze({ policy: Object.freeze([...doc.policy]), mandate: Object.freeze([...doc.mandate]), revoked_writer_epochs: Object.freeze(revoked.map((e) => ({ ...e }))) });
}

/** The current { epoch, digest } of each kind (null for a new deployment): the issuer's starting point. */
export const currentEpochs = (history) => (history ? { policy: history.policy.at(-1), mandate: history.mandate.at(-1) } : null);

/** The history with the issuer's current epochs appended where they stepped (a new copy; the same epoch adds nothing). */
export function steppedHistory(history, current) {
  const next = {};
  for (const k of KINDS) {
    const list = history?.[k] ?? [];
    const last = list.at(-1);
    const now = current[k];
    const from = last?.epoch ?? 0;
    if (now.epoch !== from && now.epoch !== from + 1) throw new EpochFileError(`the ${k} epoch ${now.epoch} is not the recorded ${from} or the next one`);
    next[k] = last && last.epoch === now.epoch ? [...list] : [...list, { epoch: now.epoch, digest: now.digest }];
  }
  // audit-1 (H4): the revoked writer epochs are carried over unchanged (a revocation is never dropped)
  const revoked = history?.revoked_writer_epochs ?? [];
  return revoked.length ? { ...next, revoked_writer_epochs: [...revoked] } : next;
}

export function writeEpochs(file, history) {
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(history, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, file);
}
