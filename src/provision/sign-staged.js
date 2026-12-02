// render-hardening-1 (audit M11, MIP 1.2at U-215, MIP-PROTO-36, MIP-DEF-21): the sign step's writes as one recoverable change. A
// sign opens a journal entry before it writes anything (the mandate_version it signs, the sign step's record before it, and every
// runtime file it writes: the archived history element, the policy, the mandate and the mandate history, each with its old and its
// new digest), writes the new contents under staged names, keeps each old file under a backup name (a hard link, before any rename),
// renames the staged files to their final names, and closes the entry in the save that records the sign step done. A sign that
// finds an open entry rolls it back: every runtime file goes back to its old content (from its backup, or removed when it did not
// exist), the staged files go, and the sign step's record is the one before; so an interrupted sign never leaves a half-written
// mandate set, the mandate signed before stays the valid one, and the next sign signs the next mandate_version (the version comes
// from the signed mandate in the runtime directory, not from the journal). A file that is neither its old nor its new content stops
// the rollback by name, and nothing is changed. The fault points (`sign:staged`, `sign:after-policy`, `sign:renamed`) are for tests.
import { createHash } from 'node:crypto';
import { existsSync, linkSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { syncDir } from '../durable-file.js';
import { RUNTIME_FILES } from '../issuer/github/runtime.js';

export const signStagedName = (file) => `${file}.sign.staged`;
export const signBackupName = (file) => `${file}.sign.old`;

const sha = (path) => (existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null);
const digestOf = (bytes) => createHash('sha256').update(bytes).digest('hex');
const faultAt = (ctx, point) => ctx.faults?.at?.(point);

/**
 * @param files [[runtime file name, bytes]] in rename order @param o { mandateVersion, put (path, bytes, mode), done: () → the
 *   sign step's result (called after the renames, before the closing save) }
 */
export function writeSignStaged(ctx, files, { mandateVersion, put, done }) {
  const { journal, runtimeDir } = ctx;
  const at = (f) => join(runtimeDir, f);
  const open = {
    mandate_version: mandateVersion, previous_step: journal.data.steps.sign ?? null,
    targets: files.map(([file, bytes]) => ({ file, staged: signStagedName(file), backup: signBackupName(file), old_digest: sha(at(file)), new_digest: digestOf(bytes) })),
  };
  journal.openSign(open);
  for (const [file, bytes] of files) put(at(signStagedName(file)), bytes, 0o644);
  faultAt(ctx, 'sign:staged');
  for (const t of open.targets) {
    rmSync(at(t.backup), { force: true });
    if (t.old_digest !== null) linkSync(at(t.file), at(t.backup));
  }
  syncDir(runtimeDir); // audit-6 (M6, U-216): the backups durable before the first rename
  for (const t of open.targets) {
    renameSync(at(t.staged), at(t.file));
    if (t.file === RUNTIME_FILES.policy) faultAt(ctx, 'sign:after-policy');
  }
  syncDir(runtimeDir); // audit-6 (M6, U-216): the renames durable before the journal records the step done
  faultAt(ctx, 'sign:renamed');
  const result = done();
  journal.finishSign(ctx.now(), result);
  for (const t of open.targets) rmSync(at(t.backup), { force: true });
  return result;
}

/**
 * The open entry of an interrupted sign, rolled back. @returns null (no open entry) | { rolledBack: true, mandateVersion }
 *   | { diverged: the refusal's text } (nothing changed, the entry stays open)
 */
export function recoverSign(ctx) {
  const { journal, runtimeDir } = ctx;
  const open = journal.signInProgress();
  if (!open) return null;
  const at = (f) => join(runtimeDir, f);
  const plan = [];
  for (const t of open.targets) {
    const now = sha(at(t.file));
    const backup = sha(at(t.backup));
    if (backup !== null) {
      if (backup !== t.old_digest) return { diverged: `${t.backup} is not the old content of ${t.file}` };
      if (now !== null && now !== t.old_digest && now !== t.new_digest) return { diverged: `${t.file} is neither its old nor its new content` };
      plan.push(() => renameSync(at(t.backup), at(t.file)));
    } else if (t.old_digest === null) {
      if (now !== null && now !== t.new_digest) return { diverged: `${t.file} did not exist before the sign and is not its new content` };
      plan.push(() => rmSync(at(t.file), { force: true }));
    } else if (now !== t.old_digest) {
      return { diverged: `${t.file} is not its old content and its backup ${t.backup} is missing` };
    }
  }
  for (const p of plan) p();
  for (const t of open.targets) rmSync(at(t.staged), { force: true });
  syncDir(runtimeDir); // audit-6 (M6, U-216): the rollback durable before the journal drops the entry
  const back = open.targets.find((t) => sha(at(t.file)) !== t.old_digest);
  if (back) return { diverged: `${back.file} is not its old content after the rollback` };
  journal.dropSign();
  return { rolledBack: true, mandateVersion: open.mandate_version };
}

/** The open sign entry of a runtime directory's journal for the preflight: null without a journal; a journal that cannot be read throws. */
export function openSignOf(journalPath) {
  if (!existsSync(journalPath)) return null;
  return JSON.parse(readFileSync(journalPath, 'utf8')).sign_in_progress ?? null;
}
