// hygiene-1 (2): the owner-key rotate as a restartable sequence. A rotate opens a journal entry before it writes anything (the
// generation, the new key file, every runtime file it replaces with its old and its new digest), writes the new contents under staged
// names, gives the runtime files their final names one by one, the new owner signing key its final name last, and closes the entry in
// the save that records the key change. A rotate that finds an open entry either completes it (some runtime file already has its new
// content: the rest is renamed, with the same successor key) or rolls it back (none has: the staged files and the orphan key are
// removed, every runtime file is at its old digest), and says which; a file that is neither its old nor its new content stops it. A
// lock file in the runtime directory keeps two rotates from running at once. The fault points are for tests only (ctx.faults). The
// refusals are returned, not thrown: the caller (src/provision/rotate.js) names them with its existing codes.
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { existsSync, linkSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { syncDir } from '../durable-file.js';
import { fingerprint } from './material.js';

export const ROTATE_LOCK = 'owner-key-rotate.lock';
/** The staged name of a runtime file (no .cose / .pem ending, so that no reader of the runtime directory takes it). */
export const stagedName = (file, generation) => `${file}.rotate-${generation}.staged`;
export const stagedKeyPath = (keyPath, generation) => `${keyPath}.rotate-${generation}.staged`;

const sha = (path) => (existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null);
export const digestOf = (bytes) => createHash('sha256').update(bytes).digest('hex');
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
const keyFingerprint = (path) => { try { return fingerprint(createPublicKey(createPrivateKey(readFileSync(path)))); } catch { return null; } };
/** Tests only: `faults.at(point)` may throw at a named point (an interrupted rotate). */
export const faultAt = (ctx, point) => ctx.faults?.at?.(point);

/** A held lock's process id, or null when the file does not say one. */
const lockPid = (path) => { const m = /^(\d+)\n$/.exec(readFileSync(path, 'utf8')); return m ? Number(m[1]) : null; };

/**
 * Takes the rotate lock of `runtimeDir` (created with its content in one step: a link of a written file); a lock of a process that is
 * gone is taken over. @returns { release() } | { held: the refusal's text }
 */
export function takeRotateLock(runtimeDir) {
  const lock = join(runtimeDir, ROTATE_LOCK);
  const mine = `${lock}.${process.pid}.${Date.now()}`;
  writeFileSync(mine, `${process.pid}\n`, { mode: 0o600 });
  const held = (pid) => ({ held: `another owner-key rotate holds ${lock} (process ${pid ?? 'unknown: the file names none'}); two rotates do not run at once` });
  try {
    try { linkSync(mine, lock); } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const pid = lockPid(lock);
      if (pid === null || alive(pid)) return held(pid);
      // the stale lock is moved aside first; only if what was moved is still the stale one is the lock taken
      const aside = `${lock}.stale.${process.pid}`;
      try { renameSync(lock, aside); } catch (e2) { if (e2.code === 'ENOENT') return held(pid); throw e2; } // another rotate moved it first
      if (lockPid(aside) !== pid) { try { linkSync(aside, lock); } catch { /* another rotate holds it now */ } rmSync(aside, { force: true }); return held(pid); }
      rmSync(aside, { force: true });
      try { linkSync(mine, lock); } catch (e2) { if (e2.code === 'EEXIST') return held(lockPid(lock)); throw e2; }
    }
  } finally { rmSync(mine, { force: true }); }
  return { release: () => { if (existsSync(lock) && lockPid(lock) === process.pid) unlinkSync(lock); } };
}

/**
 * Writes the open entry, the new key and the staged runtime files, then gives them their final names (the key last) and closes the
 * entry. @param open the journal's open entry, with `contents` beside it ({ file → bytes }, not journaled) and `key` (the PEM bytes)
 * @param measureKey (stagedPath) → called after the key file is written; a throw removes it and drops the entry @param put the writer
 *   (path, bytes, mode) of one file (atomic)
 */
export function runStaged(ctx, open, { contents, key, measureKey, put }) {
  const { journal, runtimeDir } = ctx;
  journal.openOwnerKeyRotation(open);
  let n = 0;
  const wrote = () => { n += 1; faultAt(ctx, `rotate:put:${n}`); };
  put(open.staged_key_path, key, 0o600);
  try { measureKey(open.staged_key_path); } catch (e) { rmSync(open.staged_key_path, { force: true }); journal.dropOwnerKeyRotation(); throw e; }
  wrote();
  for (const t of open.targets) { put(join(runtimeDir, t.staged), contents[t.file], 0o644); wrote(); }
  finishStaged(ctx, open);
}

/** The final names: the runtime files in order, then the key (linked, so that no file is overwritten), then the journal entry. */
function finishStaged(ctx, open) {
  const { journal, runtimeDir } = ctx;
  open.targets.forEach((t, i) => {
    if (existsSync(join(runtimeDir, t.staged))) renameSync(join(runtimeDir, t.staged), join(runtimeDir, t.file));
    faultAt(ctx, `rotate:rename:${i + 2}`);
  });
  // audit-6 (M6, U-216): the renames durable before the key's link, the link before the journal closes the entry
  syncDir(runtimeDir);
  if (!existsSync(open.owner_key_path)) linkSync(open.staged_key_path, open.owner_key_path);
  rmSync(open.staged_key_path, { force: true });
  syncDir(dirname(open.owner_key_path));
  faultAt(ctx, 'rotate:rename:1');
  journal.closeOwnerKeyRotation(open.entry);
}

/** Each target's state: 'old' or 'new' (its final file), and whether its staged file holds the new content. */
function measure(runtimeDir, open) {
  return open.targets.map((t) => {
    const now = sha(join(runtimeDir, t.file));
    const state = now === t.new_digest ? 'new' : now === t.old_digest ? 'old' : 'diverged';
    return { ...t, state, staged_ok: sha(join(runtimeDir, t.staged)) === t.new_digest };
  });
}

/**
 * The open entry of an earlier rotate: completed or rolled back. @returns { completed: true, entry } | { completed: false } |
 *   { diverged: the refusal's text } (nothing changed, the entry stays open)
 */
export function resumeRotation(ctx, open) {
  const { journal, runtimeDir } = ctx;
  const diverged = (what) => ({ diverged: `the open owner key rotate (generation ${open.generation}) cannot be completed or rolled back: ${what}; nothing was changed, the entry stays open` });
  const targets = measure(runtimeDir, open);
  const bad = targets.find((t) => t.state === 'diverged');
  if (bad) return diverged(`${bad.file} is neither its old nor its new content`);
  const keys = [open.owner_key_path, open.staged_key_path].filter((p) => existsSync(p));
  const foreign = keys.find((p) => keyFingerprint(p) !== open.owner_fingerprint);
  if (foreign) return diverged(`${foreign} is not the successor key the entry names (fingerprint ${open.owner_fingerprint})`);
  if (!targets.some((t) => t.state === 'new') && !existsSync(open.owner_key_path)) {
    for (const t of targets) rmSync(join(runtimeDir, t.staged), { force: true });
    for (const p of keys) rmSync(p, { force: true });
    journal.dropOwnerKeyRotation();
    ctx.out(`owner key rotate (generation ${open.generation}) was interrupted before any runtime file had its new content: rolled back, every runtime file at its old digest; `
      + `${keys.length ? `the orphan new owner signing key ${open.owner_key_path} was removed` : 'no new owner signing key had been written'}\n`);
    return { completed: false };
  }
  const unstaged = targets.find((t) => t.state === 'old' && !t.staged_ok);
  if (unstaged) return diverged(`${unstaged.file} has its old content and its new content is not staged (${unstaged.staged})`);
  if (!keys.length) return diverged(`the successor key is at neither ${open.owner_key_path} nor ${open.staged_key_path}`);
  finishStaged(ctx, open);
  ctx.out(`owner key rotate (generation ${open.generation}, ${open.reason}) was interrupted after its runtime files began to get their new content: completed with the same successor key `
    + `(fingerprint ${open.owner_fingerprint}), the new owner signing key ${open.owner_key_path}; this run started no new key change (its --out is not used)\n`);
  return { completed: true, entry: open.entry };
}

/** The open entry of a runtime directory's journal for the preflight: null without a journal; a journal that cannot be read throws. */
export function openRotationOf(journalPath) {
  if (!existsSync(journalPath)) return null;
  return JSON.parse(readFileSync(journalPath, 'utf8')).owner_key_rotation_in_progress ?? null;
}
