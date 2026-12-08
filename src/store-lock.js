// audit-7-f2 (MIP 1.2at U-217, MIP-PROTO-9): the mutual exclusion of the serve and the owner's `book sign` on one store directory.
// Both hold the store's pid file (`serve.pid`) for their whole run. It is created exclusively (a `wx` temporary file with the pid,
// hard-linked to the pid file: one creator wins, and no reader sees it half written), carries the holder's process id, is fsynced
// with its directory, and is removed by its holder at the end (only while it names the holder). A pid file that names a living
// process (`kill(pid, 0)` succeeds or is EPERM; this process included) is held: the caller refuses with its own E_LEASE_HELD error
// and writes nothing. A pid file of a process that is gone (or one that names no process id) is taken over, and the takeover is
// exclusive too: the takers of one dead holder compete for its takeover token (`serve.pid.takeover.<pid>`, created the same way);
// the one that creates it checks that the pid file still names that holder and puts its own pid in its place: a `wx` temporary
// file with its pid, fsynced, renamed onto the pid file (rename(2) in the same directory replaces the name in one step, so the name
// is never absent: a reader sees the dead holder's pid or the new one, and a starting process's exclusive create meets EEXIST), then
// the directory fsynced (provision-fix-1-f1: before, the file was removed and created again, and a process that started in between
// created it as a fresh holder while the taker was refused); every other taker is refused as held; the token's creator removes it
// when it is done, won or not. So of two takers that start at once exactly one wins, and a taker never removes a living holder's
// file (a late taker that gets the token finds the new holder and is refused). A holder that dies keeps its file: a dead holder for
// the next start to take over. A taker that dies while it holds a token leaves it; that token refuses later takers of the same dead
// pid until it is removed by hand (the refusal names its path).
import fs from 'node:fs';
import { join } from 'node:path';

/** The pid in a pid file's text, or null (none, or not `<digits>\n`). */
export function pidIn(file) {
  try { const m = /^(\d+)\n$/.exec(fs.readFileSync(file, 'utf8')); return m ? Number(m[1]) : null; } catch { return null; }
}

/** Whether a process id names a living process (this process included; EPERM: it lives, it is another user's). */
export function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

/**
 * An exclusive create of `file` that never shows a partial content: this process's id goes into `<file>.<pid>.tmp` (opened with `wx`,
 * fsynced), which is then hard-linked to `file` (link(2) fails with EEXIST when `file` exists: one creator wins, as with `wx`), and
 * the directory is fsynced. A reader sees no file or the whole `<pid>\n`, never an empty file it would take for a dead holder.
 * @returns false when `file` exists
 */
function createExclusive(file, dir) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.rmSync(tmp, { force: true }); // a leftover of an earlier process with this id
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try { fs.writeSync(fd, `${process.pid}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    try { fs.linkSync(tmp, file); } catch (e) { if (e.code === 'EEXIST') return false; throw e; }
  } finally { fs.rmSync(tmp, { force: true }); }
  const d = fs.openSync(dir, 'r');
  try { fs.fsyncSync(d); } finally { fs.closeSync(d); }
  return true;
}

/** provision-fix-1-f1: the takeover's write: this process's pid in a `wx` temporary file (fsynced) renamed onto `file`, the directory fsynced. */
function replaceWithOwn(file, dir, at) {
  const tmp = `${file}.${process.pid}.takeover.tmp`;
  fs.rmSync(tmp, { force: true }); // a leftover of an earlier process with this id
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try { fs.writeSync(fd, `${process.pid}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    at?.('lock:before-rename');
    fs.renameSync(tmp, file);
  } finally { fs.rmSync(tmp, { force: true }); }
  const d = fs.openSync(dir, 'r');
  try { fs.fsyncSync(d); } finally { fs.closeSync(d); }
}

/**
 * Holds the pid file `name` in `dir` for this process. @param o { name, held (pid, file) → the caller's Error to throw when another
 * process holds it, at: the caller's failure points (faults.at; lock:after-read, after a dead holder was read, before its takeover;
 * lock:before-rename, the temporary file with this pid written, before it replaces the dead holder's file) }
 * @returns { file, tookOver: the dead holder's pid or null }
 */
export function holdPidFile(dir, { name, held, at = null }) {
  const file = join(dir, name);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (createExclusive(file, dir)) return { file, tookOver: null };
  const holder = pidIn(file);
  if (holder !== null && alive(holder)) throw held(holder, file);
  at?.('lock:after-read');
  // a dead holder (or a file that names none): the takeover token of that holder decides which taker replaces the file
  const token = `${file}.takeover.${holder ?? 'none'}`;
  if (!createExclusive(token, dir)) throw held(holder, token);
  try {
    if (pidIn(file) !== holder) throw held(pidIn(file), file); // another taker replaced it before this one got the token
    replaceWithOwn(file, dir, at);
    return { file, tookOver: holder };
  } finally { fs.rmSync(token, { force: true }); }
}

/** The pid file removed, when it still names this process (a file of another holder is left as it is). */
export function releasePidFile(file) {
  try { if (file && pidIn(file) === process.pid) fs.rmSync(file, { force: true }); } catch { /* not held, or another holder's */ }
}
