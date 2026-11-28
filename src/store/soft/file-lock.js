// issuer-sweep-1 (1): the write lock of a persisted software store directory (src/store/soft/file-store.js). The lock file
// `store.lock` is created with its content in one step: a file holding the process id is written and linked to the lock name, and
// the link fails with EEXIST while another writer holds it. A held lock is waited for briefly (LOCK_WAIT_MS, in short sleeps; the
// store calls are synchronous); after that the call is refused by name. A lock of a process that is gone (a writer killed while it
// held it) is moved aside and taken, but only if what was moved is still that stale lock.
import { existsSync, linkSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { StoreError } from './store.js';
import { E_LEASE_HELD } from './controller.js';

export const STORE_LOCK = 'store.lock';
/** How long a writer waits for a held lock before the call is refused (ms), and the sleep between tries. */
export const LOCK_WAIT_MS = 2000;
const LOCK_POLL_MS = 5;

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
const pidOf = (path) => { try { const m = /^(\d+)\n$/.exec(readFileSync(path, 'utf8')); return m ? Number(m[1]) : null; } catch { return null; } };

/** One try: true when this process now holds the lock. */
function tryTake(lock, mine) {
  try { linkSync(mine, lock); return true; } catch (e) { if (e.code !== 'EEXIST') throw e; }
  const pid = pidOf(lock);
  if (pid === null || alive(pid)) return false;
  const aside = `${lock}.stale.${process.pid}`;
  try { renameSync(lock, aside); } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  if (pidOf(aside) !== pid) { try { linkSync(aside, lock); } catch { /* another writer holds it now */ } rmSync(aside, { force: true }); return false; }
  rmSync(aside, { force: true });
  try { linkSync(mine, lock); return true; } catch (e) { if (e.code === 'EEXIST') return false; throw e; }
}

/**
 * Runs `fn` while this process holds the lock of `dir`. @throws StoreError E_LEASE_HELD when another writer holds it beyond the
 * wait (nothing of `fn` ran)
 */
export function withStoreLock(dir, fn, { waitMs = LOCK_WAIT_MS } = {}) {
  const lock = join(dir, STORE_LOCK);
  const mine = `${lock}.${process.pid}.${process.hrtime.bigint()}`;
  writeFileSync(mine, `${process.pid}\n`, { mode: 0o600 });
  let taken = false;
  try {
    const until = Date.now() + waitMs;
    while (!(taken = tryTake(lock, mine)) && Date.now() < until) sleep(LOCK_POLL_MS);
  } finally { rmSync(mine, { force: true }); }
  if (!taken) throw new StoreError(E_LEASE_HELD, `the store directory ${dir} is locked by another writer (${STORE_LOCK}, process ${pidOf(lock) ?? 'unknown'}) beyond ${waitMs} ms: the write is refused, nothing was written`);
  try { return fn(); } finally { if (existsSync(lock) && pidOf(lock) === process.pid) unlinkSync(lock); }
}
