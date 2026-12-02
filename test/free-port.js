// audit-5 F1 (M23): the ports of the tests. A server the test owns listens on port 0 and takes its port from address() (listenZero):
// nothing can take that port in between. A service of src/ that must be given its port before it listens (its origin URL or its Host
// check is built from the configuration, src/approver/service.js) gets ports from freePort, and its start is made again with fresh
// ports when one was taken in the meantime (EADDRINUSE), at most START_ATTEMPTS times (withFreshPorts); the failed start is closed
// before the next one, so no listener is left behind.
// m23-ports: freePort no longer asks the system for a port (listen on 0 gives a number of the ephemeral range: Linux 32768-60999,
// macOS 49152-65535, the same range as a listen(0) of another test file and the source port of any outgoing connection). It takes
// its candidates from PORT_BAND, 20000-32767, below both ranges: a process starts in its own block of PORT_BLOCK numbers
// (process.pid mod PORT_BLOCKS) and counts on from there, one number per candidate, so the test files that node --test runs at the
// same time each have their own numbers and a process never gives a number twice. A candidate is checked with an explicit listen
// on 127.0.0.1 (and on ::1 when the caller asks for IPv6, as the approver service listens on both); a taken one is skipped for the
// next number. A call that finds no free number in the whole band is an error, never a listen on 0.
// m23-ports Folytatás 1: two processes whose pid is the same mod 128 start in the same block (with 16 processes at the same time at
// least one shared block has a chance of about 62%), and the explicit listen alone lets both take a number in the time between it
// and the src listen. So a process takes each candidate with an atomic reservation first: mkdir of the number in RESERVE_DIR
// (riftseal-ports under os.tmpdir(), shared by every process), with the pid and the time in its OWNER_FILE; a number another process
// holds (EEXIST) is skipped. The reservations of a process are removed when it exits; a reservation older than STALE_MS, or one
// whose pid does not live (process.kill(pid, 0) gives ESRCH), is stale and is taken over. The listen check follows the reservation.
// `startSlot` (the tests of this helper only) puts a process into a given block, so two processes can be made to share one.
import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const START_ATTEMPTS = 5;

/** Listens `server` on port 0 of `host`; resolves with the port the system gave. */
export function listenZero(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => { server.off('error', reject); resolve(server.address().port); });
  });
}

export const PORT_BAND = Object.freeze([20000, 32767]);
export const PORT_BLOCK = 100;
export const PORT_BLOCKS = 128;
export const PORT_SLOTS = PORT_BLOCK * PORT_BLOCKS;
export const RESERVE_DIR = join(tmpdir(), 'riftseal-ports');
export const OWNER_FILE = 'owner.json';
export const STALE_MS = 60 * 60 * 1000;
let counter = 0;
let tombs = 0;
let hooked = false;
const held = new Set();

/** False only when no process has `pid` (ESRCH); a process of another user (EPERM) lives. */
function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e?.code !== 'ESRCH'; }
}

const ownerText = (dir) => { try { return readFileSync(join(dir, OWNER_FILE), 'utf8'); } catch { return null; } };

/**
 * The owner text of a stale reservation ('' when it has no owner file and is older than STALE_MS), or null when it is held: an owner
 * file of a living pid not older than STALE_MS, or a directory without an owner file yet (its process is writing it).
 */
function staleText(dir) {
  const text = ownerText(dir);
  if (text === null) {
    try { return Date.now() - statSync(dir).mtimeMs > STALE_MS ? '' : null; } catch { return null; }
  }
  let o = null;
  try { o = JSON.parse(text); } catch { /* an unreadable owner file is judged by its age below */ }
  const time = Number.isFinite(o?.time) ? o.time : statSync(dir).mtimeMs;
  const dead = Number.isInteger(o?.pid) && o.pid > 0 && !alive(o.pid);
  return dead || Date.now() - time > STALE_MS ? text : null;
}

/**
 * Takes a stale reservation away: renames it out of the way (one process wins the rename) and removes it when it still holds the
 * stale owner text; a reservation made again in between is put back. True when `dir` is free for a mkdir again.
 */
function takeOver(dir) {
  const was = staleText(dir);
  if (was === null) return false;
  const tomb = `${dir}.stale-${process.pid}-${tombs += 1}`;
  try { renameSync(dir, tomb); } catch { return false; }
  if ((ownerText(tomb) ?? '') !== was) {
    try { renameSync(tomb, dir); } catch { rmSync(tomb, { recursive: true, force: true }); }
    return false;
  }
  rmSync(tomb, { recursive: true, force: true });
  return true;
}

/** Removes this process's reservations (each one only while its owner file still names this pid). */
function releaseAll() {
  for (const dir of held) release(dir);
}

function release(dir) {
  held.delete(dir);
  try { if (JSON.parse(ownerText(dir) ?? 'null')?.pid === process.pid) rmSync(dir, { recursive: true, force: true }); } catch { /* gone */ }
}

/** An atomic reservation of `port` for this process (mkdir); a stale one is taken over once. The directory, or null when held. */
function reserve(port) {
  mkdirSync(RESERVE_DIR, { recursive: true });
  const dir = join(RESERVE_DIR, String(port));
  for (let i = 0; i < 2; i += 1) {
    try {
      mkdirSync(dir);
    } catch (e) {
      if (e?.code !== 'EEXIST') throw e;
      if (i === 0 && takeOver(dir)) continue;
      return null;
    }
    if (!hooked) { hooked = true; process.once('exit', releaseAll); }
    held.add(dir);
    writeFileSync(join(dir, OWNER_FILE), JSON.stringify({ pid: process.pid, time: Date.now() }));
    return dir;
  }
  return null;
}

/** Listens a throwaway server on `port` of `host`: the listening server (the caller closes it), or null when the port is taken there. */
async function probe(port, host) {
  const s = createServer();
  try {
    await new Promise((resolve, reject) => { s.once('error', reject); s.listen({ port, host, exclusive: true }, resolve); });
    return s;
  } catch (e) {
    if (e?.code === 'EADDRINUSE' || e?.code === 'EACCES') return null;
    throw e;
  }
}

const closed = (s) => new Promise((r) => { s.close(r); });

/**
 * A port reserved for this process until it exits and free on 127.0.0.1 (and on ::1 with `ipv6`) a moment ago, from PORT_BAND:
 * only for a src/ service that needs its port in advance. The next number of this process's block (or of `startSlot`, a slot of
 * 0..PORT_SLOTS-1, for the tests of this helper) each time; a number another process holds, or a taken one, is skipped; no free
 * number in the band throws.
 */
export async function freePort({ ipv6 = false, startSlot } = {}) {
  if (startSlot !== undefined && !(Number.isInteger(startSlot) && startSlot >= 0 && startSlot < PORT_SLOTS)) throw new Error(`startSlot ${startSlot} is not a slot of 0..${PORT_SLOTS - 1}`);
  const home = startSlot ?? (process.pid % PORT_BLOCKS) * PORT_BLOCK;
  for (let tried = 0; tried < PORT_SLOTS; tried += 1) {
    const port = PORT_BAND[0] + ((home + counter) % PORT_SLOTS);
    counter += 1;
    if (port > PORT_BAND[1]) continue;
    const dir = reserve(port);
    if (!dir) continue;
    const v4 = await probe(port, '127.0.0.1');
    if (!v4) { release(dir); continue; }
    let v6 = null;
    try { v6 = ipv6 ? await probe(port, '::1') : null; } finally { await closed(v4); }
    if (ipv6 && !v6) { release(dir); continue; }
    if (v6) await closed(v6);
    return port;
  }
  throw new Error(`no free port in ${PORT_BAND[0]}-${PORT_BAND[1]} on 127.0.0.1${ipv6 ? ' and ::1' : ''} (the band is exhausted; no listen on 0)`);
}

const inUse = (e) => e?.code === 'EADDRINUSE' || /EADDRINUSE/.test(String(e?.message ?? ''));

/**
 * Starts something that needs `n` ports in advance: `start(ports)` with fresh ports (freePort, `options` as there), again on
 * EADDRINUSE (the start must close what it opened before it throws), at most `attempts` times; another error, or the last
 * EADDRINUSE, is thrown. m23-ports: the second guard; freePort already gives distinct numbers.
 */
export async function withFreshPorts(n, start, attempts = START_ATTEMPTS, options = {}) {
  for (let i = 1; ; i += 1) {
    const ports = [];
    while (ports.length < n) { const p = await freePort(options); if (!ports.includes(p)) ports.push(p); }
    try { return await start(ports); } catch (e) { if (!inUse(e) || i >= attempts) throw e; }
  }
}
