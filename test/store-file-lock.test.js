// Covers: no CONF row; issuer-sweep-1 (1): two writers of the persisted software store (src/store/soft/file-store.js) on one store
// directory. Every mutation takes the directory's write lock and reads the files again first; a writer whose state is older than
// the files (another writer wrote since it read them, or the persisted epoch is newer) is refused with E_STALE_EPOCH and writes
// nothing. Measured: two store objects in one process (both loaded before either wrote), the runtime's resume + acquire order with
// a second writer that boots later, and two child processes started on the same directory at once. In each, exactly one jti is
// COMMITTED, the other writer is refused (E_STALE_EPOCH) and, opened again from the files, REJECTED (store_conflict), and the files
// hold both jtis. The TPM store is not involved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openFileStore } from '../src/store/soft/file-store.js';
import { Controller } from '../src/store/soft/controller.js';
import { keys } from './p2a/world.js';
import { jti, pkg } from './p2a/store-helpers.js';
import { boundedAfter, trackChild } from './bounded-after.js';

const now = () => 1_700_000_000;
const storeId = 'exec-store-1';
const opener = (dir) => () => openFileStore({ dir, storeId, signingKey: keys().executor.privateKey, now }).store;
const arg = (n, digest = pkg(1)) => ({ jti: jti(n), packageDigest: digest, bindingIndex: 0, attemptedAt: now(), timeErrorBound: 0, heldUntil: now() + 600 });
const code = (fn) => { try { const r = fn(); return r instanceof Map ? r.get('state') : r.state; } catch (e) { return e.code ?? e.message; } };
/** The records of the files as [jti byte, state], read by a fresh opening. */
const onDisk = (open) => open().records.map((r) => [r.get('jti')[0], r.get('state')]);

test('issuer-sweep-1 (1) two store objects of one process on one directory, both loaded before either wrote (the review\'s fileWriters case): one COMMITTED, the other E_STALE_EPOCH without a write; opened again it is REJECTED, and the files hold both jtis', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-store-lock-'));
  try {
    const open = opener(dir);
    open();
    const A = open(); const B = open();
    const lease = { storeId, epoch: 1, holder: 'h', expiresAt: now() + 3600 };
    const results = {
      aEpoch: code(() => ({ state: A.setEpoch(1) ?? 'ok' })), bEpoch: code(() => ({ state: B.setEpoch(1) ?? 'ok' })),
      aTry: code(() => A.attempt(arg(1), lease)), bTry: code(() => B.attempt(arg(2), lease)),
      aCommit: code(() => A.commit(jti(1), { outcome: 'REQUEST_DISPATCHED' }, lease)), bCommit: code(() => B.commit(jti(2), { outcome: 'REQUEST_DISPATCHED' }, lease)),
    };
    assert.equal([results.aCommit, results.bCommit].filter((x) => x === 'COMMITTED').length, 1, JSON.stringify(results));
    assert.deepEqual([results.bEpoch, results.bTry, results.bCommit], ['E_STALE_EPOCH', 'E_STALE_EPOCH', 'E_STALE_EPOCH'], JSON.stringify(results));
    assert.deepEqual(onDisk(open), [[1, 'ATTEMPTED'], [1, 'COMMITTED']], 'B wrote nothing');
    // the refused writer, opened again from the files, sees the consumed binding
    const B2 = open();
    assert.equal(code(() => B2.attempt(arg(2), { ...lease, epoch: B2.disk.epoch })), 'REJECTED');
    assert.deepEqual(onDisk(open), [[1, 'ATTEMPTED'], [1, 'COMMITTED'], [2, 'REJECTED']]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('issuer-sweep-1 (1) the runtime\'s order (resume with the persisted epoch, then acquire): the first writer keeps its epoch-1 lease after a second writer booted with epoch 2; its later attempt is E_STALE_EPOCH, and the second writer\'s REJECTED stays in the files (the review\'s scratch-b2 case)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-store-lock-'));
  try {
    const open = opener(dir);
    open();
    const boot = (holder) => {
      const store = open();
      const controller = new Controller({ now, leaseSeconds: 3600 });
      controller.resume(storeId, store.disk.epoch);
      return { store, lease: controller.acquire(storeId, holder, { store }) };
    };
    const A = boot('writer-a');
    assert.equal(code(() => A.store.attempt(arg(1), A.lease)), 'ATTEMPTED');
    assert.equal(code(() => A.store.commit(jti(1), { outcome: 'REQUEST_DISPATCHED' }, A.lease)), 'COMMITTED');
    const B = boot('writer-b');
    assert.equal(B.lease.epoch, 2);
    assert.equal(code(() => B.store.attempt(arg(2), B.lease)), 'REJECTED');
    assert.equal(code(() => A.store.attempt(arg(3, pkg(3)), A.lease)), 'E_STALE_EPOCH');
    assert.deepEqual(onDisk(open), [[1, 'ATTEMPTED'], [1, 'COMMITTED'], [2, 'REJECTED']]);
    assert.equal(open().disk.epoch, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

/** One writer process (test/p2a/file-store-writer.js): its JSON lines once it ends; `ready` resolves when it has opened the store. */
function writer(dir, n) {
  const child = trackChild(spawn(process.execPath, [new URL('./p2a/file-store-writer.js', import.meta.url).pathname, dir, String(n)], { stdio: ['pipe', 'pipe', 'pipe'] }));
  child.stdin.on('error', () => {}); // a writer that has exited closes its stdin
  let out = ''; let err = '';
  let ready; const isReady = new Promise((r) => { ready = r; });
  let firstDone; const first = new Promise((r) => { firstDone = r; });
  child.stdout.on('data', (b) => { out += b; if (out.includes('"ready"')) ready(); const f = /\{"n":\d+,"first":"([^"]+)"\}/.exec(out); if (f) firstDone(f[1]); });
  child.stderr.on('data', (b) => { err += b; });
  const done = new Promise((r) => child.on('close', (c) => r({ code: c, lines: out.split('\n').filter(Boolean).map((l) => JSON.parse(l)), err })));
  return { child, isReady, first, done };
}

test('issuer-sweep-1 (1) two writer processes on one store directory, both open before either writes, then started at once: exactly one COMMITTED; the other is refused with E_STALE_EPOCH and, opened again, REJECTED; the files hold both jtis', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-store-lock-'));
  try {
    const open = opener(dir);
    open();
    const ws = [writer(dir, 1), writer(dir, 2)];
    await Promise.all(ws.map((w) => w.isReady));
    for (const w of ws) w.child.stdin.write('go\n');
    // both first runs over (the winner committed): the refused writer retries from the files
    const firsts = await Promise.all(ws.map((w) => w.first));
    for (const [i, w] of ws.entries()) if (firsts[i] === 'E_STALE_EPOCH') w.child.stdin.end('retry\n'); // the winner has exited
    const results = await Promise.all(ws.map((w) => w.done));
    for (const r of results) assert.equal(r.code, 0, r.err);
    const outcome = results.map((r) => Object.fromEntries(r.lines.filter((l) => !('ready' in l)).flatMap((l) => Object.entries(l).filter(([k]) => k !== 'n'))));
    const winner = outcome.findIndex((o) => o.first === 'COMMITTED');
    assert.ok(winner >= 0, JSON.stringify(outcome));
    assert.deepEqual(outcome[1 - winner], { first: 'E_STALE_EPOCH', retry: 'REJECTED' }, JSON.stringify(outcome));
    const records = onDisk(open);
    assert.deepEqual(records.filter(([, s]) => s === 'COMMITTED'), [[winner + 1, 'COMMITTED']]);
    assert.deepEqual(records.filter(([n]) => n === 2 - winner), [[2 - winner, 'REJECTED']], JSON.stringify(records));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('issuer-sweep-1 (1) the write lock: a lock another live process holds is waited for, then the call is refused by name (E_LEASE_HELD) and nothing is written; the lock of a process that is gone is taken over', async () => {
  // imported here, so that the other tests of the file run (and fail by value) on a tree without the lock module
  const { LOCK_WAIT_MS, STORE_LOCK } = await import('../src/store/soft/file-lock.js');
  const dir = mkdtempSync(join(tmpdir(), 'rs-store-lock-'));
  try {
    const open = opener(dir);
    const A = open();
    const before = readFileSync(join(dir, 'disk.json'), 'utf8');
    const holder = spawnSync(process.execPath, ['-e', '0']).pid; // a process that is gone
    const live = process.ppid; // the test runner: alive, and not this process
    writeFileSync(join(dir, STORE_LOCK), `${live}\n`);
    const t0 = Date.now();
    assert.throws(() => A.setEpoch(1), (e) => e.code === 'E_LEASE_HELD' && new RegExp(`is locked by another writer \\(store\\.lock, process ${live}\\) beyond ${LOCK_WAIT_MS} ms: the write is refused, nothing was written$`).test(e.message));
    assert.ok(Date.now() - t0 >= LOCK_WAIT_MS, 'waited');
    assert.equal(readFileSync(join(dir, 'disk.json'), 'utf8'), before, 'nothing written');
    writeFileSync(join(dir, STORE_LOCK), `${holder}\n`);
    A.setEpoch(1);
    assert.equal(open().disk.epoch, 1);
    assert.ok(!existsSync(join(dir, STORE_LOCK)), 'the lock is released after the call');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
