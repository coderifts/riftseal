// audit-7-f2 (MIP 1.2at U-217, MIP-PROTO-9): the serve and the owner's `book sign` hold the store's pid file for their whole run
// (src/store-lock.js): created exclusively, a dead holder's file taken over exclusively. The parallel cases run in real child
// processes (test/p3/lock-child.mjs, test/p3/book-sign-child.mjs); the serve runs in this process (the hosted runtime's test world).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { withFreshPorts } from './free-port.js';
import { githubWorld } from './p3/github-world.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { boundedAfter } from './bounded-after.js';

const LOCK_CHILD = new URL('./p3/lock-child.mjs', import.meta.url).pathname;
const SIGN_CHILD = new URL('./p3/book-sign-child.mjs', import.meta.url).pathname;
const BOOK_V1 = '{}\n'; // an issued-Permit book of the earlier unsigned form, empty: book sign signs it

/** Every file under `dir`: path → md5 and mtime (a rewrite with the same bytes changes the mtime). */
function snapshot(dir) {
  const out = {};
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (!e.isFile()) continue;
    const p = join(dir, e.name);
    out[e.name] = { md5: createHash('md5').update(readFileSync(p)).digest('hex'), mtimeMs: statSync(p).mtimeMs };
  }
  return out;
}

/** A child process of this test: its pid at once, and its end { code, signal, line (its last stdout line, parsed) }. */
function child(script, args) {
  const c = spawn(process.execPath, [script, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; let err = '';
  c.stdout.on('data', (b) => { out += b; });
  c.stderr.on('data', (b) => { err += b; });
  const done = once(c, 'exit').then(([code, signal]) => {
    const last = out.trim().split('\n').pop();
    let line = null;
    try { line = last ? JSON.parse(last) : null; } catch { line = { unparsed: last }; }
    return { code, signal, line, stderr: err };
  });
  return { proc: c, pid: c.pid, done };
}

/** Waits until `file` exists (a child's signal), bounded. */
async function waitFor(file, ms = 30000) {
  const end = Date.now() + ms;
  while (!existsSync(file)) {
    if (Date.now() > end) throw new Error(`no ${file} after ${ms} ms`);
    await delay(5);
  }
}

/** The pid of a process that has ended (a child that exits at once). */
async function deadPid() {
  const c = child(process.execPath, ['-e', '0']);
  await c.done;
  return c.pid;
}

/** A listen that lost its port: the withFreshPorts start throws EADDRINUSE so the next attempt takes fresh ports. */
const portTaken = (r) => r.code === 2 && /listen: EADDRINUSE/.test(r.err);

/** A provisioned deployment past its first serve (the epochs file and the book), with fresh ports; `f(gw, d)` on it. */
async function served(f) {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  try {
    return await withFreshPorts(2, async ([hook, issuer]) => {
      const d = await deployment(gw, { hook, issuer });
      try {
        await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        reattest(gw, d);
        const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        if (portTaken(first)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
        assert.equal(first.code, 0, first.err);
        return await f(gw, d);
      } finally { d.cleanup(); }
    });
  } finally { await gw.close(); }
}

/** The lease refusal named in a stderr: [code, pid named]. */
const lease = (text) => { const m = /E_LEASE_HELD: .*\(process (\d+), [^)]+\).*nothing was written/.exec(text); return m ? ['E_LEASE_HELD', Number(m[1])] : [text.trim().split('\n').pop()]; };

test('audit-7-f2 (a) (U-217, MIP-PROTO-9) two takers that start at once on a dead holder\'s pid file, in two child processes: in each of 12 rounds exactly one takes it over (the dead pid named), the other is refused as held; in rounds 7-12 both stop at lock:after-read until each has read the dead holder, then the first goes on and takes the file over, and only then the second (the late taker, which must not remove the living holder\'s file); no takeover token and no temporary file is left', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-a7f2-a-'));
  try {
    const rounds = [];
    for (let i = 0; i < 12; i += 1) {
      const dead = await deadPid();
      const round = join(dir, `r${i}`);
      const signals = join(dir, `s${i}`);
      for (const p of [round, signals]) rmSync(p, { recursive: true, force: true });
      mkdirSync(round, { recursive: true }); mkdirSync(signals);
      writeFileSync(join(round, 'serve.pid'), `${dead}\n`);
      const go = join(signals, 'go');
      const paused = i >= 6; // both takers read the dead holder; the first takes over, then the second goes on
      const pause = (k) => (paused ? `${join(signals, `read${k}`)},${join(signals, `go2-${k}`)}` : '-');
      const takers = [0, 1].map((k) => child(LOCK_CHILD, [round, go, join(signals, `ready${k}`), '300', pause(k)]));
      await Promise.all([0, 1].map((k) => waitFor(join(signals, `ready${k}`))));
      writeFileSync(go, '');
      if (paused) {
        await Promise.all([0, 1].map((k) => waitFor(join(signals, `read${k}`))));
        writeFileSync(join(signals, 'go2-0'), '');
        const end = Date.now() + 30000;
        const text = () => { try { return readFileSync(join(round, 'serve.pid'), 'utf8'); } catch { return null; } };
        while (text() !== `${takers[0].pid}\n` && Date.now() < end) await delay(2);
        writeFileSync(join(signals, 'go2-1'), '');
      }
      const ends = await Promise.all(takers.map((t) => t.done));
      const lines = ends.map((e) => e.line);
      rounds.push({
        exits: ends.map((e) => e.code),
        winners: lines.filter((l) => l?.won).length,
        tookOver: lines.filter((l) => l?.won).map((l) => l.tookOver === dead),
        refused: lines.filter((l) => l && !l.won).map((l) => l.code),
        left: readdirSync(round),
      });
    }
    const want = { exits: [0, 0], winners: 1, tookOver: [true], refused: ['LEASE_HELD'], left: [] };
    assert.deepEqual(rounds, Array(12).fill(want));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('provision-fix-1-f1 (U-219, MIP-PROTO-9) the takeover never leaves the pid file\'s name absent: the first taker of a dead holder stops at lock:before-rename (its temporary file written, the dead holder\'s file still in place) for 200 ms and then until the second has ended; a second taker started in that window is refused as held (LEASE_HELD at the takeover token of the dead pid), the first wins with tookOver the dead pid; the file is readable all the while and holds the dead pid or the winner\'s; no temporary file and no token is left (5 rounds)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-pf1f1-'));
  try {
    const rounds = [];
    for (let i = 0; i < 5; i += 1) {
      const dead = await deadPid();
      const round = join(dir, `r${i}`);
      const signals = join(dir, `s${i}`);
      mkdirSync(round); mkdirSync(signals);
      const pidFile = join(round, 'serve.pid');
      writeFileSync(pidFile, `${dead}\n`);
      const renaming = join(signals, 'renaming');
      const release = join(signals, 'release'); // the first renames only after the second has ended (under load 200 ms alone was not enough)
      const [goA, goB] = [join(signals, 'goA'), join(signals, 'goB')];
      const first = child(LOCK_CHILD, [round, goA, join(signals, 'readyA'), '400', `rename:${renaming}:200:${release}`]);
      const second = child(LOCK_CHILD, [round, goB, join(signals, 'readyB'), '0', '-']);
      await Promise.all(['readyA', 'readyB'].map((r) => waitFor(join(signals, r))));
      // the pid file read all the while from the first's start, until the second has ended and the first's pid is in it; the
      // second starts when the first waits before its rename
      const seen = new Set();
      let secondDone = null;
      second.done.then((e) => { secondDone = e; writeFileSync(release, ''); });
      writeFileSync(goA, '');
      const end = Date.now() + 30000;
      for (;;) {
        let text;
        try { text = readFileSync(pidFile, 'utf8'); } catch (e) { text = `unreadable: ${e.code}`; }
        seen.add(text);
        if (!existsSync(goB) && existsSync(renaming)) writeFileSync(goB, '');
        if ((secondDone && text === `${first.pid}\n`) || Date.now() > end) break;
        await delay(1);
      }
      const [a, b] = await Promise.all([first.done, second.done]);
      rounds.push({
        exits: [a.code, b.code],
        first: [a.line?.won, a.line?.tookOver === dead],
        second: [b.line?.won, b.line?.code, b.line?.message === `held by ${dead} (${pidFile}.takeover.${dead})`],
        seen: [...seen].every((t) => t === `${dead}\n` || t === `${first.pid}\n`) && seen.has(`${first.pid}\n`),
        left: readdirSync(round),
      });
    }
    const want = { exits: [0, 0], first: [true, true], second: [false, 'LEASE_HELD', true], seen: true, left: [] };
    assert.deepEqual(rounds, Array(5).fill(want));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('audit-7-f2 (b) (U-217, MIP-PROTO-9) a serve that starts while book sign runs (book sign in a child process, stopped at book-sign:before-write after it loaded the book) stops with E_LEASE_HELD naming the child, every store file unchanged (md5 and mtime); book sign then signs and removes its pid file', async () => {
  const got = await served(async (gw, d) => {
    const bookFile = join(d.storeDir, 'issued-permits.json');
    writeFileSync(bookFile, BOOK_V1);
    const signals = mkdtempSync(join(tmpdir(), 'rs-a7f2-b-'));
    try {
      const sign = child(SIGN_CHILD, [d.baseDir, String(gw.now()), signals]);
      await waitFor(join(signals, 'paused'));
      const before = snapshot(d.storeDir);
      const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      const unchanged = JSON.stringify(snapshot(d.storeDir)) === JSON.stringify(before);
      writeFileSync(join(signals, 'go'), '');
      const end = await sign.done;
      return {
        serve: [r.code, ...lease(r.err)].map((x) => (x === sign.pid ? 'the child' : x)), unchanged,
        sign: [end.code, end.line?.code, /signed with the issuer key/.test(end.line?.out ?? ''), existsSync(`${bookFile}.book.v1`), readFileSync(bookFile, 'utf8') !== BOOK_V1],
        pidFile: existsSync(join(d.storeDir, 'serve.pid')),
      };
    } finally { rmSync(signals, { recursive: true, force: true }); }
  });
  assert.deepEqual(got, { serve: [2, 'E_LEASE_HELD', 'the child'], unchanged: true, sign: [0, 0, true, true, true], pidFile: false });
});

test('audit-7-f2 (c) (U-217, MIP-PROTO-9) book sign run (in a child process) while a serve runs (in this process) stops with E_LEASE_HELD naming the serve\'s process; the book is unchanged (md5 and mtime), no .book.v1 copy; the serve\'s pid file stays its own until its close removes it', async () => {
  const got = await served(async (gw, d) => {
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const out = {};
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {
      const before = snapshot(d.storeDir)['issued-permits.json'];
      const end = await child(SIGN_CHILD, [d.baseDir, String(gw.now()), '-']).done;
      out.sign = [end.code, end.line?.code, ...lease(end.line?.err ?? '')].map((x) => (x === process.pid ? 'the serve' : x));
      out.book = JSON.stringify(snapshot(d.storeDir)['issued-permits.json']) === JSON.stringify(before);
      out.copy = existsSync(`${bookFile}.book.v1`);
      out.pidFile = readFileSync(join(d.storeDir, 'serve.pid'), 'utf8') === `${process.pid}\n`;
    });
    if (portTaken(run)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
    return { ...out, serve: run.code, after: existsSync(join(d.storeDir, 'serve.pid')) };
  });
  assert.deepEqual(got, { sign: [0, 1, 'E_LEASE_HELD', 'the serve'], book: true, copy: false, pidFile: true, serve: 0, after: false });
});

test('audit-7-f2 (d) (U-217, MIP-PROTO-9) a book sign interrupted after it took the pid file (killed at book-sign:before-write) leaves its dead pid there and the book unsigned; the next book sign takes the dead pid over (named in its output), signs, and removes the file; a serve then starts', async () => {
  const got = await served(async (gw, d) => {
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const pidFile = join(d.storeDir, 'serve.pid');
    writeFileSync(bookFile, BOOK_V1);
    const signals = mkdtempSync(join(tmpdir(), 'rs-a7f2-d-'));
    try {
      const first = child(SIGN_CHILD, [d.baseDir, String(gw.now()), signals]);
      await waitFor(join(signals, 'paused'));
      first.proc.kill('SIGKILL');
      const killed = await first.done;
      const left = [killed.signal, readFileSync(pidFile, 'utf8') === `${first.pid}\n`, readFileSync(bookFile, 'utf8') === BOOK_V1, existsSync(`${bookFile}.book.v1`)];
      const next = await child(SIGN_CHILD, [d.baseDir, String(gw.now()), '-']).done;
      const took = next.line?.out.includes(`${pidFile} named process ${first.pid}, which is not running: taken over`);
      const signed = [next.code, next.line?.code, took, readFileSync(bookFile, 'utf8') !== BOOK_V1, existsSync(`${bookFile}.book.v1`), existsSync(pidFile)];
      const serve = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      if (portTaken(serve)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
      return { left, signed, serve: [serve.code, existsSync(pidFile)], leftovers: readdirSync(d.storeDir).filter((n) => n.startsWith('serve.pid.')) };
    } finally { rmSync(signals, { recursive: true, force: true }); }
  });
  assert.deepEqual(got, { left: ['SIGKILL', true, true, false], signed: [0, 0, true, true, true, false], serve: [0, false], leftovers: [] });
});

// the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
