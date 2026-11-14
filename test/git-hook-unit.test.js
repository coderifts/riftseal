// Covers: (none — unit tests of the P7 hook modules behind MIP-GIT-2 / MIP-GIT-8; the CONF rows are in test/git-hook.test.js).
// The receive-pack input parser, the push-option reader, the hook environment allow-list, the IPC failure path, and the installer's
// quoting: a hook path with shell metacharacters must not execute anything (no shell injection).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import net from 'node:net';
import { mkdtempSync, mkdirSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseRefLines, pushOptions, proofFromOptions, ReceiveError, PROOF_OPTION } from '../src/git-hook/receive.js';
import { hookEnv, serveHooks, callHookService } from '../src/git-hook/ipc.js';
import { installHooks } from '../src/git-hook/install.js';
import { runGit, GitError, parseCommit } from '../src/git-hook/git.js';

const A = 'a'.repeat(40); const B = 'b'.repeat(40);

test('P7 2.1: a receive-pack ref-sorai: érvényes sorok, és a hibás sor (rövid OID, nagybetű, ref nélkül) ReceiveError', () => {
  assert.deepEqual(parseRefLines(`${A} ${B} refs/heads/main\n${B} ${A} refs/tags/v1\n`), [{ old: A, new: B, ref: 'refs/heads/main' }, { old: B, new: A, ref: 'refs/tags/v1' }]);
  assert.deepEqual(parseRefLines(''), []);
  for (const bad of [`${A.slice(1)} ${B} refs/heads/main`, `${A.toUpperCase()} ${B} refs/heads/main`, `${A} ${B}`, `${A} ${B} main`]) assert.throws(() => parseRefLines(bad), ReceiveError, bad);
});

test('P7 2.1: a push optionök: COUNT nélkül null, COUNT szerint a GIT_PUSH_OPTION_<n> értékek, hibás vagy hiányos COUNT ReceiveError', () => {
  assert.equal(pushOptions({}), null);
  assert.deepEqual(pushOptions({ GIT_PUSH_OPTION_COUNT: '0' }), []);
  assert.deepEqual(pushOptions({ GIT_PUSH_OPTION_COUNT: '2', GIT_PUSH_OPTION_0: 'a=1', GIT_PUSH_OPTION_1: 'b' }), ['a=1', 'b']);
  for (const env of [{ GIT_PUSH_OPTION_COUNT: '-1' }, { GIT_PUSH_OPTION_COUNT: '01' }, { GIT_PUSH_OPTION_COUNT: 'x' }, { GIT_PUSH_OPTION_COUNT: '1' }]) assert.throws(() => pushOptions(env), ReceiveError, JSON.stringify(env));
  assert.equal(proofFromOptions(null).kind, 'activation_denied');
  assert.equal(proofFromOptions([]).kind, 'activation_denied');
  assert.equal(proofFromOptions(['other=1']).kind, 'check_rejected');
  assert.equal(proofFromOptions([`${PROOF_OPTION}=${'A'.repeat(4100)}`]).kind, 'check_rejected', '4 KiB fölött');
  assert.deepEqual([...proofFromOptions([`${PROOF_OPTION}=AQID`]).proof], [1, 2, 3]);
});

test('P7 2.1: a hook-környezet zárt listája: a relatív GIT_DIR és a karantén-utak abszolútak, más változó nem jut át', () => {
  const env = hookEnv({ GIT_DIR: '.', GIT_OBJECT_DIRECTORY: 'objects/incoming-x', GIT_ALTERNATE_OBJECT_DIRECTORIES: 'objects:/abs/o', GIT_PUSH_OPTION_COUNT: '0', NODE_OPTIONS: '--inspect', LD_PRELOAD: 'x', PATH: '/bin' }, '/srv/repo.git');
  assert.deepEqual(env, { GIT_DIR: '/srv/repo.git', GIT_OBJECT_DIRECTORY: '/srv/repo.git/objects/incoming-x', GIT_ALTERNATE_OBJECT_DIRECTORIES: '/srv/repo.git/objects:/abs/o', GIT_PUSH_OPTION_COUNT: '0' });
});

test('P7 2.1: a git argv-tömbbel fut (nem string elem GitError), és a commit-objektum parse-a a fát, a szülőket és az üzenetet adja', () => {
  assert.throws(() => runGit(['version', 1]), GitError);
  assert.throws(() => runGit('version'), GitError);
  assert.match(runGit(['version']).toString('utf8'), /^git version /);
  const c = parseCommit(Buffer.from(`tree ${A}\nparent ${B}\nparent ${A}\nauthor x <x> 1 +0000\ncommitter x <x> 1 +0000\n\nmsg\n\nCodeRifts-Permit: 1\n`));
  assert.deepEqual(c, { tree: A, parents: [B, A], message: 'msg\n\nCodeRifts-Permit: 1\n' });
  assert.throws(() => parseCommit(Buffer.from('tree zz\n\nx')), GitError);
});

test('P7 2.5: a telepítő idézése: shell-metakarakteres socket-út a hookban adat marad (semmi nem fut le), a hook elérhetetlen szolgáltatásnál elutasít', async () => {
  const home = mkdtempSync(join(tmpdir(), 'rsh-u-'));
  try {
    const bare = join(home, 'r.git');
    runGit(['init', '--bare', '--quiet', bare]);
    const pwned = join(home, 'pwned');
    const evil = join(home, `x'; touch '${pwned}'; echo '`);
    mkdirSync(join(bare, 'hooks'), { recursive: true });
    const [pre] = installHooks(bare, { socketPath: evil });
    assert.ok(readFileSync(pre, 'utf8').includes("'\\''"), 'az egyszeres idézőjel escape-elve');
    assert.equal(runGit(['config', '--get', 'receive.advertisePushOptions'], { gitDir: bare }).toString('utf8').trim(), 'true');
    const r = await new Promise((ok) => {
      const child = execFile(pre, [], { cwd: bare, env: { PATH: process.env.PATH, GIT_DIR: '.' } }, (err, stdout, stderr) => ok({ code: err?.code ?? 0, stderr }));
      child.stdin.end(`${A} ${B} refs/heads/main\n`);
    });
    assert.equal(r.code, 1);
    assert.match(r.stderr, /a hook-szolgáltatás nem érhető el/);
    assert.equal(existsSync(pwned), false, 'nincs shell-injekció');
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test('P7 2.1: a hook-szolgáltatás hibája és az ismeretlen hook elutasítás (exit 1), nem engedés', async () => {
  const home = mkdtempSync(join(tmpdir(), 'rsh-u-'));
  const sock = join(home, 's.sock');
  const server = await serveHooks({ preReceive: async () => { throw new Error('boom'); }, postReceive: async () => ({ exit: 0, stderr: '' }) }, sock);
  try {
    const r = await callHookService({ hook: 'pre-receive', socketPath: sock, stdin: '', env: {} });
    assert.deepEqual([r.exit, /boom/.test(r.stderr)], [1, true]);
    const u = await callHookService({ hook: 'update', socketPath: sock, stdin: '', env: {} });
    assert.equal(u.exit, 1);
  } finally { await new Promise((ok) => server.close(ok)); rmSync(home, { recursive: true, force: true }); }
});

test('P7 2.1: kapcsolatonként egy kérés: a sor után érkező további bájtok a kezelőt nem futtatják másodszor (a review találata)', async () => {
  const home = mkdtempSync(join(tmpdir(), 'rsh-u-'));
  const sock = join(home, 's.sock');
  let calls = 0;
  const server = await serveHooks({ preReceive: async () => { calls += 1; await new Promise((r) => setTimeout(r, 150)); return { exit: 0, stderr: '' }; }, postReceive: async () => ({ exit: 0, stderr: '' }) }, sock);
  try {
    const reply = await new Promise((ok) => {
      const c = net.createConnection(sock, () => {
        const line = `${JSON.stringify({ hook: 'pre-receive', stdin: '', env: {} })}\n`;
        c.write(line.slice(0, 10));
        setTimeout(() => c.write(line.slice(10)), 20);
        setTimeout(() => c.write('x'), 60);
      });
      let b = '';
      c.on('data', (d) => { b += d; });
      c.on('end', () => ok(b));
    });
    assert.equal(JSON.parse(reply).exit, 0);
    assert.equal(calls, 1);
  } finally { await new Promise((ok) => server.close(ok)); rmSync(home, { recursive: true, force: true }); }
});
