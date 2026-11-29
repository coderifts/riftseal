// Covers: no CONF row; hygiene-2 (7): the time limits of the synchronous external commands (src/timed-exec.js). A command past its
// limit is killed and named by its caller: `gh auth token` of the writers step (E_WRITER_BASELINE, a stub gh on the PATH), the
// trust measurement's security (not trusted, named), lsof of the port check (the owner named as unknown with the timeout),
// `cloudflared --version` (E_TUNNEL) and a git command of the hook service (GitError). The swtpm --version call has the limit too;
// it is not measured here (the TPM tests need a working swtpm).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { timedSpawn, timedOut, SECURITY_TIMEOUT_MS, EXEC_TIMEOUT_MS } from '../src/timed-exec.js';
import { measureTrust, portUse } from '../src/provision/approver-step.js';
import { cloudflaredVersion } from '../src/provision/tunnel.js';
import { runGit } from '../src/git-hook/git.js';
import { githubWorld } from './p3/github-world.js';
import { machine, provision } from './p5/provisioned.js';
import { boundedAfter } from './bounded-after.js';

const TIMED_OUT = { status: null, signal: 'SIGTERM', stdout: '', stderr: '', error: Object.assign(new Error('spawnSync security ETIMEDOUT'), { code: 'ETIMEDOUT' }) };

/** A directory with a `name` script that sleeps 5 s, to put first on the PATH. */
function sleeper(name) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-timed-'));
  writeFileSync(join(dir, name), '#!/bin/sh\nsleep 5\n');
  chmodSync(join(dir, name), 0o755);
  return dir;
}

test('hygiene-2 (7) timedSpawn kills a command past its limit (ETIMEDOUT); the trust measurement, the port check and the cloudflared check name the timeout', async () => {
  const t0 = Date.now();
  const r = timedSpawn(200)('sleep', ['5']);
  assert.equal(timedOut(r), true);
  assert.ok(Date.now() - t0 < 3000, 'killed at the limit');
  assert.ok(SECURITY_TIMEOUT_MS >= 60000 && Number.isFinite(SECURITY_TIMEOUT_MS), 'generous, but finite');
  const trust = measureTrust('darwin', '/nonexistent.pem', 'approve.riftseal.invalid', () => TIMED_OUT);
  assert.deepEqual(trust, { state: 'not_trusted', detail: `security verify-cert: security gave no answer within ${SECURITY_TIMEOUT_MS / 1000} s (the time limit; a keychain dialog left open?)` });
  const srv = createServer(); await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  try {
    const use = await portUse(srv.address().port, () => TIMED_OUT);
    assert.deepEqual(use, { free: false, owner: `its process is not known (lsof gave no answer within ${EXEC_TIMEOUT_MS / 1000} s, the time limit)` });
  } finally { await new Promise((res) => srv.close(res)); }
  assert.throws(() => cloudflaredVersion(() => TIMED_OUT), (e) => e.code === 'E_TUNNEL' && /^E_TUNNEL: cloudflared --version gave no answer within 15 s \(the time limit, then SIGTERM\)/.test(e.message));
});

test('hygiene-2 (7) runGit: a git that does not answer within the limit is a named GitError (a stub git on the PATH)', () => {
  const dir = sleeper('git');
  const path = process.env.PATH;
  process.env.PATH = `${dir}:${path}`;
  try {
    const t0 = Date.now();
    assert.throws(() => runGit(['cat-file', 'commit', 'a'.repeat(40)], { timeoutMs: 300 }), (e) => e.name === 'GitError' && e.message === 'git cat-file: no answer within 300 ms (the time limit, then SIGTERM)');
    assert.ok(Date.now() - t0 < 3000);
  } finally { process.env.PATH = path; rmSync(dir, { recursive: true, force: true }); }
});

test('hygiene-2 (7) provision writers without GH_TOKEN: a gh auth token that does not answer within the limit is E_WRITER_BASELINE naming the timeout (a stub gh on the PATH)', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const dir = sleeper('gh');
  try {
    for (const step of [['keys', '--owner-key', m.ownerKey], ['apps']]) assert.equal((await provision(gw, m, step)).code, 0, step[0]);
    delete m.env.GH_TOKEN;
    m.env.PATH = `${dir}:${process.env.PATH}`;
    m.seams = { ...(m.seams ?? {}), ghTimeoutMs: 300 };
    const t0 = Date.now();
    const r = await provision(gw, m, ['writers']);
    assert.equal(r.code, 1);
    assert.match(r.err, /^E_WRITER_BASELINE: no owner GitHub token: `gh auth token` gave no answer within 300 ms \(the time limit, then SIGTERM\); set GH_TOKEN, or check `gh auth status`$/m);
    assert.ok(Date.now() - t0 < 4000, `${Date.now() - t0} ms`);
  } finally { m.cleanup(); rmSync(dir, { recursive: true, force: true }); await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
