// Covers: no new CONF row; audit-5 (MIP 1.2at U-214): H7c, a stop after the consuming check run was created and before the observer
// took the entry (src/executor/github-hook/fallback.js, hosted-check.js), and M10b/M10c, the environment file's value grammar
// (src/provision/env-file.js). H7c is the Grok audit-3-review F scenario: an unread (HTTP 503) merge result tree leaves the record
// ATTEMPTED with no check run and no observer entry; a riftseal check run (completed, success) is then put on the group head, as a
// stop between the check run and the observer leaves it. The poll must run the target check again (its measurement decides, not the
// earlier run), and the window's expiry must still run (REJECTED other, no failure report, no revocation, as U-211 says).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, SCOPE } from './p3/github-world.js';
import { OBSERVE_FILE } from '../src/executor/github-hook/observer.js';
import { FallbackPoller } from '../src/executor/github-hook/fallback.js';
import { HostedCheck, CHECK_NAME } from '../src/executor/github-hook/hosted-check.js';
import { readEnvText, envValueIssue, envLine, ENV_VALUE, QUOTED_KEYS } from '../src/provision/env-file.js';
import { TSA_AUTH_VAR } from '../src/issuer/github/runtime.js';
import { parseListen, publicUrlIssue } from '../src/issuer/github/config.js';

async function withFile(o, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-audit5-'));
  const gw = await githubWorld({ ...o, observe: { ...(o.observe ?? {}), file: join(dir, OBSERVE_FILE) } });
  try { await fn(gw); } finally { await gw.close(); rmSync(dir, { recursive: true, force: true }); }
}

/** A restarted executor: a new HostedCheck on the same consumption point and store (no memory of the old one). */
const restartedHook = (gw) => new HostedCheck({
  app: gw.hook.app, scope: gw.hook.scope, chain: gw.hook.chain, cp: gw.hook.cp, executorKey: gw.hook.executorKey, reportFailure: gw.hook.reportFailure,
  refreshInventory: gw.hook.refreshInventory, enforceAllowed: gw.hook.enforceAllowed, attesting: gw.hook.attesting, writersAtConsumption: gw.hook.writersAtConsumption,
  observeAllowed: gw.hook.observeAllowed, writeReceipt: gw.hook.writeReceipt, onPush: gw.hook.onPush, faults: gw.hook.faults, observe: gw.hook.observe,
});

const poller = (gw, hook) => new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook, pollS: 300, probeS: 300, probe: async () => ({ ok: true }), step: () => {}, note: () => {} });
const runsOf = (gw, head) => [...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === head && x.name === CHECK_NAME);

/**
 * The F scenario up to the stop: the consuming check with every work-repo blob at 503 (ATTEMPTED, 0 check runs, no observer entry),
 * then a riftseal run (completed, success) of the check App written into the mock's check runs, and a restarted executor.
 */
async function stoppedAfterCheckRun(gw) {
  gw.mock.automation = { installationId: gw.apps.check.installationId };
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  gw.mock.faults = { neverMerge: true, refuse: (e) => (e.method === 'GET' && /^\/repos\/o\/r\/git\/blobs\//.test(e.path) ? 503 : null) };
  await deliverMergeGroup(gw, head, pr.parent, { observe: false });
  const jti = Buffer.from(pr.jti, 'hex');
  assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED');
  assert.equal(runsOf(gw, head).length, 0, 'no check run from the unread tree');
  assert.equal(gw.hook.observer.byHead(head), null, 'no observer entry');
  const id = gw.mock.repo.checkRuns.size + 1;
  gw.mock.repo.checkRuns.set(id, { id, name: CHECK_NAME, head_sha: head, status: 'completed', conclusion: 'success', output: null, app: { id: gw.gh.check.appId }, completed_at: null });
  return { pr, head, jti, hook: restartedHook(gw) };
}

test('audit-5 H7c (MIP-GIT-17, U-211, U-214) a stop after the consuming check run, before the observer: with the tree still unread (503) the next tick runs the target check again (tree GETs, no decision from the earlier run), and after the window the expiry runs: REJECTED other, no failure report, the jti not revoked', async () => {
  await withFile({}, async (gw) => {
    const { pr, head, jti, hook } = await stoppedAfterCheckRun(gw);
    let treeReads = 0;
    gw.mock.faults = { neverMerge: true, refuse: (e) => {
      if (e.method !== 'GET' || !/^\/repos\/o\/r\/git\/(blobs|trees)\//.test(e.path)) return null;
      treeReads += 1;
      return /\/blobs\//.test(e.path) ? 503 : null;
    } };
    const p = poller(gw, hook);
    const first = await p.tick();
    assert.deepEqual(first.errors, []);
    assert.ok(treeReads > 0, `the next tick reads the merge result tree again (tree and blob GETs: ${treeReads})`);
    assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED', 'inside the window an unread tree is no decision');
    assert.equal(gw.integ.failureReports.has(pr.jti), false);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false);
    // the window: not_after + LEEWAY (30) passed, the blobs still 503
    gw.clock.t = pr.permit.payload.get(4) + 31;
    const reads = treeReads;
    await p.tick();
    assert.ok(treeReads > reads, 'the head was not left alone after the first tick: the expiry tick runs the target check too');
    assert.equal(gw.cp.store.lastStateOf(jti), 'REJECTED');
    assert.equal(gw.cp.store.recordOf(jti).get('reason'), 'other');
    assert.equal(gw.integ.failureReports.has(pr.jti), false, 'no failure report: the tree was never seen to differ');
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false, 'the jti is not revoked');
    assert.equal(hook.observer.byHead(head), null);
    // decided: the head is now left alone
    const after = treeReads;
    assert.deepEqual((await p.tick()).found, []);
    assert.equal(treeReads, after);
  });
});

test('audit-5 H7c (MIP-GIT-17, U-214) a stop after the consuming check run, the tree read again and matching: the restarted poll posts its own success run and the observer takes the entry (the record waits for the transition)', async () => {
  await withFile({}, async (gw) => {
    const { head, jti, hook } = await stoppedAfterCheckRun(gw);
    gw.mock.faults = { neverMerge: true };
    const p = poller(gw, hook);
    assert.deepEqual((await p.tick()).errors, []);
    assert.equal(runsOf(gw, head).length, 2, 'the earlier run and the measurement\'s own');
    assert.equal(runsOf(gw, head).at(-1).conclusion, 'success');
    assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED', 'the activation waits for the transition (the observer)');
    assert.ok(hook.observer.byHead(head), 'the restarted observer has the entry');
    assert.deepEqual((await p.tick()).found, [], 'with the observer entry the head is left alone');
  });
});

test('audit-5 H7c (MIP-GIT-17 failure report, U-214) a stop after a success check run, the tree read again and differing (a GitHub that serves other bytes under the same blob ids, the only way the same tree oid can differ): the measurement decides, not the earlier run: REJECTED diff_mismatch with the failure report, and the head\'s latest riftseal run is the failure', async () => {
  await withFile({}, async (gw) => {
    const { pr, head, jti, hook } = await stoppedAfterCheckRun(gw);
    for (const [sha, b] of gw.mock.repo.blobs) gw.mock.repo.blobs.set(sha, Buffer.concat([Buffer.from(b), Buffer.from('other bytes\n')]));
    gw.mock.faults = { neverMerge: true };
    await poller(gw, hook).tick();
    assert.equal(gw.cp.store.lastStateOf(jti), 'REJECTED');
    assert.equal(gw.cp.store.recordOf(jti).get('reason'), 'diff_mismatch');
    assert.equal(gw.integ.failureReports.has(pr.jti), true, 'the failure report');
    assert.equal(gw.iss.revokedJtis.has(pr.jti), true, 'the issuer revokes the jti on the report (MIP-GIT-17)');
    const runs = runsOf(gw, head);
    assert.equal(runs[0].conclusion, 'success', 'the earlier run is not rewritten');
    assert.equal(runs.at(-1).conclusion, 'failure', 'the latest run is the measurement\'s');
  });
});

test('audit-5 H7c a group head with a check run whose record is decided (or that names no ATTEMPTED jti) is left alone: no target check, seen after one read', async () => {
  await withFile({}, async (gw) => {
    const { pr, head, jti, hook } = await stoppedAfterCheckRun(gw);
    gw.clock.t = pr.permit.payload.get(4) + 31; // past the window, the blobs still 503: the first tick is the expiry
    const p = poller(gw, hook);
    await p.tick();
    assert.equal(gw.cp.store.lastStateOf(jti), 'REJECTED');
    let treeReads = 0; let headReads = 0;
    gw.mock.faults = { neverMerge: true, refuse: (e) => {
      if (e.method === 'GET' && /^\/repos\/o\/r\/git\/(blobs|trees)\//.test(e.path)) treeReads += 1;
      if (e.method === 'GET' && e.path.includes(head)) headReads += 1;
      return null;
    } };
    assert.deepEqual((await p.tick()).found, [], 'the decided record: the head is not run again');
    assert.equal(treeReads, 0, 'no target check');
    headReads = 0;
    assert.deepEqual((await p.tick()).found, []);
    assert.equal(headReads, 0, 'a seen head is not read again');
  });
});

test('audit-5 M10b (MIP 1.2at U-214) a value that begins with = is E_ENV with its line number and without the value (zsh expands KEY==ls to /bin/ls); an = inside a value stays allowed', () => {
  assert.throws(() => readEnvText('# c\nRIFTSEAL_X==ls\n', 'f.env'), (e) => e.code === 'E_ENV' && /f\.env line 2 \(RIFTSEAL_X\)/.test(e.message) && !/ls/.test(e.message.replace('RIFTSEAL_X', '')));
  assert.deepEqual(readEnvText('RIFTSEAL_X=a=b==\n', 'f.env'), { RIFTSEAL_X: 'a=b==' });
  assert.notEqual(envValueIssue('=x'), null);
  assert.equal(ENV_VALUE.test('=x'), false);
});

test('audit-5 M10c (MIP 1.2at U-214) a value longer than 64 KiB is E_ENV with its line number and without the value; 64 KiB exactly is read', () => {
  const max = 64 * 1024;
  assert.deepEqual(readEnvText(`RIFTSEAL_X=${'a'.repeat(max)}\n`, 'f.env').RIFTSEAL_X.length, max);
  assert.throws(() => readEnvText(`RIFTSEAL_X=1\nRIFTSEAL_Y=${'b'.repeat(max + 1)}\n`, 'f.env'), (e) => e.code === 'E_ENV' && /f\.env line 2 \(RIFTSEAL_Y\)/.test(e.message) && !e.message.includes('bbbb'));
});

test('audit-5 M10 (MIP 1.2at U-214) an IPv6 listen address and a public URL with a query: config.js takes them, the env file grammar does not (the env step refuses them by name; the README says so)', () => {
  assert.ok(parseListen('[::1]:8443'));
  assert.equal(publicUrlIssue('https://hook.example/a?b=1&c=2'), null);
  for (const v of ['[::1]:8443', 'https://hook.example/a?b=1', 'https://hook.example/a?b=1&c=2', 'https://hook.example/a;b']) assert.notEqual(envValueIssue(v), null, v);
});

test('fix-041 the quoted form of a password value: RIFTSEAL_RUNTIME_TSA_AUTH=\'…\' holds any printable ASCII but the single quote and reads back as what lies between the quotes; another key, a missing closing quote, a quote inside, a control character or more than 64 KiB is E_ENV without the value; envLine writes a plain value as before and an other value of the key quoted; envValueIssue with the key refuses only a quote or a non-printable character', () => {
  const K = 'RIFTSEAL_RUNTIME_TSA_AUTH';
  const printable = [...Array(95).keys()].map((i) => String.fromCharCode(0x20 + i)).filter((c) => c !== "'").join('');
  assert.equal(printable.length, 94);
  assert.deepEqual(readEnvText(`${K}='${printable}'\n`, 'f.env'), { [K]: printable });
  assert.deepEqual(readEnvText(`${K}=''\n`, 'f.env'), { [K]: '' });
  assert.deepEqual(readEnvText(`${K}='=ls'\n`, 'f.env'), { [K]: '=ls' }, 'quoted, a leading = is literal in zsh as well');
  assert.deepEqual(readEnvText(`${K}=user:plain\n`, 'f.env'), { [K]: 'user:plain' }, 'the plain form as before');
  for (const [text, why] of [[`RIFTSEAL_X='a b'\n`, 'another key'], [`${K}='a b\n`, 'no closing quote'], [`${K}='a'b'\n`, 'a quote inside'], [`${K}='a\tb'\n`, 'a tab'],
    [`${K}='${'c'.repeat(64 * 1024 + 1)}'\n`, 'longer than 64 KiB'], [`${K}=a b\n`, 'a space unquoted']]) {
    assert.throws(() => readEnvText(`# c\n${text}`, 'f.env'), (e) => e.code === 'E_ENV' && /f\.env line 2 /.test(e.message) && !e.message.includes('a b') && !e.message.includes('cccc'), why);
  }
  assert.equal(envLine(K, 'user:plain'), `${K}=user:plain`);
  assert.equal(envLine(K, 'user:p w$'), `${K}='user:p w$'`);
  assert.equal(envLine('RIFTSEAL_X', 'plain'), 'RIFTSEAL_X=plain');
  assert.equal(envValueIssue('user:p w$', K), null);
  assert.notEqual(envValueIssue('user:p w$'), null, 'without the key the plain grammar');
  assert.notEqual(envValueIssue("user:p'w", K), null);
  assert.notEqual(envValueIssue('user:p\u00e9w', K), null);
  for (const v of [printable, '=ls', 'user:p w$']) assert.deepEqual(readEnvText(`${envLine(K, v)}\n`, 'f.env'), { [K]: v }, 'written and read back');
  assert.deepEqual(QUOTED_KEYS, [TSA_AUTH_VAR], 'the one password key is the runtime\'s TSA_AUTH_VAR');
});
