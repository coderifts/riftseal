// The provisioned deployment of the agent request tests (audit-7-f1: shared by test/agent-request.test.js and test/audit-7-f1.test.js,
// moved unchanged from the first): a provisioned machine with serve and the approver service around a session, the work repo's
// tree in a directory, and one in-process `riftseal-agent request` with the test playing the approvers' browser.
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { freePort } from '../free-port.js';
import { githubWorld, addPrApp } from '../p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './provisioned.js';
import { ENV_FILE, WEBHOOK_TLS } from '../../src/provision/steps.js';
import { runApproverCli } from '../../src/approver/service-cli.js';
import { approverConfig } from '../../src/approver/config.js';
import { approverPageClient } from '../../src/approver/client.js';
import { loadSoftwareAuthenticator, softwareAssertion } from '../../src/provision/software-authenticator.js';
import { stepWithin } from '../bounded-after.js';
import { CLOSE_GRACE_MS } from '../../src/server-close.js';

const RUNTIME_MODULE = new URL('../../src/issuer/github/runtime.js', import.meta.url).pathname;
// m23-ports: the approval origin's port, from the common helper; free on 127.0.0.1 and ::1, where the approver service listens
const freeTcpPort = () => freePort({ ipv6: true });
const RP = 'approve.riftseal.invalid';

/** ci-flake-3: the bounds of the closing chain (the src stops' CLOSE_GRACE_MS per step, and a margin for a loaded runner). */
const APPROVER_START_MS = 30000;
const APPROVER_STOP_MS = 2 * CLOSE_GRACE_MS + 5000;
const SERVE_STOP_MS = 4 * CLOSE_GRACE_MS + 10000;
const WORLD_CLOSE_MS = 2 * CLOSE_GRACE_MS + 5000;

/** A provisioned deployment (PR App optional), serve and the approver service around `fn`. */
export async function deployment({ prApp = true }, fn) {
  const gw = await githubWorld();
  if (prApp) addPrApp(gw);
  const port = await freeTcpPort();
  const m = await machine(gw, { webhook: false, approval: { origin: `https://${RP}:${port}`, rpId: RP } });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    const approved = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(approved.code, 0, approved.err);
    assert.match(approved.out, /^agent configuration: .*agent\.json \(issuer 127\.0\.0\.1:\d+, o\/r refs\/heads\/main, GitHub API https:\/\/127\.0\.0\.1:\d+\/?\); it goes back to the agent with the certificate$/m);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    assert.equal((await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    let approverErr = ''; let result;
    // ci-flake-3: the closing chain of every test of this file (the approver stop, the serve stop, the world close) is bounded here,
    // each step by name (test/bounded-after.js stepWithin); the approver's and the serve's own stops are bounded in src as well
    let sessionEnded; const ended = new Promise((r) => { sessionEnded = r; });
    const serving = runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async (svc) => {
      let release; const stop = new Promise((r) => { release = r; });
      let listening; const up = new Promise((r) => { listening = r; });
      const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { approverErr += t; }, stop, onListening: listening });
      await stepWithin('the approver service start', up, APPROVER_START_MS);
      try { result = await fn({ gw, m, statePath, svc }); } finally {
        release();
        try { await stepWithin('the approver service stop', service, APPROVER_STOP_MS); } finally { sessionEnded(); }
      }
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    // the serve stop: from the end of the session to the runner's return (the hosted service's close, src/server-close.js)
    const serve = await Promise.race([serving, ended.then(() => stepWithin('the serve stop', serving, SERVE_STOP_MS))]);
    assert.equal(serve.code, 0, serve.err);
    return { ...result, serve, approverErr, gw };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await stepWithin('the GitHub world close', gw.close(), WORLD_CLOSE_MS);
  }
}

/** The work repo's tree in a directory, with a nested file and an executable one added. */
export function treeDir(gw) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-agent-tree-'));
  const head = gw.mock.repo.commits.get(gw.mock.ref('refs/heads/main'));
  for (const e of gw.mock.repo.trees.get(head.tree)) writeFileSync(join(dir, e.path), e.content);
  mkdirSync(join(dir, 'docs', 'deep'), { recursive: true });
  writeFileSync(join(dir, 'docs', 'deep', 'note.md'), 'a nested file\n');
  writeFileSync(join(dir, 'run.sh'), '#!/bin/sh\necho riftseal\n');
  chmodSync(join(dir, 'run.sh'), 0o755);
  mkdirSync(join(dir, '.git')); writeFileSync(join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n'); // not part of the tree
  return dir;
}

const HOLD_STEP_MS = 2000;
export async function inProcessRequest(gw, m, { tree, statePath, holdMs = 0, holdSteps = [], onOut: watch = null, approve = true, hold = null, faults = {}, ...opts }) {
  const { agentRequest: runAgent } = await import('../../src/agent/request.js');
  const cfg = approverConfig(envFile(m));
  const ca = readFileSync(join(m.baseDir, cfg.tlsCert));
  const creds = loadSoftwareAuthenticator(statePath);
  let out = ''; let err = ''; let approving = null; let armed = false; let held = 0; let step = 0;
  // each held call stays under the issuer's own GitHub timeout (5 s, src/issuer/github/rest.js): the preparation is slow the way a
  // long chain walk is, call by call (at most HOLD_STEP_MS each until holdMs in total)
  gw.mock.faults = {
    ...faults,
    delay: (e) => {
      // live-9: `hold(entry)` → milliseconds to hold that GitHub answer (any installation)
      const h = hold?.(e) ?? 0;
      if (h) return h;
      if (!armed || held >= holdMs || e.installationId !== gw.apps.executor.installationId) return 0;
      // installer-2c: `holdSteps` gives the first holds their own lengths (then HOLD_STEP_MS each)
      const d = Math.min(holdSteps[step] ?? HOLD_STEP_MS, holdMs - held); held += d; step += 1; return d;
    },
  };
  const onOut = (t) => {
    out += t;
    watch?.(out);
    if (/^permit: jti /m.test(out)) armed = true;
    const id = /^approval request ([A-Za-z0-9_-]{16}): /m.exec(out)?.[1];
    if (id && !approving && approve) {
      const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
      approving = (async () => { for (const who of ['approver1', 'approver2']) { const o = await page.options(id); await page.assertion(id, softwareAssertion(creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId })); } })();
    }
  };
  const started = Date.now();
  try {
    const summary = await runAgent({ agentDir: m.agentHome, treeDir: tree, message: 'live-8 request', out: onOut, err: (t) => { err += t; }, ...opts });
    return { ok: true, summary, out, err, ms: Date.now() - started, held };
  } catch (e) {
    return { ok: false, error: e, out, err, ms: Date.now() - started, held };
  } finally { await approving; gw.mock.faults = {}; }
}
