// The self-test world of test/selftest.test.js and test/selftest-deploy.test.js (fix-050: moved unchanged from the first, so that the
// deployment gate's (f) tests run in their own file within the per-file limit of the suite): the Python verifier branch of (d), the
// approver service beside the runtime, one self-test run, and the provisioned live shape with the executor PR App.
import { EventEmitter } from 'node:events';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode } from '../../src/cbor.js';
import { runSelftestCli } from '../../src/selftest/cli.js';
import { ENV_FILE, WEBHOOK_TLS } from '../../src/provision/steps.js';
import { runApproverCli } from '../../src/approver/service-cli.js';
import { githubWorld, addPrApp } from '../p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './provisioned.js';
import { freePort } from '../free-port.js';

const RUNTIME_MODULE = new URL('../../src/issuer/github/runtime.js', import.meta.url).pathname;
const freeTcpPort = () => freePort({ ipv6: true });

/**
 * hygiene-1 (3): the Python verifier of (d) (MIP-VER-25): RIFTSEAL_PYTHON, python3 or /usr/bin/python3, the first with its dependency
 * (cryptography). Without one the (d) line FAILs by name and the self-test exits 1; the tests assert that branch then (the Node CI
 * job may have no cryptography).
 */
export const PYTHON = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => { try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return true; } catch { return false; } }) ?? null;
if (PYTHON) process.env.RIFTSEAL_PYTHON = PYTHON;
export const D_HEAD = PYTHON ? /^PASS \(d\) receipt verified: (.*)$/m : /^FAIL \(d\) receipt verified: the Python verifier did not run \([^\n]*?\): MIP-VER-25 judges every receipt with both verifiers; (.*)$/m;
/** The (d) line's text after its head: PASS with the Python verifier, else its named FAIL. */
export const dLine = (out) => { const x = D_HEAD.exec(out); assert.ok(x, out); return x[1]; };
/** Every step PASS and exit 0 with the Python verifier; without it the (d) FAIL (line and SUMMARY) is the only FAIL, exit 1. */
export function assertPassed(r) {
  if (PYTHON) { assert.equal(r.code, 0, r.out + r.err); assert.match(r.out, /^selftest: PASS$/m); return; }
  assert.equal(r.code, 1, r.out + r.err);
  dLine(r.out);
  assert.deepEqual(r.out.match(/^FAIL .*$/gm).map((l) => (l.startsWith('FAIL (d) receipt verified: ') ? 'FAIL (d) receipt verified: …' : l)), ['FAIL (d) receipt verified: …', 'FAIL (d) receipt verified (the Python verifier did not run)'], r.out);
  assert.match(r.out, /^PASS \(e\) replay of the same Permit refused: /m);
  assert.match(r.out, /^selftest: FAIL$/m);
}

/** agent-auth-3: riftseal-approver serve next to the runtime for `fn` (the agent asks for its approvals only through it). */
export async function withApprover(gw, m, fn) {
  let release; const stop = new Promise((r) => { release = r; });
  let listening; const up = new Promise((r) => { listening = r; });
  const log = { err: '' };
  const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { log.err += t; }, stop, onListening: listening });
  await Promise.race([up, service.then((code) => { throw new Error(`the approver service exited ${code}: ${log.err}`); })]);
  try { return await fn(log); } finally { release(); assert.equal(await service, 0); }
}

export async function selftest(gw, m, statePath, extra = [], { ask = async () => 'yes', env = join('runtime', ENV_FILE), now = gw.now, signals = null, exit = null, onOut = null } = {}) {
  let out = ''; let err = '';
  const code = await runSelftestCli(['--env', env, '--agent-dir', m.agentHome, '--authenticator', statePath, ...extra], {
    baseDir: m.baseDir, now, out: (t) => { out += t; onOut?.(out); }, err: (t) => { err += t; }, ask, signals, exit,
    // live-7: the CA of the local public webhook URL, for the probe of a (c) FAIL
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: existsSync(join(m.baseDir, WEBHOOK_TLS.cert)) ? readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) : undefined },
    sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 20))),
  });
  return { code, out, err };
}

/**
 * live-pr-app-1 / agent-auth-3: the live shape: the executor PR App, the approver service, serve; the agent's PR by riftseal-agent
 * request as a child process. `prApp: false` provisions without the PR App; `after(gw, m)` runs once the provisioning is done;
 * `runs` self-tests in one session; `refuse` is the mock's faults.refuse; `onOut(gw, m, text)` sees the self-test's output as it grows.
 */
export async function prAppThroughApprover({ refuse = null, prApp = true, after = null, runs = 1, interrupt = null, now = null, visiblePaths = null, onOut: watch = null, timeoutS = 30 } = {}) {
  const gw = await githubWorld();
  if (prApp) addPrApp(gw);
  const port = await freeTcpPort();
  const RP = 'approve.riftseal.invalid';
  const origin = `https://${RP}:${port}`;
  const m = await machine(gw, { webhook: false, approval: { origin, rpId: RP } });
  // path-scope-1: the mandate's path scope (default: the whole tree `/` of the test machine)
  if (visiblePaths) m.env.RIFTSEAL_VISIBLE_PATHS = visiblePaths;
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    if (refuse) gw.mock.faults = { refuse: (entry) => refuse(gw, entry) };
    await after?.(gw, m);
    const results = []; let approverErr = ''; let calls = []; let inventory = null;
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async (svc) => withApprover(gw, m, async (log) => {
      const from = gw.mock.log.length;
      for (let i = 0; i < runs; i += 1) {
        const t0 = Date.now();
        // live-8b: `interrupt` { signal, when (out) => bool }: the signal sent once when the output says so; the exit code recorded
        const signals = interrupt ? new EventEmitter() : null; let exited = null; let sent = false;
        const onOut = interrupt?.when ? (text) => { if (!sent && interrupt.when(text)) { sent = true; signals.emit(interrupt.signal); } } : watch ? (text) => watch(gw, m, text) : null;
        // live-8d: `interrupt.onMock(gw, entry)` → milliseconds to hold that GitHub answer; the signal goes 100 ms after the first hold
        if (interrupt?.onMock) {
          gw.mock.faults = { ...(gw.mock.faults ?? {}), delay: (e) => {
            const hold = sent ? 0 : interrupt.onMock(gw, e);
            if (hold) { sent = true; setTimeout(() => signals.emit(interrupt.signal), 100); }
            return hold;
          } };
        }
        // live-9: `now(gw)` → the self-test's clock (the Permit's activation window is read on it)
        const r = await selftest(gw, m, statePath, ['--yes', '--timeout', String(timeoutS), '--poll', '0.05'], { signals, onOut, exit: (c) => { exited = c; }, ...(now ? { now: () => now(gw) } : {}) });
        results.push({ ...r, ms: Date.now() - t0, exited, openPrs: [...gw.mock.repo.pulls.values()].filter((p) => p.state === 'open').map((p) => p.number) });
      }
      calls = gw.mock.log.slice(from);
      inventory = { state: svc.integ.inventory.current(), writers: svc.integ.inventory.writers, list: svc.integ.inventory.writerList };
      approverErr = log.err;
    }), { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    // the claims of the first run's receipt, read before the machine is cleaned up
    const sha = /receipt sha256 ([0-9a-f]{64})/.exec(results[0].out)?.[1];
    const dir = sha && readdirSync(join(m.runtimeDir, 'receipts')).find((n) => n.endsWith(sha));
    const claims = dir ? decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', dir, 'receipt.cose'))))[2]).get('claims') : null;
    // schema-4: the runtime's own verifier output of each receipt (its bundle: the pin and the owner key chain of the runtime directory)
    const receiptDirs = existsSync(join(m.runtimeDir, 'receipts')) ? readdirSync(join(m.runtimeDir, 'receipts')).sort() : [];
    const verifierOutputs = receiptDirs.map((n) => JSON.parse(readFileSync(join(m.runtimeDir, 'receipts', n, 'verifier-output.json'), 'utf8')));
    return { result: results[0], results, serve, approverErr, origin, calls, inventory, gw, claims, verifierOutputs };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
}
