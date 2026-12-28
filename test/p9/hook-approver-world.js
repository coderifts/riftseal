// hook-gate-2 (MIP 1.2bb, MIP-HOOK-4): the hook gate with its real approver path, every part its own process, as an operator runs it:
// a hook directory made by `riftseal-hook init` (in this process, with free ports), the owner's objects signed here with a fresh owner
// key (the provisioning's builders, src/provision/objects.js: the policy, the mandate with the software authenticator's credentials,
// key_class B, and the hook workload in scope.workloads), the store's re-attestation after the first start, then
// `riftseal-hook serve` and `riftseal-approver serve --env approver.env` (from the hook directory) as child processes; the bin's pre and
// post run as child processes too, and the test plays the approvers' browser on the approver page (src/approver/client.js
// approverPageClient, the software authenticator's assertion). No approver is injected: the nonce comes from the hook runner's
// /v1/approval route on loopback, the records from the approver's agent API over mTLS.
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { M } from '../../src/fixtures/build.js';
import { approverPageClient } from '../../src/approver/client.js';
import { credentialEntries, historyPayload, mandateBase, mandateDigestOf, policyDigestOf, policyPayload, signObject } from '../../src/provision/objects.js';
import { ed25519, publicPem } from '../../src/provision/material.js';
import { loadSoftwareAuthenticator, softwareAssertion, softwareAuthenticator } from '../../src/provision/software-authenticator.js';
import { signerOf } from '../../src/issuer/github/runtime.js';
import { initHookDir, HOOK_WORKLOAD } from '../../src/hook/init.js';
import { HOOK_FILES } from '../../src/hook/runner.js';
import { freePort } from '../free-port.js';

export const HOOK_BIN = fileURLToPath(new URL('../../bin/riftseal-hook.js', import.meta.url));
export const APPROVER_BIN = fileURLToPath(new URL('../../bin/riftseal-approver.js', import.meta.url));
const ENV = { PATH: process.env.PATH, HOME: process.env.HOME ?? '', LC_ALL: 'C' };
const now = () => Math.floor(Date.now() / 1000);

/** A child process, its output kept; `ready` resolves at the first line that matches `readyRe` (stdout or stderr), or at its exit. */
export function child(args, { cwd, env = {}, stdin = null, readyRe = null } = {}) {
  const c = spawn(process.execPath, args, { cwd, env: { ...ENV, ...env } });
  const p = { c, out: '', err: '' };
  let ready;
  p.ready = new Promise((r) => { ready = r; });
  const look = () => { if (readyRe && readyRe.test(`${p.out}\n${p.err}`)) ready(true); };
  c.stdout.on('data', (d) => { p.out += d; look(); });
  c.stderr.on('data', (d) => { p.err += d; look(); });
  p.done = new Promise((r) => c.on('close', (code) => { ready(false); r(code); }));
  if (stdin !== null) c.stdin.end(Buffer.from(stdin, 'utf8')); else c.stdin.end();
  return p;
}

/** The software authenticator's credentials, the owner's objects for the hook gate, signed with `owner`, into the hook directory. */
function ownerObjects(dir, { owner, entries, translators = null, workloads = [HOOK_WORKLOAD] }) {
  const t = now();
  const policy = policyPayload({ now: t });
  if (translators) policy.set('translator_digests', translators);
  const pd = policyDigestOf(policy);
  const mandate = mandateBase({ now: t, policyDigest: pd, credentials: credentialEntries(entries, t), mandateId: 'hook-gate-test', visiblePaths: ['/'] });
  mandate.set('scope', M([...mandate.get('scope'), ['workloads', workloads]]));
  if (translators) mandate.set('translator_digests', translators);
  const md = mandateDigestOf(mandate);
  writeFileSync(join(dir, HOOK_FILES.policy), signObject(owner, 'policy', policy));
  writeFileSync(join(dir, HOOK_FILES.mandate), signObject(owner, 'mandate', mandate));
  writeFileSync(join(dir, HOOK_FILES.mandateHistory), signObject(owner, 'mandate-history', historyPayload(mandate, md)));
  writeFileSync(join(dir, HOOK_FILES.ownerKey), publicPem(owner.publicKey));
}

/**
 * @param o { sameMachine, translators (a signed list other than this code's), workloads, waitS }
 * @returns the world: { home, workspace, hookDir, ports, config, init (its output), creds, pre(stdin), post(stdin), approve(), close() }
 */
export async function realHookWorld(o = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rshr-')));
  const workspace = join(home, 'project');
  mkdirSync(workspace);
  const ports = { page: await freePort({ ipv6: true }), agent: await freePort({ ipv6: true }), issuer: await freePort() };
  let initOut = '';
  const made = initHookDir({ hookDir: join(home, 'hook'), projectDir: workspace, sameMachine: o.sameMachine ?? true, ports, waitS: o.waitS ?? 300, nodePath: process.execPath, binPath: HOOK_BIN, now, out: (t) => { initOut += t; } });
  const hookDir = made.hookDir;
  const sa = softwareAuthenticator();
  const statePath = join(home, 'software-authenticator.json');
  writeFileSync(statePath, JSON.stringify(sa.state), { mode: 0o600 });
  const ownerKey = ed25519().privateKey;
  const owner = signerOf(ownerKey);
  ownerObjects(hookDir, { owner, entries: sa.entries, translators: o.translators ?? null, workloads: o.workloads ?? [HOOK_WORKLOAD] });
  const env = { RIFTSEAL_HOOK_WAIT_S: String(o.waitS ?? 300) };
  const w = { home, workspace, hookDir, ports, config: made.config, settings: made.settings, init: initOut, statePath, procs: [] };
  // the first start provisions the store and stops until the owner signs its re-attestation (MIP-PROTO-43)
  const first = child([HOOK_BIN, 'serve', '--hook-dir', hookDir], { env });
  w.firstCode = await first.done;
  w.firstErr = first.err;
  const ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(first.err);
  if (ids) writeFileSync(join(hookDir, HOOK_FILES.reattestation), signObject(owner, 'owner-reattestation', M([[6, now()], ['counter_id', new Uint8Array(Buffer.from(ids[1], 'hex'))], ['chain_id', new Uint8Array(Buffer.from(ids[2], 'hex'))], ['predecessor_chain_id', null]])));
  w.serve = child([HOOK_BIN, 'serve', '--hook-dir', hookDir], { env, readyRe: /^hook: serving /m });
  w.approver = child([APPROVER_BIN, 'serve', '--env', 'approver.env'], { cwd: hookDir, readyRe: /^approver serve: /m });
  w.procs.push(w.serve, w.approver);
  w.up = (await w.serve.ready) && (await w.approver.ready);
  const run = (sub, stdin, extra = []) => child([HOOK_BIN, sub, '--hook-dir', hookDir, ...extra], { stdin, env: { CLAUDE_PROJECT_DIR: workspace, ...env } });
  w.pre = (stdin) => run('pre', stdin);
  w.post = (stdin) => run('post', stdin);
  w.check = (extra) => child([HOOK_BIN, 'check', '--hook-dir', hookDir, ...extra], { env: { CLAUDE_PROJECT_DIR: workspace, ...env } });
  const page = approverPageClient({ port: ports.page, rpId: made.config.approver.rp_id, origin: made.config.approver.origin, ca: readFileSync(join(hookDir, HOOK_FILES.approverTlsCert)) });
  w.page = page;
  /** The browser: the first pending request on the page, approved by both software credentials. @returns the page's render of it */
  w.approve = async ({ timeoutMs = 60000, who = ['approver1', 'approver2'] } = {}) => {
    const creds = loadSoftwareAuthenticator(statePath);
    const until = Date.now() + timeoutMs;
    for (;;) {
      const list = await page.requests();
      const r = list.json?.requests?.[0] ?? null;
      if (r) {
        for (const name of who) {
          const opt = await page.options(r.id);
          const a = await page.assertion(r.id, softwareAssertion(creds[name], opt.json.publicKey, { origin: made.config.approver.origin, rpId: made.config.approver.rp_id }));
          if (a.status !== 200) throw new Error(`the assertion of ${name}: HTTP ${a.status} ${JSON.stringify(a.json)}`);
        }
        return r;
      }
      if (Date.now() > until) throw new Error('no approval request reached the approver page');
      await new Promise((ok) => setTimeout(ok, 200));
    }
  };
  w.close = async () => {
    for (const p of w.procs) p.c.kill('SIGTERM');
    await Promise.all(w.procs.map((p) => p.done));
    rmSync(home, { recursive: true, force: true });
  };
  return w;
}

/** A PreToolUse stdin of the real path. */
export const realPre = (w, { toolUseId, input = { command: 'npm test' }, tool = 'Bash' }) => JSON.stringify({ session_id: 'sess-real', cwd: w.workspace, permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, tool_use_id: toolUseId });
/** Its PostToolUse. */
export const realPost = (w, pre) => JSON.stringify({ ...JSON.parse(pre), hook_event_name: 'PostToolUse', tool_response: { stdout: 'ok', stderr: '', interrupted: false } });
