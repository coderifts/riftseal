// gate-provision-1 (MIP 1.2bj, U-245): a gate set up with the released commands alone, for both gates: init in this process (free ports),
// the owner's base with riftseal-provision's command code (keys, agent invite, riftseal-agent enroll, agent approve, sign, store-attest;
// no GitHub value and no transport), the serve and the approver service as child processes of their bins, and the approvers' browser
// played with the software authenticator. Nothing is signed here by hand.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { approverPageClient } from '../../src/approver/client.js';
import { runAgentCli } from '../../src/provision/agent-cli.js';
import { runProvisionCli } from '../../src/provision/cli.js';
import { loadSoftwareAuthenticator, softwareAssertion, softwareAuthenticator } from '../../src/provision/software-authenticator.js';
import { initHookDir } from '../../src/hook/init.js';
import { initToolDir } from '../../src/tool/setup.js';
import { freePort } from '../free-port.js';
import { APPROVER_BIN, child, HOOK_BIN } from './hook-approver-world.js';

export const TOOL_BIN = fileURLToPath(new URL('../../bin/riftseal-tool.js', import.meta.url));
const VERIFY_BIN = fileURLToPath(new URL('../../bin/riftseal-verify.js', import.meta.url));
const PY_DIR = fileURLToPath(new URL('../../python', import.meta.url));
const TOOL_CHILD = fileURLToPath(new URL('../p3/tool-child.js', import.meta.url));
const RP_ID = 'approve.riftseal.invalid';
const now = () => Math.floor(Date.now() / 1000);
const PYTHON = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => spawnSync(p, ['-c', 'import cryptography, cbor2'], { encoding: 'utf8' }).status === 0) ?? null;

/** The owner's side: a base of riftseal-provision without any GitHub value. */
export function ownerBase() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsgp-owner-')));
  const baseDir = join(home, 'base');
  mkdirSync(baseDir);
  const ownerKey = join(home, 'owner-signing.pem');
  const sa = softwareAuthenticator();
  const statePath = join(home, 'software-authenticator.json');
  writeFileSync(statePath, JSON.stringify(sa.state), { mode: 0o600 });
  const credentials = join(home, 'credentials.json');
  const writeCredentials = (file, entries) => writeFileSync(file, JSON.stringify(entries.map((e) => ({ ...e, rp_id: RP_ID }))));
  writeCredentials(credentials, sa.entries);
  const b = { late: 0, home, baseDir, ownerKey, credentials, statePath, journal: join(baseDir, 'runtime/provision-journal.json') };
  /** One riftseal-provision command; `answer` is the reply to the "yes" question, every other question is answered as the docs say. */
  b.run = async (args, { answer = 'yes', env = {} } = {}) => {
    const r = { out: '', err: '', asked: [] };
    const ask = async (q) => { r.asked.push(q); return /Type "yes"/.test(q) ? answer : /webhook listen/.test(q) ? '127.0.0.1:8787' : ''; };
    r.code = await runProvisionCli(args, { baseDir, env, now: () => now() + b.late, uid: process.getuid(), out: (t) => { r.out += t; }, err: (t) => { r.err += t; }, ask });
    return r;
  };
  b.ok = async (...args) => { const r = await b.run(args); assert.equal(r.code, 0, `${args.join(' ')}: ${r.err}`); return r; };
  b.keys = () => b.ok('keys', '--owner-key', ownerKey);
  /** The invitation, the enrollment and the approval of one gate's workload. */
  b.approve = async (spiffe) => {
    const dir = mkdtempSync(join(home, 'agent-'));
    await b.ok('agent', 'invite', '--spiffe', spiffe, '--out', join(dir, 'invite.json'));
    let out = ''; let err = '';
    assert.equal(await runAgentCli(['enroll', '--dir', dir, '--invite', join(dir, 'invite.json')], { baseDir, out: (t) => { out += t; }, err: (t) => { err += t; } }), 0, err);
    await b.ok('agent', 'approve', '--request', join(dir, 'enroll-request.json'), '--out', join(dir, 'approved'), '--code', /pairing code: ([0-9]{6})/.exec(out)[1]);
  };
  b.writeCredentials = writeCredentials;
  b.entries = sa.entries;
  b.close = () => rmSync(home, { recursive: true, force: true });
  return b;
}

/** A gate directory of init. @param kind 'hook' or 'tool' */
export async function gateDirectory(kind, { sameMachine = true } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsgp-')));
  const workspace = join(home, 'project');
  mkdirSync(workspace);
  const ports = { page: await freePort({ ipv6: true }), agent: await freePort({ ipv6: true }), issuer: await freePort() };
  let init = '';
  const common = { projectDir: workspace, sameMachine, ports, nodePath: process.execPath, now, out: (t) => { init += t; } };
  const made = kind === 'hook'
    ? initHookDir({ ...common, hookDir: join(home, 'hook'), binPath: HOOK_BIN, waitS: 300 })
    : initToolDir({ ...common, toolDir: join(home, 'tool'), binPath: TOOL_BIN, upstreamCmd: process.execPath, upstreamArgs: [TOOL_CHILD, 'real'] });
  const dir = made.hookDir ?? made.toolDir;
  const bin = kind === 'hook' ? HOOK_BIN : TOOL_BIN;
  const g = { kind, home, workspace, dir, ports, init, config: made.config, procs: [] };
  const at = ['--' + kind + '-dir', dir];
  g.ids = () => JSON.parse(readFileSync(join(dir, 'store-ids.json'), 'utf8'));
  g.pin = () => JSON.parse(readFileSync(join(dir, 'pin.json'), 'utf8'));
  g.command = (sub, o = {}) => child([bin, sub, ...at, ...(o.extra ?? [])], { env: { CLAUDE_PROJECT_DIR: workspace, CLAUDE_CODE_SESSION_ID: 'sess-real', ...o.env }, stdin: o.stdin ?? null, readyRe: o.readyRe });
  /** One start that is expected to stop. */
  g.stops = async () => { const p = g.command('serve'); return { code: await p.done, err: p.err }; };
  g.serve = async () => {
    const p = g.command('serve', { readyRe: kind === 'hook' ? /^hook: serving /m : /^tool: serving /m });
    g.procs.push(p);
    return { up: await p.ready, p };
  };
  g.approver = async () => {
    const p = child([APPROVER_BIN, 'serve', '--env', 'approver.env'], { cwd: dir, readyRe: /^approver serve: /m });
    g.procs.push(p);
    return { up: await p.ready, p };
  };
  /** The browser: the first pending request, approved with both software credentials. */
  g.approve = async (statePath, { timeoutMs = 60000 } = {}) => {
    const { rp_id: rpId, origin } = g.config.approver;
    const page = approverPageClient({ port: ports.page, rpId, origin, ca: readFileSync(join(dir, '.coderifts/keys/approver-tls.cert.pem')) });
    const creds = loadSoftwareAuthenticator(statePath);
    for (const until = Date.now() + timeoutMs; Date.now() < until; await new Promise((ok) => { setTimeout(ok, 200); })) {
      const r = (await page.requests()).json?.requests?.[0];
      if (!r) continue;
      for (const name of ['approver1', 'approver2']) {
        const a = await page.assertion(r.id, softwareAssertion(creds[name], (await page.options(r.id)).json.publicKey, { origin, rpId }));
        assert.equal(a.status, 200, JSON.stringify(a.json));
      }
      return r;
    }
    throw new Error('no approval request reached the approver page');
  };
  g.receipts = () => (existsSync(join(dir, 'receipts')) ? readdirSync(join(dir, 'receipts')).filter((f) => /^\d{8}-[0-9a-f]{64}$/.test(f)).map((f) => join(dir, 'receipts', f)) : []);
  g.close = async () => {
    for (const p of g.procs) p.c.kill('SIGTERM');
    await Promise.all(g.procs.map((p) => p.done));
    rmSync(home, { recursive: true, force: true });
  };
  return g;
}

/** riftseal-verify, and the Python verifier where its packages are there, on a receipt's bundle under a pin file. */
export function verifyUnder(pinFile, receiptDir) {
  const args = ['--bundle-file', join(receiptDir, 'bundle.cbor'), '--pin', pinFile];
  const js = spawnSync(process.execPath, [VERIFY_BIN, ...args], { encoding: 'utf8' });
  if (PYTHON) {
    const py = spawnSync(PYTHON, ['-m', 'riftseal_verifier.cli', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: PY_DIR, PYTHONDONTWRITEBYTECODE: '1' } });
    assert.deepEqual([py.status, py.stdout], [js.status, js.stdout], py.stderr);
  }
  return { code: js.status, output: js.stdout ? JSON.parse(js.stdout) : null, err: js.stderr };
}
