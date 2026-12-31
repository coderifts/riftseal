// Covers: MIP-CONF-983…MIP-CONF-988 (hook-gate-1, MIP 1.2bb, MIP-PROTO-46, MIP-HOOK-3…MIP-HOOK-6, MIP-HOOK-9): the issuer's target_scope
// shapes (a map that is no MIP-OBJ-40 shape is refused by name; the hook target and its automatic Permit), bin/riftseal-hook.js over a
// real unix socket (a child process, the stdin bytes, the exit code and stdout), the settings entry and the window variable, the
// receipt's claims, the issuer's material source, and the runner from a hook directory.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hookWaitOf, hookSettingsIssue, HOOK_WAIT_DEFAULT_S, HOOK_WAIT_MAX_S } from '../src/hook/service.js';
import { hookBinding, sealPackage, pathDigest } from '../src/executor/package.js';
import { descriptorOf } from '../src/xlt/registry.js';
import { startHookRunner, HOOK_CONFIG_FORMAT, HOOK_FILES, HookRunnerError } from '../src/hook/runner.js';
import { hookWorld, preInput, postInput, send, fakeApprover, HOOK_XLT } from './p9/hook-world.js';
import { makeWorld, seal, issue, M, SPIFFE, DB_SCOPE, TARGET_SCOPE, reattestation } from './p2a/world.js';

const BIN = fileURLToPath(new URL('../bin/riftseal-hook.js', import.meta.url));

/** The bin as Claude Code starts it: a child process, the stdin bytes, CLAUDE_PROJECT_DIR. */
function runBin(args, { stdin = '', projectDir = null } = {}) {
  return new Promise((ok) => {
    const c = spawn(process.execPath, [BIN, ...args], { env: { PATH: process.env.PATH, ...(projectDir ? { CLAUDE_PROJECT_DIR: projectDir } : {}) } });
    let out = ''; let err = '';
    c.stdout.on('data', (d) => { out += d; });
    c.stderr.on('data', (d) => { err += d; });
    c.on('close', (code) => ok({ code, out, err }));
    c.stdin.end(Buffer.from(stdin, 'utf8'));
  });
}

const HOOK_SCOPE = M([['workspace_hash', new Uint8Array(32).fill(3)], ['tool_name', 'Bash']]);
const rejected = (r) => [r.rejection?.code, r.rejection?.fieldPath];

test('MIP-CONF-983 the issuer\'s target_scope shapes (MIP-PROTO-46): a map that is none of the MIP-OBJ-40 shapes is E_MANDATE_SCOPE naming its keys, not let through; the DB and CI targets by name, the MCP/HTTP target and the hook target {workspace_hash, tool_name} go on; a hook target with another key is no hook target; a hook target takes no automatic Permit', () => {
  const w = makeWorld();
  const r = issue(w, seal(w), { targetScope: M([['foo', 1], ['bar', 'x']]) });
  assert.deepEqual(rejected(r), ['E_MANDATE_SCOPE', 'target_scope']);
  assert.equal(r.rejection.hint, 'the target_scope (keys: bar, foo) is none of the MIP-OBJ-40 shapes: git, deploy, hook, tool, MCP/HTTP (host), DB (dsn_hash), CI (ci_oidc_digest) (MIP-PROTO-46)');
  assert.deepEqual(rejected(issue(w, seal(w), { targetScope: M([]) })), ['E_MANDATE_SCOPE', 'target_scope']);
  assert.deepEqual(rejected(issue(w, seal(w), { targetScope: M([...HOOK_SCOPE, ['ref', 'refs/heads/main']]) })), ['E_MANDATE_SCOPE', 'target_scope']);
  assert.deepEqual(rejected(issue(w, seal(w), { targetScope: M([['workspace_hash', new Uint8Array(31)], ['tool_name', 'Bash']]) })), ['E_MANDATE_SCOPE', 'target_scope']);
  // each on its own atomicity domain (one domain's lease queue holds one issued package at a time, MIP-PROTO-33)
  for (const [i, ts] of [DB_SCOPE, M([['ci_oidc_digest', new Uint8Array(32).fill(5)]]), TARGET_SCOPE, HOOK_SCOPE].entries()) assert.ok(issue(w, seal(w, { domain: `shape-${i}` }), { targetScope: ts }).payload, [...ts.keys()].join(','));
  // MIP-HOOK-3: under a pattern the mandate allows, the MCP/HTTP target gets the automatic Permit, the hook target does not
  const ui = makeWorld({
    policy: (p) => new Map([...p, ['interactive_patterns', [M([['name', 'pat'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']])]]]),
    mandate: (m) => { m.get('scope').set('auto_permit_allowlist', ['pat']); return m; },
  });
  const interactive = M([['pattern', 'pat'], ['kind', 'navigation']]);
  assert.equal(issue(ui, seal(ui), { approvals: [], interactive }).payload.get('decision'), 'auto');
  const h = issue(ui, seal(ui), { approvals: [], interactive, targetScope: HOOK_SCOPE });
  assert.deepEqual(rejected(h), ['E_HUMAN_PENDING', 'approvals']);
  assert.equal(h.rejection.hint, 'human approval required: a hook target takes no automatic Permit (MIP-HOOK-3)');
});

test('MIP-CONF-984 bin/riftseal-hook.js over a real unix socket: pre and post as child processes with the stdin bytes and CLAUDE_PROJECT_DIR; an approved call exits 0 with no stdout, a vetoed one exits 2 with permissionDecision deny on stdout and the reason on stderr; an unreachable service blocks (exit 2); a wrong usage is exit 2', async () => {
  const hw = hookWorld({ approver: { mode: (n) => (n === 1 ? 'approve' : 'veto') } });
  try {
    const sock = await hw.serve();
    const pre = preInput(hw);
    const a = await runBin(['pre', '--socket', sock], { stdin: JSON.stringify(pre), projectDir: hw.workspace });
    assert.deepEqual(a, { code: 0, out: '', err: '' });
    const p = await runBin(['post', '--socket', sock], { stdin: JSON.stringify(postInput(pre)), projectDir: hw.workspace });
    assert.equal(p.code, 0, p.err);
    assert.equal(hw.service.record('sess-1', pre.tool_use_id).state, 'receipted');
    const f = await runBin(['post', '--socket', sock], { stdin: JSON.stringify(postInput(pre, { error: 'x' })), projectDir: hw.workspace });
    assert.equal(f.code, 0, 'a Post of a call already receipted writes nothing');
    const v = await runBin(['pre', '--socket', sock], { stdin: JSON.stringify(preInput(hw)), projectDir: hw.workspace });
    assert.equal(v.code, 2);
    const out = JSON.parse(v.out).hookSpecificOutput;
    assert.deepEqual([out.hookEventName, out.permissionDecision], ['PreToolUse', 'deny']);
    assert.equal(v.err, `${out.permissionDecisionReason}\n`);
    const cut = await runBin(['pre', '--socket', sock], { stdin: '{"session_id":', projectDir: hw.workspace });
    assert.equal(cut.code, 2);
    assert.match(cut.err, /^riftseal: E_INPUT: the stdin is not one JSON object/);
    const gone = await runBin(['pre', '--socket', join(hw.home, 'none.sock')], { stdin: JSON.stringify(preInput(hw)), projectDir: hw.workspace });
    assert.equal(gone.code, 2);
    assert.match(gone.err, /^riftseal: the hook service is not reachable \(ENOENT\); the tool call is blocked$/m);
    const goneP = await runBin(['post', '--socket', join(hw.home, 'none.sock')], { stdin: '{}' });
    assert.equal(goneP.code, 1);
    for (const args of [[], ['pre'], ['serve', '--socket', sock], ['pre', '--socket', sock, 'x'], ['other', '--socket', sock]]) assert.equal((await runBin(args)).code, 2, args.join(' '));
  } finally { await hw.close(); }
});

test('MIP-CONF-985 the settings entry and the window (MIP-HOOK-5): type command, onFailure "block" and a timeout of at least the window + 30 s, else the reason; RIFTSEAL_HOOK_WAIT_S is 1 to 3540 (fix-081), default 300', () => {
  const ok = { type: 'command', command: 'node riftseal-hook.js pre --hook-dir /h', onFailure: 'block', timeout: 330 };
  assert.equal(hookSettingsIssue(ok), null);
  assert.equal(hookSettingsIssue({ ...ok, timeout: 3570 }, 3540), null);
  assert.equal(hookSettingsIssue({ ...ok, onFailure: undefined }), 'onFailure is undefined, not "block": a hook that times out or fails would not block the call');
  assert.equal(hookSettingsIssue({ ...ok, onFailure: 'continue' }), 'onFailure is "continue", not "block": a hook that times out or fails would not block the call');
  assert.equal(hookSettingsIssue({ ...ok, timeout: 329 }), 'timeout is 329, not at least the window 300 s + 30 s');
  assert.equal(hookSettingsIssue({ ...ok, timeout: undefined }), 'timeout is undefined, not at least the window 300 s + 30 s');
  assert.equal(hookSettingsIssue({ ...ok, type: 'http' }), 'type is "http", not "command"');
  assert.equal(hookSettingsIssue({ ...ok, async: true }), 'an async hook cannot block the call');
  assert.deepEqual([hookWaitOf(undefined), hookWaitOf(''), hookWaitOf('1'), hookWaitOf('3540')], [HOOK_WAIT_DEFAULT_S, 300, 1, HOOK_WAIT_MAX_S]);
  for (const bad of ['0', '3541', '-5', '1.5', 'x', '060']) assert.throws(() => hookWaitOf(bad), /RIFTSEAL_HOOK_WAIT_S must be a whole number of seconds from 1 to 3540/, bad);
});

test('MIP-CONF-986 the receipt\'s ceiling (MIP-HOOK-6): with a clean inventory at issuance and at consumption the receipt still has writers_outside_executor_at_consumption null, no INVENTORY_CLEAN, OBSERVE_ONLY, assurance observe, enforcement observe and proves decision', async () => {
  const hw = hookWorld();
  try {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    const p = hw.service.lastReceipt.payload;
    assert.deepEqual([p.get('inventory_state_at_issuance'), p.get('inventory_state_at_consumption'), p.get('writers_outside_executor_at_consumption')], ['clean', 'clean', null]);
    assert.equal(p.get('claims').includes('INVENTORY_CLEAN'), false);
    assert.equal(p.get('claims').includes('OBSERVE_ONLY'), true);
    assert.equal(p.get('claims').includes('ENFORCE_ACTIVE'), false);
    assert.deepEqual([p.get('assurance_level'), p.get('enforcement'), p.get('proves'), p.get('propagation_modeled')], ['observe', 'observe', 'decision', false]);
    assert.equal(hw.service.lastReceipt.verifier.output.proves, 'decision');
  } finally { await hw.close(); }
});

test('MIP-CONF-987 the issuer\'s material source is the service\'s pending record (MIP-HOOK-9): a hook package no pending tool call names gets no Permit (E_NO_TRANSLATOR naming the source), and a consumed call\'s package is no material again', async () => {
  const hw = hookWorld();
  try {
    const sealed = sealPackage({
      bindings: [hookBinding({ toolName: 'Bash', toolInput: { command: 'rm -rf /' }, cwd: hw.workspace, sessionId: 's', toolUseId: 't' })],
      policyDigest: hw.iss.policy.digest, mandateDigest: hw.iss.mandate.digest, workloadId: SPIFFE, executorId: 'cp-hook-1', expiresAt: hw.now() + 3600,
      commitments: [{ path: ['hook', 'tool_use_id'], value: 't' }], translators: [descriptorOf(HOOK_XLT)],
    });
    const ts = M([['workspace_hash', pathDigest(hw.workspace)], ['tool_name', 'Bash']]);
    const r = issue(hw.w, sealed, { targetScope: ts });
    assert.deepEqual(rejected(r), ['E_NO_TRANSLATOR', 'package']);
    assert.equal(r.rejection.hint, 'the binding has no renderable canonical material (MIP-XLT-10): no pending tool call of this gate is the package (the material comes from the PreToolUse stdin, MIP-HOOK-9)');
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(hw.iss.config.xlt.material(new Uint8Array(Buffer.from(rec.package_digest, 'hex')), 0), null, 'consumed: no material');
  } finally { await hw.close(); }
});

test('MIP-CONF-988 the runner from a hook directory (riftseal-hook serve): an invalid configuration or window stops it by name; a fresh store stops it until the owner signs the re-attestation; then it serves the socket and a PreToolUse through the bin is consumed (exit 0)', async () => {
  const hw = hookWorld();
  const dir = join(hw.home, 'runner');
  try {
    mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
    const K = hw.K;
    const config = { format: HOOK_CONFIG_FORMAT, workload_id: SPIFFE, aud: hw.iss.config.aud, workspace: hw.workspace, same_machine: true, approver: { port: 1, rp_id: 'approver.riftseal.test' } };
    writeFileSync(join(dir, 'hook-config.json'), JSON.stringify({ ...config, same_machine: 'yes' }));
    const lazy = { api: null };
    const approver = { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) };
    const lines = [];
    const start = (env = {}) => startHookRunner({ hookDir: dir, env, now: hw.now, approver, log: (t) => lines.push(t) });
    await assert.rejects(start(), (e) => e instanceof HookRunnerError && /hook-config\.json is not a riftseal-hook-config\/1 object/.test(e.message));
    writeFileSync(join(dir, 'hook-config.json'), JSON.stringify(config));
    // hook-gate-2: the key files in the runtime's layout (HOOK_FILES)
    writeFileSync(join(dir, HOOK_FILES.ownerKey), K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
    writeFileSync(join(dir, HOOK_FILES.issuerKey), K.issuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    writeFileSync(join(dir, HOOK_FILES.executorKey), K.executor.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    writeFileSync(join(dir, HOOK_FILES.policy), hw.policyBytes);
    writeFileSync(join(dir, HOOK_FILES.mandate), hw.mandateBytes);
    await assert.rejects(start({ RIFTSEAL_HOOK_WAIT_S: '4000' }), /RIFTSEAL_HOOK_WAIT_S must be a whole number of seconds from 1 to 3540/);
    let ids = null;
    await assert.rejects(start(), (e) => { ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return /^E_REATTESTATION_REQUIRED: the store was provisioned now/.test(e.message); });
    writeFileSync(join(dir, HOOK_FILES.reattestation), reattestation(K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') }));
    const r = await start();
    try {
      lazy.api = fakeApprover({ iss: r.service.iss, K, now: hw.now });
      const pre = preInput(hw);
      const a = await runBin(['pre', '--hook-dir', dir], { stdin: JSON.stringify(pre), projectDir: hw.workspace });
      assert.deepEqual(a, { code: 0, out: '', err: '' }, lines.join('\n'));
      assert.equal(r.service.record('sess-1', pre.tool_use_id).state, 'attempted');
      assert.equal(r.service.iss.config.enforcement, 'observe');
      // MIP-HOOK-6: the runner reads no inventory: unknown, and the activation goes on with it
      const permit = [...r.service.iss.permits.values()][0];
      assert.equal(permit.payload.get('inventory_state'), 'unknown');
    } finally { await r.close(); }
  } finally { await hw.close(); }
});
