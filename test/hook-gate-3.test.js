// Covers: MIP-CONF-989…MIP-CONF-994 (hook-gate-2, MIP 1.2bb, MIP-HOOK-3, MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-9, U-227): the hook gate's real
// approver path (test/p9/hook-approver-world.js: riftseal-hook serve and riftseal-approver serve as child processes, the bin's pre and
// post as child processes, the software authenticator on the approver page), `riftseal-hook init`, `riftseal-hook check` on each of its
// six steps, and a mandate signed by 0.5.1 (no hook/1 digest) on this code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { BUILTINS, translatorDigest } from '../src/xlt/registry.js';
import { pinnedRegistry } from '../src/xlt/pinned.js';
import { renderBinding } from '../src/xlt/render.js';
import { bindingFor } from '../src/xlt/material.js';
import { sealPackage } from '../src/executor/package.js';
import { descriptorOf } from '../src/xlt/registry.js';
import { settingsIssue, CHECK_STEPS } from '../src/hook/check.js';
import { hookSettings, HOOK_MATCHERS, HOOK_WORKLOAD } from '../src/hook/init.js';
import { realHookWorld, realPre, realPost, child, HOOK_BIN } from './p9/hook-approver-world.js';
import { hookWorld, preInput, send } from './p9/hook-world.js';
import { M } from './p2a/world.js';

/** The translator list 0.5.1 signs (src/provision/objects.js over the 0.5.1 BUILTINS: every built-in of this code but hook/1). */
const LIST_051 = BUILTINS.filter((t) => !['hook', 'mcp'].includes(t.kind)).map(translatorDigest);
const lines = (out) => out.split('\n').filter((l) => /^(PASS|FAIL|SKIP) \([a-f]\) [a-z]+: /.test(l));
const receiptsOf = (dir) => (existsSync(join(dir, 'receipts')) ? readdirSync(join(dir, 'receipts')).filter((f) => /^\d{8}-[0-9a-f]{64}$/.test(f)) : []);

test('MIP-CONF-989 the real approver path through the bin, nothing injected: the runner and the approver service in their own processes, the PreToolUse in a child process waits while the approvers decide on the approver page (the nonce from the runner\'s /v1/approval on loopback, the records from the agent API over mTLS), exits 0, the PostToolUse writes the receipt, its bundle is read by the verifier with exit 0, and hook.json says same_machine true and key_class B', async () => {
  const w = await realHookWorld();
  try {
    assert.equal(w.firstCode, 2, 'the first start stops for the re-attestation');
    assert.match(w.firstErr, /^riftseal-hook serve: E_REATTESTATION_REQUIRED: the store: the owner signs/m);
    assert.equal(w.up, true, `${w.serve.err}\n${w.approver.err}`);
    const pre = realPre(w, { toolUseId: 'toolu_real_000001', input: { command: 'npm test', description: 'Run the tests' } });
    const p = w.pre(pre);
    const shown = await w.approve();
    assert.equal(await p.done, 0, p.err);
    assert.deepEqual([p.out, p.err], ['', '']);
    assert.ok(shown.details.includes('  npm test'), JSON.stringify(shown.details));
    assert.ok(shown.details.includes('tool: Bash'));
    const q = w.post(realPost(w, pre));
    assert.equal(await q.done, 0, q.err);
    const [dir] = receiptsOf(w.hookDir);
    assert.ok(dir, w.serve.err);
    const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(w.hookDir, 'receipts', dir, BUNDLE_FILE_NAME)))));
    assert.equal(v.exitCode, 0, JSON.stringify(v.output));
    assert.equal(v.output.proves, 'decision');
    const hook = JSON.parse(readFileSync(join(w.hookDir, 'receipts', dir, 'hook.json'), 'utf8'));
    assert.deepEqual([hook.tool_use_id, hook.outcome, hook.same_machine, hook.key_class], ['toolu_real_000001', 'ok', true, 'B']);
    const receipt = decode(decode(readFileSync(join(w.hookDir, 'receipts', dir, 'receipt.cose')))[2]);
    assert.deepEqual([receipt.get('enforcement'), receipt.get('inventory_state_at_issuance')], ['observe', 'unknown']);
    assert.match(w.serve.err, /Permit [0-9a-f]{32} consumed \(ATTEMPTED\)/);
  } finally { await w.close(); }
});

test('MIP-CONF-990 riftseal-hook init: a new hook directory (0700, the key files 0600, the certificates 0644), hook-config.json of the measured form, approver.env, no settings file written, and the hooks printed: PreToolUse, PostToolUse and PostToolUseFailure, each in two matcher groups (Bash|Edit|Write|REPL and mcp__.*), type command with the bin\'s absolute path, onFailure "block", timeout RIFTSEAL_HOOK_WAIT_S + 30; an existing directory, or one inside the project, is exit 2 and nothing is written', async () => {
  const w = hookWorld();
  try {
    const dir = join(w.home, 'hook-init');
    const r = child([HOOK_BIN, 'init', '--hook-dir', dir, '--project-dir', w.workspace, '--same-machine'], { env: { RIFTSEAL_HOOK_WAIT_S: '600' } });
    assert.equal(await r.done, 0, r.err);
    const config = JSON.parse(readFileSync(join(dir, 'hook-config.json'), 'utf8'));
    assert.deepEqual(Object.keys(config).sort(), ['approver', 'aud', 'format', 'issuer_listen', 'profile', 'same_machine', 'workload_id', 'workspace']);
    assert.deepEqual([config.format, config.workload_id, config.workspace, config.same_machine, config.approver], ['riftseal-hook-config/1', HOOK_WORKLOAD, w.workspace, true, { port: 8447, rp_id: 'approve.riftseal.invalid', origin: 'https://approve.riftseal.invalid:8446' }]);
    assert.equal(statSync(dir).mode & 0o777, 0o700);
    assert.equal(statSync(join(dir, '.coderifts/keys/issuer-signing.pem')).mode & 0o777, 0o600);
    assert.equal(statSync(join(dir, '.coderifts/keys/issuer-tls.cert.pem')).mode & 0o777, 0o644);
    assert.match(readFileSync(join(dir, 'approver.env'), 'utf8'), /^RIFTSEAL_RUNTIME_APPROVER_ISSUER=127\.0\.0\.1:8448$/m);
    const json = r.out.slice(r.out.indexOf('{\n  "hooks"'), r.out.indexOf('\n}\n') + 2);
    const settings = JSON.parse(json);
    assert.deepEqual(settings, hookSettings({ nodePath: process.execPath, binPath: HOOK_BIN, hookDir: dir, waitS: 600 }));
    assert.deepEqual(Object.keys(settings.hooks), ['PreToolUse', 'PostToolUse', 'PostToolUseFailure']);
    for (const [event, groups] of Object.entries(settings.hooks)) {
      assert.deepEqual(groups.map((g) => g.matcher), [...HOOK_MATCHERS]);
      for (const g of groups) assert.deepEqual(g.hooks, [{ type: 'command', command: `'${process.execPath}' '${HOOK_BIN}' ${event === 'PreToolUse' ? 'pre' : 'post'} --hook-dir '${dir}'`, timeout: 630, onFailure: 'block' }]);
    }
    assert.match(r.out, /^not written: the owner's objects; the owner key is not on this machine \(MIP-DIV-21\)/m);
    assert.match(r.out, new RegExp(`agent invite --spiffe ${HOOK_WORKLOAD.replace(/\//g, '\\/')} --out <file>`));
    assert.match(r.out, /riftseal-hook writes no settings file/);
    assert.deepEqual(readdirSync(dir).sort(), ['.coderifts', 'approver.env', 'hook-config.json', 'pin.json', 'store', 'store-ids.json']);
    // check (b) with the printed entries, the hook directory named through a symbolic link (the entries name its realpath)
    const settingsPath = join(w.home, 'settings.json');
    writeFileSync(settingsPath, json);
    symlinkSync(dir, join(w.home, 'hook-link'));
    const c = child([HOOK_BIN, 'check', '--hook-dir', join(w.home, 'hook-link'), '--settings', settingsPath], { env: { RIFTSEAL_HOOK_WAIT_S: '600' } });
    await c.done;
    assert.match(c.out, /^PASS \(b\) settings: /m, c.out);
    // refused: an existing directory, one inside the project
    const again = child([HOOK_BIN, 'init', '--hook-dir', dir, '--project-dir', w.workspace]);
    assert.equal(await again.done, 2);
    assert.equal(again.err, `riftseal-hook init: ${dir} exists: init does not write over a hook directory; nothing was written\n`);
    const inside = child([HOOK_BIN, 'init', '--hook-dir', join(w.workspace, 'h'), '--project-dir', w.workspace]);
    assert.equal(await inside.done, 2);
    assert.match(inside.err, /is inside the project directory .*: the keys would be in the tree the agent works in; nothing was written/);
    assert.equal(existsSync(join(w.workspace, 'h')), false);
    assert.equal((await child([HOOK_BIN, 'init', '--hook-dir', dir]).done), 2, 'usage');
  } finally { await w.close(); }
});

test('MIP-CONF-991 riftseal-hook check (b) settings (MIP-HOOK-5): the printed entries pass; a PreToolUse handler without onFailure "block", with a short timeout or async, a missing PostToolUse or PostToolUseFailure, or another bin, fail with the reason; without --settings the step is SKIP', () => {
  const binPath = '/opt/riftseal/bin/riftseal-hook.js';
  const hookDir = '/h/hook';
  const good = hookSettings({ nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 });
  assert.equal(settingsIssue(good, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), null);
  const pre = (f) => ({ hooks: { ...good.hooks, PreToolUse: good.hooks.PreToolUse.map((g) => ({ ...g, hooks: g.hooks.map(f) })) } });
  assert.equal(settingsIssue(pre((h) => ({ ...h, onFailure: undefined })), { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), 'the PreToolUse handler: onFailure is undefined, not "block": a hook that times out or fails would not block the call');
  assert.equal(settingsIssue(pre((h) => ({ ...h, timeout: 300 })), { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), 'the PreToolUse handler: timeout is 300, not at least the window 300 s + 30 s');
  assert.equal(settingsIssue(good, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 600 }), 'the PreToolUse handler: timeout is 330, not at least the window 600 s + 30 s');
  assert.equal(settingsIssue(pre((h) => ({ ...h, async: true })), { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), 'the PreToolUse handler: an async hook cannot block the call');
  assert.equal(settingsIssue({ hooks: { PreToolUse: good.hooks.PreToolUse, PostToolUse: good.hooks.PostToolUse } }, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PostToolUseFailure handler runs /usr/bin/node ${binPath} post --hook-dir ${hookDir}`);
  assert.equal(settingsIssue({ hooks: { PreToolUse: good.hooks.PreToolUse } }, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PostToolUse handler runs /usr/bin/node ${binPath} post --hook-dir ${hookDir}`);
  assert.equal(settingsIssue(good, { nodePath: '/usr/bin/node', binPath: '/other/riftseal-hook.js', hookDir, waitS: 300 }), `no PreToolUse handler runs /usr/bin/node /other/riftseal-hook.js pre --hook-dir ${hookDir}`);
  assert.equal(settingsIssue({}, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PreToolUse handler runs /usr/bin/node ${binPath} pre --hook-dir ${hookDir}`);
});

test('MIP-CONF-992 riftseal-hook check on the real path: (a)…(e) PASS with the printed settings and both services up, (f) --live gates a real Bash "riftseal-hook check" call decided on the approver page and the receipt is read with exit 0; without --live and --settings those two are SKIP; with the services down (c) and (d) FAIL, and (f) is not run', async () => {
  const w = await realHookWorld();
  try {
    assert.equal(w.up, true, `${w.serve.err}\n${w.approver.err}`);
    const settingsPath = join(w.home, 'settings.json');
    writeFileSync(settingsPath, JSON.stringify(w.settings));
    const plain = w.check([]);
    assert.equal(await plain.done, 0, plain.out);
    assert.deepEqual(lines(plain.out).map((l) => l.split(':')[0]), ['PASS (a) config', 'SKIP (b) settings', 'PASS (c) service', 'PASS (d) approver', 'PASS (e) mandate', 'SKIP (f) live']);
    assert.match(plain.out, /^SKIP \(b\) settings: no --settings: no settings file was read$/m);
    assert.match(plain.out, /^PASS \(e\) mandate: scope\.workloads holds spiffe:\/\/riftseal\.com\/workload\/hook-gate; hook\/1 is on the signed translator list$/m);
    const live = w.check(['--settings', settingsPath, '--live']);
    await w.approve();
    assert.equal(await live.done, 0, live.out);
    assert.deepEqual(lines(live.out).map((l) => l.slice(0, 4)), ['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'PASS']);
    assert.match(live.out, /^PASS \(f\) live: riftseal-check-[0-9a-f]{12}: the receipt .*, the verifier exit 0, proves decision$/m);
    assert.match(live.out, /\nSUMMARY\nPASS \(a\) config\nPASS \(b\) settings\nPASS \(c\) service\nPASS \(d\) approver\nPASS \(e\) mandate\nPASS \(f\) live\n/);
    // the services down
    for (const p of w.procs) p.c.kill('SIGTERM');
    await Promise.all(w.procs.map((p) => p.done));
    w.procs = [];
    const down = w.check(['--live']);
    assert.equal(await down.done, 1);
    assert.deepEqual(lines(down.out).map((l) => l.split(':')[0]), ['PASS (a) config', 'SKIP (b) settings', 'FAIL (c) service', 'FAIL (d) approver', 'PASS (e) mandate', 'FAIL (f) live']);
    assert.match(down.out, /^FAIL \(c\) service: .*hook\.sock does not answer \((ENOENT|ECONNREFUSED)\)/m);
    assert.match(down.out, /^FAIL \(f\) live: not run: an earlier step failed$/m);
    assert.deepEqual(CHECK_STEPS, ['(a) config', '(b) settings', '(c) service', '(d) approver', '(e) mandate', '(f) live']);
  } finally { await w.close(); }
});

test('MIP-CONF-993 riftseal-hook check (a) and (e) (MIP-HOOK-9): a mandate without the hook workload, or a signed list without hook/1, FAILs (e) naming riftseal-provision sign; a CLAUDE_PROJECT_DIR that is not the workspace FAILs (a)', async () => {
  const w = await realHookWorld({ workloads: ['spiffe://riftseal.com/workload/other'], translators: LIST_051 });
  try {
    const r = w.check([]);
    assert.equal(await r.done, 1);
    assert.match(r.out, /^FAIL \(e\) mandate: scope\.workloads does not hold spiffe:\/\/riftseal\.com\/workload\/hook-gate; hook\/1 \([0-9a-f]{64}\) is not on the signed translator list: the owner signs the policy and the mandate again \(riftseal-provision sign\) with this code's translators and the hook workload$/m);
    const other = child([HOOK_BIN, 'check', '--hook-dir', w.hookDir], { env: { CLAUDE_PROJECT_DIR: w.home } });
    assert.equal(await other.done, 1);
    assert.match(other.out, new RegExp(`^FAIL \\(a\\) config: CLAUDE_PROJECT_DIR ${w.home} is not the workspace ${w.workspace}$`, 'm'));
  } finally { await w.close(); }
});

test('MIP-CONF-994 a mandate and policy signed by 0.5.1 (the ten translator digests, no hook/1) on this code: the git/3 and deploy/1 bindings render as before, a hook binding has no translator (E_NO_TRANSLATOR), and a PreToolUse is refused (exit 2) until the owner signs again', async () => {
  const policy = M([['translator_digests', LIST_051]]);
  const registry = pinnedRegistry({ policy, mandate: M([['translator_digests', []]]) });
  assert.equal(LIST_051.length, 10);
  const git = { kind: 'git', body: { repository_id: 1, ref: 'refs/heads/main', parent_oid: 'a'.repeat(40), tree_sha256: 'b'.repeat(64), message: 'm', changes: [] } };
  const deploy = { kind: 'deploy', body: { repository_id: 1, environment: 'production', ref: 'refs/heads/main', sha: 'c'.repeat(40), message: 'm', run_id: '7', tree_sha256: 'd'.repeat(64), base_sha: null, changes: null, files: 3 } };
  for (const [material, kind] of [[git, 'git'], [deploy, 'deploy']]) {
    const t = registry.forKind(kind);
    const sealed = sealPackage({ bindings: [bindingFor(kind, material.body, { form: 'request', domain: `t:${kind}` })], policyDigest: new Uint8Array(32), mandateDigest: new Uint8Array(32), workloadId: 'w', executorId: 'e', expiresAt: 1, commitments: [{ path: ['x'], value: 'y' }], translators: [descriptorOf(t)] });
    const r = renderBinding({ pkg: sealed.pkg, bindingIndex: 0, material, registry });
    assert.equal(r.translator.kind, kind);
    assert.equal(r.approvable, true, kind);
  }
  assert.throws(() => registry.forKind('hook'), /E_NO_TRANSLATOR: no owner-signed translator for the kind hook \(MIP-XLT-9\)/);
  const hw = hookWorld({ policy: (p) => { p.set('translator_digests', LIST_051); return p; } });
  try {
    const r = await send(hw, 'PreToolUse', preInput(hw));
    assert.equal(r.exit, 2);
    assert.match(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason, /HTTP 422: E_NO_TRANSLATOR: the binding cannot be rendered: E_NO_TRANSLATOR: no owner-signed translator for the kind hook \(MIP-XLT-9\)/);
    assert.equal(hw.cp.store.records.length, 0);
  } finally { await hw.close(); }
});
