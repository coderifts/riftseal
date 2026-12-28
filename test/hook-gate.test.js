// Covers: MIP-CONF-968…MIP-CONF-979 (hook-gate-1, MIP 1.2bb, MIP-HOOK-1…MIP-HOOK-9, MIP-PROTO-46 hook branch): the Claude Code hook gate
// (src/hook/service.js) in the hook world (test/p9/hook-world.js: the issuer in this process, the software store, the approver's agent
// API in this process with the world's approver keys): the whole Bash path, a refusal, the window, a Post that does not come,
// PostToolUseFailure, one tool_use_id twice, Code Mode's REPL and its inner call, the Edit, Write and mcp__ renders, the same-machine
// mode, the hook service's workload outside the mandate, and a cut-off stdin.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { renderHook } from '../src/xlt/hook.js';
import { hookActionDigest, hookInputDigest, pathDigest } from '../src/executor/package.js';
import { responseDigest } from '../src/hook/receipt.js';
import { hookWorld, preInput, postInput, send, softwareKeys } from './p9/hook-world.js';
import { OTHER_SPIFFE } from './p2a/world.js';

const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const deny = (r) => JSON.parse(r.stdout).hookSpecificOutput;
const receiptDirs = (hw) => (existsSync(join(hw.hookDir, 'receipts')) ? readdirSync(join(hw.hookDir, 'receipts')).filter((f) => /^\d{8}-[0-9a-f]{64}$/.test(f)) : []);
const storeCount = (hw) => hw.cp.store.records.length;

async function withWorld(o, fn) {
  const hw = hookWorld(o);
  try { await fn(hw); } finally { await hw.close(); }
}

test('MIP-CONF-968 the whole Bash path: PreToolUse makes a pending record, the approvers decide, the Permit is consumed (ATTEMPTED) and the hook exits 0 without a decision; the PostToolUse of the same tool_use_id commits (REQUEST_DISPATCHED) and writes the receipt, its bundle (verifier exit 0, proves decision, enforcement observe) and hook.json', async () => {
  await withWorld({}, async (hw) => {
    const pre = preInput(hw, { input: { command: 'npm test', description: 'Run the tests', timeout: 120000, run_in_background: false } });
    const r = await send(hw, 'PreToolUse', pre);
    assert.deepEqual(r, { exit: 0, stdout: '', stderr: '' }, 'no permissionDecision: Claude Code\'s own question stays');
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'attempted');
    assert.equal(rec.domain, `claude-code:sess-1#${pre.tool_use_id}`);
    assert.equal(rec.action_digest, hex(hookActionDigest({ toolName: 'Bash', inputDigest: hookInputDigest(pre.tool_input), cwdDigest: pathDigest(hw.workspace) })));
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'ATTEMPTED');
    // the render the approvers saw: the tool, the directory, the command and the three measured optional fields
    assert.match(hw.approver.texts[0], /translator: hook\/1 \(F1\)/);
    for (const line of ['tool: Bash', `cwd: ${hw.workspace}`, 'command (1 line, 8 bytes):', '  npm test', 'description (the agent\'s text): Run the tests', 'timeout: 120000 ms', 'run_in_background: false']) assert.ok(hw.approver.texts[0].includes(line), line);
    // the Permit: the hook target {workspace_hash, tool_name}, a human decision
    const permit = decode(decode(raw(rec.permit))[2]);
    assert.deepEqual([...permit.get('target_scope').keys()].sort(), ['tool_name', 'workspace_hash']);
    assert.equal(hex(permit.get('target_scope').get('workspace_hash')), hex(pathDigest(hw.workspace)));
    assert.equal(permit.get('decision'), 'human');
    assert.equal(permit.get('enforcement'), 'observe');
    const p = await send(hw, 'PostToolUse', postInput(pre));
    assert.equal(p.exit, 0);
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'COMMITTED');
    assert.equal(hw.cp.store.recordOf(raw(rec.jti)).get('outcome'), 'REQUEST_DISPATCHED');
    const [dir] = receiptDirs(hw);
    assert.ok(dir);
    const files = readdirSync(join(hw.hookDir, 'receipts', dir)).sort();
    assert.deepEqual(files, ['bundle.cbor', 'countersignature.cose', 'hook.json', 'permit.cose', 'receipt.cose', 'verifier-output.json']);
    const out = JSON.parse(readFileSync(join(hw.hookDir, 'receipts', dir, 'verifier-output.json'), 'utf8'));
    assert.equal(hw.service.lastReceipt.verifier.exitCode, 0);
    assert.equal(out.proves, 'decision');
    const receipt = decode(decode(readFileSync(join(hw.hookDir, 'receipts', dir, 'receipt.cose')))[2]);
    assert.deepEqual([receipt.get('enforcement'), receipt.get('proves'), receipt.get('outcome')], ['observe', 'decision', 'REQUEST_DISPATCHED']);
    const hook = JSON.parse(readFileSync(join(hw.hookDir, 'receipts', dir, 'hook.json'), 'utf8'));
    assert.deepEqual(hook, {
      format: 'riftseal-hook/1', session_id: 'sess-1', tool_use_id: pre.tool_use_id, tool_name: 'Bash', cwd: hw.workspace, permission_mode: 'default',
      outcome: 'ok', tool_response_digest: responseDigest(postInput(pre).tool_response), same_machine: false, key_class: 'A', hook_source: 'unknown',
    });
  });
});

test('MIP-CONF-969 the approvers give no Permit (a veto): exit 2 with permissionDecision deny and the reason, nothing consumed, no receipt, one hook_rejected alert', async () => {
  await withWorld({ approver: { mode: 'veto' } }, async (hw) => {
    const before = storeCount(hw);
    const pre = preInput(hw);
    const r = await send(hw, 'PreToolUse', pre);
    assert.equal(r.exit, 2);
    assert.equal(deny(r).permissionDecision, 'deny');
    assert.match(deny(r).permissionDecisionReason, /^riftseal: no Permit: E_PRECONDITION_FAILED \(approvals\): veto: no Permit is created \(MIP-PROTO-5\)$/);
    assert.equal(r.stderr, `${deny(r).permissionDecisionReason}\n`);
    assert.equal(storeCount(hw), before, 'nothing consumed');
    assert.equal(hw.service.record('sess-1', pre.tool_use_id).state, 'refused');
    assert.deepEqual(receiptDirs(hw), []);
    assert.deepEqual(hw.service.alerts.map((a) => [a.kind, a.detail.cause]), [['hook_rejected', 'refused']]);
  });
});

test('MIP-CONF-970 the window (RIFTSEAL_HOOK_WAIT_S): no decision within it is exit 2 "no decision within N s"; a Permit that comes after it is refused and not consumed', async () => {
  await withWorld({ waitS: 5, approver: { mode: 'never' } }, async (hw) => {
    const r = await send(hw, 'PreToolUse', preInput(hw));
    assert.equal(r.exit, 2);
    assert.equal(deny(r).permissionDecisionReason, 'riftseal: no decision within 5 s');
  });
  await withWorld({ waitS: 5 }, async (hw) => {
    // the issuance takes longer than the window (the clock moves while the issuer answers)
    const issue = hw.iss.requestPermit.bind(hw.iss);
    hw.iss.requestPermit = (...a) => { const b = issue(...a); hw.clock.t += 10; return b; };
    const before = storeCount(hw);
    const pre = preInput(hw);
    const r = await send(hw, 'PreToolUse', pre);
    assert.equal(r.exit, 2);
    assert.equal(deny(r).permissionDecisionReason, 'riftseal: a Permit came after the window of 5 s: it is not consumed');
    assert.equal(storeCount(hw), before);
    const jtis = [...hw.iss.permits.values()];
    assert.equal(jtis.length, 1, 'one Permit issued');
    assert.notEqual(jtis[0].activated, true, 'never activated');
  });
});

test('MIP-CONF-971 a Post that does not come: the consumed call is RECONCILING after the window with one hook_unobserved alert; a late Post writes nothing', async () => {
  await withWorld({ waitS: 60 }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.deepEqual(await hw.service.tick(), [], 'within the window: nothing');
    hw.clock.t += 60;
    assert.deepEqual(await hw.service.tick(), [{ domain: rec.domain, state: 'RECONCILING' }]);
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'RECONCILING');
    assert.equal(hw.service.record('sess-1', pre.tool_use_id).outcome, 'unobserved');
    assert.deepEqual(hw.service.alerts.map((a) => a.kind), ['hook_unobserved']);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'RECONCILING');
    assert.deepEqual(receiptDirs(hw), []);
    assert.deepEqual(await hw.service.tick(), [], 'one alert');
  });
});

test('MIP-CONF-972 PostToolUseFailure of the consumed call: COMMITTED, the receipt, and hook.json outcome failed with the digest of the error', async () => {
  await withWorld({}, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const post = postInput(pre, { error: 'Command failed with exit code 1' });
    assert.equal((await send(hw, 'PostToolUseFailure', post)).exit, 0);
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'COMMITTED');
    assert.equal(hw.service.lastReceipt.verifier.exitCode, 0);
    assert.equal(hw.service.lastReceipt.hook.outcome, 'failed');
    assert.equal(hw.service.lastReceipt.hook.tool_response_digest, responseDigest({ error: 'Command failed with exit code 1', is_interrupt: false }));
    // a PostToolUse stdin given to the failure event (another hook_event_name) is an input error
    assert.equal((await send(hw, 'PostToolUseFailure', postInput(pre))).exit, 1);
  });
});

test('MIP-CONF-973 one tool_use_id twice: the second PreToolUse is refused (exit 2) without an approval request and consumes nothing, also after a refusal; the same id in another session is another call', async () => {
  await withWorld({ approver: { mode: (n) => (n === 2 ? 'veto' : 'approve') } }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const count = storeCount(hw);
    const again = await send(hw, 'PreToolUse', pre);
    assert.equal(again.exit, 2);
    assert.match(deny(again).permissionDecisionReason, new RegExp(`the tool_use_id ${pre.tool_use_id} of this session was seen before \\(attempted\\): one tool call has one decision`));
    assert.equal(storeCount(hw), count);
    assert.equal(hw.approver.texts.length, 1, 'no second approval request');
    // a refused call (the second request is vetoed) cannot be asked again under its id
    const other = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', other)).exit, 2);
    assert.match(deny(await send(hw, 'PreToolUse', other)).permissionDecisionReason, /seen before \(refused\)/);
    assert.equal(hw.approver.texts.length, 2);
    // the same tool_use_id in another session
    assert.equal((await send(hw, 'PreToolUse', { ...pre, session_id: 'sess-2' })).exit, 0);
  });
});

test('MIP-CONF-974 Code Mode: the REPL call and a call inside its code are two bindings with two digests and two decisions; the REPL\'s Permit does not let the inner Bash through', async () => {
  await withWorld({ approver: { mode: (n) => (n === 1 ? 'approve' : 'veto') } }, async (hw) => {
    const repl = preInput(hw, { tool: 'REPL', input: { code: "await Bash({ command: 'git push' });" } });
    assert.equal((await send(hw, 'PreToolUse', repl)).exit, 0);
    assert.ok(hw.approver.texts[0].includes("  await Bash({ command: 'git push' });"));
    assert.ok(hw.approver.texts[0].includes('the tool calls inside this code reach the gate one by one, each with its own tool_use_id (MIP-HOOK-8)'));
    const inner = preInput(hw, { tool: 'Bash', input: { command: "cd 'app' && git push" } });
    const r = await send(hw, 'PreToolUse', inner);
    assert.equal(r.exit, 2);
    const a = hw.service.record('sess-1', repl.tool_use_id); const b = hw.service.record('sess-1', inner.tool_use_id);
    assert.notEqual(a.action_digest, b.action_digest);
    assert.notEqual(a.domain, b.domain);
    assert.deepEqual([a.state, b.state], ['attempted', 'refused']);
    assert.equal(hw.approver.texts.length, 2, 'two decisions');
  });
});

test('MIP-CONF-975 the Edit and Write renders show every line of their text; a field outside the render, or of the wrong type, is unrendered and the call is not approvable (exit 2, nothing asked of the approvers)', async () => {
  const cwd = '/w';
  const e = renderHook({ tool_name: 'Edit', cwd, tool_input: { file_path: '/w/a.js', old_string: 'x\ny', new_string: 'z', replace_all: true } });
  assert.deepEqual(e.sections.slice(1), ['tool: Edit', 'cwd: /w', 'edit: /w/a.js, replace_all: true', 'old_string (2 lines, 3 bytes):', '- x', '- y', 'new_string (1 line, 1 bytes):', '+ z']);
  assert.deepEqual(e.unrendered, []);
  const w = renderHook({ tool_name: 'Write', cwd, tool_input: { file_path: '/w/b.txt', content: 'one\ntwo\n' } });
  assert.deepEqual(w.sections.slice(1), ['tool: Write', 'cwd: /w', 'write: /w/b.txt', 'content (3 lines, 8 bytes):', '+ one', '+ two', '+ ']);
  assert.deepEqual(renderHook({ tool_name: 'Edit', cwd, tool_input: { file_path: '/w/a.js', old_string: 'x', new_string: 'z', replace_all: 'yes' } }).unrendered, ['tool_input.replace_all: not a boolean, not shown']);
  assert.deepEqual(renderHook({ tool_name: 'Write', cwd, tool_input: { file_path: '/w/b', content: 'c', mode: 'x' } }).unrendered, ['tool_input.mode: a field outside the hook/1 render of Write, not shown']);
  assert.deepEqual(renderHook({ tool_name: 'Read', cwd, tool_input: { file_path: '/w/b' } }).unrendered, ['tool_input.file_path: the hook/1 translator does not render the tool Read, not shown']);
  await withWorld({}, async (hw) => {
    const r = await send(hw, 'PreToolUse', preInput(hw, { tool: 'Write', input: { file_path: join(hw.workspace, 'b.txt'), content: 'c', mode: 'x' } }));
    assert.equal(r.exit, 2);
    assert.match(deny(r).permissionDecisionReason, /^riftseal: the approval request was not taken \(HTTP 422: E_NOT_APPROVABLE: the binding cannot be rendered: E_NOT_APPROVABLE: the F1 rendering cannot be approved \(MIP-XLT-2\)\)$/);
    assert.equal(hw.approver.texts.length, 0);
    const ok = await send(hw, 'PreToolUse', preInput(hw, { tool: 'Write', input: { file_path: join(hw.workspace, 'b.txt'), content: 'one\ntwo' } }));
    assert.equal(ok.exit, 0);
    assert.ok(hw.approver.texts[0].includes('  + one\n  + two'));
  });
});

test('MIP-CONF-976 an mcp__ tool: every field of its input is rendered (path = JSON, nested objects by path), and the call goes through', async () => {
  const r = renderHook({ tool_name: 'mcp__github__create_issue', cwd: '/w', tool_input: { repo: 'o/r', title: 'T', labels: ['a', 'b'], body: { text: 'x', n: 1 } } });
  assert.deepEqual(r.sections.slice(3), ['tool_input.body.n = 1', 'tool_input.body.text = "x"', 'tool_input.labels = ["a","b"]', 'tool_input.repo = "o/r"', 'tool_input.title = "T"']);
  assert.deepEqual(r.unrendered, []);
  await withWorld({}, async (hw) => {
    const pre = preInput(hw, { tool: 'mcp__github__create_issue', input: { repo: 'o/r', title: 'T' } });
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.ok(hw.approver.texts[0].includes('tool_input.title = "T"'));
  });
});

test('MIP-CONF-977 the same-machine mode: with the approvers\' software keys (key_class B) on the machine the hook runs on, hook.json says same_machine true and key_class B, and the receipt stays valid (verifier exit 0)', async () => {
  await withWorld({ sameMachine: true, mandate: softwareKeys }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    assert.equal(hw.service.lastReceipt.verifier.exitCode, 0);
    assert.deepEqual([hw.service.lastReceipt.hook.same_machine, hw.service.lastReceipt.hook.key_class], [true, 'B']);
    assert.equal(hw.service.lastReceipt.payload.get('proves'), 'decision');
  });
});

test('MIP-CONF-978 the hook service\'s workload outside the mandate\'s scope.workloads: no Permit, E_MANDATE_SCOPE (workload_id), exit 2', async () => {
  await withWorld({ workloadId: OTHER_SPIFFE }, async (hw) => {
    const r = await send(hw, 'PreToolUse', preInput(hw));
    assert.equal(r.exit, 2);
    assert.match(deny(r).permissionDecisionReason, /^riftseal: no Permit: E_MANDATE_SCOPE \(workload_id\): the client certificate SPIFFE ID is outside the mandate scope \(MIP-PROTO-7\)$/);
  });
});

test('MIP-CONF-979 a cut-off or malformed stdin: E_INPUT, exit 2 on PreToolUse (exit 1 on a Post), nothing recorded', async () => {
  await withWorld({}, async (hw) => {
    const full = JSON.stringify(preInput(hw));
    const cases = [
      [full.slice(0, full.length - 7), /^riftseal: E_INPUT: the stdin is not one JSON object \(/],
      ['', /^riftseal: E_INPUT: the stdin is empty$/],
      [JSON.stringify({ ...preInput(hw), tool_use_id: undefined }), /^riftseal: E_INPUT: tool_use_id is not 1 to 256 printable ASCII characters without # and spaces$/],
      [JSON.stringify({ ...preInput(hw), session_id: 'a#b' }), /^riftseal: E_INPUT: session_id is not/],
      [JSON.stringify({ ...preInput(hw), hook_event_name: 'PostToolUse' }), /^riftseal: E_INPUT: hook_event_name is "PostToolUse", not PreToolUse$/],
      [JSON.stringify({ ...preInput(hw), tool_input: [] }), /^riftseal: E_INPUT: tool_input is not a JSON object$/],
      [JSON.stringify({ ...preInput(hw), cwd: 'relative/dir' }), /^riftseal: E_INPUT: cwd is not an absolute path$/],
      [JSON.stringify({ ...preInput(hw), permission_mode: 'manual' }), /^riftseal: E_INPUT: permission_mode "manual" is none of/],
    ];
    for (const [stdin, want] of cases) {
      const r = await send(hw, 'PreToolUse', stdin);
      assert.equal(r.exit, 2, stdin.slice(0, 60));
      assert.match(deny(r).permissionDecisionReason, want);
    }
    assert.deepEqual(Object.keys(hw.service.records), []);
    assert.equal((await send(hw, 'PostToolUse', full.slice(0, 10))).exit, 1);
    // CLAUDE_PROJECT_DIR not the served workspace
    const r = await send(hw, 'PreToolUse', preInput(hw), hw.home);
    assert.equal(r.exit, 2);
    assert.match(deny(r).permissionDecisionReason, /E_INPUT: CLAUDE_PROJECT_DIR .* is not the workspace this gate serves/);
  });
});

test('hook/1 (MIP-HOOK-3, MIP-XLT-1): the escape is written out in src/xlt/hook.js with the same text as src/xlt/deploy.js, the module imports nothing of src/xlt, and the translator digest is over its own source', async () => {
  const { readFileSync: read } = await import('node:fs');
  const { createHash } = await import('node:crypto');
  const { BUILTINS, translatorDigest } = await import('../src/xlt/registry.js');
  const { digest } = await import('../src/digest.js');
  const { encode } = await import('../src/cbor.js');
  const ESCAPE = /\n\/\/ ---- the escape [\s\S]*?\/\/ ---- end of the escape ----\n/;
  const hook = read(new URL('../src/xlt/hook.js', import.meta.url), 'utf8');
  const deploy = read(new URL('../src/xlt/deploy.js', import.meta.url), 'utf8');
  assert.equal(ESCAPE.exec(hook)?.[0], ESCAPE.exec(deploy)?.[0]);
  assert.deepEqual([...hook.matchAll(/^import\s/gm)], []);
  const t = BUILTINS.find((b) => b.kind === 'hook');
  assert.deepEqual([t.version, t.type, t.forms], ['1', 'F1', ['request']]);
  const own = createHash('sha256').update(read(new URL('../src/xlt/hook.js', import.meta.url))).digest('hex');
  assert.equal(hex(translatorDigest(t)), hex(digest('input', encode(['riftseal-xlt', 'hook', '1', 'F1', own]))));
});
