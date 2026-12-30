// Covers: MIP-CONF-995…MIP-CONF-1006 (fix-060, MIP 1.2bc, the review-060 items of the Claude Code hook gate, MIP-HOOK-4…MIP-HOOK-7,
// MIP-PROTO-46): a stop between the gate's writes and the store's (the consuming record, the Post's COMMITTED, the receipt directory's
// rename), the window's end at the tick, an unreadable pending file, the key class of an unknown credential, a receipt the verifier
// does not read with exit 0, the check's settings and service steps, the socket's bytes and the hook process's deadline, the DB and
// CI target with another key, and the negative tests of MIP-HOOK-6 and MIP-HOOK-7. A stop is a fault injected at the point (the
// consumption point's consume, the store's commit, the chain file's rename through node:fs) and a new HookService over the same pending
// file, store and receipt directory (test/p9/hook-world.js, hw.restart), as the deployment gate's restart tests do.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs, { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { hookActionDigest, hookInputDigest, pathDigest } from '../src/executor/package.js';
import { signReceipt } from '../src/executor/receipt.js';
import { assembleBundle } from '../src/executor/stub.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { verifyBundle } from '../src/verifier/index.js';
import { HookService, HookStateError } from '../src/hook/service.js';
import { keyClassOf, receiptDirsOf, responseDigest } from '../src/hook/receipt.js';
import { callHookGate, hookCallDeadlineMs, serveHookGate } from '../src/hook/ipc.js';
import { commandWords, runHookCheck, settingsIssue } from '../src/hook/check.js';
import { hookSettings, initHookDir } from '../src/hook/init.js';
import { startHookRunner, HOOK_CONFIG_FORMAT, HOOK_FILES, HookRunnerError } from '../src/hook/runner.js';
import { hookWorld, preInput, postInput, send, fakeApprover } from './p9/hook-world.js';
import { makeWorld, seal, issue, consumptionPoint, M, SPIFFE, DB_SCOPE, reattestation } from './p2a/world.js';

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const receiptDirs = (hw) => receiptDirsOf(join(hw.hookDir, 'receipts')).map((d) => d.name);
const pendingFile = (hw) => join(hw.hookDir, 'store', 'hook-pending.json');
const kinds = (svc) => svc.alerts.map((a) => a.kind);
const ROOT = new URL('..', import.meta.url);
const read = (rel) => readFileSync(new URL(rel, ROOT), 'utf8');

async function withWorld(o, fn) {
  const hw = hookWorld(o);
  try { await fn(hw); } finally { await hw.close(); }
}

/** The pending file as a stop leaves it: `fields` over one record. */
function editRecord(hw, domain, fields) {
  const all = JSON.parse(readFileSync(pendingFile(hw), 'utf8'));
  writeFileSync(pendingFile(hw), `${JSON.stringify({ ...all, [domain]: { ...all[domain], ...fields } })}\n`);
}

test('MIP-CONF-995 a stop between the consuming record and the attempted one (review-060 Low 1): after a restart the tick takes the consuming record by the store\'s record of its jti: with ATTEMPTED it is attempted (and RECONCILING with one hook_unobserved alert when no Post comes within the window); without a store record it is refused with one hook_rejected alert and the Permit is not consumed; a tick leaves alone a record a PreToolUse is still consuming (MIP-HOOK-4)', async () => {
  await withWorld({ waitS: 60 }, async (hw) => {
    const consume = hw.cp.consume.bind(hw.cp);
    hw.cp.consume = async (a) => { await consume(a); throw new Error('the process stops after the store write'); };
    const pre = preInput(hw);
    await assert.rejects(send(hw, 'PreToolUse', pre), /the process stops after the store write/);
    hw.cp.consume = consume;
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'consuming');
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'ATTEMPTED');
    const svc = hw.restart();
    assert.equal(svc.record('sess-1', pre.tool_use_id).state, 'consuming', 'the record from the pending file');
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'ATTEMPTED' }]);
    assert.equal(svc.record('sess-1', pre.tool_use_id).state, 'attempted');
    assert.equal(svc.record('sess-1', pre.tool_use_id).attempted_at, hw.cp.store.recordOf(raw(rec.jti)).get('attempted_at'));
    hw.clock.t += 60;
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'RECONCILING' }]);
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'RECONCILING');
    assert.deepEqual(kinds(svc), ['hook_unobserved']);
  });
  await withWorld({ waitS: 60 }, async (hw) => {
    hw.cp.consume = async () => { throw new Error('the process stops before the store write'); };
    const pre = preInput(hw);
    await assert.rejects(send(hw, 'PreToolUse', pre), /the process stops before the store write/);
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'consuming');
    assert.equal(hw.cp.store.records.length, 0);
    const svc = hw.restart();
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'REFUSED' }]);
    assert.equal(svc.record('sess-1', pre.tool_use_id).state, 'refused');
    assert.equal(svc.record('sess-1', pre.tool_use_id).reason, 'restart');
    assert.deepEqual(svc.alerts.map((a) => [a.kind, a.detail.cause]), [['hook_rejected', 'restart']]);
    assert.match(svc.alerts[0].detail.message, /^the consumption of jti [0-9a-f]+ has no store record \(it stopped before it\): the Permit was not consumed$/);
    assert.equal(hw.cp.store.records.length, 0, 'nothing consumed');
    assert.notEqual([...hw.iss.permits.values()][0].activated, true);
    assert.deepEqual(await svc.tick(), [], 'one alert');
  });
  await withWorld({ waitS: 60 }, async (hw) => {
    // a PreToolUse still consuming: the tick leaves its record alone
    const consume = hw.cp.consume.bind(hw.cp);
    let go;
    const gate = new Promise((r) => { go = r; });
    hw.cp.consume = async (a) => { await gate; return consume(a); };
    const pre = preInput(hw);
    const running = send(hw, 'PreToolUse', pre);
    await new Promise((r) => setTimeout(r, 0));
    for (let i = 0; i < 20 && hw.service.record('sess-1', pre.tool_use_id)?.state !== 'consuming'; i += 1) await new Promise((r) => setTimeout(r, 5));
    assert.equal(hw.service.record('sess-1', pre.tool_use_id).state, 'consuming');
    assert.deepEqual(await hw.service.tick(), []);
    go();
    assert.equal((await running).exit, 0);
    assert.equal(hw.service.record('sess-1', pre.tool_use_id).state, 'attempted');
  });
});

test('MIP-CONF-996 a stop between the store\'s COMMITTED and the committed record (review-060 Low 2): the Post\'s observed outcome is durable before the store\'s COMMITTED; after a restart the tick commits the record and writes the receipt with that outcome, not RECONCILING and no hook_unobserved alert; a stop before the store\'s COMMITTED is committed by the tick as well (MIP-HOOK-4)', async () => {
  await withWorld({ waitS: 60 }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const store = hw.cp.store;
    const commit = store.commit.bind(store);
    store.commit = (...a) => { commit(...a); throw new Error('the process stops after the store COMMITTED'); };
    await assert.rejects(send(hw, 'PostToolUse', postInput(pre)), /the process stops after the store COMMITTED/);
    store.commit = commit;
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.deepEqual([rec.state, store.lastStateOf(raw(rec.jti))], ['attempted', 'COMMITTED']);
    const svc = hw.restart();
    hw.clock.t += 60;
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'RECEIPTED' }]);
    const after = svc.record('sess-1', pre.tool_use_id);
    assert.deepEqual([after.state, after.outcome, after.tool_response_digest], ['receipted', 'ok', responseDigest(postInput(pre).tool_response)]);
    assert.deepEqual(kinds(svc), []);
    assert.equal(receiptDirs(hw).length, 1);
    assert.equal(JSON.parse(readFileSync(join(after.receipt_path, 'hook.json'), 'utf8')).outcome, 'ok');
    assert.equal(store.lastStateOf(raw(rec.jti)), 'COMMITTED');
  });
  await withWorld({ waitS: 60 }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const store = hw.cp.store;
    const commit = store.commit.bind(store);
    store.commit = () => { throw new Error('the process stops before the store COMMITTED'); };
    await assert.rejects(send(hw, 'PostToolUseFailure', postInput(pre, { error: 'exit 1' })), /the process stops before the store COMMITTED/);
    store.commit = commit;
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(store.lastStateOf(raw(rec.jti)), 'ATTEMPTED');
    const svc = hw.restart();
    hw.clock.t += 60;
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'RECEIPTED' }]);
    assert.equal(svc.record('sess-1', pre.tool_use_id).outcome, 'failed');
    assert.equal(store.lastStateOf(raw(rec.jti)), 'COMMITTED');
    assert.deepEqual(kinds(svc), []);
  });
});

test('MIP-CONF-997 a stop after the receipt directory\'s rename and before chain.json (review-060 Low 3): the committed record goes on at the tick without a second receipt of the call, chain.json is finished past that directory, and the next call\'s receipt_seq is not repeated and its previous core digest is that receipt\'s (MIP-HOOK-4)', async () => {
  await withWorld({}, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const rename = fs.renameSync;
    fs.renameSync = (a, b) => { if (String(b).endsWith(join('receipts', 'chain.json'))) throw new Error('the process stops before chain.json'); return rename(a, b); };
    try { assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0); } finally { fs.renameSync = rename; }
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'receipt_pending');
    assert.equal(receiptDirs(hw).length, 1);
    assert.equal(existsSync(join(hw.hookDir, 'receipts', 'chain.json')), false);
    // the state a stop leaves before the error is written down: committed, the directory renamed, chain.json the old one
    editRecord(hw, rec.domain, { state: 'committed', receipt_error: undefined, receipt_alerted: undefined });
    const svc = hw.restart();
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'RECEIPTED' }]);
    const [first] = receiptDirs(hw);
    assert.deepEqual(receiptDirs(hw), [first], 'no second receipt of the call');
    assert.equal(svc.record('sess-1', pre.tool_use_id).receipt_path, join(hw.hookDir, 'receipts', first));
    const chain = JSON.parse(readFileSync(join(hw.hookDir, 'receipts', 'chain.json'), 'utf8'));
    const core1 = hex(digest('receipt-core', decode(readFileSync(join(hw.hookDir, 'receipts', first, 'receipt.cose')))[2]));
    assert.deepEqual(chain, { seq: 1, previous: core1, last: first });
    const pre2 = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre2)).exit, 0);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre2))).exit, 0);
    const dirs = receiptDirsOf(join(hw.hookDir, 'receipts'));
    assert.deepEqual(dirs.map((d) => d.seq), [0, 1], 'receipt_seq 0 and 1, none repeated');
    const second = decode(decode(readFileSync(join(hw.hookDir, 'receipts', dirs[1].name, 'receipt.cose')))[2]);
    assert.deepEqual([second.get('receipt_seq'), hex(second.get('previous_receipt_core_digest'))], [1, core1]);
    assert.equal(svc.lastReceipt.verifier.exitCode, 0);
  });
});

test('MIP-CONF-998 a pending record past its window at the tick (review-060 Note 4): after a restart it is refused with one hook_rejected alert, as a PreToolUse that is still waiting refuses it; the tick leaves alone the record of a PreToolUse that is still waiting (MIP-HOOK-4)', async () => {
  const stuck = { submit: null, taken: false, take: () => { stuck.taken = true; return new Promise(() => {}); } };
  await withWorld({ waitS: 5, approverApi: stuck }, async (hw) => {
    stuck.submit = fakeApprover(hw).submit;
    const pre = preInput(hw);
    send(hw, 'PreToolUse', pre);
    for (let i = 0; i < 50 && !hw.approver.taken; i += 1) await new Promise((r) => setTimeout(r, 5));
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'pending');
    hw.clock.t += 10;
    assert.deepEqual(await hw.service.tick(), [], 'the waiting PreToolUse holds its record');
    const svc = hw.restart();
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'REFUSED' }]);
    assert.deepEqual(svc.alerts.map((a) => [a.kind, a.detail.cause, a.detail.message]), [['hook_rejected', 'window', 'no decision within 5 s']]);
    assert.equal(svc.record('sess-1', pre.tool_use_id).state, 'refused');
    assert.equal(hw.cp.store.records.length, 0);
    assert.deepEqual(await svc.tick(), []);
  });
});

/** A runner directory of the hook world, provisioned and re-attested (the steps of MIP-CONF-988). */
async function runnerDir(hw) {
  const dir = join(hw.home, 'runner');
  mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
  const K = hw.K;
  writeFileSync(join(dir, 'hook-config.json'), JSON.stringify({ format: HOOK_CONFIG_FORMAT, workload_id: SPIFFE, aud: hw.iss.config.aud, workspace: hw.workspace, same_machine: false, approver: { port: 1, rp_id: 'approver.riftseal.test' } }));
  writeFileSync(join(dir, HOOK_FILES.ownerKey), K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.issuerKey), K.issuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.executorKey), K.executor.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.policy), hw.policyBytes);
  writeFileSync(join(dir, HOOK_FILES.mandate), hw.mandateBytes);
  const start = () => startHookRunner({ hookDir: dir, env: {}, now: hw.now, approver: { submit: async () => ({ status: 503 }), take: async () => ({ status: 503 }) }, log: () => {} });
  let ids = null;
  await assert.rejects(start(), (e) => { ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return true; });
  writeFileSync(join(dir, HOOK_FILES.reattestation), reattestation(K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') }));
  return { dir, start };
}

test('MIP-CONF-999 an unreadable hook-pending.json (review-060 Note 5): the service does not start empty: E_STORE_FILE naming the file, and riftseal-hook serve stops with it; a readable one is resumed (MIP-HOOK-4)', async () => {
  await withWorld({}, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    for (const bad of ['{"claude-code:sess-1#toolu', '[]', 'null']) {
      writeFileSync(pendingFile(hw), bad);
      assert.throws(() => hw.restart(), (e) => e instanceof HookStateError && e.code === 'E_STORE_FILE' && e.message.startsWith(`E_STORE_FILE: ${pendingFile(hw)} cannot be read as the gate's pending records (`) && e.message.endsWith('): the consumed tool calls of the store would not go on; the service does not start'));
    }
    const { dir, start } = await runnerDir(hw);
    const r = await start();
    await r.close();
    writeFileSync(join(dir, 'store', 'hook-pending.json'), '{"cut');
    await assert.rejects(start(), (e) => e instanceof HookRunnerError && /^E_STORE_FILE: .*hook-pending\.json cannot be read as the gate's pending records/.test(e.message));
  });
});

test('MIP-CONF-1000 the key class of an approval whose credential is not in the mandate, or carries no class A or B, is null in hook.json, not A (review-060 Note 6); one class is that class, A and B are mixed (MIP-HOOK-7)', () => {
  const cred = (id, k) => M([['credential_id', new Uint8Array(32).fill(id)], ...(k === undefined ? [] : [['key_class', k]])]);
  const appr = (id) => M([['assertion', M([['credential_id', new Uint8Array(32).fill(id)]])]]);
  const mandate = M([['credentials', [cred(1, 'A'), cred(2, 'B'), cred(3), cred(4, 'C')]]]);
  const permit = (...ids) => M([['approvals', ids.map(appr)]]);
  assert.equal(keyClassOf(permit(9), mandate), null, 'not in the mandate');
  assert.equal(keyClassOf(permit(1, 9), mandate), null, 'one of them not in the mandate');
  assert.equal(keyClassOf(permit(3), mandate), null, 'no key_class');
  assert.equal(keyClassOf(permit(4), mandate), null, 'a class that is not A or B');
  assert.equal(keyClassOf(permit(1, 1), mandate), 'A');
  assert.equal(keyClassOf(permit(2), mandate), 'B');
  assert.equal(keyClassOf(permit(1, 2), mandate), 'mixed');
  assert.equal(keyClassOf(permit(), mandate), null);
});

test('MIP-CONF-1001 a receipt the verifier does not read with exit 0 (review-060 Note 7): the record stays receipt_pending naming the receipt and the verdict, with one hook_receipt_failed alert and no hook_unobserved; the next tick writes no second receipt of the call and no second alert (MIP-HOOK-4, MIP-HOOK-6)', async () => {
  await withWorld({ waitS: 60 }, async (hw) => {
    hw.service.mandateHistory = [];
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.deepEqual(await send(hw, 'PostToolUse', postInput(pre)), { exit: 0, stdout: '', stderr: '' });
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'receipt_pending');
    assert.equal(rec.receipt_path, join(hw.hookDir, 'receipts', receiptDirs(hw)[0]));
    assert.match(rec.receipt_error, /^the verifier reads the receipt .* with exit 1 \(SIGNATURE_OR_PERMIT_INVALID\)$/);
    assert.deepEqual(kinds(hw.service), ['hook_receipt_failed']);
    assert.equal(hw.service.alerts[0].detail.path, rec.receipt_path);
    hw.clock.t += 60;
    assert.deepEqual(await hw.service.tick(), [{ domain: rec.domain, state: 'RECEIPT_PENDING' }]);
    assert.equal(receiptDirs(hw).length, 1);
    assert.deepEqual(kinds(hw.service), ['hook_receipt_failed']);
  });
});

test('MIP-CONF-1002 riftseal-hook check (b) reads the command as shell words and (c) sends a request (review-060 Note 8): the printed settings of a hook directory with an apostrophe and a space pass; a longer directory, another subcommand, a command with a shell operator, and a settings object without the mcp__.* group fail; (c) is a FAIL for a socket that does not answer a ping and for a service of another workspace (MIP-HOOK-5)', async () => {
  const binPath = '/opt/riftseal/bin/riftseal-hook.js';
  const hookDir = "/home/dev/it's a hook";
  const good = hookSettings({ nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 });
  assert.equal(settingsIssue(good, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), null);
  assert.deepEqual(commandWords(good.hooks.PreToolUse[0].hooks[0].command), ['/usr/bin/node', binPath, 'pre', '--hook-dir', hookDir]);
  assert.deepEqual(commandWords('"/usr/bin/node" /b\\ c post --hook-dir "/a \\"b\\""'), ['/usr/bin/node', '/b c', 'post', '--hook-dir', '/a "b"']);
  assert.equal(commandWords("node /b pre --hook-dir '/h' ; rm -rf /"), null);
  assert.equal(commandWords("node /b pre --hook-dir '/h"), null);
  const longer = hookSettings({ nodePath: '/usr/bin/node', binPath, hookDir: `${hookDir}2`, waitS: 300 });
  assert.equal(settingsIssue(longer, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PreToolUse handler runs /usr/bin/node ${binPath} pre --hook-dir ${hookDir}`);
  const tail = { hooks: { ...good.hooks, PreToolUse: good.hooks.PreToolUse.map((g) => ({ ...g, hooks: g.hooks.map((h) => ({ ...h, command: `${h.command} ; true` })) })) } };
  assert.equal(settingsIssue(tail, { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PreToolUse handler runs /usr/bin/node ${binPath} pre --hook-dir ${hookDir}`);
  const one = (event) => ({ hooks: { ...good.hooks, [event]: good.hooks[event].filter((g) => g.matcher !== 'mcp__.*') } });
  assert.equal(settingsIssue(one('PreToolUse'), { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PreToolUse handler in the matcher group "mcp__.*" runs /usr/bin/node ${binPath} pre --hook-dir ${hookDir} with onFailure "block" and the timeout`);
  assert.equal(settingsIssue(one('PostToolUseFailure'), { nodePath: '/usr/bin/node', binPath, hookDir, waitS: 300 }), `no PostToolUseFailure handler in the matcher group "mcp__.*" runs /usr/bin/node ${binPath} post --hook-dir ${hookDir}`);
  // a real hook directory with an apostrophe and a space, its printed settings read from a file
  await withWorld({}, async (hw) => {
    const out = [];
    const dir = join(hw.home, "it's a hook");
    const made = initHookDir({ hookDir: dir, projectDir: hw.workspace, nodePath: process.execPath, binPath, now: hw.now, out: (t) => out.push(t) });
    const settingsPath = join(hw.home, 'settings.json');
    writeFileSync(settingsPath, JSON.stringify(made.settings));
    const check = async () => {
      const lines = [];
      await runHookCheck({ hookDir: dir, settingsPath, live: false, env: {}, binPath, now: hw.now, out: (t) => lines.push(t), approver: { take: async () => ({ status: 404 }) } });
      return lines.join('');
    };
    assert.match(await check(), /^PASS \(b\) settings: /m);
    // (c): a socket that takes the connection and never answers
    const sock = join(dir, 'hook.sock');
    const held = [];
    const silent = net.createServer((s) => { held.push(s); });
    await new Promise((r) => silent.listen(sock, r));
    try { assert.match(await check(), /^FAIL \(c\) service: .*hook\.sock does not answer \(no answer within 5 s\)/m); } finally { for (const s of held) s.destroy(); await new Promise((r) => silent.close(r)); }
    // a hook service of another workspace, then of this one
    for (const [workspace, want] of [['/elsewhere', /^FAIL \(c\) service: .*hook\.sock answers for the workspace \/elsewhere, not /m], [made.config.workspace, /^PASS \(c\) service: .*hook\.sock answers a ping for /m]]) {
      const server = await serveHookGate({ workspace, handle: async () => ({ exit: 0, stdout: '', stderr: '' }) }, sock);
      try { assert.match(await check(), want); } finally { await new Promise((r) => server.close(r)); }
    }
  });
});

const HU = 'árvíztűrő tükörfúrógép';

/** Writes `bytes` to the socket in two parts split inside a multi-byte character, with a pause between, then reads the reply. */
function splitWrite(socketPath, bytes, at) {
  return new Promise((ok, fail) => {
    const s = net.createConnection(socketPath);
    const chunks = [];
    s.on('connect', () => { s.write(bytes.subarray(0, at)); setTimeout(() => s.write(bytes.subarray(at)), 60); });
    s.on('data', (d) => chunks.push(d));
    s.on('end', () => ok(Buffer.concat(chunks).toString('utf8')));
    s.on('error', fail);
  });
}

test('MIP-CONF-1003 the socket\'s bytes and the hook process\'s deadline (review-060 Note 10): a Bash command and a Write content with accented letters, sent with the chunk boundary inside a multi-byte character, reach the service as the same text and the same input digest; a reply split the same way reaches the hook process whole; a service that does not answer is exit 2 on PreToolUse and exit 1 on a Post after the deadline, which is the window + 60 s (MIP-HOOK-4)', async () => {
  await withWorld({}, async (hw) => {
    const socket = await hw.serve();
    for (const [tool, input] of [['Bash', { command: `echo "${HU}"` }], ['Write', { file_path: join(hw.workspace, 'src', 'hu.txt'), content: `${HU}\n` }]]) {
      const pre = preInput(hw, { tool, input });
      const bytes = Buffer.from(`${JSON.stringify({ event: 'PreToolUse', stdin: JSON.stringify(pre), project_dir: hw.workspace })}\n`, 'utf8');
      const at = bytes.indexOf(Buffer.from('ű', 'utf8')) + 1; // between the two bytes of ű
      assert.ok(at > 1);
      const reply = JSON.parse(await splitWrite(socket, bytes, at));
      assert.deepEqual(reply, { exit: 0, stdout: '', stderr: '' }, tool);
      const rec = hw.service.record('sess-1', pre.tool_use_id);
      assert.equal(rec.action_digest, hex(hookActionDigest({ toolName: tool, inputDigest: hookInputDigest(input), cwdDigest: pathDigest(hw.workspace) })), tool);
      assert.ok(hw.approver.texts.at(-1).includes(HU), tool);
      assert.ok(!hw.approver.texts.at(-1).includes('\uFFFD'), tool);
    }
  });
  // the hook process's side: a reply split inside ű
  await withWorld({}, async (hw) => {
    const sock = join(hw.home, 'r.sock');
    const reply = Buffer.from(`${JSON.stringify({ exit: 2, stdout: '', stderr: `riftseal: ${HU}\n` })}\n`, 'utf8');
    const at = reply.indexOf(Buffer.from('ű', 'utf8')) + 1;
    const server = net.createServer((s) => { s.once('data', () => { s.write(reply.subarray(0, at)); setTimeout(() => s.end(reply.subarray(at)), 60); }); });
    await new Promise((r) => server.listen(sock, r));
    try {
      const r = await callHookGate({ event: 'PreToolUse', socketPath: sock, stdin: '{}', projectDir: hw.workspace });
      assert.deepEqual(r, { exit: 2, stdout: '', stderr: `riftseal: ${HU}\n` });
    } finally { await new Promise((r) => server.close(r)); }
  });
  // the deadline: a service that takes the request and never answers
  await withWorld({}, async (hw) => {
    assert.equal(hookCallDeadlineMs(), 360000);
    assert.equal(hookCallDeadlineMs(5), 65000);
    const sock = join(hw.home, 's.sock');
    const open = [];
    const server = net.createServer((s) => { open.push(s); });
    await new Promise((r) => server.listen(sock, r));
    try {
      const within = (p, ms) => Promise.race([p, new Promise((r) => setTimeout(() => r('no answer from callHookGate'), ms))]);
      const pre = await within(callHookGate({ event: 'PreToolUse', socketPath: sock, stdin: '{}', projectDir: hw.workspace, deadlineMs: 200 }), 3000);
      assert.deepEqual(pre, { exit: 2, stdout: '', stderr: 'riftseal: the hook service is not reachable (no answer within 1 s); the tool call is blocked\n' });
      const post = await within(callHookGate({ event: 'PostToolUse', socketPath: sock, stdin: '{}', projectDir: hw.workspace, deadlineMs: 200 }), 3000);
      assert.deepEqual(post, { exit: 1, stdout: '', stderr: 'riftseal: the hook service is not reachable (no answer within 1 s)\n' });
    } finally { for (const s of open) s.destroy(); await new Promise((r) => server.close(r)); }
  });
});

test('MIP-CONF-1004 a DB or CI target with another key beside dsn_hash or ci_oidc_digest (review-060 Note 9, measured): the issuer does not close these shapes and issues the Permit; the key is part of the target_scope_hash, so a consumption point whose own DB target has no such key does not take the Permit (MIP-PROTO-46, MIP-PROTO-11)', () => {
  const w = makeWorld();
  const extra = M([...DB_SCOPE, ['schema_hint', 'x']]);
  const r = issue(w, seal(w, { domain: 'db-extra' }), { targetScope: extra });
  assert.ok(r.payload, r.rejection?.hint);
  assert.deepEqual([...r.payload.get('target_scope').keys()].sort(), ['dsn_hash', 'schema_hint', 'tables']);
  const ci = issue(w, seal(w, { domain: 'ci-extra' }), { targetScope: M([['ci_oidc_digest', new Uint8Array(32).fill(5)], ['job', 'build']]) });
  assert.ok(ci.payload, ci.rejection?.hint);
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: 'cp-db-1', targetScope: DB_SCOPE });
  assert.equal(cp.localCheck(r.payload, targetScopeHash(DB_SCOPE), DB_SCOPE), false, 'the consumer\'s own DB target');
  assert.equal(cp.localCheck(r.payload, targetScopeHash(extra), extra), true, 'a consumer whose own target has the key');
});

/** A receipt like the gate's, from its written payload with `change` over it, signed by the executor and countersigned: its bundle. */
function forgedBundle(hw, svc, change) {
  const rec = svc.lastReceipt;
  const payload = change(new Map(rec.payload));
  const bytes = signReceipt(payload, hw.K.executor.privateKey);
  const kss = hw.iss.latestKeyStatus();
  const cs = hw.iss.countersign(new Map([['mip_version', payload.get('mip_version')], ['receipt', bytes]]), { issuerVerified: [] });
  const permitBytes = readFileSync(join(rec.path, 'permit.cose'));
  return assembleBundle({
    receipt: bytes, permit: new Uint8Array(permitBytes), mandateBytes: svc.mandateBytes, policyBytes: svc.policyBytes, register: hw.iss.keyRegisterObject(),
    revocation: hw.iss.revocationSnapshot(), keyStatus: [kss], countersignature: cs, owner: svc.owner, issuer: svc.issuerKey, mandateHistory: svc.mandateHistory,
    asOf: { value: hw.now(), source: 'nts' },
  });
}

test('MIP-CONF-1005 MIP-HOOK-6, negative: a hook receipt that claims more than the decision, signed by the gate\'s executor key and countersigned (proves request, or INVENTORY_CLEAN without a counted writer number, or a writer count of 0 with an unknown inventory), is not read with exit 0; the gate\'s own receipt is, at proves decision', async () => {
  await withWorld({}, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    const svc = hw.service;
    assert.equal(verifyBundle(forgedBundle(hw, svc, (p) => p)).exitCode, 0, 'the same payload signed again');
    const forged = [
      ['proves request', (p) => p.set('proves', 'request')],
      ['INVENTORY_CLEAN with writers null', (p) => p.set('claims', [...p.get('claims').filter((c) => c !== 'OBSERVE_ONLY'), 'INVENTORY_CLEAN', 'OBSERVE_ONLY'])],
      ['INVENTORY_CLEAN with writers 0 and an unknown inventory', (p) => p.set('writers_outside_executor_at_consumption', 0).set('inventory_state_at_consumption', 'unknown').set('claims', [...p.get('claims').filter((c) => c !== 'OBSERVE_ONLY'), 'INVENTORY_CLEAN', 'OBSERVE_ONLY'])],
    ];
    for (const [name, change] of forged) {
      const v = verifyBundle(forgedBundle(hw, svc, change));
      assert.notEqual(v.exitCode, 0, name);
      assert.notEqual(v.output.proves, 'request', name);
    }
  });
});

test('MIP-CONF-1006 MIP-HOOK-7, negative: a same_machine statement that is not true (the string "yes", a 1) does not reach hook.json as true, and approvals of class A and B are mixed, not the class of one of them', async () => {
  for (const sameMachine of ['yes', 1]) {
    await withWorld({ sameMachine }, async (hw) => {
      const pre = preInput(hw);
      assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
      assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
      assert.equal(hw.service.lastReceipt.hook.same_machine, false, String(sameMachine));
    });
  }
  let n = 0;
  const half = (m) => new Map([...m, ['credentials', m.get('credentials').map((c) => (c.get('role') === 'approver' && (n += 1) === 2 ? new Map([...c, ['key_class', 'B']]) : c))]]);
  await withWorld({ mandate: half }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    assert.equal(hw.service.lastReceipt.hook.key_class, 'mixed');
    assert.equal(hw.service.lastReceipt.verifier.exitCode, 0);
  });
});

test('fix-060 docs (review-060 Notes 4, 6, 11, 12): docs/hook-gate.md and the README say the measured outcome of an exit 0 without output, the Code Mode table as measured, the key_class values with null, and one hook_rejected alert for a pending record past its window', () => {
  const doc = read('docs/hook-gate.md');
  const readme = read('README.md');
  const flat = (t) => t.replace(/\s*\n\s*/g, ' ');
  const SENTENCE = 'The hook exits 0 with no output, which the hooks page describes as no decision to report: the call goes on through Claude Code\'s own permission flow, and the gate never prints permissionDecision allow.';
  assert.ok(flat(doc).includes(SENTENCE), 'docs/hook-gate.md');
  assert.ok(flat(readme).includes(SENTENCE), 'README.md');
  assert.ok(!flat(doc).includes('permission prompt stays'));
  assert.ok(!flat(readme).includes('decides a tool call before it runs'));
  assert.ok(flat(doc).includes('In Code Mode, version 2.1.329 or later, the outcome follows the handler\'s `onFailure`: unset, a hook that times out is refused and a hook that fails another way goes on to the permission checks'));
  assert.ok(flat(doc).includes('with `"block"` both are refused; with `"continue"` both go on to the permission checks'));
  assert.ok(!flat(doc).includes('refused with or without `onFailure`'));
  assert.match(doc, /^\| `key_class` \| `A`, `B`, `mixed` or null/m);
  for (const t of [doc, readme]) {
    assert.equal((t.match(/\u2014/g) ?? []).length, 0);
    assert.equal((t.match(/[\u201C\u201D\u2018\u2019]/g) ?? []).length, 0);
  }
  for (const l of doc.split('\n')) if (!l.startsWith('|') && !l.startsWith('```') && !/^\s*"/.test(l)) assert.ok(l.length <= 105, l);
});

test('fix-060 (review-060 Note 15): the docs start the hook gate as node bin/riftseal-hook.js (gitea-gate-2: the package.json bin field names riftseal-hook, riftseal-gitea and riftseal-tool beside riftseal-verify, test/gitea-gate-2.test.js)', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.deepEqual(pkg.bin, { 'riftseal-verify': 'bin/riftseal-verify.js', 'riftseal-hook': 'bin/riftseal-hook.js', 'riftseal-gitea': 'bin/riftseal-gitea.js', 'riftseal-tool': 'bin/riftseal-tool.js' });
  assert.ok(read('docs/hook-gate.md').includes('node bin/riftseal-hook.js init --hook-dir <dir> --project-dir <project> [--same-machine]'));
});

void HookService;
