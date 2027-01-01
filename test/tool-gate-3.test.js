// Covers: MIP-CONF-1049…MIP-CONF-1054 (tool-gate-2, 1054 release-080-prep, MIP 1.2be, MIP-XLT-16, MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-7, MIP-TOOL-8, U-238): the
// approver page keeps the white space of what it shows; the tasks extension does not pass; the channel stops reading one side while the
// other does not take its bytes; riftseal-tool check; one tool call seen by the hook gate and the tool gate.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { APP_CSS, APP_JS } from '../src/approver/pages.js';
import { LineReader, MAX_UNSENT, serveToolGate } from '../src/tool/channel.js';
import { openFileStore } from '../src/store/soft/file-store.js';
import { runShim } from '../src/tool/shim.js';
import { startUpstream, resolveServer } from '../src/tool/upstream.js';
import { modernMeta, ownerParts, toolCall, toolWorld } from './p9/tool-world.js';
import { hookWorld, postInput, preInput, send } from './p9/hook-world.js';

const BIN = fileURLToPath(new URL('../bin/riftseal-tool.js', import.meta.url));
const CHILD = fileURLToPath(new URL('./p3/tool-child.js', import.meta.url));
const DOC = 'docs/tool-gate.md#the-operator-side';
/** Over the limit a sink holds the lines of the one chunk that was being read. */
const SLACK = 1 << 20;
const until = async (fn, what) => { for (let i = 0; i < 2000; i += 1) { const v = fn(); if (v) return v; await new Promise((r) => { setTimeout(r, 5); }); } throw new Error(`never: ${what}`); };
const settle = () => new Promise((r) => { setTimeout(r, 300); });

/** The page's item(): the text nodes it makes of one request, over a document that keeps textContent as one text node per element. */
function pageTexts(request) {
  const element = (tag) => ({ tag, dataset: {}, children: [], append(...c) { this.children.push(...c); }, addEventListener() {} });
  const item = new Function('document', 'fetch', `${APP_JS}\nreturn item;`)({ createElement: element, querySelector: () => null }, () => null);
  const texts = (e) => [...(e.textContent === undefined ? [] : [e.textContent]), ...e.children.flatMap(texts)];
  return texts(item(request));
}

test('MIP-CONF-1049 the approver page: two calls whose arguments differ in one double space are two different text nodes, written as they were rendered, and the style sheet keeps white space (pre-wrap) and wraps a long value (anywhere) on every line of a request (MIP-XLT-16)', async () => {
  const tw = toolWorld();
  try {
    const c = tw.client();
    await c.call(toolCall(1, 'echo', { path: 'a b' }));
    await c.call(toolCall(2, 'echo', { path: 'a  b' }));
    const nodes = tw.approver.texts.map((t) => pageTexts({ id: 'r', sentence: 'a  sentence', needed: 1, done: 0, warnings: ['w  w'], details: t.split('\n'), display_digest: '00' }));
    const one = nodes.map((n) => n.find((x) => x.includes('arguments') && x.includes('path')));
    assert.ok(one[0].endsWith('"a b"') && one[1].endsWith('"a  b"'), one.join('\n'));
    assert.notEqual(one[0], one[1]);
    assert.ok(nodes[0].includes('a  sentence') && nodes[0].includes('Warning: w  w'));
  } finally { await tw.close(); }
  assert.match(APP_CSS, /^li p \{ white-space: pre-wrap; overflow-wrap: anywhere; \}$/m);
  assert.equal((APP_CSS.match(/white-space/g) ?? []).length, 1);
  // every rendered line is a p inside the li
  assert.equal(/createElement\('(?!li|p|details|summary|button)/.test(APP_JS), false);
});

test('MIP-CONF-1050 the tasks extension does not pass: the tasks capability is taken out of the server\'s answers to server/discover and initialize and nothing else of them; a tasks/ request is the JSON-RPC error -32601 (E_MCP_METHOD) and does not reach the server, one without an id is dropped, both named in the log; a tools/call answered with another resultType than complete is COMMITTED, goes to the client as it is, and its type is durable on the record (MIP-TOOL-4, MIP-TOOL-8, U-238)', async () => {
  for (const era of ['modern', 'legacy']) {
    const tw = toolWorld({ mock: { era, tasks: true } });
    try {
      const c = tw.client();
      const method = era === 'modern' ? 'server/discover' : 'initialize';
      const m = await c.call({ id: 1, method, params: {} });
      assert.deepEqual(m.result.capabilities, { tools: {}, extensions: { 'example.com/other': { a: 1 } } });
      const { capabilities: _, ...rest } = m.result;
      assert.ok(era === 'modern' ? rest.supportedVersions[0] === '2026-07-28' : rest.protocolVersion === '2025-11-25');
      assert.ok(tw.lines.some((l) => l.includes(`the tasks capability was taken out of the server's answer to ${method}`)));
      for (const [i, name] of ['tasks/get', 'tasks/update', 'tasks/cancel'].entries()) {
        const e = await c.call({ id: 10 + i, method: name, params: { taskId: 't-1' } });
        assert.deepEqual([e.error.code, e.error.message], [-32601, `E_MCP_METHOD: "${name}" is not passed to the server: the tool gate does not gate the tasks extension`]);
        assert.ok(tw.lines.some((l) => l.includes(`a client line was refused: E_MCP_METHOD: "${name}"`)));
      }
      const before = c.got.length;
      c.send({ method: 'tasks/get', params: {} });
      assert.equal(c.got.length, before);
      assert.ok(tw.lines.at(-1).includes('E_MCP_METHOD: "tasks/get" without an id was dropped'));
      // the id of a refused request is free again
      await c.call({ id: 10, method: 'ping' });
      assert.deepEqual(c.up.received.map((x) => x.method), [method, 'ping']);
    } finally { await tw.close(); }
  }
  const tw = toolWorld();
  try {
    const c = tw.client();
    const line = await c.call({ id: 1, method: 'server/discover', params: {} });
    assert.deepEqual(line.result.capabilities, { tools: {} }, 'an answer without the capability goes on as it came');
    const m = await c.call(toolCall(2, 'task'));
    assert.deepEqual(m.result, { resultType: 'task', task: { taskId: 't-1', status: 'working' } });
    const [rec] = Object.values(JSON.parse(readFileSync(tw.file, 'utf8')));
    assert.deepEqual([rec.result_type, rec.outcome, tw.stateOf(rec)], ['task', 'ok', 'COMMITTED']);
  } finally { await tw.close(); }
});

test('MIP-CONF-1054 the server does not read that the client knows tasks: the capability is taken out of the client\'s own statement, the capabilities of initialize and the _meta key io.modelcontextprotocol/clientCapabilities of every request, a tools/call included, under the same two names as in the server\'s answer; every other field goes on as it came, and the log names it once per connection (MIP-TOOL-4, U-238)', async () => {
  const other = { elicitation: { form: {} }, 'x-tasks': { tasks: 1 } };
  const stated = { ...other, tasks: { list: {} }, extensions: { 'example.com/other': { a: 1 }, 'io.modelcontextprotocol/tasks': { b: 2 } } };
  const passed = { ...other, extensions: { 'example.com/other': { a: 1 } } };
  const KEY = 'io.modelcontextprotocol/clientCapabilities';
  const info = { name: 'claude-code', version: '2.1.358' };
  for (const era of ['modern', 'legacy']) {
    const tw = toolWorld({ mock: { era } });
    try {
      const named = () => tw.lines.filter((l) => l.includes('the tasks capability was taken out of the client\'s')).length;
      const messages = (caps) => (era === 'modern' ? [
        { id: 1, method: 'server/discover', params: { _meta: modernMeta({ [KEY]: caps }) } },
        { id: 2, method: 'tools/list', params: { cursor: 'c', _meta: modernMeta({ [KEY]: caps, 'example.com/kept': 1 }) } },
        toolCall(3, 'echo', { tasks: { q: 1 } }, { toolUseId: 'toolu_caps', meta: { [KEY]: caps } }),
      ] : [
        { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: caps, clientInfo: info } },
        { id: 2, method: 'ping', params: { capabilities: { tasks: {} } } }, // no statement of the client: only initialize has one there
        toolCall(3, 'echo', { tasks: { q: 1 } }, { era: 'legacy', toolUseId: 'toolu_caps' }),
      ]);
      const c = tw.client();
      for (const m of messages(stated)) await c.call(m);
      assert.deepEqual(c.up.received, messages(passed).map((m) => ({ jsonrpc: '2.0', ...m })), era);
      assert.equal(named(), 1, tw.lines.join('\n'));
      // a statement without the capability, or one that is no object, goes on as it came; another connection is named again
      const d = tw.client({ session_id: 'sess-2' });
      for (const [i, caps] of [{ elicitation: {} }, { extensions: [] }, 'tasks', null].entries()) {
        const m = { ...messages(caps)[0], id: 20 + i };
        await d.call(m);
        assert.deepEqual(d.up.received.at(-1), { jsonrpc: '2.0', ...m });
      }
      assert.equal(named(), 1);
      await d.call({ ...messages(stated)[0], id: 30 });
      assert.equal(named(), 2);
    } finally { await tw.close(); }
  }
});

/** The gate behind its real socket with a real child server, and a raw client on the socket. */
async function socketWorld(o = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstb-')));
  const server = resolveServer({ command: process.execPath, args: [CHILD], cwd: home });
  const tw = toolWorld({ server, startUpstream: (on) => startUpstream({ server, env: { PATH: process.env.PATH }, ...on }), ...o.world });
  const net1 = await serveToolGate(tw.gate, join(home, 's.sock'), { probeMs: o.probeMs ?? 5000, holdMaxMs: o.holdMaxMs ?? 300000 });
  const sock = net.createConnection(join(home, 's.sock'));
  sock.on('error', () => {});
  const put = (m) => sock.write(`${JSON.stringify(m)}\n`);
  put({ t: 'hello', uid: 1, pid: 1, session_id: 'sess-b' });
  const at = await until(() => [...net1.sockets][0], 'the serve\'s socket');
  await until(() => tw.gate.sessions.size, 'the session');
  const [session] = tw.gate.sessions;
  return {
    tw, sock, put, at, session, send: (m) => put({ t: 'm', line: JSON.stringify({ jsonrpc: '2.0', ...m }) }),
    close: async () => { sock.destroy(); await tw.close(); for (const s of net1.sockets) s.destroy(); await new Promise((r) => { net1.close(r); }); rmSync(home, { recursive: true, force: true }); },
  };
}

test('MIP-CONF-1051 a side that does not take its bytes holds the other: with a client that does not read, the serve keeps at most 8 MiB and the chunk being read of 64 MiB the server writes, the record of a tools/call ends its response window all the same, and the client then reads every line in order; a server that does not read holds the client\'s lines, a Permit waits for them so that a cancel among them is honored, and a client that goes away or is held too long ends the session; a flood of refused lines is held too; the shim holds both ways (MIP-TOOL-4)', async () => {
  // the client does not read
  const a = await socketWorld();
  try {
    const n = 1024;
    a.send({ id: 1, method: 'flood', params: { n, size: 65536 } });
    await until(() => a.at.writableLength > MAX_UNSENT, 'the limit');
    a.send(toolCall(2, 'echo', { q: 'held' }));
    const rec = await until(() => a.tw.records().find((r) => r.state === 'forwarding'), 'the call sent');
    await settle();
    assert.ok(a.at.writableLength > MAX_UNSENT && a.at.writableLength <= MAX_UNSENT + SLACK, `${a.at.writableLength} unsent bytes`);
    assert.equal(a.at.isPaused(), false, 'the client\'s lines are still read');
    a.tw.clock.t += 1801;
    await a.tw.gate.tick();
    assert.equal(a.tw.gate.record(rec.domain).state, 'reconciling');
    const got = [];
    const reader = new LineReader({ max: 1 << 25, onLine: (l) => { const x = JSON.parse(l); if (x.t === 'm') got.push(JSON.parse(x.line)); }, onBad: () => assert.fail('a bad line') });
    a.sock.on('data', (d) => reader.push(d));
    await until(() => got.some((m) => m.id === 1), 'the flood\'s answer');
    assert.deepEqual(got.filter((m) => m.method).map((m) => m.params.i), Array.from({ length: n }, (_, i) => i));
    await until(() => a.tw.gate.record(rec.domain).late_response_digest, 'the late response');
    assert.equal(a.tw.stateOf(rec), 'RECONCILING');
  } finally { await a.close(); }

  // the server does not read: the serve does not read the client; the client goes away
  const b = await socketWorld({ probeMs: 50 });
  try {
    b.send({ id: 1, method: 'deaf' });
    for (let i = 0; i < 1024; i += 1) b.send({ method: 'notifications/x', params: { data: 'y'.repeat(65536) } });
    await until(() => b.at.isPaused(), 'the client held');
    await settle();
    const unsent = b.sock.writableLength;
    assert.ok(unsent > (64 << 20) - MAX_UNSENT - 2 * SLACK, `${unsent} bytes stay with the client`);
    b.sock.destroy();
    await until(() => b.tw.gate.sessions.size === 0, 'the session of a client that is gone');
  } finally { await b.close(); }

  // a cancel behind the held lines: the Permit is there and is not consumed before the cancel is read
  let decide = null;
  // a step is its real second: after the hold's end the gate gives the waiting lines one (fix-080)
  const d = await socketWorld({ world: { onSleep: () => new Promise((r) => { setTimeout(r, 1000); }) } });
  try {
    const take = d.tw.approver.take.bind(d.tw.approver);
    d.tw.gate.approver = { submit: (b) => d.tw.approver.submit(b), take: async (id) => { await new Promise((r) => { decide = r; }); return take(id); } };
    d.send(toolCall(1, 'echo'));
    await until(() => decide, 'the approval request');
    d.send({ id: 2, method: 'slow', params: { ms: 700 } });
    for (let i = 0; i < 400; i += 1) d.send({ method: 'notifications/x', params: { data: 'y'.repeat(65536) } });
    d.send({ method: 'notifications/cancelled', params: { requestId: 1, reason: 'user' } });
    await until(() => d.at.isPaused(), 'the client held');
    decide();
    await until(() => d.tw.lines.some((l) => l.includes('the Permit is not consumed before they are read')), 'the Permit waiting');
    d.sock.resume();
    const rec = await until(() => d.tw.records().find((r) => r.state !== 'pending'), 'the cancel');
    assert.deepEqual([rec.state, rec.reason, d.tw.cp.store.disk.records.length], ['refused', 'cancelled', 0]);
  } finally { await d.close(); }

  // a shim that is alive behind a server that never reads: the hold has an end, and so has the session
  const e = await socketWorld({ holdMaxMs: 400 });
  try {
    e.send({ id: 1, method: 'deaf' });
    for (let i = 0; i < 400; i += 1) e.send({ method: 'notifications/x', params: { data: 'y'.repeat(65536) } });
    e.sock.end();
    await until(() => e.at.isPaused(), 'the client held');
    await until(() => e.tw.gate.sessions.size === 0, 'the end of the hold');
    assert.ok(e.tw.lines.some((l) => l.includes('waited 0.4 s for a side that does not read')));
  } finally { await e.close(); }

  // refused lines nobody reads the answers of
  const c = await socketWorld();
  try {
    const bad = 'z'.repeat(30);
    for (let i = 0; i < 200000; i += 1) c.put({ t: 'm', line: bad });
    await until(() => c.at.isPaused(), 'the client of the refused lines held');
    assert.ok(c.at.writableLength <= MAX_UNSENT + SLACK, `${c.at.writableLength}`);
    c.sock.resume();
    await until(() => !c.at.isPaused(), 'read again');
  } finally { await c.close(); }

  // the shim: its client does not read; then a serve that does not read
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstb-')));
  const peers = [];
  const serve = net.createServer((s) => { s.on('error', () => {}); peers.push(s); });
  await new Promise((r) => { serve.listen(join(home, 's.sock'), r); });
  try {
    let release = null;
    const stdout = new Writable({ write: (_c, _e, done) => { if (release === true) done(); else release = done; } });
    const stdin = new PassThrough();
    const done = runShim({ socketPath: join(home, 's.sock'), stdin, stdout, stderr: new PassThrough(), env: {} });
    const peer = await until(() => peers[0], 'the shim');
    const line = `${JSON.stringify({ t: 'm', line: 'x'.repeat(65536) })}\n`;
    for (let i = 0; i < 512; i += 1) peer.write(line);
    await until(() => stdout.writableLength > MAX_UNSENT, 'the shim at its limit');
    await settle();
    assert.ok(stdout.writableLength <= MAX_UNSENT + SLACK, `${stdout.writableLength}`);
    const first = release;
    release = true;
    first();
    await until(() => stdout.writableLength === 0 && peer.writableLength === 0, 'the rest');
    for (let i = 0; i < 512; i += 1) stdin.write(`${'x'.repeat(65536)}\n`);
    await until(() => stdin.isPaused(), 'the client of the shim held');
    peer.resume();
    await until(() => !stdin.isPaused() && stdin.readableLength === 0, 'read again');
    stdin.end();
    peer.on('end', () => peer.end());
    assert.equal(await done, 0);
  } finally { for (const p of peers) p.destroy(); await new Promise((r) => { serve.close(r); }); rmSync(home, { recursive: true, force: true }); }
});

/** A tool directory of init with the owner's objects of the P2a world. */
async function toolDirectory() {
  const { initToolDir, TOOL_WORKLOAD } = await import('../src/tool/setup.js');
  const { TOOL_FILES } = await import('../src/tool/runner.js');
  const { reattestation, scopeMandate } = await import('./p2a/world.js');
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstc-')));
  mkdirSync(join(home, 'p'));
  const envFile = join(home, 'up.env');
  writeFileSync(envFile, 'UP_TOKEN=tok-secret-7f3a\n', { mode: 0o600 });
  const { toolDir: dir } = initToolDir({ toolDir: join(home, 't'), upstreamCmd: process.execPath, upstreamArgs: [CHILD], envFile, projectDir: join(home, 'p'), nodePath: process.execPath, binPath: BIN, now: () => Math.floor(Date.now() / 1000), out: () => {} });
  // gate-provision-1: init provisions the store; this directory goes on as one made before it (the first start ahead)
  rmSync(join(dir, 'store'), { recursive: true });
  const tw = toolWorld({ mandate: (m) => { const s = new Map(m.get('scope')); s.set('workloads', [...s.get('workloads'), TOOL_WORKLOAD]); return scopeMandate()(new Map([...m, ['scope', s]])); } });
  const bare = toolWorld({ policy: (p) => { p.set('translator_digests', p.get('translator_digests').slice(0, -1)); return p; } });
  const sign = (w) => { writeFileSync(join(dir, TOOL_FILES.policy), w.policyBytes); writeFileSync(join(dir, TOOL_FILES.mandate), w.mandateBytes); };
  writeFileSync(join(dir, TOOL_FILES.ownerKey), tw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(dir, TOOL_FILES.mandateHistory), ownerParts(tw).mandateHistory[0]);
  sign(tw);
  return {
    home, dir, envFile, files: TOOL_FILES, signed: () => sign(tw), signedWithout: () => sign(bare),
    attest: (ids) => writeFileSync(join(dir, TOOL_FILES.reattestation), reattestation(tw.K.owner, ids)),
    provision: () => openFileStore({ dir: join(dir, 'store'), storeId: 'tool-store-1', signingKey: tw.K.executor.privateKey, now: tw.now }).store.disk.registered,
    close: async () => { await tw.close(); await bare.close(); rmSync(home, { recursive: true, force: true }); },
  };
}

test('MIP-CONF-1052 riftseal-tool check: nine steps, exit 0 only when every one is PASS; the first start ahead is a PASS that says what it does; a server command that is gone, an environment file that is not 0600, not of this uid or with a bad line, a directory that is not 0700, an approver that does not answer, a mandate without the workload, a list without mcp/1, a missing owner file, a store without its re-attestation and a missing configuration are each a FAIL that names the docs section; no value of the environment file is printed (MIP-TOOL-1, MIP-TOOL-7)', async () => {
  const { runToolCheck, OPERATOR_SIDE_DOC, TOOL_CHECK_STEPS } = await import('../src/tool/check.js');
  assert.equal(OPERATOR_SIDE_DOC, DOC);
  const x = await toolDirectory();
  const all = [];
  const run = async (o = {}) => { const out = []; const r = await runToolCheck({ toolDir: x.dir, out: (t) => out.push(t), approver: { take: async () => ({ status: 404 }) }, ...o }); all.push(...out); return { ...r, text: out.join('') }; };
  /** One step fails, the others stay, and the FAIL line points to the docs. */
  const fails = async (step, why, o) => {
    const r = await run(o);
    assert.equal(r.exitCode, 1);
    assert.deepEqual(r.rows.filter((q) => !q.pass).map((q) => q.step), [step].flat(), r.text);
    for (const q of r.rows.filter((y) => !y.pass)) assert.ok(q.detail.endsWith(` (see ${DOC})`), q.detail);
    assert.match(r.text, why);
  };
  const at = (f) => join(x.dir, f);
  const without = async (path, fn) => { renameSync(path, `${path}.away`); try { await fn(); } finally { renameSync(`${path}.away`, path); } };
  try {
    const good = await run();
    assert.equal(good.exitCode, 0, good.text);
    assert.deepEqual(good.rows.map((r) => r.step), [...TOOL_CHECK_STEPS]);
    assert.match(good.text, /PASS \(i\) reattestation: the first start is ahead: riftseal-tool serve provisions the store, stops with E_REATTESTATION_REQUIRED/);
    assert.match(good.text, /PASS \(c\) env file: .* is 0600, of uid \d+; names: UP_TOKEN\n/);
    const ids = x.provision();
    await fails('(i) reattestation', /the store is provisioned \(counter_id [0-9a-f]+, chain_id [0-9a-f]+\): riftseal-tool serve stops with E_REATTESTATION_REQUIRED/);
    x.attest({ counterId: Buffer.alloc(34, 1), chainId: Buffer.alloc(34, 2) });
    await fails('(i) reattestation', /is over other ids than the store's/);
    x.attest(ids);
    assert.match((await run()).text, /PASS \(i\) reattestation: store-reattestation\.cose is signed by the owner over the store's counter_id/);
    // fix-080: the counter beside the store: gone, not readable, of another store, behind the store's last head
    const counter = at('store/counter.json');
    const kept = readFileSync(counter, 'utf8');
    await without(counter, () => fails('(i) reattestation', /counter\.json is not there beside disk\.json: riftseal-tool serve does not start on this store/));
    const state = JSON.parse(kept);
    for (const [text, why] of [['{"hostSeed":"seed-77', /cannot be read as the counter of a store/], ['{}', /cannot be read as the counter of a store/],
      [JSON.stringify({ ...state, hostSeed: { $b: '00'.repeat(32) } }), /is the counter of another store/], [JSON.stringify({ ...state, counter: state.counter + 1 }), /is not at the last head of disk\.json: one of the two was put back/]]) {
      writeFileSync(counter, text);
      await fails('(i) reattestation', why);
    }
    writeFileSync(counter, kept);
    assert.equal((await run()).exitCode, 0);
    assert.equal(all.join('').includes('seed-77') || all.join('').includes(state.hostSeed.$b), false);
    chmodSync(x.envFile, 0o644);
    await fails('(c) env file', /is 0644, not 0600/);
    chmodSync(x.envFile, 0o600);
    await fails('(c) env file', /is of uid \d+, not of this uid \(1\)/, { uid: 1 });
    writeFileSync(x.envFile, 'UP_TOKEN=$(tok-secret-7f3a)\n');
    await fails('(c) env file', /line 1 \(UP_TOKEN\)/);
    writeFileSync(x.envFile, 'UP_TOKEN=tok-secret-7f3a\n');
    // the serve would not start: a re-attestation without a store, one over other ids, a key of the gate that is gone
    await without(at('store'), () => fails('(i) reattestation', /is there and the store is not/));
    await without(at(x.files.executorKey), () => fails(['(a) config', '(f) mandate'], /the key .*executor.* cannot be read/));
    chmodSync(x.dir, 0o750);
    await fails('(d) directory', /is 0750, not 0700/);
    chmodSync(x.dir, 0o700);
    await fails('(e) approver', /does not answer as expected \(ECONNREFUSED\)/, { approver: { take: async () => { throw new Error('ECONNREFUSED'); } } });
    x.signedWithout();
    await fails(['(f) mandate', '(g) translator'], /does not hold spiffe:\/\/riftseal\.com\/workload\/tool-gate[\s\S]*mcp\/1 \([0-9a-f]{64}\) is not on the signed translator list/);
    x.signed();
    await without(at(x.files.mandateHistory), () => fails('(h) owner files', /mandate-history\.cose is not there/));
    await without(at(x.files.ownerKey), () => fails(['(f) mandate', '(g) translator', '(h) owner files', '(i) reattestation'], /owner-public\.pem/));
    const config = readFileSync(at('tool-config.json'), 'utf8');
    const c = JSON.parse(config);
    writeFileSync(at('tool-config.json'), JSON.stringify({ ...c, upstream: { ...c.upstream, command: '/nonexistent/server' } }));
    await fails('(b) upstream', /\/nonexistent\/server cannot be read as an executable \(ENOENT\)/);
    writeFileSync(at('tool-config.json'), '{');
    await fails(['(a) config', '(b) upstream', '(c) env file', '(e) approver', '(f) mandate'], /tool-config\.json cannot be read as JSON/);
    writeFileSync(at('tool-config.json'), config);
    // the bin: no approver instance runs on the port of this test's configuration
    writeFileSync(at('tool-config.json'), JSON.stringify({ ...c, approver: { ...c.approver, port: 1 } }));
    const p = spawnSync(process.execPath, [BIN, 'check', '--tool-dir', x.dir], { encoding: 'utf8' });
    assert.equal(p.status, 1, p.stderr);
    assert.match(p.stdout, /FAIL \(e\) approver: the agent API on port 1 does not answer as expected .*docs\/tool-gate\.md#the-operator-side\)\n/);
    assert.match(p.stdout, /\nSUMMARY\nPASS \(a\) config\n/);
    assert.equal(spawnSync(process.execPath, [BIN, 'check']).status, 2);
    assert.equal([...all, p.stdout].join('').includes('tok-secret-7f3a'), false);
    assert.equal(existsSync(at('tool-serve.pid')), false);
  } finally { await x.close(); }
});

test('MIP-CONF-1053 one tool call seen by both gates: the hook gate and the tool gate each keep their own records and store, so the same session and tool use id give both the same domain in either order, each with its own decision, Permit and receipt; a second call under that id is refused at the hook gate and gets a domain of the gate at the tool gate (MIP-TOOL-2, MIP-HOOK-2)', async () => {
  for (const order of ['hook first', 'tool first']) {
    const hw = hookWorld();
    const tw = toolWorld();
    try {
      const id = 'toolu_both';
      const domain = `claude-code:sess-1#${id}`;
      const args = { q: 1 };
      const pre = preInput(hw, { tool: 'mcp__mock__echo', input: args, toolUseId: id });
      const c = tw.client({ session_id: 'sess-1' });
      const hook = async () => { const r = await send(hw, 'PreToolUse', pre); assert.equal(r.exit, 0, r.stderr); };
      const tool = async (n) => { const m = await c.call(toolCall(n, 'echo', args, { toolUseId: id })); assert.equal(m.result.isError, undefined); };
      if (order === 'hook first') { await hook(); await tool(1); } else { await tool(1); await hook(); }
      const post = await send(hw, 'PostToolUse', postInput(pre, { response: { content: [] } }));
      assert.equal(post.exit, 0, post.stderr);
      const h = Object.values(hw.service.records);
      assert.deepEqual([h.map((r) => r.domain), tw.records().map((r) => r.domain)], [[domain], [domain]]);
      assert.deepEqual([h[0].state, tw.records()[0].state], ['receipted', 'receipted']);
      assert.notEqual(h[0].jti, tw.records()[0].jti);
      assert.notEqual(h[0].action_digest, tw.records()[0].action_digest);
      assert.deepEqual([hw.approver.texts.length, tw.approver.texts.length], [1, 1], 'two decisions for one tool call');
      // the same id again, at each gate by its own rule
      const again = await send(hw, 'PreToolUse', pre);
      assert.equal(again.exit, 2);
      assert.match(again.stderr, /was seen before \(receipted\): one tool call has one decision/);
      await tool(2);
      assert.match(tw.records()[1].domain, /^tool:00112233445566aa#[0-9a-f]{32}$/);
    } finally { await hw.close(); await tw.close(); }
  }
});
