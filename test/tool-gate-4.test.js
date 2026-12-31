// Covers: MIP-CONF-1055…MIP-CONF-1066 (fix-080, MIP 1.2bf, MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7, MIP-TOOL-8, U-239): the items of
// the review of 0.8.0 (review-080), each on the state the review names: a record write that fails after the point where the memory would
// have changed, a notification with an id, a late write error, a stop with clients, answers of odd shapes, a store that cannot commit,
// the gate's own results under the channel's limit, long control characters, overlong ids and the session id's value.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { responseDigest } from '../src/hook/receipt.js';
import { PendingRecords } from '../src/forge/core.js';
import { LineReader, MAX_UNSENT, serveToolGate } from '../src/tool/channel.js';
import { decodeState, STORE_COMMIT_FILE, STORE_FILES } from '../src/store/soft/file-store.js';
import { TOOL_FIELDS, TOOL_FILE } from '../src/tool/receipt.js';
import { runShim } from '../src/tool/shim.js';
import { upstreamEnv } from '../src/tool/upstream.js';
import { APP_JS } from '../src/approver/pages.js';
import { fullDisk, onDisk as recordsOnDisk } from './p9/full-disk.js';
import { modernMeta, toolCall, toolWorld, turn } from './p9/tool-world.js';

const SLACK = 1 << 20;
const until = async (fn, what) => { for (let i = 0; i < 2000; i += 1) { const v = fn(); if (v) return v; await new Promise((r) => { setTimeout(r, 5); }); } throw new Error(`never: ${what}`); };
const kinds = (g) => g.alerts.map((a) => a.kind);
const turns = async (n = 30) => { for (let i = 0; i < n; i += 1) await turn(); };
const textOf = (m) => m.result.content[0].text;
const toolJson = (rec) => JSON.parse(readFileSync(join(rec.receipt_path, TOOL_FILE), 'utf8'));
const receiptsOf = (tw) => (existsSync(join(tw.home, 'receipts')) ? readdirSync(join(tw.home, 'receipts')).filter((x) => /^\d{8}-/.test(x)) : []);
const callsAt = (c) => c.up.received.filter((m) => m.method === 'tools/call').length;

const onDisk = (tw) => recordsOnDisk(tw.file);
async function world(fn, o) { const tw = toolWorld(o); const disk = fullDisk(tw.file); try { await fn(tw, disk); } finally { disk.close(); await tw.close(); } }

test('MIP-CONF-1055 a record write that fails (the rename of writeDurable throws) leaves the file as it was and is owed (fix-081); a sent call at the window\'s end, at the server\'s end and at a cancel, a refused call and a receipt\'s failure: the client has its answer, one alert is out with the write, the call is off the open calls, the server ends after the client\'s end of input, a late Permit is not consumed, and the next tick writes the record and does the store\'s step (MIP-TOOL-5)', async () => {
  // the store itself: the memory is the intent, the file follows
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstf-')));
  const file = join(home, 'pending.json');
  const full = fullDisk(file);
  try {
    const p = new PendingRecords(file);
    p.put({ domain: 'a', state: 'pending' });
    full.on = true;
    assert.equal(p.patch('a', { state: 'refused' }).state, 'refused');
    p.put({ domain: 'b', state: 'pending' });
    assert.deepEqual([p.owes('a'), p.owes('b'), p.write(), Object.keys(JSON.parse(readFileSync(file, 'utf8')))], [true, true, false, ['a']]);
    assert.throws(() => p.assertWritten('a'), /ENOSPC/);
    full.on = false;
    assert.deepEqual([p.write(), p.owes('a'), Object.values(new PendingRecords(file).records).map((r) => r.state)], [true, false, ['refused', 'pending']]);
  } finally { full.close(); rmSync(home, { recursive: true, force: true }); }

  // a sent call: the end of the window, the server's end, a cancel
  for (const [how, end] of [
    ['window', async (tw) => { tw.clock.t += 1801; await tw.gate.tick(); }],
    ['server', async (_tw, c) => { c.up.end('the server ended (exit 1)'); }],
    ['cancel', async (_tw, c) => { c.send({ method: 'notifications/cancelled', params: { requestId: 1 } }); }],
  ]) {
    await world(async (tw, disk) => {
      const c = tw.client();
      c.send(toolCall(1, 'lost'));
      await c.until(() => callsAt(c), 'the call sent');
      disk.on = true;
      await end(tw, c);
      assert.ok(disk.failed > 0, how);
      const answer = c.answer(1);
      if (how === 'cancel') assert.equal(answer, null); else assert.match(textOf(answer), /dispatched, result unknown/, how);
      assert.deepEqual([kinds(tw.gate), c.session.calls.size, onDisk(tw)[0].state, tw.records()[0].state], [[], 0, 'forwarding', 'reconciling'], how);
      if (how === 'server') assert.equal(c.ended, 'the server ended (exit 1)');
      else { c.session.gone(); await c.until(() => c.ended, 'the end of the connection'); assert.equal(c.up.up, false); }
      await tw.gate.tick();
      assert.deepEqual([onDisk(tw)[0].state, tw.stateOf(tw.records()[0])], ['forwarding', 'ATTEMPTED'], 'the disk is still full');
      disk.on = false;
      await tw.gate.tick();
      const rec = onDisk(tw)[0];
      assert.deepEqual([rec.state, rec.outcome, tw.stateOf(rec), kinds(tw.gate)], ['reconciling', how === 'cancel' ? 'cancelled' : 'unobserved', 'RECONCILING', ['tool_unobserved']], how);
      assert.deepEqual(await tw.gate.tick(), []);
    });
  }

  // the store's RECONCILING is in its memory and its files are not written: the tick writes them again
  await world(async (tw) => {
    const { store } = tw.cp;
    const reconcile = store.reconcile.bind(store);
    const check = store.check.bind(store);
    let checks = 0;
    const c = tw.client();
    c.send(toolCall(1, 'lost'));
    await c.until(() => callsAt(c), 'the call sent');
    store.reconcile = (...a) => { reconcile(...a); store.check = (...b) => { checks += 1; return check(...b); }; throw new Error('ENOSPC'); };
    c.up.end('the server ended (exit 1)');
    assert.match(textOf(c.answer(1)), /dispatched, result unknown/);
    await tw.gate.tick();
    await tw.gate.tick();
    assert.deepEqual([checks, tw.records()[0].state, tw.stateOf(tw.records()[0]), kinds(tw.gate)], [1, 'reconciling', 'RECONCILING', ['tool_unobserved']]);
  });

  // the approvers read the end a call has, also while its record is owed
  await world(async (tw, disk) => {
    const c = tw.client();
    c.send(toolCall(1, 'lost'));
    await c.until(() => callsAt(c), 'the call sent');
    disk.on = true;
    c.send({ method: 'notifications/cancelled', params: { requestId: 1 } });
    disk.on = false;
    c.send(toolCall(2, 'lost'));
    await c.until(() => tw.records().length === 2, 'the second record');
    assert.equal(tw.records()[1].material.body.repeat.last_state, 'reconciling');
  });

  // a refused call: the window's end while the approvers decide; the Permit that comes then is not consumed
  let decide = null;
  await world(async (tw, disk) => {
    const take = tw.approver.take.bind(tw.approver);
    tw.gate.approver = { submit: (b) => tw.approver.submit(b), take: async (id) => { await new Promise((r) => { decide = r; }); return take(id); } };
    const c = tw.client();
    c.send(toolCall(1, 'echo'));
    await c.until(() => decide, 'the approval request');
    disk.on = true;
    tw.clock.t += 301;
    await tw.gate.tick();
    assert.match(textOf(c.answer(1)), /was refused and not sent to the server: no decision within 300 s/);
    assert.deepEqual([kinds(tw.gate), c.session.calls.size, tw.records()[0].state], [[], 0, 'refused']);
    disk.on = false;
    tw.clock.t -= 301;
    decide();
    await turns();
    assert.deepEqual([tw.cp.store.disk.records.length, callsAt(c)], [0, 0], 'a late Permit is not consumed');
    c.session.gone();
    await c.until(() => c.ended, 'the end of the connection');
    await tw.gate.tick();
    assert.deepEqual([onDisk(tw)[0].state, onDisk(tw)[0].reason, kinds(tw.gate), c.got.filter((m) => m.id === 1).length], ['refused', 'window', ['tool_rejected'], 1]);
  });

  // the first write of a call, and the mark before the consumption: refused, nothing consumed
  for (const at of ['pending', 'consuming']) {
    await world(async (tw, disk) => {
      const c = tw.client();
      if (at === 'pending') disk.on = true;
      else { const patch = tw.gate.store.patch.bind(tw.gate.store); tw.gate.store.patch = (d, f) => { if (f.state === 'consuming') disk.on = true; return patch(d, f); }; }
      const m = await c.call(toolCall(1, 'echo'));
      assert.match(textOf(m), /the gate failed before the call was sent: ENOSPC/);
      assert.deepEqual([c.session.calls.size, tw.cp.store.disk.records.length, callsAt(c)], [0, 0, 0]);
      disk.on = false;
      await tw.gate.tick();
      assert.deepEqual([tw.records().map((r) => r.state), kinds(tw.gate)], [['refused'], ['tool_rejected']]);
    });
  }

  // the response's outcome cannot be written: the client waits, and gets the server's response after the tick's write (fix-081)
  await world(async (tw, disk) => {
    const c = tw.client();
    c.send(toolCall(1, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    disk.on = true;
    c.up.release();
    assert.deepEqual([c.answer(1), kinds(tw.gate), c.session.calls.size, tw.stateOf(tw.records()[0])], [null, [], 1, 'ATTEMPTED']);
    disk.on = false;
    await tw.gate.tick();
    assert.equal(textOf(c.answer(1)), 'held');
    assert.deepEqual([tw.records()[0].state, tw.stateOf(tw.records()[0]), kinds(tw.gate)], ['receipted', 'COMMITTED', []]);
  });

  // the same at the window's end: the text names the record, not the store
  await world(async (tw, disk) => {
    const c = tw.client();
    c.send(toolCall(1, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    disk.on = true;
    c.up.release();
    tw.clock.t += 1801;
    await tw.gate.tick();
    assert.match(textOf(c.answer(1)), /dispatched, result unknown: the server answered, and the gate's record of the answer could not be written/);
  });

  // the receipt fails and so does the mark of it: one alert, the connection ends, the tick writes the receipt
  await world(async (tw, disk) => {
    const countersign = tw.iss.countersign.bind(tw.iss);
    tw.iss.countersign = () => { disk.on = true; throw new Error('EIO'); };
    const c = tw.client();
    c.send(toolCall(1, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    c.session.gone();
    c.up.release();
    await c.until(() => c.ended, 'the end of the connection');
    assert.deepEqual([tw.records()[0].state, onDisk(tw)[0].state, kinds(tw.gate), c.up.up], ['receipt_pending', 'committed', [], false]);
    await tw.gate.tick();
    disk.on = false;
    tw.iss.countersign = countersign;
    assert.deepEqual((await tw.gate.tick()).map((x) => x.state), ['RECEIPTED']);
    assert.deepEqual([kinds(tw.gate), receiptsOf(tw).length], [['tool_receipt_failed'], 1]);
  });
});

test('MIP-CONF-1056 a notification with an id is E_MCP_FRAME and does not reach the server: beside an open call the error carries no id, a server that answers every id gets none to answer, and the call\'s own response is the client\'s; the tasks capability is taken out of a cancel and of a client\'s answer too (MIP-TOOL-8, MIP-TOOL-4)', async () => {
  const tw = toolWorld();
  try {
    const c = tw.client();
    c.send(toolCall(5, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    const before = c.up.received.length;
    c.send({ id: 5, method: 'notifications/cancelled', params: { requestId: 99 } });
    c.send({ id: 6, method: 'notifications/progress', params: {} });
    c.send({ id: null, method: 'notifications/x' });
    // the server that would answer the line with an error under its id
    for (const m of c.up.received.slice(before)) c.up.write({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'Method not found' } });
    assert.equal(c.up.received.length, before, 'nothing went on');
    assert.deepEqual(c.got.filter((m) => m.error).map((m) => [m.id, m.error.code, /E_MCP_FRAME/.test(m.error.message)]), [[null, -32600, true], [6, -32600, true], [null, -32600, true]]);
    c.up.release();
    assert.equal(textOf(c.answer(5)), 'held');
    assert.deepEqual([tw.records()[0].outcome, tw.records()[0].state], ['ok', 'receipted']);
    // the client's statement of tasks in a line that is no request
    const meta = modernMeta();
    c.send({ method: 'notifications/cancelled', params: { requestId: 77, _meta: meta } });
    c.send({ method: 'notifications/initialized', params: { _meta: meta } });
    c.send({ id: 'srv-1', result: {}, params: { _meta: meta } });
    const sent = c.up.received.slice(before);
    assert.equal(sent.length, 3);
    for (const m of sent) assert.deepEqual(m.params._meta['io.modelcontextprotocol/clientCapabilities'], { extensions: {} });
  } finally { await tw.close(); }
});

test('MIP-CONF-1057 an error of the write that comes after the record is RECONCILING, at the window\'s end and at a cancel: one alert, and the outcome stays (MIP-TOOL-5)', async () => {
  for (const [end, outcome] of [
    [async (tw) => { tw.clock.t += 1801; await tw.gate.tick(); }, 'unobserved'],
    [async (_tw, c) => { c.send({ method: 'notifications/cancelled', params: { requestId: 1 } }); }, 'cancelled'],
  ]) {
    const tw = toolWorld();
    try {
      const c = tw.client();
      let fail = null;
      c.session.upstream.send = (line) => (JSON.parse(line).method === 'tools/call' ? new Promise((r) => { fail = r; }) : Promise.resolve(null));
      c.send(toolCall(1, 'echo'));
      await c.until(() => fail, 'the write');
      await end(tw, c);
      const why = tw.records()[0].reason;
      fail(Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
      await turns();
      const rec = tw.records()[0];
      assert.deepEqual([rec.state, rec.outcome, rec.reason, kinds(tw.gate)], ['reconciling', outcome, why, ['tool_unobserved']]);
      assert.equal(c.got.filter((m) => m.id === 1).length, outcome === 'cancelled' ? 0 : 1);
    } finally { await tw.close(); }
  }
});

/** The gate behind its real socket; each client is a raw connection. */
async function socketGate(o) {
  const tw = toolWorld(o);
  const path = join(tw.home, 't.sock');
  const server = await serveToolGate(tw.gate, path);
  const open = async (hello = true) => {
    const known = new Set(server.sockets);
    const sock = net.createConnection(path);
    const x = { sock, got: [], end: null, closed: false };
    sock.on('error', () => {});
    sock.on('close', () => { x.closed = true; });
    x.put = (m) => sock.write(`${JSON.stringify(m)}\n`);
    x.send = (m) => x.put({ t: 'm', line: JSON.stringify({ jsonrpc: '2.0', ...m }) });
    x.read = () => { const r = new LineReader({ max: 1 << 28, onLine: (l) => { const m = JSON.parse(l); if (m.t === 'm') x.got.push(JSON.parse(m.line)); else if (m.t === 'end') x.end = m.why; }, onBad: () => {} }); sock.on('data', (d) => r.push(d)); };
    x.at = await until(() => [...server.sockets].find((s) => !known.has(s)), 'the connection');
    if (hello) x.put({ t: 'hello', uid: 502, pid: 1, session_id: 's' });
    return x;
  };
  return { tw, server, open, close: async () => { for (const s of server.sockets) s.destroy(); await new Promise((r) => { server.close(r); }); await tw.close(); } };
}

test('MIP-CONF-1058 a service that is stopping: a connection whose hello comes during the stop is ended with the reason stopping and starts no server, a new call on an open connection gets a result that names the stop and a cancel is heard (fix-081), a call that waits for its decision is refused, and the stop does not wait for the approvers (MIP-TOOL-4)', async () => {
  const g = await socketGate();
  try {
    let free = null;
    const a = await g.open();
    a.read();
    await until(() => g.tw.mock.instances.length === 1, 'the first server');
    // a call whose decision never comes: the stop refuses it and does not wait for the approvers
    g.tw.approver.take = () => new Promise(() => {});
    a.send(toolCall(1, 'echo'));
    await until(() => g.tw.approver.texts.length === 1, 'the approval request');
    const session = [...g.tw.gate.sessions][0];
    session.upstream.stop = () => new Promise((r) => { free = r; });
    const b = await g.open(false);
    b.read();
    const running = g.tw.gate.settled.bind(g.tw.gate);
    g.tw.gate.settled = async () => { await Promise.race([running(), new Promise((r) => { setTimeout(r, 50); })]); };
    const stopped = g.tw.gate.stop();
    await until(() => free, 'the stop under way');
    b.put({ t: 'hello', uid: 502, pid: 2, session_id: 's2' });
    b.send(toolCall(1, 'echo'));
    session.line(JSON.stringify({ jsonrpc: '2.0', ...toolCall(2, 'echo') }));
    await until(() => b.end !== null, 'the end of the new connection');
    assert.equal(b.end, 'stopping');
    await until(() => a.got.length === 2, 'the two results');
    assert.match(textOf(a.got.find((m) => m.id === 1)), /refused and not sent to the server: the gate stops/);
    assert.match(textOf(a.got.find((m) => m.id === 2)), /refused and not sent to the server: the gate is stopping/);
    assert.equal(a.end, null, 'the connection is open until the server stopped');
    free();
    await stopped;
    assert.deepEqual([g.tw.mock.instances.length, g.tw.records().map((r) => r.state), g.tw.approver.texts.length], [1, ['refused'], 1]);
  } finally { await g.close(); }
});

test('MIP-CONF-1059 an error of null beside a result is no error: the outcome ok, is_error false and the digest of the result, and the client gets the line as the server wrote it; an error of null without a result is RECONCILING (MIP-TOOL-4)', async () => {
  const tw = toolWorld();
  try {
    const c = tw.client();
    const result = { content: [{ type: 'text', text: 'done' }] };
    for (const id of [1, 2]) c.send(toolCall(id, 'lost'));
    await c.until(() => callsAt(c) === 2, 'the calls sent');
    c.up.write({ jsonrpc: '2.0', id: 1, error: null, result });
    c.up.write({ jsonrpc: '2.0', id: 2, error: null });
    const [one, two] = tw.records();
    assert.deepEqual([one.state, one.outcome, one.is_error, one.response_digest], ['receipted', 'ok', false, responseDigest(result)]);
    assert.deepEqual([toolJson(one).outcome, toolJson(one).response_digest], ['ok', responseDigest(result)]);
    assert.deepEqual(c.answer(1), { jsonrpc: '2.0', id: 1, error: null, result });
    assert.deepEqual([two.state, two.outcome], ['reconciling', 'unobserved']);
    assert.match(textOf(c.answer(2)), /neither a result nor an error/);
  } finally { await tw.close(); }
});

test('MIP-CONF-1060 a response without a JCS form (a lone surrogate, 1e999): response_digest null with response_digest_reason on the record and in tool.json, named in the log; so is a late one; a response with a digest has the sixteen fields and no reason (MIP-TOOL-4)', async () => {
  let give = null;
  const tw = toolWorld({ startUpstream: ({ onLine }) => { give = onLine; return { commandDigest: 'cd'.repeat(32), alive: () => true, stop: async () => {}, send: async () => null }; } });
  try {
    const c = tw.client();
    const reason = /JCS form \(RFC 8785\)/;
    for (const [id, value] of [[1, '"\\ud800"'], [2, '1e999']]) {
      c.send(toolCall(id, 'x'));
      await c.until(() => tw.records().at(-1)?.request_id === id && tw.records().at(-1).state === 'forwarding', 'the call sent');
      give(`{"jsonrpc":"2.0","id":${id},"result":{"content":[],"v":${value}}}`);
      const rec = tw.records().at(-1);
      assert.deepEqual([rec.state, rec.outcome, rec.response_digest], ['receipted', 'ok', null]);
      assert.match(rec.response_digest_reason, reason);
      const t = toolJson(rec);
      assert.deepEqual([t.response_digest, t.response_digest_reason], [null, rec.response_digest_reason]);
      assert.deepEqual(Object.keys(t).filter((k) => k !== 'response_digest_reason'), [...TOOL_FIELDS]);
      assert.ok(tw.lines.some((l) => l.includes(rec.domain) && reason.test(l)), 'the log');
      assert.ok(c.answer(id));
    }
    c.send(toolCall(3, 'x'));
    await c.until(() => tw.records().at(-1).state === 'forwarding' && tw.records().at(-1).request_id === 3, 'the call sent');
    give('{"jsonrpc":"2.0","id":3,"result":{"content":[]}}');
    assert.deepEqual(Object.keys(toolJson(tw.records().at(-1))), [...TOOL_FIELDS]);
    c.send(toolCall(4, 'x'));
    await c.until(() => tw.records().at(-1).state === 'forwarding' && tw.records().at(-1).request_id === 4, 'the call sent');
    tw.clock.t += 1801;
    await tw.gate.tick();
    give('{"jsonrpc":"2.0","id":4,"result":{"v":1e999}}');
    const late = tw.records().at(-1);
    assert.deepEqual([late.state, late.late_response_digest], ['reconciling', null]);
    assert.match(late.late_response_digest_reason, reason);
    // a late result that is no object has the digest of what the server wrote
    c.send(toolCall(5, 'x'));
    await c.until(() => tw.records().at(-1).state === 'forwarding' && tw.records().at(-1).request_id === 5, 'the call sent');
    tw.clock.t += 1801;
    await tw.gate.tick();
    give('{"jsonrpc":"2.0","id":5,"result":"text"}');
    assert.equal(tw.records().at(-1).late_response_digest, responseDigest('text'));
  } finally { await tw.close(); }
});

test('MIP-CONF-1061 the store\'s COMMITTED cannot be written: the client has no answer until the tick wrote it, then the server\'s response; a store that took it in memory alone is written again first; at the window\'s end, at the server\'s end and at a stop the client is told that the result is unknown, and the record goes on to its receipt (MIP-TOOL-4)', async () => {
  /** `times` failures of the commit; `after`: the store changed its memory and only its files were not written. */
  const failing = (tw, times, after) => {
    const { store } = tw.cp;
    const commit = store.commit.bind(store);
    const check = store.check.bind(store);
    const s = { left: times, checks: 0, inside: true }; // inside: a check that is no retry of a commit
    store.commit = (...a) => {
      if (s.left <= 0) return commit(...a);
      s.left -= 1;
      s.inside = true;
      try { if (after) commit(...a); } finally { s.inside = false; }
      throw new Error('ENOSPC');
    };
    store.check = (...a) => {
      if (s.inside) return check(...a);
      s.checks += 1;
      if (after && s.left > 0) { s.left -= 1; throw new Error('ENOSPC'); }
      return check(...a);
    };
    return s;
  };
  for (const after of [false, true]) {
    const tw = toolWorld();
    try {
      const s = failing(tw, 2, after);
      const c = tw.client();
      c.send(toolCall(1, 'echo'));
      const rec = await c.until(() => tw.records().find((r) => r.outcome), 'the outcome');
      await turns();
      assert.deepEqual([c.answer(1), rec.state, c.session.calls.size], [null, 'forwarding', 1]);
      // a second answer under the same id, and one with neither a result nor an error, change nothing while the first waits
      c.up.write({ jsonrpc: '2.0', id: 1, error: { code: -1, message: 'SECOND' } });
      c.up.write({ jsonrpc: '2.0', id: 1, error: null });
      assert.deepEqual([c.answer(1), tw.records()[0].outcome, tw.records()[0].response_digest], [null, 'ok', rec.response_digest]);
      await tw.gate.tick();
      assert.deepEqual([c.answer(1), tw.records()[0].state], [null, 'forwarding']);
      assert.equal(s.left, 0);
      await tw.gate.tick();
      assert.equal(textOf(c.answer(1)), JSON.stringify({ q: 1 }));
      assert.deepEqual([tw.records()[0].state, tw.stateOf(rec), kinds(tw.gate), c.session.calls.size], ['receipted', 'COMMITTED', [], 0]);
      if (after) assert.ok(s.checks > 0, 'the files are written before COMMITTED is taken from the memory');
    } finally { await tw.close(); }
  }
  // the store in files, and its disk full from the server's answer on: the files say ATTEMPTED while the client waits, and COMMITTED
  // before it is answered (fix-081, review-081 conf-1061-store-files-not-measured)
  {
    const tw = toolWorld({ files: true });
    const dir = join(tw.home, 'store');
    const disk = fullDisk(join(dir, STORE_COMMIT_FILE));
    try {
      const inFiles = (rec) => decodeState(readFileSync(join(dir, STORE_FILES.disk), 'utf8')).records.filter((r) => Buffer.from(r.get('jti')).toString('hex') === rec.jti).at(-1).get('state');
      const c = tw.client();
      c.send(toolCall(1, 'echo'));
      await c.until(() => tw.records().find((r) => r.state === 'forwarding'), 'the forwarding mark');
      disk.on = true;
      const rec = await c.until(() => tw.records().find((r) => r.outcome), 'the outcome');
      await turns();
      await tw.gate.tick();
      assert.ok(disk.failed > 1);
      assert.deepEqual([c.answer(1), tw.stateOf(rec), inFiles(rec), tw.records()[0].state], [null, 'COMMITTED', 'ATTEMPTED', 'forwarding']);
      disk.on = false;
      const seen = [];
      const { answer } = c.session;
      c.session.answer = (...a) => { seen.push(inFiles(rec)); return answer.apply(c.session, a); };
      await tw.gate.tick();
      assert.deepEqual([seen, textOf(c.answer(1)), tw.records()[0].state, kinds(tw.gate)], [['COMMITTED'], JSON.stringify({ q: 1 }), 'receipted', []]);
    } finally { disk.close(); await tw.close(); }
  }
  for (const [how, end] of [
    ['window', async (tw) => { tw.clock.t += 101; await tw.gate.tick(); }],
    ['server', async (_tw, c) => { c.up.end('the server ended (exit 1)'); }],
    ['stop', async (tw) => { await tw.gate.stop(); }],
    ['cancel', async (_tw, c) => { c.send({ method: 'notifications/cancelled', params: { requestId: 1 } }); }],
  ]) {
    const tw = toolWorld({ responseWaitS: 100 });
    try {
      const s = failing(tw, Infinity, false);
      const c = tw.client();
      c.send(toolCall(1, 'echo'));
      await c.until(() => tw.records().find((r) => r.outcome), 'the outcome');
      await end(tw, c);
      if (how === 'cancel') assert.equal(c.answer(1), null); else assert.match(textOf(c.answer(1)), /dispatched, result unknown: .*COMMITTED/, how);
      assert.deepEqual([tw.records()[0].outcome, kinds(tw.gate), c.session.calls.size], ['ok', [], 0], how);
      if (how === 'server') assert.equal(c.ended, 'the server ended (exit 1)');
      s.left = 0;
      await tw.gate.tick();
      assert.deepEqual([tw.records()[0].state, c.got.filter((m) => m.id === 1).length], ['receipted', how === 'cancel' ? 0 : 1], how);
    } finally { await tw.close(); }
  }
});

test('MIP-CONF-1062 a client that calls and does not read the gate\'s own results is not read above 8 MiB of unsent bytes and the chunk being read, and is read again when it took them (MIP-TOOL-4)', async () => {
  const g = await socketGate();
  try {
    const c = await g.open();
    const session = await until(() => [...g.tw.gate.sessions][0], 'the session');
    // each call is refused before the approvers: the record cannot be opened
    g.tw.gate.store.put = () => { throw new Error('z'.repeat(2000)); };
    const n = 12000;
    for (let i = 0; i < n; i += 1) c.send({ id: i, method: 'tools/call', params: { name: 'echo' } });
    await until(() => c.at.isPaused() || c.at.writableLength > MAX_UNSENT + 2 * SLACK, 'the limit');
    await new Promise((r) => { setTimeout(r, 300); });
    assert.ok(c.at.writableLength <= MAX_UNSENT + 2 * SLACK, `${c.at.writableLength} unsent bytes`);
    assert.equal(c.at.isPaused(), true);
    assert.equal(session.waiting(), true);
    c.read();
    await until(() => c.got.length === n, 'every answer');
    assert.equal(c.at.isPaused(), false);
  } finally { await g.close(); }
});

test('MIP-CONF-1063 a line of 6 MiB of control characters is E_MCP_JSON through the shim and the socket, and the connection goes on (MIP-TOOL-8)', async () => {
  const g = await socketGate();
  try {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const got = [];
    const r = new LineReader({ onLine: (l) => got.push(JSON.parse(l)), onBad: () => {} });
    stdout.on('data', (d) => r.push(d));
    const done = runShim({ socketPath: join(g.tw.home, 't.sock'), stdin, stdout, stderr: new PassThrough(), env: {} });
    let exit = null;
    done.then((x) => { exit = x; });
    stdin.write(`${'\u0001'.repeat(6 << 20)}\n`);
    stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })}\n`);
    await until(() => got.length === 2 || exit !== null, 'two answers');
    assert.equal(exit, null, 'the connection is there');
    assert.deepEqual([got[0].id, got[0].error.code, /^E_MCP_JSON/.test(got[0].error.message), got[1].id], [null, -32700, true, 1]);
    stdin.end();
    assert.equal(await done, 0);
  } finally { await g.close(); }
});

test('MIP-CONF-1064 a session id or a tool use id above 256 characters is not cut into a domain: the domain is the gate\'s own, the record and tool.json have null in its place, the log names the length; 256 characters are taken (MIP-TOOL-2)', async () => {
  const tw = toolWorld();
  try {
    const long = 'a'.repeat(257);
    const edge = 'b'.repeat(256);
    await tw.client().call(toolCall(1, 'echo', { n: 1 }, { toolUseId: long }));
    await tw.client({ session_id: long }).call(toolCall(1, 'echo', { n: 2 }, { toolUseId: 'toolu_x' }));
    await tw.client({ session_id: edge }).call(toolCall(1, 'echo', { n: 3 }, { toolUseId: edge }));
    const [a, b, c] = tw.records();
    assert.match(a.domain, /^tool:00112233445566aa#[0-9a-f]{32}$/);
    assert.match(b.domain, /^tool:00112233445566aa#[0-9a-f]{32}$/);
    assert.equal(c.domain, `claude-code:${edge}#${edge}`);
    assert.deepEqual([a.tool_use_id, a.session_id, b.session_id, b.tool_use_id], [null, 'sess-1', null, 'toolu_x']);
    assert.deepEqual([toolJson(a).tool_use_id, toolJson(b).session_id], [null, null]);
    assert.equal(tw.lines.filter((l) => /257 characters/.test(l)).length, 2);
  } finally { await tw.close(); }
});

test('MIP-CONF-1065 a server line that is no message is dropped and named in the log: a method that is no string, a method beside a result, a batch in a batch, a scalar; a request, a notification, a response and an error without an id pass (MIP-TOOL-4)', async () => {
  const tw = toolWorld();
  try {
    const c = tw.client();
    c.send(toolCall(9, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    const bad = [{ jsonrpc: '2.0', id: 9, method: null, result: { content: [] } }, { jsonrpc: '2.0', id: 9, method: 7, error: { code: 1, message: 'x' } }, { jsonrpc: '2.0', id: 9, method: 'x', result: {} }, [[{ jsonrpc: '2.0', id: 9, result: {} }]], 5, null, 'x', { jsonrpc: '2.0' }, { jsonrpc: '2.0', id: null, result: {} }];
    for (const m of bad) c.up.write(m);
    assert.deepEqual(c.got, []);
    assert.equal(tw.lines.filter((l) => /neither a request, a notification nor a response; dropped/.test(l)).length, bad.length);
    const good = [{ jsonrpc: '2.0', id: 'r1', method: 'roots/list' }, { jsonrpc: '2.0', method: 'notifications/message', params: {} }, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }];
    for (const m of good) c.up.write(m);
    assert.deepEqual(c.got, good);
    c.up.release();
    assert.equal(textOf(c.answer(9)), 'held');
  } finally { await tw.close(); }
});

test('MIP-CONF-1066 the value of CLAUDE_CODE_SESSION_ID stands in the record, in tool.json and in the log; no other value of the shim\'s environment leaves the shim (MIP-TOOL-7, U-239)', async () => {
  const g = await socketGate();
  try {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const got = [];
    const r = new LineReader({ onLine: (l) => got.push(JSON.parse(l)), onBad: () => {} });
    stdout.on('data', (d) => r.push(d));
    const done = runShim({ socketPath: join(g.tw.home, 't.sock'), stdin, stdout, stderr: new PassThrough(), env: { CLAUDE_CODE_SESSION_ID: 'sess-value-1', OTHER: 'other-value-2' } });
    for (const id of [1, 2]) stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...toolCall(id, 'echo', { q: 1 }, { toolUseId: 'toolu_same' }) })}\n`);
    await until(() => got.filter((m) => m.result?.content).length === 2, 'the answers');
    const rec = g.tw.records()[0];
    assert.deepEqual([rec.session_id, rec.domain, toolJson(rec).session_id], ['sess-value-1', 'claude-code:sess-value-1#toolu_same', 'sess-value-1']);
    assert.ok(g.tw.lines.some((l) => l.includes('sess-value-1')));
    assert.equal([...g.tw.lines, JSON.stringify(g.tw.records()), JSON.stringify(g.tw.records().map(toolJson))].join('\n').includes('other-value-2'), false);
    stdin.end();
    assert.equal(await done, 0);
  } finally { await g.close(); }
});

test('fix-080 env-file-mode-only-checked-by-check: the serve refuses an environment file with any mode bit beyond 0600 by E_ENV, naming the mode and no value; 0600 and 0400 are taken', () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rste-')));
  try {
    const envFile = join(home, 'up.env');
    writeFileSync(envFile, 'UP_TOKEN=tok-secret-7f3a\n');
    for (const mode of [0o644, 0o640, 0o602, 0o700]) {
      chmodSync(envFile, mode);
      assert.throws(() => upstreamEnv({ envFile, env: {} }), (e) => e.code === 'E_ENV' && e.message.includes(`is 0${mode.toString(8)}, wider than 0600`) && !e.message.includes('tok-secret'));
    }
    for (const mode of [0o600, 0o400]) { chmodSync(envFile, mode); assert.deepEqual(upstreamEnv({ envFile, env: {} }), { UP_TOKEN: 'tok-secret-7f3a' }); }
    assert.throws(() => upstreamEnv({ envFile: join(home, 'gone.env'), env: {} }), (e) => e.code === 'E_ENV' && /cannot be read \(ENOENT\)/.test(e.message));
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test('fix-080 details-close-at-every-poll: the approver page builds its list again and the details an approver opened stay open, by the id of the request; a new request comes closed', async () => {
  const element = (tag) => ({
    tag, dataset: {}, children: [], append(...c) { this.children.push(...c); }, addEventListener() {}, replaceChildren(...c) { this.children = c; },
    querySelector(name) { return this.children.find((c) => c.tag === name) ?? null; },
  });
  const nodes = { '#requests': element('ul'), '#empty': element('p') };
  const request = (id) => ({ id, sentence: id, done: 0, needed: 1, warnings: [], details: ['x'], display_digest: '00' });
  let requests = [request('a'), request('b')];
  const load = new Function('document', 'fetch', `${APP_JS}\nreturn load;`)({ createElement: element, querySelector: (s) => nodes[s] ?? null }, async () => ({ json: async () => ({ requests }) }));
  const open = () => nodes['#requests'].children.map((li) => [li.dataset.id, li.querySelector('details').open]);
  await load();
  assert.deepEqual(open(), [['a', false], ['b', false]]);
  nodes['#requests'].children[1].querySelector('details').open = true;
  requests = [request('c'), request('b')];
  await load();
  assert.deepEqual(open(), [['c', false], ['b', true]]);
});

test('fix-080 busy-client-defers-the-permit: after the hold the gate waits one step for the lines that waited, however many new ones come; a client held again in that step is waited for', async () => {
  for (const again of [false, true]) {
    const s = { held: true, steps: 0 };
    const tw = toolWorld({
      onSleep: () => {
        s.steps += 1;
        c.send({ method: 'notifications/x' }); // a line in every step
        s.held = s.steps < 3 || (again && s.steps === 4);
      },
    });
    const conn = { got: [], up: null };
    const session = tw.gate.connect({ hello: { t: 'hello', uid: 502, pid: 1, session_id: 's' }, out: (l) => conn.got.push(JSON.parse(l)), err: () => {}, end: () => {}, held: () => s.held });
    const c = { send: (m) => session.line(JSON.stringify({ jsonrpc: '2.0', ...m })) };
    try {
      c.send(toolCall(1, 'echo'));
      for (let i = 0; i < 2000 && !conn.got.some((m) => m.id === 1); i += 1) await turn();
      assert.ok(conn.got.some((m) => m.id === 1), tw.lines.join('\n'));
      assert.equal(s.steps, again ? 6 : 4);
      assert.equal(tw.records()[0].state, 'receipted');
    } finally { await tw.close(); }
  }
});
