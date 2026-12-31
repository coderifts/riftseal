// Covers: MIP-CONF-1027…MIP-CONF-1040 (tool-gate-1, MIP 1.2be, MIP-TOOL-1…MIP-TOOL-8, U-233…U-237): the MCP tool gate on the server
// mock (test/p3/tool-mock.js) and the P2a world's issuer, store and approver (test/p9/tool-world.js): the full path in both protocol
// eras, the refusals, the windows, the cancels, the lost responses, a repeat, input_required, the closed _meta list, the translator, the
// target, and the messages that pass. The stops, the real child process, the runner and init are in test/tool-gate-2.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { responseDigest } from '../src/hook/receipt.js';
import { TOOL_FIELDS, TOOL_FILE } from '../src/tool/receipt.js';
import { modernMeta, SERVER, toolCall, toolWorld, turn } from './p9/tool-world.js';

const hex = (b) => Buffer.from(b).toString('hex');
const kinds = (g) => g.alerts.map((a) => a.kind);
const ENVELOPE = { reason: 'insufficient_authorization', remediation: 'unavailable' };
const AUTH = 'io.modelcontextprotocol/authorization';

async function withWorld(o, fn) {
  const tw = toolWorld(o);
  try { await fn(tw, tw.client()); } finally { await tw.close(); }
}

function receiptOf(path) {
  const bundle = loadBundleFile(new Uint8Array(readFileSync(join(path, BUNDLE_FILE_NAME))));
  const payload = decode(decode(new Uint8Array(readFileSync(join(path, 'receipt.cose'))))[2]);
  return { v: verifyBundle(bundle), sidecar: verifyBundle({ ...bundle, sidecar: new Uint8Array(readFileSync(join(path, 'sidecar.cose'))) }), payload, tool: JSON.parse(readFileSync(join(path, TOOL_FILE), 'utf8')), files: readdirSync(path).sort() };
}
/** Nothing was consumed and no receipt written. */
function nothingConsumed(tw) {
  assert.equal(tw.cp.store.disk.records.length, 0);
  assert.equal(existsSync(join(tw.home, 'receipts')), false);
  assert.equal(tw.mock.instances.flatMap((i) => i.received).filter((m) => m.method === 'tools/call').length, 0, 'the server got no call');
}
function denied(m, why) {
  assert.equal(m.result.isError, true);
  assert.match(m.result.content[0].text, /^RiftSeal tool gate: the call of \S+ was refused and not sent to the server: /);
  assert.match(m.result.content[0].text, why);
  assert.deepEqual(m.result._meta[AUTH], ENVELOPE);
}

test('MIP-CONF-1027 the tool gate, the full path in the modern era: server/discover and tools/list pass; a tools/call makes a durable pending record in the domain claude-code:<session>#<toolUseId>, the approvers decide on the mcp/1 render, the Permit is consumed (ATTEMPTED) before the call reaches the server, the response is COMMITTED and goes to the client as the server wrote it; the receipt is observe, proves decision, OBSERVE_ONLY, writers null, the verifier reads its bundle with exit 0, and tool.json has its sixteen fields (MIP-TOOL-1, MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-6)', async () => {
  await withWorld({}, async (tw, c) => {
    const discover = await c.call({ id: 'server-discover-probe-1', method: 'server/discover', params: { _meta: modernMeta() } });
    assert.deepEqual(discover.result.supportedVersions, ['2026-07-28']);
    assert.equal((await c.call({ id: 1, method: 'tools/list', params: { _meta: modernMeta() } })).result.tools[0].name, 'echo');
    let atServer = null;
    const seen = c.up.received;
    const push = seen.push.bind(seen);
    seen.push = (m) => { if (m.method === 'tools/call') atServer = { state: tw.records()[0].state, onDisk: Object.values(JSON.parse(readFileSync(tw.file, 'utf8')))[0].state, store: tw.stateOf(tw.records()[0]) }; return push(m); };
    const r = await c.call(toolCall(2, 'echo', { path: 'árvíztűrő.txt', deep: { n: [1, 2] } }, { toolUseId: 'toolu_A' }));
    assert.deepEqual(atServer, { state: 'forwarding', onDisk: 'forwarding', store: 'ATTEMPTED' }, 'the marks were durable before the call left');
    assert.equal(r.result.content[0].text, '{"path":"árvíztűrő.txt","deep":{"n":[1,2]}}');
    assert.equal(r.result.isError, undefined);
    const [rec] = tw.records();
    assert.equal(rec.domain, 'claude-code:sess-1#toolu_A');
    assert.equal(rec.state, 'receipted', tw.lines.join('\n'));
    assert.equal(tw.stateOf(rec), 'COMMITTED');
    for (const s of ['server command: /usr/local/bin/mock-server', 'server argv: ["--stdio"]', 'server cwd: /srv/project', 'protocol era: modern', 'tool: echo', 'arguments.path = "árvíztűrő.txt"', 'arguments.deep.n = [1,2]']) assert.ok(tw.approver.texts[0].includes(s), s);
    const x = receiptOf(rec.receipt_path);
    assert.equal(x.v.exitCode, 0, JSON.stringify(x.v.output));
    assert.equal(x.v.output.proves, 'decision');
    assert.equal(x.payload.get('enforcement'), 'observe');
    assert.equal(x.payload.get('outcome'), 'REQUEST_DISPATCHED');
    assert.equal(x.payload.get('writers_outside_executor_at_consumption'), null);
    assert.equal(x.payload.get('inventory_state_at_consumption'), 'unknown');
    assert.ok(x.payload.get('claims').includes('OBSERVE_ONLY'));
    assert.equal(x.payload.get('claims').includes('INVENTORY_CLEAN'), false);
    assert.equal(x.sidecar.output.sidecar.status, 'valid', JSON.stringify(x.sidecar.output.sidecar));
    assert.deepEqual(Object.keys(x.tool), [...TOOL_FIELDS]);
    assert.deepEqual(x.tool, {
      format: 'riftseal-tool/1', server_command_digest: 'cd'.repeat(32), server_argv: '["/usr/local/bin/mock-server","--stdio"]', server_cwd: '/srv/project', server_identity_hash: hex(SERVER.identityHash),
      tool_name: 'echo', client_info: { name: 'claude-code', version: '2.1.358' }, era: 'modern', session_id: 'sess-1', tool_use_id: 'toolu_A', request_id: 2, outcome: 'ok',
      response_digest: responseDigest(r.result), is_error: false, same_machine: false, key_class: 'A',
    });
    assert.deepEqual(kinds(tw.gate), []);
  });
});

test('MIP-CONF-1028 the full path in the legacy era: server/discover is answered by the server\'s own error and initialize passes; a tools/call without a session id or a tool use id gets the domain tool:<gate_id>#<128 random bits>; a tool\'s isError and a JSON-RPC error are COMMITTED with the outcome error; the client info is that of initialize; a refusal has the legacy shape, without resultType and serverInfo (MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-8)', async () => {
  const mode = (n) => (n === 4 ? 'veto' : 'approve');
  const tw = toolWorld({ mock: { era: 'legacy' }, approver: { mode } });
  try {
    const c = tw.client({ session_id: null });
    assert.equal((await c.call({ id: 'server-discover-probe-1', method: 'server/discover', params: {} })).error.code, -32601);
    assert.equal((await c.call({ id: 0, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.358' } } })).result.protocolVersion, '2025-11-25');
    c.send({ method: 'notifications/initialized' });
    assert.equal((await c.call(toolCall(1, 'echo', { a: 1 }, { era: 'legacy' }))).result.content[0].text, '{"a":1}');
    assert.equal((await c.call(toolCall(2, 'fail', {}, { era: 'legacy', toolUseId: null }))).result.isError, true);
    assert.equal((await c.call(toolCall(3, 'rpcerror', {}, { era: 'legacy' }))).error.message, 'broken');
    assert.deepEqual(c.up.received.map((m) => m.method), ['server/discover', 'initialize', 'notifications/initialized', 'tools/call', 'tools/call', 'tools/call']);
    const recs = tw.records();
    for (const r of recs) assert.match(r.domain, /^tool:00112233445566aa#[0-9a-f]{32}$/);
    assert.equal(new Set(recs.map((r) => r.domain)).size, 3);
    assert.deepEqual(recs.map((r) => [r.state, r.outcome, r.is_error, r.era]), [['receipted', 'ok', false, 'legacy'], ['receipted', 'error', true, 'legacy'], ['receipted', 'error', true, 'legacy']]);
    const x = receiptOf(recs[1].receipt_path);
    assert.equal(x.v.exitCode, 0);
    assert.deepEqual([x.tool.client_info, x.tool.session_id, x.tool.tool_use_id, x.tool.outcome, x.tool.is_error], [{ name: 'claude-code', version: '2.1.358' }, null, null, 'error', true]);
    assert.equal(x.payload.get('receipt_seq'), 1, 'one chain');
    const no = await c.call(toolCall(4, 'echo', {}, { era: 'legacy' }));
    denied(no, /veto/);
    assert.deepEqual(Object.keys(no.result), ['content', 'isError', '_meta']);
    assert.deepEqual(no.result._meta, { [AUTH]: ENVELOPE });
  } finally { await tw.close(); }
});

test('MIP-CONF-1029 a declined call: a tool result with isError whose text names the gate, resultType complete and the gate\'s serverInfo in the modern era, the denial envelope of SEP-2643 (a draft) in _meta; the record is refused with one tool_rejected alert, nothing is consumed, the server gets no call and no receipt is written; an approver service that does not answer is the same refusal (MIP-TOOL-8)', async () => {
  await withWorld({ approver: { mode: 'veto' } }, async (tw, c) => {
    const m = await c.call(toolCall(5, 'echo'));
    denied(m, /veto/);
    assert.equal(m.result.resultType, 'complete');
    assert.deepEqual(m.result._meta['io.modelcontextprotocol/serverInfo'], { name: 'riftseal-tool-gate', version: '1' });
    assert.equal(tw.records()[0].state, 'refused');
    assert.deepEqual(kinds(tw.gate), ['tool_rejected']);
    nothingConsumed(tw);
  });
  await withWorld({ approverApi: { submit: async () => { throw new Error('ECONNREFUSED'); } } }, async (tw, c) => {
    denied(await c.call(toolCall(6, 'echo')), /the approver service does not answer \(ECONNREFUSED\)/);
    nothingConsumed(tw);
  });
});

test('MIP-CONF-1030 the window (RIFTSEAL_TOOL_WAIT_S, default 300, 1 to 900): no decision within it is the refusal with the envelope and nothing is consumed; every 30 s of the wait a notifications/progress goes out on the call\'s token with an increasing value below 0, and none without a token; the tick ends the window of a call whose approver never answers; the response window takes 1 to 3540 (fix-081), default 1800 (MIP-TOOL-4, MIP-TOOL-5)', async () => {
  const { toolWaitOf, toolResponseWaitOf } = await import('../src/tool/service.js');
  assert.deepEqual([toolWaitOf(undefined), toolWaitOf('900'), toolResponseWaitOf(''), toolResponseWaitOf('3540')], [300, 900, 1800, 3540]);
  for (const bad of ['0', '901', '1.5', 'x']) assert.throws(() => toolWaitOf(bad), /RIFTSEAL_TOOL_WAIT_S must be a whole number of seconds from 1 to 900/);
  assert.throws(() => toolResponseWaitOf('3541'), /RIFTSEAL_TOOL_RESPONSE_WAIT_S must be a whole number of seconds from 1 to 3540/);
  await withWorld({ waitS: 100, approver: { mode: 'never' } }, async (tw, c) => {
    denied(await c.call(toolCall(7, 'echo', {}, { token: 'tok-7' })), /no decision within 100 s/);
    const progress = c.got.filter((m) => m.method === 'notifications/progress').map((m) => m.params);
    assert.deepEqual(progress.map((p) => [p.progressToken, p.message]), [30, 60, 90].map((s) => ['tok-7', `RiftSeal: awaiting an operator decision, ${s} s`]));
    for (const [i, p] of progress.entries()) assert.ok(p.progress < 0 && (i === 0 || p.progress > progress[i - 1].progress), JSON.stringify(progress));
    const before = c.got.length;
    denied(await c.call(toolCall(8, 'echo', {}, { token: null })), /no decision/);
    assert.equal(c.got.length, before + 1, 'no progress without a token');
    assert.equal(tw.gate.alerts[0].detail.cause, 'window');
    nothingConsumed(tw);
  });
  await withWorld({ approverApi: { submit: () => new Promise(() => {}) } }, async (tw, c) => {
    c.send(toolCall(9, 'echo'));
    assert.deepEqual(await tw.gate.tick(), []);
    tw.clock.t += 300;
    assert.deepEqual((await tw.gate.tick()).map((x) => x.state), ['REFUSED']);
    denied(c.answer(9), /no decision within 300 s/);
    nothingConsumed(tw);
  });
});

test('MIP-CONF-1031 a cancel before the Permit (notifications/cancelled, or the client\'s EOF): the record is refused with the cause cancelled, the client gets no answer, nothing is consumed, no alert; a Permit that comes later is dropped; the cancel does not reach the server; after the EOF the server is stopped and the connection ends (MIP-TOOL-5)', async () => {
  let give = null;
  const late = (tw) => { const api = tw.approver; const take = api.take.bind(api); api.take = async (id) => { await new Promise((r) => { give = r; }); return take(id); }; };
  await withWorld({}, async (tw, c) => {
    late(tw);
    c.send(toolCall(10, 'echo'));
    await c.until(() => give);
    c.send({ method: 'notifications/cancelled', params: { requestId: 10, reason: 'AbortError: user-cancel' } });
    const [rec] = tw.records();
    assert.deepEqual([rec.state, rec.reason, rec.message], ['refused', 'cancelled', 'the client cancelled the call: "AbortError: user-cancel"']);
    give();
    await tw.gate.settled();
    assert.equal(c.answer(10), null);
    assert.deepEqual(c.up.received, []);
    assert.deepEqual(kinds(tw.gate), []);
    assert.equal(tw.records()[0].state, 'refused');
    nothingConsumed(tw);
  });
  await withWorld({ approver: { mode: 'never' } }, async (tw, c) => {
    c.send(toolCall(11, 'echo'));
    await turn();
    c.session.gone();
    await tw.gate.settled();
    assert.deepEqual([tw.records()[0].state, tw.records()[0].reason], ['refused', 'cancelled']);
    assert.equal(c.ended, 'the client closed the connection');
    assert.equal(c.up.up, false);
    nothingConsumed(tw);
  });
});

test('MIP-CONF-1032 a cancel after the call was sent: the cancel goes on to the server, the record is RECONCILING with the outcome cancelled and one tool_unobserved alert, the client gets no answer and a later response only leaves its digest; a cancel during the consumption ends RECONCILING without the call being sent; after the client\'s EOF a sent call is still observed to its receipt (MIP-TOOL-5)', async () => {
  await withWorld({}, async (tw, c) => {
    c.send(toolCall(12, 'hold'));
    await c.until(() => c.up.held.length);
    c.send({ method: 'notifications/cancelled', params: { requestId: 12, reason: 'AbortError: user-cancel' } });
    await turn();
    assert.deepEqual(c.up.received.at(-1), { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 12, reason: 'AbortError: user-cancel' } });
    let [rec] = tw.records();
    assert.deepEqual([rec.state, rec.outcome, tw.stateOf(rec)], ['reconciling', 'cancelled', 'RECONCILING']);
    assert.match(rec.reason, /^the client cancelled the call/);
    c.up.release();
    [rec] = tw.records();
    assert.match(rec.late_response_digest, /^[0-9a-f]{64}$/);
    assert.equal(tw.stateOf(rec), 'RECONCILING');
    assert.equal(c.answer(12), null);
    assert.deepEqual(kinds(tw.gate), ['tool_unobserved']);
    assert.equal(existsSync(join(tw.home, 'receipts')), false);
  });
  await withWorld({}, async (tw, c) => {
    const consume = tw.cp.consume.bind(tw.cp);
    tw.gate.cp = Object.assign(Object.create(tw.cp), { consume: async (o) => { const r = await consume(o); c.send({ method: 'notifications/cancelled', params: { requestId: 13 } }); return r; } });
    c.send(toolCall(13, 'echo'));
    await tw.gate.settled();
    const [rec] = tw.records();
    assert.deepEqual([rec.state, rec.outcome, tw.stateOf(rec)], ['reconciling', 'cancelled', 'RECONCILING']);
    assert.match(rec.reason, /before the call was sent$/);
    assert.deepEqual(c.up.received, []);
    assert.equal(c.answer(13), null);
  });
  // a cancel during a consumption that is then refused: no answer and no alert
  await withWorld({}, async (tw, c) => {
    tw.gate.cp = Object.assign(Object.create(tw.cp), { consume: async () => { c.send({ method: 'notifications/cancelled', params: { requestId: 43 } }); return { activated: false, reason: 'activation_denied' }; } });
    c.send(toolCall(43, 'echo'));
    await tw.gate.settled();
    assert.deepEqual([tw.records()[0].state, tw.records()[0].reason, c.answer(43), kinds(tw.gate)], ['refused', 'cancelled', null, []]);
  });
  await withWorld({}, async (tw, c) => {
    c.send(toolCall(14, 'hold'));
    await c.until(() => c.up.held.length);
    c.session.gone();
    assert.equal(c.ended, null, 'the server runs until the sent call is answered');
    c.up.release();
    assert.equal(tw.records()[0].state, 'receipted', tw.lines.join('\n'));
    assert.equal(c.ended, 'the client closed the connection');
  });
});

test('MIP-CONF-1033 a lost response: at the end of the response window the record is RECONCILING with one tool_unobserved alert, the client gets isError "dispatched, result unknown" without the denial envelope, and the call is sent once; a response that comes later leaves its digest on the record, reaches nobody, and the store does not step back (MIP-TOOL-5, MIP-TOOL-6)', async () => {
  await withWorld({ responseWaitS: 60 }, async (tw, c) => {
    c.send(toolCall(15, 'hold'));
    await c.until(() => c.up.held.length);
    assert.deepEqual(await tw.gate.tick(), []);
    tw.clock.t += 60;
    assert.deepEqual((await tw.gate.tick()).map((x) => x.state), ['RECONCILING']);
    const m = c.answer(15);
    assert.equal(m.result.isError, true);
    assert.match(m.result.content[0].text, /^RiftSeal tool gate: dispatched, result unknown: no response within 60 s\. The tool hold may have run; the gate does not send the call again$/);
    assert.equal(AUTH in m.result._meta, false, 'the envelope says the operation was not performed');
    c.up.release();
    const [rec] = tw.records();
    assert.match(rec.late_response_digest, /^[0-9a-f]{64}$/);
    assert.deepEqual([rec.state, rec.outcome, tw.stateOf(rec)], ['reconciling', 'unobserved', 'RECONCILING']);
    assert.deepEqual(await tw.gate.tick(), []);
    assert.equal(c.got.filter((x) => x.id === 15).length, 1);
    assert.equal(c.up.received.length, 1);
    assert.deepEqual(kinds(tw.gate), ['tool_unobserved']);
  });
});

test('MIP-CONF-1034 the server\'s end and a failed write: a sent call is RECONCILING at once and the client is told that the result is unknown; a pending call is refused with the envelope and nothing is consumed for it; a Permit for a server that is gone is not consumed; the connection ends after the answers (MIP-TOOL-5)', async () => {
  const mode = (n) => (n === 1 ? 'approve' : 'never');
  await withWorld({ approver: { mode } }, async (tw, c) => {
    c.send(toolCall(16, 'hold'));
    await c.until(() => c.up.held.length);
    c.send(toolCall(17, 'echo', { b: 2 }));
    c.up.end('the server ended (signal SIGKILL)');
    assert.match(c.answer(16).result.content[0].text, /dispatched, result unknown: the server ended \(signal SIGKILL\)/);
    denied(c.answer(17), /the server ended/);
    assert.deepEqual(tw.records().map((r) => r.state), ['reconciling', 'refused']);
    assert.equal(tw.cp.store.disk.records.filter((r) => r.get('state') === 'ATTEMPTED').length, 1);
    assert.equal(c.ended, 'the server ended (signal SIGKILL)');
  });
  await withWorld({}, async (tw, c) => {
    c.send(toolCall(18, 'die'));
    await c.until(() => c.ended);
    assert.match(c.answer(18).result.content[0].text, /dispatched, result unknown: the server ended \(exit 1\)/);
    assert.deepEqual(kinds(tw.gate), ['tool_unobserved']);
  });
  await withWorld({}, async (tw, c) => {
    assert.match((await c.call(toolCall(19, 'epipe'))).result.content[0].text, /dispatched, result unknown: the write to the server failed \(EPIPE\)/);
    assert.equal(tw.stateOf(tw.records()[0]), 'RECONCILING');
  });
  await withWorld({}, async (tw, c) => {
    // the server's end while the Permit is being consumed: the client is told before the connection ends
    const consume = tw.cp.consume.bind(tw.cp);
    tw.gate.cp = Object.assign(Object.create(tw.cp), { consume: async (o) => { const r = await consume(o); c.up.end('the server ended (exit 9)'); assert.equal(c.ended, null); return r; } });
    assert.match((await c.call(toolCall(41, 'echo'))).result.content[0].text, /dispatched, result unknown: the server ended after the consumption/);
    assert.equal(c.ended, 'the server ended (exit 9)');
    assert.equal(c.up.received.length, 0);
  });
  await withWorld({}, async (tw, c) => {
    c.send(toolCall(42, 'hold'));
    await c.until(() => c.up.held.length);
    c.up.write({ jsonrpc: '2.0', id: 42, result: null });
    assert.match(c.answer(42).result.content[0].text, /result unknown: the server's answer has neither a result nor an error/);
    assert.equal(tw.stateOf(tw.records()[0]), 'RECONCILING');
    assert.equal(tw.records()[0].material, null, 'an ended record does not keep the content');
  });
  await withWorld({}, async (tw, c) => {
    const take = tw.approver.take.bind(tw.approver);
    tw.approver.take = async (id) => { c.up.up = false; return take(id); }; // gone, and its exit not seen yet
    denied(await c.call(toolCall(20, 'echo')), /the server is not running; the Permit is not consumed/);
    assert.equal(tw.cp.store.disk.records.length, 0);
  });
});

test('MIP-CONF-1035 the same content asked for again, under a new id: a new binding, a new decision and a second Permit; the render of the second warns that the gate saw the content before, and the display digests differ; a call whose tool use id has a record already gets a domain of the gate (MIP-TOOL-2)', async () => {
  await withWorld({}, async (tw, c) => {
    await c.call(toolCall(21, 'echo', { a: 1, b: 2 }, { toolUseId: 'toolu_R' }));
    await c.call(toolCall(22, 'echo', { b: 2, a: 1 }, { toolUseId: 'toolu_S' }));
    await c.call(toolCall(23, 'echo', { b: 3 }, { toolUseId: 'toolu_R' }));
    const [a, b, d] = tw.records();
    assert.equal(a.action_digest, b.action_digest, 'JCS: the order of the keys is not content');
    assert.notEqual(a.jti, b.jti);
    assert.notEqual(a.package_digest, b.package_digest);
    assert.notEqual(a.display_digest, b.display_digest);
    assert.equal(/the same content was asked for/.test(tw.approver.texts[0]), false);
    assert.match(tw.approver.texts[1], /the same content was asked for 1 time before at this gate, last at \d+ \(Unix seconds, receipted\)/);
    assert.match(d.domain, /^tool:00112233445566aa#[0-9a-f]{32}$/);
    assert.equal(d.tool_use_id, 'toolu_R');
    assert.deepEqual([a, b, d].map((r) => r.state), ['receipted', 'receipted', 'receipted']);
  });
});

test('MIP-CONF-1036 an input_required result is a consumed leg (COMMITTED, with its receipt); the retry with inputResponses and requestState is a new binding whose digest covers both (the fifth and the sixth element), renders both, and reaches the server with them (MIP-TOOL-2)', async () => {
  const { toolActionDigest, jsonDigest } = await import('../src/executor/package.js');
  await withWorld({}, async (tw, c) => {
    const first = await c.call(toolCall(24, 'ask', { q: 'x' }, { toolUseId: 'toolu_M' }));
    assert.equal(first.result.resultType, 'input_required');
    const inputResponses = { login: { action: 'accept', content: { name: 'octocat' } } };
    const second = await c.call(toolCall(25, 'ask', { q: 'x' }, { toolUseId: 'toolu_M', inputResponses, requestState: first.result.requestState }));
    assert.equal(second.result.content[0].text, '{"q":"x"}');
    const [a, b] = tw.records();
    assert.deepEqual([a.state, a.result_type, b.state], ['receipted', 'input_required', 'receipted']);
    const parts = { toolName: 'ask', argumentsDigest: jsonDigest({ q: 'x' }), serverIdentityHash: SERVER.identityHash };
    assert.equal(a.action_digest, hex(toolActionDigest(parts)));
    assert.equal(b.action_digest, hex(toolActionDigest({ ...parts, inputResponsesDigest: jsonDigest(inputResponses), requestStateDigest: jsonDigest('c3RhdGU') })));
    for (const s of ['inputResponses.login.action = "accept"', 'inputResponses.login.content.name = "octocat"', 'requestState = "c3RhdGU"']) assert.ok(tw.approver.texts[1].includes(s), s);
    const sent = c.up.received.at(-1).params;
    assert.deepEqual([sent.inputResponses, sent.requestState], [inputResponses, 'c3RhdGU']);
    // the four forms of the array are four digests
    const only = [parts, { ...parts, inputResponsesDigest: jsonDigest(1) }, { ...parts, requestStateDigest: jsonDigest(1) }, { ...parts, inputResponsesDigest: jsonDigest(1), requestStateDigest: jsonDigest(1) }];
    assert.equal(new Set(only.map((p) => hex(toolActionDigest(p)))).size, 4);
  });
});

test('MIP-CONF-1037 the closed _meta list: progressToken, the io.modelcontextprotocol/ keys and claudecode/toolUseId go on to the server, every other key is dropped and named in the log without its value; the server\'s progress on the call\'s token passes and stays above the gate\'s (MIP-TOOL-2, MIP-TOOL-4)', async () => {
  await withWorld({ approver: { readyAfter: 40 } }, async (tw, c) => {
    const r = await c.call(toolCall(26, 'steps', {}, { toolUseId: 'toolu_P', meta: { 'com.example/trace': 'secret-value-1', traceparent: '00-ab' } }));
    assert.equal(r.result.content[0].text, '{}');
    const sent = c.up.received.at(-1).params._meta;
    assert.deepEqual(Object.keys(sent).sort(), ['claudecode/toolUseId', 'io.modelcontextprotocol/clientCapabilities', 'io.modelcontextprotocol/clientInfo', 'io.modelcontextprotocol/protocolVersion', 'progressToken']);
    const line = tw.lines.find((l) => l.includes('_meta keys outside the closed list'));
    assert.ok(line.includes('"com.example/trace", "traceparent"'), line);
    assert.equal(tw.lines.join('\n').includes('secret-value-1'), false);
    assert.equal(readFileSync(tw.file, 'utf8').includes('secret-value-1'), false);
    const values = c.got.filter((m) => m.method === 'notifications/progress' && m.params.progressToken === 26).map((m) => m.params.progress);
    assert.equal(values.length, 4);
    for (let i = 1; i < values.length; i += 1) assert.ok(values[i] > values[i - 1], values.join());
  });
});

test('MIP-CONF-1038 the mcp/1 translator (F1, built in): the server, the era, the tool and every argument leaf as path = JSON, escaped and counted; an unknown field is unrendered, the server\'s descriptions and annotations are not in it; its escape is that of hook.js; hook.js and the hook/1 digest are those of 0.7.0; a mandate without the mcp/1 digest renders no tools/call (E_NO_TRANSLATOR) and the call is refused (MIP-TOOL-3)', async () => {
  const { BUILTINS, translatorDigest } = await import('../src/xlt/registry.js');
  const t = BUILTINS.find((b) => b.kind === 'mcp');
  assert.deepEqual([t.version, t.type, t.forms, t.source], ['1', 'F1', ['request'], './mcp.js']);
  const src = (f) => readFileSync(new URL(`../src/xlt/${f}`, import.meta.url), 'utf8');
  const ESCAPE = /\n\/\/ ---- the escape [\s\S]*?\/\/ ---- end of the escape ----\n/;
  assert.equal(src('mcp.js').match(ESCAPE)[0], src('hook.js').match(ESCAPE)[0]);
  assert.equal(hex(translatorDigest(BUILTINS.find((b) => b.kind === 'hook'))), '58c07de939f13f50112929c25e4094785c6b2eb822731884001cfe01aa907da7');
  const m = { tool_name: 'x', arguments: { 'a.b': 1, a: { b: 2 }, s: 'x\u202ey', e: {}, l: [{ k: null }] }, server: { command: '/b', args: ['--k=v'], cwd: '/' }, era: 'legacy' };
  const r = t.render(m);
  assert.deepEqual(r.sections, ['bidi and invisible characters: 1 in 1 line, files: none', 'server command: /b', 'server argv: ["--k=v"]', 'server cwd: /', 'protocol era: legacy', 'tool: x',
    'arguments.a.b = 2', 'arguments["a.b"] = 1', 'arguments.e = {}', 'arguments.l = [{"k":null}]', 'arguments.s = "x<U+202E>y"']);
  assert.deepEqual([r.level, r.unrendered], ['F1', []]);
  assert.deepEqual(t.render({ ...m, note: 1, server: { ...m.server, env: 'A' } }).unrendered, ['note: a field outside the mcp/1 render, not shown', 'server.env: a field outside the mcp/1 render, not shown']);
  await withWorld({}, async (tw, c) => {
    await c.call({ id: 1, method: 'tools/list', params: { _meta: modernMeta() } });
    await c.call(toolCall(27, 'echo'));
    assert.equal(/reads only|readOnlyHint/.test(tw.approver.texts[0]), false);
  });
  await withWorld({ policy: (p) => { p.set('translator_digests', p.get('translator_digests').slice(0, -1)); return p; } }, async (tw, c) => {
    denied(await c.call(toolCall(28, 'echo')), /E_NO_TRANSLATOR/);
    nothingConsumed(tw);
  });
});

test('MIP-CONF-1039 the tool target { server_identity_hash, tool_name }: the mandate binds it by scope.workloads alone (another workload is E_MANDATE_SCOPE), another key beside the two is no tool target, an interactive pattern gives it no automatic Permit; the consumption point refuses a Permit for another tool; the activation with an unknown inventory goes on for the hook gate and the tool gate and for no other kind (MIP-TOOL-1, MIP-TOOL-6)', async () => {
  const { isToolTarget } = await import('../src/issuer/permit.js');
  const { NO_INVENTORY_KINDS } = await import('../src/issuer/activation.js');
  const { toolBinding, toolActionDigest, jsonDigest, sealPackage } = await import('../src/executor/package.js');
  const { toolTargetScope } = await import('../src/tool/service.js');
  const { descriptorOf } = await import('../src/xlt/registry.js');
  const { issue, M, OTHER_SPIFFE, SPIFFE, consume } = await import('./p2a/world.js');
  const { MCP_XLT } = await import('./p9/tool-world.js');
  const { approverRequest } = await import('../src/approver/approval.js');
  const { assertionRecord } = await import('../src/fixtures/build.js');
  assert.deepEqual(NO_INVENTORY_KINDS, ['hook_gate', 'tool_gate']);
  const ts = toolTargetScope({ identityHash: SERVER.identityHash, toolName: 'echo' });
  assert.equal(isToolTarget(ts), true);
  assert.equal(isToolTarget(new Map([...ts, ['x', 1]])), false);
  const run = async (kind, { interactive = null, targetScope = ts, workloadId = SPIFFE } = {}) => {
    const tw = toolWorld({
      // under this pattern the MCP/HTTP target of the P2a world gets an automatic Permit (test/hook-gate-2.test.js)
      policy: (p) => new Map([...p, ['interactive_patterns', [M([['name', 'pat'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']])]]]),
      mandate: (m) => { m.get('scope').set('auto_permit_allowlist', ['pat']); return m; }, config: { consumptionPoints: { 'cp-tool-1': { kind, storeId: 'exec-store-1' } } },
    });
    try {
      const args = { q: 1 };
      const material = { kind: 'mcp', body: { tool_name: 'echo', arguments: args, server: { command: SERVER.command, args: [...SERVER.args], cwd: SERVER.cwd }, era: 'modern' } };
      const sealed = sealPackage({
        bindings: [toolBinding({ domain: 'tool:t#1', actionDigest: toolActionDigest({ toolName: 'echo', argumentsDigest: jsonDigest(args), serverIdentityHash: SERVER.identityHash }) })],
        policyDigest: tw.iss.policy.digest, mandateDigest: tw.iss.mandate.digest, workloadId, executorId: 'cp-tool-1', expiresAt: tw.now() + 3600, commitments: [{ path: ['tool'], value: 'echo' }], translators: [descriptorOf(MCP_XLT)],
      });
      tw.iss.config = { ...tw.iss.config, xlt: { ...tw.iss.config.xlt, material: () => material } };
      const { displayDigest } = approverRequest({ pkg: sealed.pkg, bindingIndex: 0, material, policy: tw.iss.policy.payload, mandate: tw.iss.mandate.payload, nonce: tw.iss.nonces.issue('approval') });
      const approvals = interactive ? [] : ['approver1', 'approver2'].map((k) => assertionRecord(tw.K[k], ['approve', sealed.digest, displayDigest], { nonce: tw.iss.nonces.issue('approval'), iat: tw.now() }));
      const r = issue(tw.w, sealed, { targetScope, workloadId, interactive, approvals, displayDigest });
      return { r, used: r.rejection ? null : async (own) => (await consume(tw.w, r, { cp: Object.assign(tw.cp, { targetScope: own }) })).result };
    } finally { await tw.close(); }
  };
  const ok = await run('tool_gate');
  assert.equal(ok.r.rejection, undefined, ok.r.rejection?.hint);
  assert.equal(ok.r.payload.get('inventory_state'), 'unknown');
  const wrong = await ok.used(toolTargetScope({ identityHash: SERVER.identityHash, toolName: 'other' }));
  assert.equal(wrong.activated, false);
  assert.equal((await ok.used(ts)).activated, true);
  const other = await run('gitea_gate');
  const no = await other.used(ts);
  assert.deepEqual([no.activated, no.reason], [false, 'activation_denied']);
  const auto = (await run('tool_gate', { interactive: M([['pattern', 'pat'], ['kind', 'click']]) })).r.rejection;
  assert.equal(auto.code, 'E_HUMAN_PENDING');
  assert.match(auto.hint, /a tool target takes no automatic Permit \(MIP-TOOL-1\)/);
  assert.equal((await run('tool_gate', { workloadId: OTHER_SPIFFE })).r.rejection.code, 'E_MANDATE_SCOPE');
  const extra = (await run('tool_gate', { targetScope: new Map([...ts, ['x', 1]]) })).r.rejection;
  assert.equal(extra.code, 'E_MANDATE_SCOPE');
  assert.match(extra.hint, /none of the MIP-OBJ-40 shapes: git, deploy, hook, tool, /);
});

test('MIP-CONF-1040 every other message passes in its order in both directions (ping, resources, prompts, subscriptions/listen, notifications, a server\'s request and the client\'s answer to it); a line that is not JSON, a batch, an unknown params field, a bad name, bad arguments and an id that is open are JSON-RPC errors (E_MCP_JSON, E_MCP_FRAME, E_MCP_NAME, E_MCP_ARGUMENTS) and none of them reaches the server; a tools/call without an id is dropped; a server\'s response to a call that was not sent is dropped (MIP-TOOL-4, MIP-TOOL-8)', async () => {
  // a cancelled request keeps its id until its answer: a later tools/call never gets the answer of another request
  await withWorld({}, async (tw, c) => {
    tw.mock.delay = 20;
    c.send({ id: 7, method: 'resources/read', params: {} });
    c.send({ method: 'notifications/cancelled', params: { requestId: 7 } });
    c.send(toolCall(7, 'echo'));
    assert.match(c.got.at(-1).error.message, /the id 7 is the id of an open request/);
    assert.equal(tw.records().length, 0);
    await new Promise((r) => { setTimeout(r, 40); });
    assert.equal((await c.call(toolCall(7, 'fail'))).id, 7);
    // an answer under an id nobody asked with does not reach the client
    const n = c.got.length;
    c.up.write({ jsonrpc: '2.0', id: '7', result: { content: [] } });
    assert.equal(c.got.length, n);
  });
  await withWorld({ approver: { mode: 'never' } }, async (tw, c) => {
    const methods = ['ping', 'resources/list', 'prompts/list', 'subscriptions/listen', 'completion/complete'];
    methods.forEach((method, i) => c.send({ id: i + 1, method, params: { n: i } }));
    c.send({ method: 'notifications/roots/list_changed' });
    c.up.write({ jsonrpc: '2.0', id: 1, method: 'elicitation/create', params: {} });
    c.send({ id: 1, result: { action: 'decline' } });
    c.send({ method: 'notifications/cancelled', params: { requestId: 3 } });
    await c.until(() => c.answer(5));
    assert.deepEqual(c.up.received.map((m) => m.method ?? 'answer'), [...methods, 'notifications/roots/list_changed', 'answer', 'notifications/cancelled']);
    assert.ok(c.got.some((m) => m.method === 'elicitation/create'));
    const passed = c.up.received.length;
    const refused = [
      ['{"jsonrpc":"2.0","id":1,', null, -32700, /^E_MCP_JSON/],
      [JSON.stringify([{ jsonrpc: '2.0', ...toolCall(31, 'echo') }]), null, -32600, /^E_MCP_FRAME/],
      [{ id: 32, method: 'tools/call', params: { name: 'echo', arguments: {}, task: {} } }, 32, -32600, /^E_MCP_FRAME: unknown params field: "task"/],
      [{ id: 1.5, method: 'tools/call', params: { name: 'echo' } }, null, -32600, /^E_MCP_FRAME/],
      [{ id: 33, method: 'tools/call', params: { name: '', arguments: {} } }, 33, -32602, /^E_MCP_NAME/],
      [{ method: 'notifications/x', params: { a: JSON.parse(`${'['.repeat(300)}${']'.repeat(300)}`) } }, null, -32600, /^E_MCP_FRAME: the message is nested deeper than 256 levels/],
      [`{"jsonrpc":"2.0","method":"notifications/x","params":{"a":${'['.repeat(20000)}${']'.repeat(20000)}}}`, null, -32600, /nested deeper/],
      [toolCall(39, 'echo', {}, { meta: { 'io.modelcontextprotocol/x': JSON.parse(`${'['.repeat(300)}${']'.repeat(300)}`) } }), null, -32600, /nested deeper/],
      [{ id: 38, method: 'tools/call', params: { name: 'echo', arguments: { t: 'x'.repeat(1024 * 1024) } } }, 38, -32602, /^E_MCP_ARGUMENTS: the content of the call is/],
      [{ id: 34, method: 'tools/call', params: { name: 'a\nb', arguments: {} } }, 34, -32602, /^E_MCP_NAME/],
      [{ id: 35, method: 'tools/call', params: { name: 'echo', arguments: [1] } }, 35, -32602, /^E_MCP_ARGUMENTS/],
    ];
    for (const [line, id, code, message] of refused) {
      c.send(line);
      const e = c.got.at(-1);
      assert.deepEqual([e.id, e.error?.code], [id, code], JSON.stringify(e));
      assert.match(e.error.message, message);
    }
    // two keys of one name: the gate and the server read the same one
    c.send('{"jsonrpc":"2.0","method":"tools/call","id":36,"method":"ping"}');
    await c.until(() => c.answer(36));
    assert.deepEqual(c.up.received.at(-1), { jsonrpc: '2.0', method: 'ping', id: 36 });
    c.send({ method: 'tools/call', params: { name: 'echo', arguments: {} } });
    c.send(toolCall(37, 'echo'));
    c.up.write({ jsonrpc: '2.0', id: 37, result: { content: [], forged: true } });
    c.send({ id: 37, method: 'ping' });
    assert.deepEqual([c.got.at(-1).id, c.got.at(-1).error.code], [null, -32600]);
    await turn();
    assert.equal(c.answer(37), null);
    assert.equal(tw.records().length, 1);
    assert.equal(c.up.received.length, passed + 1);
  });
});
