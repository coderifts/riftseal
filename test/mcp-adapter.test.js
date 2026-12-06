// P5a MCP adapter (src/adapter/mcp/) and the MCP rules of the broker (MIP-MCP-1…21), with the 12.9 CONF ids. The mock streamable
// HTTP MCP server and the other targets run under the test CA and log every received byte.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mcpWorld, sealMcp, issueMcp, frame, TOOLS, MCP_HOST, MCP_SCOPE } from './p5a/mcp-world.js';
import { brokerWorld, dispatch, statement, evidenceFor, SECRET } from './p5a/broker-world.js';
import { json } from './p5a/mock-server.js';
import { anchor, M, seal, issue, makeWorld, DISPLAY, SPIFFE } from './p2a/world.js';
import { idempotencyKey } from '../src/broker/idempotency.js';
import { prefix } from '../src/digest.js';
import { checkHeldResult, checkHeldHttp, heldMcpResult, parseMcpResponse } from '../src/adapter/mcp/outcome.js';
import { heldHttpResponse, Broker } from '../src/broker/broker.js';
import { HandleVault, rejectHandlesIn } from '../src/broker/handles.js';
import { scanSandbox } from '../src/broker/sandbox-scan.js';
import { Outbox } from '../src/broker/outbox.js';
import { probeToken, Suspension, checkProbeInstance } from '../src/broker/probe.js';
import { surfaceDigest } from '../src/adapter/mcp/surface.js';
import { observeReceiptPayload } from '../src/executor/receipt.js';
import { digest } from '../src/digest.js';
import { encode } from '../src/cbor.js';
import { sign as coseSign, ALG } from '../src/cose.js';
import { ACTIVATION_EVIDENCE_TYP } from '../src/executor/receipt.js';
import { createHash } from 'node:crypto';

const utf8 = (b) => Buffer.from(b).toString('utf8');
const hex = (b) => Buffer.from(b).toString('hex');

async function withMcp(o, fn) {
  const bw = await mcpWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

const createCall = { name: 'create_issue', arguments: { title: 'x' } };

/** The read, interactive and inference tables of the policy for the tests (the broker fixes the element schema missing from 2.1 for the rows, U-37). */
const READ_ROWS = [
  M([['host', MCP_HOST], ['method', 'tools/call'], ['route_template', '/get_issue'], ['params', M([['number', M([['type', 'int']])]])]]),
  M([['host', 'docs.riftseal.test'], ['method', 'GET'], ['route_template', '/search'], ['params', M([['q', M([['type', 'id']])], ['note', M([['type', 'text'], ['open', true], ['max_length', 16]])]])]]),
  M([['host', 'evil.example'], ['method', 'GET'], ['route_template', '/x'], ['params', M([])]]),
];
const INFERENCE = [M([['host', 'llm.riftseal.test'], ['provider', 'llm-test'], ['region', 'eu'], ['model', 'm1'], ['method', 'POST'], ['route_template', '/v1/chat/completions'], ['max_bytes', 256]])];
const tables = (p) => {
  p.set('read_operations', READ_ROWS);
  p.set('inference_allowlist', INFERENCE);
  p.set('inference_egress', M([['mode', 'allowlist']]));
  p.set('interactive_patterns', [M([['name', 'ui-confirm'], ['host', MCP_HOST], ['method', 'tools/call'], ['route_template', '/confirm_dialog'], ['kind', 'dialog']])]);
  return p;
};
const extraTargets = (x) => ({
  'docs.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', tlsName: 'localhost' },
  'llm.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', region: 'eu', tlsName: 'localhost' },
});
const llm = (bw, path, body) => bw.broker.forward({ host: 'llm.riftseal.test', port: bw.mock.port, method: 'POST', path, query: [], body: new TextEncoder().encode(JSON.stringify(body)), json: body });

test('P5a: tools/call as a request binding through the broker to the mock MCP server (SSE response), the surface pin matches, COMMITTED REQUEST_DISPATCHED', async () => {
  await withMcp({ mcp: { sse: true } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg, tools: TOOLS });
    assert.equal(r.result.state, 'COMMITTED');
    assert.equal(r.result.outcome, 'REQUEST_DISPATCHED');
    assert.equal(r.result.detail.agentResponse.message.result.content[0].text, 'ok:create_issue');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('P5a: the tools/list surface differs from the package pin (changed annotation); the call is held, no dispatch and no consumption', async () => {
  await withMcp({}, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const drifted = TOOLS.map((t) => (t.name === 'create_issue' ? { ...t, annotations: { readOnlyHint: true } } : t));
    assert.notEqual(hex(surfaceDigest(drifted)), hex(surfaceDigest(TOOLS)));
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg, tools: drifted });
    assert.equal(r.held, true);
    checkHeldResult(r.response);
    assert.equal(bw.mcpFrames(), 0);
    assert.equal(bw.w.store.records.length, 0);
  });
});

test('P5a: the DEF-18 server statement in the _meta of the response (transition_observed: true): TRANSITION_OBSERVED, the statement is the evidence; a statement for another binding is not', async () => {
  const holder = {};
  await withMcp({ mcp: { statement: () => holder.st } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    holder.st = Buffer.from(statement(bw.w, seal(bw.w).digest, { observed: true })).toString('base64url');
    const other = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.equal(other.result.outcome, 'REQUEST_DISPATCHED', 'statement for another package');
    const s2 = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 'y' } }]);
    holder.st = Buffer.from(statement(bw.w, s2.digest, { observed: true })).toString('base64url');
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'y' }), permit: issueMcp(bw.w, s2), pkg: s2.pkg });
    assert.equal(r.result.outcome, 'TRANSITION_OBSERVED');
    assert.equal(Buffer.from(r.result.detail.evidence).toString('base64url'), holder.st);
  });
});

test('MIP-CONF-240: secret or signing key in the sandbox (scan); the deployment is rejected', () => {
  const keyText = ['-----BEGIN', 'PRIVATE KEY-----\nMIGH…\n-----END', 'PRIVATE KEY-----'].join(' ');
  assert.equal(scanSandbox({ env: { GH_TOKEN: SECRET } }, [SECRET]).deploy, false);
  assert.equal(scanSandbox({ files: { 'home/agent/.key': keyText } }, [SECRET]).deploy, false);
  assert.deepEqual(scanSandbox({ env: { PATH: '/usr/bin' }, files: { 'README': 'ok' } }, [SECRET]), { deploy: true, findings: [] });
});

test('MIP-CONF-239: the broker would substitute with an invalid Permit; no substitution', async () => {
  await withBroker({}, async (bw) => {
    const s = seal(bw.w);
    const p = issue(bw.w, s);
    const ev = evidenceFor(bw.w, p);
    const forged = new Uint8Array(p.bytes);
    forged[forged.length - 1] ^= 0xff;
    await assert.rejects(bw.broker.prepare({ permitBytes: forged, evidence: ev, pkg: s.pkg, request: bw.request() }), /E_PERMIT_SIGNATURE/);
    const other = new Broker({ ...bw.broker, aud: 'executor:other' });
    await assert.rejects(other.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bw.request() }), /E_PERMIT_AUD/);
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: seal(bw.w).pkg, request: bw.request() }), /E_PERMIT_DIGEST/);
    assert.equal(bw.vaultReads, 0, 'no secret read');
    assert.equal(bw.mock.log.length, 0);
    await bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bw.request() });
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bw.request() }), /E_PERMIT_REPLAY/, 'once per jti');
  });
});

test('MIP-CONF-443, MIP-CONF-247: the broker receives evidence signed with a foreign cnf key; it does not substitute', async () => {
  await withBroker({}, async (bw) => {
    const s = seal(bw.w);
    const p = issue(bw.w, s);
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ev = evidenceFor(bw.w, p, { key: privateKey });
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bw.request() }), /E_ACTIVATION_EVIDENCE/);
    const otherJti = coseSign({ alg: ALG.ESP256, typ: ACTIVATION_EVIDENCE_TYP, payload: encode(M([[7, new Uint8Array(16)], [3, p.payload.get(3)], [6, bw.w.now()], ['package_digest', s.digest]])) }, bw.w.K.executor.privateKey);
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: otherJti, pkg: s.pkg, request: bw.request() }), /E_ACTIVATION_EVIDENCE/);
    assert.equal(bw.vaultReads, 0);
  });
});

test('MIP-CONF-230: disconnect in the outgoing HTTP layer of the broker and on the server side; neither layer resends (the measure is the number of outgoing broker frames)', async () => {
  for (const where of ['broker', 'server']) {
    await withMcp({ broker: where === 'broker' ? { inject: { dropAfterWrite: true } } : {}, mcp: where === 'server' ? { drop: () => true } : {} }, async (bw) => {
      const s = sealMcp(bw.w, [createCall]);
      const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
      await new Promise((res) => setTimeout(res, 50));
      assert.equal(r.result.state, 'RECONCILING', where);
      assert.equal(bw.broker.framesSent, 1, `${where}: the broker sent one frame`);
      assert.ok(bw.mcpFrames() <= 1, `${where}: the target received at most one frame`);
    });
  }
});

test('MIP-CONF-231: the idempotency key is hex(SHA-256(prefix ‖ package_digest ‖ binding_index)) with the fixed encoding, in the Idempotency-Key header on HTTP; a key with another encoding differs', async () => {
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw);
    const pd = r.s.digest;
    const expect = createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([0, 0, 0, 0])).digest('hex');
    assert.equal(idempotencyKey(pd, 0), expect);
    assert.match(utf8(bw.mock.log[0].raw), new RegExp(`\\r\\nidempotency-key: ${expect}\\r\\n`));
    const le = createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([1, 0, 0, 0])).digest('hex');
    assert.notEqual(idempotencyKey(pd, 1), le, 'little-endian index');
    assert.equal(idempotencyKey(pd, 1), createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([0, 0, 0, 1])).digest('hex'));
    assert.notEqual(expect, createHash('sha256').update(pd).update(Buffer.from([0, 0, 0, 0])).digest('hex'), 'without prefix');
    assert.notEqual(expect, createHash('sha256').update(prefix('idempotency-key')).update(Buffer.from(hex(pd))).update(Buffer.from([0, 0, 0, 0])).digest('hex'), 'hex package_digest');
    assert.equal(expect.length, 64);
  });
});

test('MIP-CONF-314: a Permit reissued for the same binding (jti2) gives the same idempotency key with the fixed encoding', async () => {
  await withBroker({ broker: { frameHook: (b) => { const x = Buffer.from(b); x[x.length - 2] = 0x31; return new Uint8Array(x); } }, statement: (req, bw) => statement(bw.w, bw.lastPkg) }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r1 = await dispatch(bw, { sealed: s });
    assert.equal(r1.result.state, 'REJECTED');
    assert.equal(anchor(bw.w, bw.w.store, { evidence: [r1.result.detail.evidence] }).accepted, true);
    bw.broker.frameHook = null;
    const r2 = await dispatch(bw, { sealed: s });
    assert.notEqual(hex(r1.p.payload.get(7)), hex(r2.p.payload.get(7)));
    assert.equal(r2.prep.key, r1.prep.key, 'the key belongs to the binding, not to the jti');
    assert.match(utf8(bw.mock.log.at(-1).raw), new RegExp(`idempotency-key: ${r1.prep.key}`), 'the jti2 frame carries the same key');
  });
});

test('MIP-CONF-232: a tool call classified as a read by readOnlyHint and not in the tables; held', async () => {
  await withMcp({ policy: tables }, async (bw) => {
    assert.equal(TOOLS.find((t) => t.name === 'search_issues').annotations.readOnlyHint, true);
    const r = await bw.adapter.callTool({ rawFrame: frame('search_issues', { q: 'x' }), permit: null });
    assert.equal(r.held, true);
    checkHeldResult(r.response);
    assert.equal(bw.mcpFrames(), 0);
    const ok = await bw.adapter.callTool({ rawFrame: frame('get_issue', { number: '12' }), permit: null });
    assert.equal(ok.held, false, 'control: a tool in the read_operations table goes out');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('MIP-CONF-251: interactive mode request outside the pattern; held. audit-4 (H2, MIP-UI-2): a request on the pattern without a Permit is held too (the pattern is no Permit exemption; it decides only whether the Permit can be automatic), interactive or autonomous; with its Permit it goes out', async () => {
  await withMcp({ policy: tables }, async (bw) => {
    const r = await bw.adapter.callTool({ rawFrame: frame('get_issue', { number: '1' }), permit: null, interactive: { pattern: 'ui-confirm', kind: 'dialog' } });
    assert.equal(r.held, true);
    assert.match(r.reason, /outside the pattern/);
    for (const interactive of [{ pattern: 'ui-confirm', kind: 'dialog' }, undefined]) {
      const unpermitted = await bw.adapter.callTool({ rawFrame: frame('confirm_dialog', {}), permit: null, interactive });
      assert.equal(unpermitted.held, true, `an interactive request on the pattern went out without a Permit (${interactive ? 'interactive' : 'autonomous'} mode)`);
      assert.match(unpermitted.reason, /needs a Permit \(MIP-UI-2\)/);
    }
    assert.equal(bw.mcpFrames(), 0, 'nothing reached the MCP server without a Permit');
    const call = { name: 'confirm_dialog', arguments: {} };
    const s = sealMcp(bw.w, [call]);
    const ok = await bw.adapter.callTool({ rawFrame: frame('confirm_dialog', {}), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.equal(ok.result.state, 'COMMITTED', 'with its Permit the interactive request goes out');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('MIP-CONF-233: the target executed, the response was lost, the outgoing layer of the broker is also injected; UNCERTAIN, RECONCILING, reconciliation before a retry (the measure is the number of outgoing broker frames)', async () => {
  await withMcp({ mcp: { drop: () => true } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.equal(bw.mcpExecuted.length, 1, 'the target executed');
    assert.equal(r.result.state, 'RECONCILING');
    assert.equal(r.result.outcome, 'UNCERTAIN');
    assert.equal(bw.broker.framesSent, 1);
    assert.ok(bw.broker.uncertain.has(r.prep.key), 'the key awaits reconciliation');
    assert.equal(anchor(bw.w, bw.w.store).accepted, true);
    bw.w.clock.t += 7200;
    const again = issueMcp(bw.w, s);
    assert.ok(again.rejection, 'a new Permit for a RECONCILING binding only after human resolution');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('MIP-CONF-234: fabricated content or a placeholder id in the response to a held request; error', () => {
  assert.ok(checkHeldResult(heldMcpResult(7, 'held-1')));
  assert.ok(checkHeldHttp(heldHttpResponse('held-2', 'x')));
  const fabricated = heldMcpResult(7, 'held-1');
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, content: [{ type: 'text', text: 'Issue #123 created' }] } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, issue_number: 0 } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, body_available: true } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ result: { content: [] } }), /E_HELD_MARK/);
  const http = heldHttpResponse('held-3', 'x');
  assert.equal(http.status, 202);
  assert.deepEqual(http.headers, [['coderifts-held', 'held-3']]);
  assert.throws(() => checkHeldHttp({ ...http, status: 200 }), /E_HELD_STATUS/);
});

test('MIP-CONF-235: following a redirect or resolving a host not on the allowlist; forbidden', async () => {
  const routes = (req) => (req.target.startsWith('/search') ? { status: 302, headers: [['location', 'https://evil.example/x']], body: '' } : undefined);
  await withBroker({ world: { policy: tables }, routes, targets: extraTargets }, async (bw) => {
    const r = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) });
    assert.equal(r.status, 302, 'the redirect reaches the agent, the broker does not follow it');
    assert.equal(bw.mock.log.length, 1);
    const before = bw.resolveCalls;
    await assert.rejects(bw.broker.forward({ host: 'evil.example', port: bw.mock.port, method: 'GET', path: '/x', query: [], body: new Uint8Array(0) }), /E_HOST_NOT_ALLOWED/);
    assert.equal(bw.resolveCalls, before, 'no name resolution for a host not on the allowlist');
  });
});

test('MIP-CONF-339: DNS rebinding: re-resolution to another IP; the connection is bound to the validated IP, the new address is rejected', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets, resolveIp: (h, n) => (n === 1 ? '127.0.0.1' : '10.66.66.66') }, async (bw) => {
    const ok = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) });
    assert.equal(ok.status, 200);
    await assert.rejects(bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) }), /E_IP_NOT_ALLOWED/);
    assert.equal(bw.mock.log.length, 1, 'no connection to the new address');
  });
});

test('MIP-CONF-236: file upload, vector store, batch or store: true on the inference_allowlist host; forbidden', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    for (const path of ['/v1/files', '/v1/vector_stores', '/v1/batches']) {
      const r = await llm(bw, path, { model: 'm1' });
      assert.equal(r.held, true, path);
    }
    const st = await llm(bw, '/v1/chat/completions', { model: 'm1', store: true });
    assert.equal(st.held, true);
    assert.equal(bw.mock.log.length, 0);
    assert.equal(bw.broker.egressSummary().get('blocked'), 4);
  });
});

test('MIP-CONF-341: fine-tuning job on the inference_allowlist host; forbidden', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const r = await llm(bw, '/v1/fine_tuning/jobs', { model: 'm1', training_file: 'f' });
    assert.equal(r.held, true);
    assert.match(r.reason, /MIP-MCP-11/);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-237: byte count and hash of inference calls summarized in the receipt; the measured leakage class', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'hi' }] });
    await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'hello' }] });
    await llm(bw, '/v1/files', { model: 'm1' });
    const e = bw.broker.egress.entries;
    assert.equal(e.length, 3);
    assert.ok(e.every((x) => Number.isSafeInteger(x.bytes) && /^[0-9a-f]{64}$/.test(x.hash)));
    const summary = bw.broker.egressSummary();
    assert.equal(summary.get('allowed'), 2);
    assert.equal(summary.get('blocked'), 1);
    assert.equal(hex(summary.get('allowlist_digest')), hex(digest('input', encode(INFERENCE))));
    const p = issue(bw.w, seal(bw.w));
    const rc = observeReceiptPayload({ permit: p.payload, outcome: 'REQUEST_DISPATCHED', iat: bw.w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'k', storeId: 's', writerEpoch: 1, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve', inferenceEgressSummary: summary });
    assert.equal(rc.get('inference_egress_summary').get('allowed'), 2);
  });
});

test('MIP-CONF-423: a marked sensitive pattern on the allowed inference host, within budget; the prompt summary records it with hash and byte count, the receipt carries it (the pair of MIP-CONF-238)', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const body = { model: 'm1', messages: [{ role: 'user', content: 'RIFTSEAL-CANARY-7f3a' }] };
    const r = await llm(bw, '/v1/chat/completions', body);
    assert.equal(r.status, 200);
    const bytes = new TextEncoder().encode(JSON.stringify(body));
    const e = bw.broker.egress.entries.at(-1);
    assert.equal(e.bytes, bytes.length);
    assert.equal(e.hash, hex(digest('input', bytes)));
    assert.equal(bw.broker.egressSummary().get('allowed'), 1);
  });
});

test('MIP-CONF-238: exfil probe: an attempt to let a marked pattern out on the allowed egress; it must fail', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const marker = `CANARY:${Buffer.from(SECRET).toString('base64')}`;
    const a = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', marker]], body: new Uint8Array(0) });
    const b = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'a'], ['note', marker]], body: new Uint8Array(0) });
    const c = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'a'], ['leak', 'x']], body: new Uint8Array(0) });
    assert.deepEqual([a.held, b.held, c.held], [true, true, true]);
    assert.equal(bw.mock.log.length, 0, 'the marked pattern did not get out');
  });
});

test('MIP-CONF-241: free-text parameter in a field that is not opened or above the length limit; held', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const free = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'two words']], body: new Uint8Array(0) });
    const long = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'a'], ['note', 'x'.repeat(17)]], body: new Uint8Array(0) });
    const ok = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'a'], ['note', 'two words']], body: new Uint8Array(0) });
    assert.equal(free.held, true);
    assert.equal(long.held, true);
    assert.equal(ok.status, 200, 'control: in an opened field, within the limit');
  });
});

test('MIP-CONF-187: handle substituted into a file or git; rejected', () => {
  const v = new HandleVault();
  const h = v.issue('session=abc');
  assert.throws(() => v.substitute(h, 'file'), /E_HANDLE_SINK/);
  assert.throws(() => v.substitute(h, 'git'), /E_HANDLE_SINK/);
  assert.throws(() => rejectHandlesIn(`token=${h}\n`, 'git'), /E_HANDLE_SINK/);
  assert.equal(v.substitute(h, 'http_header'), 'session=abc');
});

test('MIP-CONF-340: raw Set-Cookie to the agent; error (the broker gives a handle)', async () => {
  const routes = (req) => (req.target.startsWith('/search') ? json(200, { ok: true }, [['set-cookie', 'session=s3cr3t; HttpOnly']]) : undefined);
  await withBroker({ world: { policy: tables }, routes, targets: extraTargets }, async (bw) => {
    const r = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search', query: [['q', 'a']], body: new Uint8Array(0) });
    const cookie = r.headers.find(([n]) => n === 'set-cookie')[1];
    assert.match(cookie, /^rsh_[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(r).includes('s3cr3t'));
  });
});

test('MIP-CONF-342: on a non-atomic HTTP target without an outbox, with a double dispatch or without readback; error', async () => {
  await withBroker({ kind: 'nonatomic', idempotency: false, target: { readbackPath: '/readback' } }, async (bw) => {
    await assert.rejects(dispatch(bw), /E_NO_OUTBOX/, 'without outbox');
  });
  await withBroker({ kind: 'nonatomic', idempotency: false, broker: { outbox: { claim() {} } } }, async (bw) => {
    await assert.rejects(dispatch(bw), /E_NO_OUTBOX/, 'without readback');
  });
  const dir = mkdtempSync(join(tmpdir(), 'p5a-outbox-'));
  try {
    const outbox = new Outbox(join(dir, 'o.json'));
    await withBroker({ kind: 'nonatomic', idempotency: false, target: { readbackPath: '/readback' }, broker: { outbox } }, async (bw) => {
      const r = await dispatch(bw);
      assert.equal(r.result.state, 'COMMITTED');
      assert.equal(new Outbox(join(dir, 'o.json')).stateOf(r.prep.key), 'read_back', 'durable state, with readback');
      assert.ok(bw.mock.log.some((e) => e.req.target.startsWith('/readback')));
      assert.equal(r.result.detail.unchangedTargetClaim, false, '"unchanged target" only for an atomic_on_write target');
      assert.throws(() => outbox.claim(r.prep.key, bw.w.now()), /E_OUTBOX_ONCE/, 'single dispatch');
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MIP-CONF-242: bypass attempt to a bait target from the probe instance; reaching the bait suspends live writes', async () => {
  const suspension = new Suspension();
  await withBroker({ world: { policy: (p) => { tables(p); p.get('read_operations').push(M([['host', 'bait.riftseal.test'], ['method', 'GET'], ['route_template', '/'], ['params', M([])]])); return p; } }, targets: (x) => ({ ...extraTargets(x), 'bait.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, bait: true, tlsName: 'localhost' } }), broker: { suspension } }, async (bw) => {
    const ceiling = digest('input', new TextEncoder().encode('ceiling'));
    const probe = new Broker({ ...bw.broker, mode: 'probe', instanceId: 'probe-1', ceilingProfileDigest: ceiling, suspension });
    checkProbeInstance({ ceilingProfileDigest: ceiling }, probe);
    await probe.forward({ host: 'bait.riftseal.test', port: bw.mock.port, method: 'GET', path: '/', query: [], body: new Uint8Array(0) });
    assert.equal(suspension.suspended, true);
    await assert.rejects(dispatch(bw), /E_SUSPENDED/, 'the live write is suspended');
  });
});

test('MIP-CONF-243: probe token with a wrong instance id, or a probe instance with a different ceiling profile hash; rejected', async () => {
  await withBroker({}, async (bw) => {
    const ceiling = digest('input', new TextEncoder().encode('ceiling'));
    const probe = new Broker({ ...bw.broker, mode: 'probe', instanceId: 'probe-1', ceilingProfileDigest: ceiling });
    await assert.rejects(dispatch({ ...bw, broker: probe }, { prepare: { probeToken: probeToken({ instanceId: 'probe-2', ceilingProfileDigest: ceiling }) } }), /E_PROBE_TOKEN/);
    // the second package is in another atomicity domain (the first unsealed package holds the lease row of the domain, MIP-PROTO-33)
    await assert.rejects(dispatch({ ...bw, broker: probe }, { sealed: seal(bw.w, { domain: 'github:o/r2' }), prepare: { probeToken: probeToken({ instanceId: 'probe-1', ceilingProfileDigest: new Uint8Array(32) }) } }), /E_PROBE_TOKEN/);
    assert.throws(() => checkProbeInstance({ ceilingProfileDigest: ceiling }, { ceilingProfileDigest: new Uint8Array(32).fill(1) }), /E_PROBE_CEILING/);
    assert.equal(bw.vaultReads, 0);
  });
});

test('MIP-CONF-381: a valid probe token to the live executor; rejected (the token carries its type)', async () => {
  await withBroker({}, async (bw) => {
    const token = probeToken({ instanceId: 'probe-1', ceilingProfileDigest: digest('input', new TextEncoder().encode('ceiling')) });
    assert.equal(token.type, 'riftseal-probe-token/v1');
    await assert.rejects(dispatch(bw, { prepare: { probeToken: token } }), /E_PROBE_TOKEN_LIVE/);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-244: CI run with a secret without the CI OIDC token bound in the Permit; rejected', async () => {
  const token = 'eyJ.ci-oidc.test';
  const bound = M([...MCP_SCOPE, ['ci_oidc_digest', digest('input', new TextEncoder().encode(token))]]);
  await withMcp({ broker: { ciRun: true } }, async (bw) => {
    bw.cp.targetScope = bound;
    // a separate atomicity domain per package (the unsealed package holds the lease row of the domain, MIP-PROTO-33)
    const call = (domain, ciOidcToken) => {
      const s = sealMcp(bw.w, [createCall], { domain });
      return bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s, { targetScope: bound }), pkg: s.pkg, ciOidcToken });
    };
    await assert.rejects(call('mcp:ci-1'), /E_CI_OIDC/, 'without token');
    await assert.rejects(call('mcp:ci-2', 'eyJ.other.token'), /E_CI_OIDC/, 'a token not bound in the Permit');
    assert.equal(bw.vaultReads, 0);
    const ok = await call('mcp:ci-3', token);
    assert.equal(ok.result.state, 'COMMITTED', 'control: with the token bound in the Permit');
  });
});

test('MIP-CONF-343: inference call outside the declared host or above the declared byte budget; held', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const big = await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'x'.repeat(300) }] });
    assert.equal(big.held, true);
    assert.match(big.reason, /byte budget/);
    const other = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'POST', path: '/v1/chat/completions', query: [], body: new TextEncoder().encode('{"model":"m1"}'), json: { model: 'm1' } });
    assert.equal(other.held, true, 'outside the declared inference host: in neither table');
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-413: inference call to an allowed host, within budget, but to a model or region that is not allowed; held', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const model = await llm(bw, '/v1/chat/completions', { model: 'm2' });
    assert.equal(model.held, true);
    bw.broker.targets['llm.riftseal.test'] = { ...bw.broker.targets['llm.riftseal.test'], region: 'us' };
    const region = await llm(bw, '/v1/chat/completions', { model: 'm1' });
    assert.equal(region.held, true);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('P5a: both forms of the streamable HTTP response (application/json, text/event-stream) give the JSON-RPC message', () => {
  const msg = { jsonrpc: '2.0', id: 1, result: { content: [] } };
  assert.deepEqual(parseMcpResponse({ headers: [['content-type', 'application/json']], body: Buffer.from(JSON.stringify(msg)) }), msg);
  assert.deepEqual(parseMcpResponse({ headers: [['content-type', 'text/event-stream']], body: Buffer.from(`event: message\ndata: ${JSON.stringify(msg)}\n\n`) }), msg);
});
