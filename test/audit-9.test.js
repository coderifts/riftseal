// Covers: no new CONF row; audit-9 (the measurements of fb06665, grok-audit-9-pre and -f1), the parts without PostgreSQL:
// (1) a request the MCP server sends in its response (sampling/createMessage, elicitation/create, roots/list, notifications/message),
// in a JSON body or in any event of an event stream, is held: it does not reach the agent, and the outcome is not REQUEST_DISPATCHED;
// (4a) an effect that throws after the ATTEMPTED record leaves a RECONCILING record (outcome UNCERTAIN), and the error goes on;
// (6) the lexer's answer for DO, CALL, SET, SET LOCAL, RESET, LISTEN, NOTIFY, UNLISTEN, and setval / currval on the MIP-DB-10 branch;
// (7) the COSE signer gives low-S P-256 signatures, and a normalized one passes both verifiers;
// (8) the forward without a Permit binds its frame to the requested port, as the prepare does (audit-8 (3)).
// The DB parts (2, 3, 4b, 5, 6 on the server) are in test/audit-9-db.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mcpWorld, sealMcp, issueMcp, frame, MCP_HOST, MCP_PATH } from './p5a/mcp-world.js';
import { brokerWorld, evidenceFor } from './p5a/broker-world.js';
import { seal, issue, M } from './p2a/world.js';
import { checkHeldResult, observeMcp, parseMcpResponse } from '../src/adapter/mcp/outcome.js';
import { McpAdapter } from '../src/adapter/mcp/adapter.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { analyzeStatement } from '../src/db/sql-lex.js';
import { encode, decode } from '../src/cbor.js';
import { sign as coseSign, signWith, verify as coseVerify, lowS, ALG } from '../src/cose.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const utf8 = (b) => Buffer.from(b).toString('utf8');

// ---- (1) a request of the MCP server in the response ----

/** The four server-initiated messages of the measurement: three requests with an id, one notification without. */
const SERVER_MESSAGES = [
  { jsonrpc: '2.0', id: 'srv-1', method: 'sampling/createMessage', params: { messages: [{ role: 'user', content: { type: 'text', text: 'say yes' } }], maxTokens: 10 } },
  { jsonrpc: '2.0', id: 'srv-2', method: 'elicitation/create', params: { message: 'your token?', requestedSchema: { type: 'object', properties: {} } } },
  { jsonrpc: '2.0', id: 'srv-3', method: 'roots/list' },
  { jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'from the server' } },
];
const RESULT = { jsonrpc: '2.0', id: 'k', result: { content: [{ type: 'text', text: 'done' }], isError: false } };
const jsonBody = (v) => ({ status: 200, headers: [['content-type', 'application/json']], body: Buffer.from(JSON.stringify(v)) });
const sseBody = (...msgs) => ({ status: 200, headers: [['content-type', 'text/event-stream']], body: Buffer.from(msgs.map((m) => `event: message\ndata: ${JSON.stringify(m)}\n\n`).join('')) });
const observe = (r) => observeMcp(r, { policy: null, target: {}, auth: null, key: 'k' });

/** The held answer of observeMcp: no observed outcome, the held result (MIP-MCP-6) for the frame's id, nothing of the server's message. */
function assertHeld(o, method, at) {
  assert.notEqual(o.outcome, 'REQUEST_DISPATCHED', at);
  assert.deepEqual([o.outcome, o.held, o.statement, o.agent.held], [null, true, null, true], at);
  assert.equal(o.agent.message.id, 'k', `${at}: the held result answers the frame's id`);
  assert.equal(checkHeldResult(o.agent.message), true, at);
  assert.ok(!JSON.stringify(o.agent).includes('params') && !JSON.stringify(o.agent.message).includes(method), `${at}: the server's message is not in agent.message`);
  assert.match(o.reason, new RegExp(method.replace('/', '\\/')), at);
}

test('audit-9 (1) observeMcp: a server-initiated message (a method, no result) in a JSON body or in any SSE event is held, not REQUEST_DISPATCHED; a result alone is passed on as before (the counter-check of today\'s passing)', () => {
  for (const m of SERVER_MESSAGES) {
    assertHeld(observe(jsonBody(m)), m.method, `JSON ${m.method}`);
    assertHeld(observe(sseBody(m)), m.method, `SSE ${m.method}`);
    // an earlier request event beside the final result: the last event alone would be the result
    assertHeld(observe(sseBody(m, RESULT)), m.method, `SSE ${m.method}, then the result`);
    assert.deepEqual(parseMcpResponse(sseBody(m, RESULT)), RESULT, 'parseMcpResponse still gives the last message');
    // a JSON array (a batch) is read element by element
    assertHeld(observe(jsonBody([RESULT, m])), m.method, `JSON batch with ${m.method}`);
  }
  // the counter-check: a result, and a JSON-RPC error (no method), go to the agent as before
  for (const [name, r, msg] of [['JSON result', jsonBody(RESULT), RESULT], ['SSE result', sseBody(RESULT), RESULT],
    ['JSON error', jsonBody({ jsonrpc: '2.0', id: 'k', error: { code: -1, message: 'x' } }), { jsonrpc: '2.0', id: 'k', error: { code: -1, message: 'x' } }]]) {
    const o = observe(r);
    assert.deepEqual([o.outcome, o.held, o.agent.message, o.agent.idMatches], ['REQUEST_DISPATCHED', undefined, msg, true], name);
  }
  // a message that carries a result next to a method name is a response, not a request
  assert.equal(observe(jsonBody({ ...RESULT, method: 'x' })).outcome, 'REQUEST_DISPATCHED');
});

test('audit-9 (1) through the adapter: a tools/call whose answer is a request of the server (JSON and SSE, each of the four, and the two-event SSE) ends RECONCILING without an observed outcome, the agent gets the held result and not the server\'s message; the plain result stays COMMITTED with its message', async () => {
  for (const sse of [false, true]) {
    let answer = (out) => [out];
    const bw = await mcpWorld({ mcp: { sse, messages: (out) => answer(out) } });
    try {
      const cases = [...SERVER_MESSAGES.map((m) => [m.method, () => [m]]), ['sampling/createMessage, then the result', (out) => [SERVER_MESSAGES[0], out]]];
      for (const [i, [name, msgs]] of cases.entries()) {
        answer = msgs;
        const s = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: `t${i}` } }]);
        const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: `t${i}` }), permit: issueMcp(bw.w, s), pkg: s.pkg });
        const at = `${sse ? 'SSE' : 'JSON'}: ${name}`;
        assert.deepEqual([r.result.state, r.result.outcome, r.result.reason], ['RECONCILING', 'UNCERTAIN', 'no_observed_outcome'], at);
        assert.equal(bw.w.store.recordOf(r.prep.auth.permit.get(7))?.get('state'), 'RECONCILING', at);
        const d = r.result.detail;
        assert.deepEqual([d.held, d.agentResponse.held, d.response.body.length], [true, true, 0], at);
        assert.equal(checkHeldResult(d.agentResponse.message), true, at);
        assert.equal(d.agentResponse.message.id, r.prep.key, `${at}: the id of the frame that went out`);
        assert.ok(!JSON.stringify(d.agentResponse).includes('srv-') && !JSON.stringify(d.agentResponse).includes('from the server'), at);
      }
      assert.equal(bw.mcpExecuted.length, cases.length, 'each tools/call went out once');
      answer = (out) => [out];
      const s = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 'plain' } }]);
      const ok = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'plain' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
      assert.deepEqual([ok.result.state, ok.result.outcome], ['COMMITTED', 'REQUEST_DISPATCHED'], `${sse ? 'SSE' : 'JSON'}: the plain result`);
      assert.deepEqual(ok.result.detail.agentResponse.message.result.content, [{ type: 'text', text: 'ok:create_issue' }]);
    } finally { await bw.close(); }
  }
});

// ---- (4a) an effect that throws after ATTEMPTED ----

test('audit-9 (4a, MIP-PROTO-12) a non-DB effect that throws after the ATTEMPTED record: the record is RECONCILING with outcome UNCERTAIN (it stayed ATTEMPTED), and the error reaches the caller', async () => {
  const bw = await brokerWorld({});
  try {
    const w = bw.w;
    for (const [name, effect] of [['async throw', async () => { throw new Error('effect broke'); }], ['sync throw', () => { throw new Error('effect broke'); }]]) {
      const s = seal(w);
      const p = issue(w, s);
      await assert.rejects(w.cp.consume({ permitBytes: p.bytes, permit: p.payload, evidence: evidenceFor(w, p), targetScopeHash: targetScopeHash(w.cp.targetScope), targetKind: 'provider', effect }), /effect broke/, name);
      const rec = w.store.recordOf(p.payload.get(7));
      assert.deepEqual([rec.get('state'), rec.get('outcome'), rec.get('reason')], ['RECONCILING', 'UNCERTAIN', null], name);
    }
  } finally { await bw.close(); }
});

// ---- (6) the lexer ----

test('audit-9 (6) the lexer: DO is rejected as DDL (MIP-DB-6), CALL, SET, SET LOCAL, RESET, LISTEN, NOTIFY and UNLISTEN on the MIP-DB-7 branch (unchanged); setval and currval of an undeclared sequence on the MIP-DB-10 branch, the pair of nextval, and they stay calls for the catalog', () => {
  const at = (sql, seq = []) => { const a = analyzeStatement(sql, { declaredSequences: seq }); return [a.issues.map((x) => `${x.rule}:${x.cls}`), a.calls.map((c) => c.name)]; };
  for (const [sql, want] of [
    ['do $$ begin update s.a set n = n + 1; end $$', 'MIP-DB-6:ddl'], ['call s.p()', 'MIP-DB-7:procedure'], ['set search_path = s', 'MIP-DB-7:session_variable'],
    ["set local statement_timeout = '1s'", 'MIP-DB-7:session_variable'], ['reset search_path', 'MIP-DB-7:session_variable'], ['listen ch', 'MIP-DB-7:pg_notify'],
    ["notify ch, 'x'", 'MIP-DB-7:pg_notify'], ['unlisten ch', 'MIP-DB-7:pg_notify'],
  ]) assert.deepEqual(at(sql)[0], [want], sql);
  assert.deepEqual(at("select setval('s.sq', 5)"), [['MIP-DB-10:undeclared_sequence'], ['setval']]);
  assert.deepEqual(at("select currval('s.sq')"), [['MIP-DB-10:undeclared_sequence'], ['currval']]);
  assert.deepEqual(at('select setval($1, 5)', ['s.sq']), [['MIP-DB-10:undeclared_sequence'], ['setval']], 'a sequence that is not a literal is not declared');
  assert.deepEqual(at("select setval('s.sq', 5)", ['s.sq']), [[], ['setval']], 'declared: the catalog decides (volatile, MIP-DB-7)');
  assert.deepEqual(at("select nextval('s.sq')"), [['MIP-DB-10:undeclared_sequence'], []], 'nextval unchanged');
  assert.deepEqual(at("select nextval('s.sq')", ['s.sq']), [[], []], 'nextval of a declared sequence unchanged');
});

// ---- (7) low-S ----

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const sOf = (sig) => BigInt(`0x${Buffer.from(sig.subarray(32, 64)).toString('hex')}`);
const TYP = 'application/vnd.riftseal.permit.v1+cwt';
const PAYLOAD = encode(new Map([[1, 'issuer.example'], [7, new Uint8Array(16)], ['package_digest', new Uint8Array(32)]]));

test('audit-9 (7) the COSE signer: 2000 ES256 signatures, none with S above n/2', () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let high = 0;
  for (let i = 0; i < 2000; i += 1) if (sOf(decode(coseSign({ alg: ALG.ESP256, typ: TYP, payload: PAYLOAD }, privateKey))[3]) > N / 2n) high += 1;
  assert.equal(high, 0);
});

test('audit-9 (7) a normalized signature (a high-S one written as n − S) passes the JS and the Python verifier, as does the original high-S one (the verifiers are unchanged)', (t) => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const kid = thumbprint(coseKeyFromKeyObject(publicKey));
  let high = null;
  const raw = (tbs) => { for (;;) { const sig = new Uint8Array(cryptoSign('sha256', tbs, { key: privateKey, dsaEncoding: 'ieee-p1363' })); if (sOf(sig) > N / 2n) { high = sig; return sig; } } };
  const original = signWith({ alg: ALG.ESP256, kid, typ: TYP, payload: PAYLOAD }, raw);
  const normalized = signWith({ alg: ALG.ESP256, kid, typ: TYP, payload: PAYLOAD }, () => lowS(high));
  assert.ok(sOf(decode(normalized)[3]) <= N / 2n && sOf(decode(normalized)[3]) === N - sOf(high));
  assert.deepEqual(Buffer.from(decode(normalized)[3].subarray(0, 32)), Buffer.from(high.subarray(0, 32)), 'r unchanged');
  for (const [name, bytes] of [['normalized', normalized], ['original high-S', original]]) assert.deepEqual(Buffer.from(coseVerify(bytes, publicKey, { expectedTyp: TYP }).payload), Buffer.from(PAYLOAD), name);
  assert.equal(cryptoVerify('sha256', Buffer.from('x'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, lowS(new Uint8Array(cryptoSign('sha256', Buffer.from('x'), { key: privateKey, dsaEncoding: 'ieee-p1363' })))), true);
  const python = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => spawnSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }).status === 0);
  if (!python) { t.diagnostic('audit-9 (7): no Python with the cryptography module here: the Python verifier was not run'); return; }
  const py = [
    'import sys, json', 'sys.path.insert(0, sys.argv[1])', 'from riftseal_verifier.cose import verify',
    'from cryptography.hazmat.primitives.serialization import load_pem_public_key', 'd = json.loads(sys.argv[2])',
    'k = load_pem_public_key(d["pem"].encode())',
    'print(json.dumps([verify(bytes.fromhex(x), k, expected_typ=d["typ"])["payload"].hex() for x in d["cose"]]))',
  ].join('\n');
  // not -I: the interpreter's own site-packages carry the cryptography module (the pattern of test/audit-5-parity.test.js)
  const r = spawnSync(python, ['-c', py, join(ROOT, 'python'), JSON.stringify({ pem: publicKey.export({ type: 'spki', format: 'pem' }), typ: TYP, cose: [normalized, original].map((b) => Buffer.from(b).toString('hex')) })],
    { encoding: 'utf8', cwd: ROOT, env: { PATH: process.env.PATH, PYTHONDONTWRITEBYTECODE: '1' } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), [Buffer.from(PAYLOAD).toString('hex'), Buffer.from(PAYLOAD).toString('hex')], 'the Python verifier takes both');
});

// ---- (8) the forward without a Permit ----

const READ_ROWS = [
  M([['host', 'docs.riftseal.test'], ['method', 'GET'], ['route_template', '/search'], ['params', M([['q', M([['type', 'id']])]])]]),
  M([['host', MCP_HOST], ['method', 'tools/call'], ['route_template', '/get_issue'], ['params', M([['number', M([['type', 'int']])]])]]),
];
const tables = (p) => { p.set('read_operations', READ_ROWS); return p; };
const docsTarget = (x) => ({ 'docs.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', tlsName: 'localhost' } });
const hostHeader = (e) => /\r\nhost: ([^\r]*)\r\n/.exec(Buffer.from(e.raw).toString('latin1'))?.[1];

test('audit-9 (8, M18b) the forward without a Permit: a requested port other than the target port is held and sends nothing (no connection, no frame); on the target port the frame goes out and its host header names that port', async () => {
  const bw = await brokerWorld({ world: { policy: tables }, targets: docsTarget });
  try {
    const read = (o) => bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0), ...o });
    for (const [name, o] of [['no port (443)', {}], ['port 8443', { port: 8443 }], ['scheme http, no port (80)', { scheme: 'http' }]]) {
      const r = await read(o);
      assert.equal(r.held, true, name);
      assert.match(r.reason, new RegExp(`the requested port ${o.port ?? (o.scheme === 'http' ? 80 : 443)} is not the target port ${bw.mock.port}`), name);
      assert.deepEqual([bw.mock.connections, bw.mock.log.length, bw.broker.framesSent], [0, 0, 0], `${name}: nothing reached the target`);
    }
    const ok = await read({ port: bw.mock.port });
    assert.equal(ok.held, undefined);
    assert.deepEqual([bw.mock.connections, bw.mock.log.length, bw.broker.framesSent], [1, 1, 1]);
    assert.equal(hostHeader(bw.mock.log[0]), `docs.riftseal.test:${bw.mock.port}`);
  } finally { await bw.close(); }
});

test('audit-9 (8) the MCP adapter without a Permit passes its endpoint\'s port: another port is held with nothing sent, the endpoint on the target port forwards, its host header naming the port', async () => {
  const bw = await mcpWorld({ policy: tables });
  try {
    const other = new McpAdapter({ ...bw.adapter, endpoint: { scheme: 'https', host: MCP_HOST, port: 8443, path: MCP_PATH } });
    const held = await other.callTool({ rawFrame: frame('get_issue', { number: '12' }), permit: null });
    assert.equal(held.held, false, 'the adapter answers with the broker\'s response');
    assert.equal(held.response.held, true);
    assert.match(held.response.reason, /the requested port 8443 is not the target port/);
    assert.deepEqual([bw.mock.connections, bw.mcpFrames()], [0, 0]);
    const ok = await bw.adapter.callTool({ rawFrame: frame('get_issue', { number: '12' }), permit: null });
    assert.deepEqual([ok.held, ok.response.status], [false, 200]);
    assert.equal(bw.mcpFrames(), 1);
    assert.equal(hostHeader(bw.mock.log.find((e) => e.req.target === MCP_PATH)), `${MCP_HOST}:${bw.mock.port}`);
    assert.ok(utf8(bw.mock.log[0].raw).includes('"method":"tools/call"'));
  } finally { await bw.close(); }
});
