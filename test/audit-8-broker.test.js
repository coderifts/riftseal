// Covers: no new CONF row; audit-8 (3), M18b (the measurement of e13795e): a frame goes only to the port its authority names. The
// port of the requested authority (the scheme default without one) against the target's port: on a difference the preparation stops
// with the mismatch `port` before any send of the broker (the statement GET, the effect frame, the readback), no secret is read, no
// frame and no wire digest (so no receipt) is made, the mock target sees no connection, and the outcome is the MIP-WIRE-8 decision
// without a statement (RECONCILING); on the same port the dispatch is unchanged, and the sent field and the sent log name the port the
// frame went to. The MCP endpoint the same way.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { brokerWorld, dispatch, statement, HOST, PATH0 } from './p5a/broker-world.js';
import { mcpWorld, sealMcp, issueMcp, frame, MCP_HOST, MCP_PATH } from './p5a/mcp-world.js';
import { seal } from './p2a/world.js';
import { hostAuthority } from '../src/broker/canonical.js';
import { requestedPort } from '../src/broker/broker.js';
import { McpAdapter } from '../src/adapter/mcp/adapter.js';
import { httpBinding } from '../src/executor/package.js';

const OTHER = 8443;
const bindingFor = (authority) => httpBinding({ host: authority, method: 'PATCH', path: PATH0, body: '{"sha":"0"}', domain: 'github:o/r' });

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

/** A world whose trusted server would answer the statement GET (the path the old preparation took on a mismatch). */
const answering = (kind) => ({ kind, statement: (req, bw) => statement(bw.w, bw.lastPkg) });

test('audit-8 (3) requestedPort: the request\'s port, the scheme default without one', () => {
  assert.deepEqual([requestedPort({ scheme: 'https', host: HOST }), requestedPort({ scheme: 'HTTP', host: HOST }), requestedPort({ scheme: 'https', host: HOST, port: OTHER })], [443, 80, OTHER]);
});

test('audit-8 (3) M18b: a requested port other than the target port stops the preparation (mismatch port): no secret read, nothing goes to the target (no statement GET, no frame, no connection), no wire digest; the outcome is RECONCILING without a statement', async () => {
  const cases = [
    // the binding sealed for the requested authority with a port (its action digest matches: only the port differs)
    ['the requested port 8443, the binding for host:8443', (bw) => ({ sealed: seal(bw.w, { bindings: [bindingFor(hostAuthority('https', HOST, OTHER))] }), request: { ...bw.request(), port: OTHER } })],
    // the measured M18b case: the binding for the bare host, the request with a port (before: action_digest, and a statement GET went out)
    ['the requested port 8443, the binding for the bare host', (bw) => ({ sealed: seal(bw.w, { bindings: [bindingFor(HOST)] }), request: { ...bw.request(), port: OTHER } })],
    // no port in the request: the scheme default 443, the target on the mock's port
    ['no requested port (443), the binding for the bare host', (bw) => ({ sealed: seal(bw.w, { bindings: [bindingFor(HOST)] }), request: (({ port, ...r }) => r)(bw.request()) })],
  ];
  for (const kind of ['provider', 'atomic']) {
    for (const [name, make] of cases) {
      await withBroker(answering(kind), async (bw) => {
        const o = make(bw);
        bw.lastPkg = o.sealed.digest;
        const r = await dispatch(bw, o);
        const at = `${kind}, ${name}`;
        assert.deepEqual([r.prep.mismatch, r.prep.requestedPort, r.prep.target.port], ['port', o.request.port ?? 443, bw.mock.port], at);
        assert.deepEqual([r.prep.sent, r.prep.wireDigest, bw.vaultReads], [null, null, 0], `${at}: no secret, no frame, no wire digest`);
        assert.deepEqual([bw.mock.connections, bw.mock.log.length, bw.broker.framesSent, bw.broker.sentLog.length], [0, 0, 0, 0], `${at}: nothing reached the target`);
        assert.deepEqual([r.result.state, r.result.outcome, r.result.reason, r.result.detail.sent, r.result.detail.mismatch], ['RECONCILING', 'UNCERTAIN', 'wire_mismatch', false, 'port'], at);
        assert.match(r.result.detail.why, /no signed statement/, `${at}: the WIRE-8 decision without a statement`);
        assert.equal(r.result.detail.wireDigest, undefined, `${at}: no wire digest for a receipt`);
      });
    }
  }
});

test('audit-8 (3) the same port: the dispatch is unchanged (one frame, its host header names the port), the sent field and the sent log name the port the frame went to; a wire mismatch on the same port still asks the statement (one GET on that port)', async () => {
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(r.prep.mismatch, null);
    assert.equal(r.result.state, 'COMMITTED');
    assert.deepEqual([bw.mock.connections, bw.executed.length], [1, 1]);
    assert.equal(bw.executed[0].headers.find(([n]) => n === 'host')[1], `${HOST}:${bw.mock.port}`);
    assert.equal(r.prep.sent.port, bw.mock.port);
    assert.equal(bw.broker.sentLog.at(-1).port, bw.mock.port);
  });
  await withBroker({ ...answering('provider'), broker: { frameHook: (b) => new Uint8Array([...b, 0x20]) } }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(r.prep.mismatch, 'wire_bytes');
    assert.deepEqual([bw.mock.connections, bw.executed.length, bw.mock.log.filter((e) => e.req.target.startsWith('/.well-known/')).length], [1, 0, 1], 'the statement GET only');
  });
});

test('audit-8 (3) the MCP endpoint: an endpoint port other than the target port sends nothing (no tools/call frame, no connection); the endpoint on the target port dispatches', async () => {
  const bw = await mcpWorld({});
  try {
    const s = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 't' } }]);
    const other = new McpAdapter({ ...bw.adapter, endpoint: { scheme: 'https', host: MCP_HOST, port: OTHER, path: MCP_PATH } });
    const r = await other.callTool({ rawFrame: frame('create_issue', { title: 't' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.deepEqual([r.prep.mismatch, r.result.state, bw.mock.connections, bw.mcpFrames()], ['port', 'RECONCILING', 0, 0]);
    const s2 = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 'u' } }]);
    const ok = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'u' }), permit: issueMcp(bw.w, s2), pkg: s2.pkg });
    assert.deepEqual([ok.prep.mismatch, ok.prep.sent.port, bw.mcpFrames()], [null, bw.mock.port, 1]);
  } finally { await bw.close(); }
});
