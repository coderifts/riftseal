// Covers: no new CONF row; audit-4-broker (the audit of a9e616b, C1, H1, M14, M18; H2 is MIP-CONF-251 in test/mcp-adapter.test.js):
// C1/H1: the path of a request is an absolute RFC 3986 path (pchar and /: no CR, LF, space, control character, ? or #) before it is
// sealed and before it goes out; otherwise E_PATH, nothing is sent and the Permit is not consumed;
// M14: the broker's secrets are in no return value, no log and no error message (the sent log keeps the header names and the first
// eight hex digits of the secret's SHA-256);
// M18: the forward without a Permit checks what goes out: no `..` in an `id` parameter, the inference rules on the bytes sent, no
// query hidden in the path.
// audit-5 F1 (MIP 1.2at U-213): a prepared dispatch goes out once: a second send of the same prep is E_NOT_PREPARED, nothing new on
// the target, the store record unchanged (MIP-MCP-2); the response's set-cookie and secret headers are handles of the broker's own
// vault (this.handles), resolvable there, not of a vault that is dropped after the send.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { brokerWorld, evidenceFor, transformMap, SECRET, HOST } from './p5a/broker-world.js';
import { json } from './p5a/mock-server.js';
import { seal, issue, M } from './p2a/world.js';
import { encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { httpBinding } from '../src/executor/package.js';
import { targetScopeHash } from '../src/issuer/activation.js';

const SMUGGLE = '/legit HTTP/1.1\r\nhost: evil\r\ncontent-length: 111\r\n\r\n';

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

/** A binding over the given path built without the sealer's helpers (the broker's own check is measured, not the sealer's). */
function rawBinding(path, body = '{"sha":"0"}', method = 'PATCH', authority = HOST) {
  const request = ['https', authority, method, path, [], 'application/json', digest('input', new TextEncoder().encode(body))];
  return M([['form', 'request'], ['atomicity_domain', 'github:o/r'], ['effect_class', 'MUTATE'], ['reversibility', 'none'], ['precondition', 'atomic_on_write'], ['predicates', M([])], ['action_digest', digest('action-digest', encode(request))], ['wire_digest', null]]);
}

/** prepare and consume as dispatch does; a refusal before the consumption is returned as the error. */
async function attempt(bw, path, { transform } = {}) {
  const w = bw.w;
  const s = seal(w, { bindings: [rawBinding(path, undefined, undefined, w.httpAuthority)] });
  const p = issue(w, s);
  const evidence = evidenceFor(w, p);
  const request = { ...bw.request(0), path };
  try {
    const prep = await bw.broker.prepare({ permitBytes: p.bytes, evidence, pkg: s.pkg, request });
    const result = await w.cp.consume({ permitBytes: p.bytes, permit: p.payload, evidence, targetScopeHash: targetScopeHash(w.cp.targetScope), targetKind: 'provider', effect: () => bw.broker.send(prep, { ledger: w.cp.store }) });
    return { result, p, transform };
  } catch (e) { return { error: e, p }; }
}

const firstLine = (raw) => Buffer.from(raw).toString('latin1').split('\r\n')[0];

test('audit-4 C1 (MIP-WIRE-4, MIP-WIRE-6) a binding path with CR, LF and a header text (the reproduction\'s path) does not go out: E_PATH before the send, no request on the target, the Permit not consumed', async () => {
  await withBroker({}, async (bw) => {
    const r = await attempt(bw, SMUGGLE);
    const seen = bw.mock.log.map((x) => firstLine(x.raw));
    const raw = Buffer.concat(bw.mock.log.map((x) => Buffer.from(x.raw))).toString('latin1');
    const afterHead = raw.slice(raw.indexOf('\r\n\r\n') + 4);
    assert.equal(r.error?.code, 'E_PATH', `the request went out: ${bw.mock.log.length} request(s) on the target, the request lines ${JSON.stringify(seen)}, the smuggled host header in the head: ${raw.split('\r\n\r\n')[0].includes('\r\nhost: evil\r\n')}, the broker's authorization after the first empty line (in a body): ${/authorization: Bearer/.test(afterHead)}`);
    assert.equal(bw.mock.log.length, 0, 'nothing on the target');
    assert.equal(bw.w.store.recordOf(r.p.payload.get(7)), null, 'the Permit is not consumed');
  });
});

test('audit-4 C1 the path grammar holds before the seal too: a binding with CR, LF or a space in its path is not sealed (E_PATH)', () => {
  for (const path of [SMUGGLE, '/a b', '/a\tb', 'relative', '/a#frag', '/a?q=1', '/a\u007f']) {
    assert.throws(() => httpBinding({ host: HOST, method: 'PATCH', path, body: '{}', domain: 'github:o/r' }), (e) => e.code === 'E_PATH', JSON.stringify(path));
  }
  // an RFC 3986 path with pchar and percent-encoding is a path
  assert.ok(httpBinding({ host: HOST, method: 'PATCH', path: '/repos/o/r/git/refs/heads/a%2Fb;v=1:@!$&\'()*+,=~._-', body: '{}', domain: 'github:o/r' }));
});

test('audit-4 H1 (MIP-WIRE-11) a ? in the path does not merge the broker\'s secret query into the approved value: E_PATH, nothing sent, the Permit not consumed', async () => {
  await withBroker({ transform: transformMap({ secretQuery: ['access_token'] }) }, async (bw) => {
    const r = await attempt(bw, '/repos/o/r/issues?title=');
    const seen = bw.mock.log.map((x) => firstLine(x.raw).replace(SECRET, '<secret>'));
    assert.equal(r.error?.code, 'E_PATH', `the request went out with the request line ${JSON.stringify(seen)}`);
    assert.equal(bw.mock.log.length, 0);
    assert.equal(bw.w.store.recordOf(r.p.payload.get(7)), null);
  });
});

/** Every string and byte string reachable from `v` (Maps, arrays, objects, Uint8Array decoded as latin1). */
function strings(v, out = [], seen = new Set()) {
  if (v === null || v === undefined) return out;
  if (typeof v === 'string') { out.push(v); return out; }
  if (v instanceof Uint8Array) { out.push(Buffer.from(v).toString('latin1')); return out; }
  if (typeof v !== 'object' || seen.has(v)) return out;
  seen.add(v);
  if (v instanceof Error) out.push(v.message);
  const entries = v instanceof Map ? [...v.entries()].flat() : Array.isArray(v) ? v : Object.values(v);
  for (const x of entries) strings(x, out, seen);
  return out;
}

test('audit-4 M14 the broker\'s secret is in no return value and no log: not in the prepare result, the send result, the sent log (it keeps the header names and the first eight hex digits of the secret\'s SHA-256)', async () => {
  await withBroker({}, async (bw) => {
    const w = bw.w;
    const s = seal(w);
    const p = issue(w, s);
    const evidence = evidenceFor(w, p);
    const prep = await bw.broker.prepare({ permitBytes: p.bytes, evidence, pkg: s.pkg, request: bw.request(0) });
    const result = await w.cp.consume({ permitBytes: p.bytes, permit: p.payload, evidence, targetScopeHash: targetScopeHash(w.cp.targetScope), targetKind: 'provider', effect: () => bw.broker.send(prep, { ledger: w.cp.store }) });
    assert.equal(result.state, 'COMMITTED');
    assert.match(Buffer.from(bw.mock.log[0].raw).toString('latin1'), /\r\nauthorization: Bearer /, 'the secret went out in its header');
    const where = { prepare: prep, send: result, sentLog: bw.broker.sentLog };
    for (const [name, v] of Object.entries(where)) {
      const hits = strings(v).filter((x) => x.includes(SECRET)).length;
      assert.equal(hits, 0, `the secret is in the ${name} value (${hits} place(s))`);
    }
    const fp = createHash('sha256').update(`Bearer ${SECRET}`).digest('hex').slice(0, 8);
    assert.deepEqual(bw.broker.sentLog.at(-1).secrets, [{ header: 'authorization', sha256_8: fp }]);
    assert.ok(bw.broker.sentLog.at(-1).headers.includes('authorization'), 'the header names are kept');
  });
});

test('audit-4 M14 an error the broker raises on a secret value does not carry the value', async () => {
  await withBroker({ broker: { vault: { value: () => `Bearer ${SECRET}\r\nx-evil: 1` } } }, async (bw) => {
    const w = bw.w;
    const s = seal(w);
    const p = issue(w, s);
    let err = null;
    try { await bw.broker.prepare({ permitBytes: p.bytes, evidence: evidenceFor(w, p), pkg: s.pkg, request: bw.request(0) }); } catch (e) { err = e; }
    assert.equal(err?.code, 'E_HEADER_VALUE');
    assert.equal(strings(err).some((x) => x.includes(SECRET)), false, err?.message);
  });
});

// ---- M18 ----

const READ_ROWS = [M([['host', 'docs.riftseal.test'], ['method', 'GET'], ['route_template', '/search/{q}'], ['params', M([['q', M([['type', 'id']])]])]])];
const INFERENCE = [M([['host', 'llm.riftseal.test'], ['provider', 'llm-test'], ['region', 'eu'], ['model', 'm1'], ['method', 'POST'], ['route_template', '/v1/chat/completions'], ['max_bytes', 256]])];
const tables = (p) => { p.set('read_operations', READ_ROWS); p.set('inference_allowlist', INFERENCE); p.set('inference_egress', M([['mode', 'allowlist']])); return p; };
const extraTargets = (x) => ({
  'docs.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', tlsName: 'localhost' },
  'llm.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', region: 'eu', tlsName: 'localhost' },
});

test('audit-4 M18 (MIP-MCP-15) an id parameter of .. (a path step) is not of the schema type id: held, nothing sent', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const r = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search/..', query: [], body: new Uint8Array(0) });
    assert.equal(r.held, true, `forwarded: status ${r.status}, ${bw.mock.log.length} request(s) on the target`);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('audit-4 M18 (MIP-MCP-11, MIP-MCP-20) the inference rules apply to the bytes sent, not to the caller\'s json: a body with store: true or another model under a harmless json is held', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const harmless = { model: 'm1', store: false };
    for (const sent of [{ model: 'm1', store: true }, { model: 'm2' }]) {
      const r = await bw.broker.forward({ host: 'llm.riftseal.test', port: bw.mock.port, method: 'POST', path: '/v1/chat/completions', query: [], body: new TextEncoder().encode(JSON.stringify(sent)), json: harmless });
      assert.equal(r.held, true, `forwarded with ${JSON.stringify(sent)}: status ${r.status}`);
    }
    assert.equal(bw.mock.log.length, 0);
    // the json the caller gives is not needed: the body is the measure
    const ok = await bw.broker.forward({ host: 'llm.riftseal.test', port: bw.mock.port, method: 'POST', path: '/v1/chat/completions', query: [], body: new TextEncoder().encode(JSON.stringify({ model: 'm1' })) });
    assert.equal(ok.status, 200, JSON.stringify(ok));
  });
});

test('audit-4 M18 (MIP-MCP-15) a query hidden in the path of a forward (outside the query list, so outside the schema check) does not go out: E_PATH', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    let r;
    try { r = await bw.broker.forward({ host: 'docs.riftseal.test', port: bw.mock.port, method: 'GET', path: '/search/abc?evil=1', query: [], body: new Uint8Array(0) }); } catch (e) { r = e; }
    assert.equal(r?.code, 'E_PATH', `forwarded: ${JSON.stringify(r)}; ${bw.mock.log.length} request(s), the first line ${JSON.stringify(bw.mock.log.map((x) => firstLine(x.raw)))}`);
    assert.equal(bw.mock.log.length, 0);
  });
});

/** prepare and consume with the broker's send as the effect; the send's own result is kept (the consumption point returns its record). */
async function sentOnce(bw) {
  const w = bw.w;
  const s = seal(w);
  const p = issue(w, s);
  const evidence = evidenceFor(w, p);
  const prep = await bw.broker.prepare({ permitBytes: p.bytes, evidence, pkg: s.pkg, request: bw.request(0) });
  let sent = null;
  const result = await w.cp.consume({ permitBytes: p.bytes, permit: p.payload, evidence, targetScopeHash: targetScopeHash(w.cp.targetScope), targetKind: 'provider', effect: async () => { sent = await bw.broker.send(prep, { ledger: w.cp.store }); return sent; } });
  return { p, prep, result, sent };
}

test('audit-5 F1 (MIP-MCP-2, MIP 1.2at U-213) a prep already sent is not sent again: the second send is E_NOT_PREPARED, no new request on the target, the store record unchanged', async () => {
  await withBroker({}, async (bw) => {
    const { p, prep, result } = await sentOnce(bw);
    assert.equal(result.state, 'COMMITTED');
    const jti = p.payload.get(7);
    const requests = bw.mock.log.length;
    const record = Buffer.from(encode(bw.w.store.recordOf(jti))).toString('hex');
    const frames = bw.broker.framesSent;
    let second;
    try { second = await bw.broker.send(prep, { ledger: bw.w.store }); } catch (e) { second = e; }
    assert.equal(second?.code, 'E_NOT_PREPARED', `the second send: ${second?.code ?? (second?.sent === true ? 'sent again' : JSON.stringify(Object.keys(second ?? {})))}; ${bw.mock.log.length - requests} new request(s) on the target`);
    assert.equal(bw.mock.log.length - requests, 0, 'no new request on the target');
    assert.equal(bw.broker.framesSent, frames, 'no new frame');
    assert.equal(Buffer.from(encode(bw.w.store.recordOf(jti))).toString('hex'), record, 'the store record unchanged');
  });
});

test('audit-5 F1 (MIP-MCP-10, MIP-MCP-14) the set-cookie and the declared secret response header of a send are handles of the broker\'s vault: each resolves there to the value the target sent (the body stays as sent)', async () => {
  const COOKIE = 'sid=a5-cookie-not-a-secret';
  const TOKEN = 'a5-response-token-not-a-secret';
  const routes = (req) => (req.target.startsWith('/repos/') ? json(200, { ok: true }, [['set-cookie', COOKIE], ['x-token', TOKEN]]) : undefined);
  await withBroker({ routes, target: { secretResponseHeaders: ['x-token'] } }, async (bw) => {
    const { result, sent } = await sentOnce(bw);
    assert.equal(result.state, 'COMMITTED');
    const header = (n) => sent.response.headers.find(([k]) => k === n)?.[1];
    for (const [name, value] of [['set-cookie', COOKIE], ['x-token', TOKEN]]) {
      const h = header(name);
      assert.match(h, /^rsh_[0-9a-f]{32}$/, `${name} is a handle`);
      let got;
      try { got = bw.broker.handles.substitute(h, 'http_header'); } catch (e) { got = e.code; }
      assert.equal(got, value, `${name}: the handle resolves in the broker's vault`);
    }
    assert.deepEqual(JSON.parse(Buffer.from(sent.response.body).toString('utf8')), { ok: true }, 'the body is not redacted');
  });
});
