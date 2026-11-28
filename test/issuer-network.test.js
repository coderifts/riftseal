// P2a, issuer: the network form (MIP-WIRE-18, MIP 1.2ao 2.3) and the workload identity (MIP-PROTO-7): HTTPS, mTLS, the
// SPIFFE URI SAN, deterministic CBOR application/cbor bodies, the eight endpoints, and the P2a decisions (every response
// carries mip_version; a malformed or non-CBOR body → HTTP 400, without a PROTO-8 map, without jti and lease).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, request, issue, consume, M } from './p2a/world.js';
import { startServer, client } from './p2a/net.js';
import { CODES } from '../src/issuer/rejection.js';
import { submissionToWire, submissionFromWire } from '../src/store/soft/codec.js';

let w; let net;
before(async () => { w = makeWorld(); net = await startServer(w.iss); });
after(async () => { await net.close(); });

const counts = () => ({ jti: w.iss.permits.size, leases: [...w.iss.leases.queues.values()].reduce((n, q) => n + q.length, 0) });

test('MIP-CONF-153: unauthenticated Permit request at two levels: without certificate a TLS-level rejection; with an out-of-scope SPIFFE ID E_MANDATE_SCOPE; no jti and no lease at either level', async () => {
  const c0 = counts();
  await assert.rejects(client(net.port, null).call('POST', '/v1/permit', request(w, seal(w))), (e) => /CERTIFICATE_REQUIRED|ECONNRESET|socket hang up/.test(e.code ?? e.message));
  assert.deepEqual(counts(), c0);
  for (const who of ['client-out-of-scope', 'client-no-san']) {
    const r = await client(net.port, who).call('POST', '/v1/permit', request(w, seal(w)));
    assert.equal(r.status, 422, who);
    assert.equal(r.body.get('code'), 'E_MANDATE_SCOPE');
    assert.equal(r.body.get('mip_version'), 'riftseal-mip/1.0');
    assert.deepEqual([...r.body.keys()].sort(), ['code', 'field_path', 'hint', 'mip_version', 'next_action', 'retryable']);
  }
  assert.deepEqual(counts(), c0);
  const ok = await client(net.port).call('POST', '/v1/permit', request(w, seal(w, { domain: 'github:o/net-153' })));
  assert.equal(ok.status, 200);
  assert.equal(counts().jti, c0.jti + 1);
});

test('MIP-WIRE-18: the Permit response is {permit: COSE_Sign1 bstr, mip_version}, application/cbor; the PROTO-8 rejection is a CBOR map with one of the closed codes', async () => {
  const r = await client(net.port).call('POST', '/v1/permit', request(w, seal(w, { domain: 'github:o/net-wire' })));
  assert.equal(r.status, 200);
  assert.deepEqual([...r.body.keys()].sort(), ['mip_version', 'permit']);
  assert.ok(r.body.get('permit') instanceof Uint8Array);
  const rej = await client(net.port).call('POST', '/v1/permit', request(w, seal(w, { domain: 'github:o/net-wire2' }), { approvals: [] }));
  assert.equal(rej.status, 422);
  assert.ok(CODES.includes(rej.body.get('code')));
  assert.equal(rej.body.get('code'), 'E_HUMAN_PENDING');
  assert.equal(rej.body.get('retryable'), true);
});

test('MIP-CONF-800: malformed or non-CBOR body (including non-deterministic key order), missing or unknown field: HTTP 400 without body, without PROTO-8 map; no jti and no lease created', async () => {
  const c0 = counts();
  for (const raw of [new Uint8Array([0xff]), new Uint8Array(Buffer.from('{"a":1}')), new Uint8Array([0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x01])]) {
    const r = await client(net.port).call('POST', '/v1/permit', null, { raw });
    assert.equal(r.status, 400);
    assert.equal(r.bytes.length, 0);
  }
  const noDigest = request(w, seal(w)); noDigest.get('package').delete('policy_digest');
  assert.equal((await client(net.port).call('POST', '/v1/permit', noDigest)).status, 400);
  const unknownField = request(w, seal(w)); unknownField.set('extra', 1);
  assert.equal((await client(net.port).call('POST', '/v1/permit', unknownField)).status, 400);
  const missing = request(w, seal(w)); missing.delete('task_id');
  assert.equal((await client(net.port).call('POST', '/v1/permit', missing)).status, 400);
  assert.deepEqual(counts(), c0);
});

test('MIP-CONF-801: an issuer endpoint request with a Content-Type other than application/cbor: HTTP 400 without body; no jti and no lease created', async () => {
  const c0 = counts();
  for (const ct of ['application/json', 'text/plain', 'application/cose']) {
    const r = await client(net.port).call('POST', '/v1/permit', request(w, seal(w)), { contentType: ct });
    assert.equal(r.status, 400, ct);
    assert.equal(r.bytes.length, 0);
  }
  assert.equal((await client(net.port).call('POST', '/v1/activate', M([['mip_version', 'riftseal-mip/1.0']]), { contentType: 'application/json' })).status, 400);
  assert.deepEqual(counts(), c0);
});

test('MIP-CONF-803 (network form): older or unknown mip_version: HTTP 422 E_UNSUPPORTED_VERSION, no jti', async () => {
  const c0 = counts();
  const r = await client(net.port).call('POST', '/v1/permit', request(w, seal(w), { mipVersion: 'riftseal-mip/0.9' }));
  assert.equal(r.status, 422);
  assert.equal(r.body.get('code'), 'E_UNSUPPORTED_VERSION');
  assert.equal(r.body.get('mip_version'), 'riftseal-mip/1.0');
  assert.equal(counts().jti, c0.jti);
});

test('MIP-WIRE-18: GET /v1/snapshots/{key-status, revocation, register} is the latest signed object; unknown endpoint 404', async () => {
  for (const k of ['key-status', 'revocation', 'register']) {
    const r = await client(net.port).call('GET', `/v1/snapshots/${k}`);
    assert.equal(r.status, 200, k);
    assert.deepEqual([...r.body.keys()].sort(), ['mip_version', 'object']);
  }
  assert.equal((await client(net.port).call('GET', '/v1/snapshots/other')).status, 404);
  assert.equal((await client(net.port).call('POST', '/v2/permit', M([]))).status, 404);
});

test('MIP-WIRE-18: the CBOR map response of POST /v1/owner (nonce) and POST /v1/anchor (nonce) carries mip_version', async () => {
  const o = await client(net.port).call('POST', '/v1/owner', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
  assert.equal(o.status, 200);
  assert.equal(o.body.get('nonce').length, 16);
  assert.equal(o.body.get('mip_version'), 'riftseal-mip/1.0');
  const a = await client(net.port).call('POST', '/v1/anchor', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce'], ['store_id', 'exec-store-1']]));
  assert.equal(a.status, 200);
  assert.equal(a.body.get('nonce').length, 16);
});

test('issuer-sweep-1 (13) MIP 1.2at 2.3 at POST /v1/anchor: a head submission with a field outside its form (at its top level, in a triple, in a head) or without one of its fields is HTTP 400 without a body, not a submission with the field dropped; the same submission without it is answered', async () => {
  // one consumption since the last anchor, so that the submission carries a triple
  assert.equal((await consume(w, issue(w, seal(w, { domain: 'github:o/net-anchor-13' })))).result.state, 'COMMITTED');
  const wire = () => submissionToWire(w.store.anchorSubmission(w.iss.anchorNonce(w.store.storeId)));
  assert.ok(wire().get('triples').length > 0);
  const post = (submission) => client(net.port).call('POST', '/v1/anchor', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'submit'], ['store_id', w.store.storeId], ['submission', submission]]));
  const extra = (m) => new Map([...m, ['extra', 1]]);
  const edits = {
    top: (m) => extra(m),
    triple: (m) => new Map([...m].map(([k, v]) => [k, k === 'triples' ? v.map((t, i) => (i === 0 ? extra(t) : t)) : v])),
    head: (m) => new Map([...m].map(([k, v]) => [k, k === 'head' ? extra(v) : v])),
    missing: (m) => new Map([...m].filter(([k]) => k !== 'evidence')),
  };
  for (const [what, edit] of Object.entries(edits)) {
    const sent = edit(wire());
    assert.throws(() => submissionFromWire(sent), /^Error: the head submission/, what);
    const r = await post(sent);
    assert.deepEqual([r.status, r.body], [400, null], what);
  }
  const ok = await post(wire());
  assert.equal(ok.status, 200);
  assert.equal(ok.body.get('mip_version'), 'riftseal-mip/1.0');
});
