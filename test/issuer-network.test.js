// P2a, kibocsátó: a hálózati alak (MIP-WIRE-18, MIP 1.2an 2.3) és a workload-identitás (MIP-PROTO-7): HTTPS, mTLS, a
// SPIFFE URI SAN, determinisztikus CBOR application/cbor törzsek, a nyolc végpont, és a P2a döntései (minden válasz
// hordozza a mip_version-t; hibás vagy nem-CBOR törzs → HTTP 400, PROTO-8 map nélkül, jti és lease nélkül).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, request, M } from './p2a/world.js';
import { startServer, client } from './p2a/net.js';
import { CODES } from '../src/issuer/rejection.js';

let w; let net;
before(async () => { w = makeWorld(); net = await startServer(w.iss); });
after(async () => { await net.close(); });

const counts = () => ({ jti: w.iss.permits.size, leases: [...w.iss.leases.queues.values()].reduce((n, q) => n + q.length, 0) });

test('MIP-CONF-153: hitelesítetlen Permit-kérés két szinten: tanúsítvány nélkül TLS-szintű elutasítás; hatókörön kívüli SPIFFE ID mellett E_MANDATE_SCOPE; jti és lease egyik szinten sincs', async () => {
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

test('MIP-WIRE-18: a Permit-válasz {permit: COSE_Sign1 bstr, mip_version}, application/cbor; a PROTO-8 elutasítás CBOR-map a zárt kódok egyikével', async () => {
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

test('MIP-CONF-800: hibás vagy nem-CBOR (köztük nem determinisztikus kulcssorrendű) törzs, hiányzó vagy ismeretlen mező: HTTP 400 törzs nélkül, PROTO-8 map nélkül; jti és lease nem keletkezik', async () => {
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

test('MIP-CONF-801: a kibocsátói végpont kérése nem application/cbor Content-Type-pal: HTTP 400 törzs nélkül; jti és lease nem keletkezik', async () => {
  const c0 = counts();
  for (const ct of ['application/json', 'text/plain', 'application/cose']) {
    const r = await client(net.port).call('POST', '/v1/permit', request(w, seal(w)), { contentType: ct });
    assert.equal(r.status, 400, ct);
    assert.equal(r.bytes.length, 0);
  }
  assert.equal((await client(net.port).call('POST', '/v1/activate', M([['mip_version', 'riftseal-mip/1.0']]), { contentType: 'application/json' })).status, 400);
  assert.deepEqual(counts(), c0);
});

test('MIP-CONF-803 (hálózati alak): régebbi vagy ismeretlen mip_version: HTTP 422 E_UNSUPPORTED_VERSION, jti nincs', async () => {
  const c0 = counts();
  const r = await client(net.port).call('POST', '/v1/permit', request(w, seal(w), { mipVersion: 'riftseal-mip/0.9' }));
  assert.equal(r.status, 422);
  assert.equal(r.body.get('code'), 'E_UNSUPPORTED_VERSION');
  assert.equal(r.body.get('mip_version'), 'riftseal-mip/1.0');
  assert.equal(counts().jti, c0.jti);
});

test('MIP-WIRE-18: GET /v1/snapshots/{key-status, revocation, register} a legfrissebb aláírt objektum; ismeretlen végpont 404', async () => {
  for (const k of ['key-status', 'revocation', 'register']) {
    const r = await client(net.port).call('GET', `/v1/snapshots/${k}`);
    assert.equal(r.status, 200, k);
    assert.deepEqual([...r.body.keys()].sort(), ['mip_version', 'object']);
  }
  assert.equal((await client(net.port).call('GET', '/v1/snapshots/other')).status, 404);
  assert.equal((await client(net.port).call('POST', '/v2/permit', M([]))).status, 404);
});

test('MIP-WIRE-18: POST /v1/owner (nonce) és POST /v1/anchor (nonce) CBOR-map válasza hordozza a mip_version-t', async () => {
  const o = await client(net.port).call('POST', '/v1/owner', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
  assert.equal(o.status, 200);
  assert.equal(o.body.get('nonce').length, 16);
  assert.equal(o.body.get('mip_version'), 'riftseal-mip/1.0');
  const a = await client(net.port).call('POST', '/v1/anchor', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce'], ['store_id', 'exec-store-1']]));
  assert.equal(a.status, 200);
  assert.equal(a.body.get('nonce').length, 16);
});
