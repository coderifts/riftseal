// Covers: no CONF row; the approver service of approver-2 (src/approver/service.js) without a browser: the agent puts down a
// binding over its mTLS API, the page lists the request with the service's own render (summary, details, display_digest), the
// options carry the configured rpId, the mandate's approver credentials and a fresh issuer nonce, the assertion is checked with
// the shared checks and the signature, the records go to the agent once, and the issuer issues the Permit from them. Also: the Host
// and Origin rules of the page, a nonce used once, the same key twice for one request, an expired request, the agent API without a
// client certificate, a port in use (no other port), and the enrollment page with the attestation fixture (checkRegistration).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:https';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { xltWorld, sealMaterials } from './p5b/xlt-world.js';
import { issue } from './p2a/world.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';
import { createIssuerServer } from '../src/issuer/server.js';
import { issuerClient } from '../src/executor/client.js';
import { approverService } from '../src/approver/service.js';
import { approverPageCertificate, p256, privatePem } from '../src/provision/material.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { nextSignCount } from '../src/fixtures/build.js';
import { attestationFixture } from '../src/fixtures/webauthn-attestation.js';
import { encode, decode } from '../src/cbor.js';
import { pem } from './p3/github-mock.js';
import { credentialEntries } from '../src/provision/objects.js';
import { freePort, listenZero, withFreshPorts, START_ATTEMPTS } from './free-port.js';

const RP = 'approve.riftseal.invalid';
const sha = (...p) => createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
const b64u = (b) => Buffer.from(b).toString('base64url');

function call(port, method, path, { body, headers = {}, tls }) {
  const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method, servername: RP, ...tls, headers: { ...(payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {}), ...headers } }, (res) => {
      const c = []; res.on('data', (x) => c.push(x)); res.on('end', () => { const t = Buffer.concat(c).toString('utf8'); let j = null; try { j = JSON.parse(t); } catch { j = null; } resolve({ status: res.statusCode, json: j, text: t, headers: res.headers }); });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/** What a browser with a security key would return for the options (the toJSON form), signed with a test credential. */
function browserAssertion(cred, publicKey, { origin, rpId = RP, flags = 0x05, clientData = {}, signCount = nextSignCount(cred) }) {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: publicKey.challenge, origin, crossOrigin: false, ...clientData }));
  const count = Buffer.alloc(4); count.writeUInt32BE(signCount, 0);
  const authenticatorData = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags]), count]);
  const signature = Buffer.from(p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([authenticatorData, sha(clientDataJSON)])))));
  const id = b64u(Buffer.from(cred.webauthn.credential_id_hex, 'hex'));
  return { id, rawId: id, type: 'public-key', response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authenticatorData), signature: b64u(signature) } };
}

/**
 * The service on two ports it must know in advance (its origin and Host check are built from them): audit-5 F1 (M23), started
 * again with fresh ports when one was taken in between (withFreshPorts; the CI run of 2026-11-30 met EADDRINUSE here).
 */
async function world({ mode = 'serve', ttl, enroll, closeGraceMs } = {}) {
  const { port, agentPort, origin, w, issuerSrv, cert, page, logs, svc } = await withFreshPorts(2, async ([port, agentPort]) => {
    const origin = `https://${RP}:${port}`;
    const w = xltWorld({ config: { profile: 'solo', approvalOrigin: origin, rpId: RP } });
    const issuerSrv = createIssuerServer(w.iss, { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') }, { routes: ['/v1/permit', '/v1/approval', 'snapshots'] });
    await listenZero(issuerSrv);
    const page = p256();
    const cert = approverPageCertificate(page.material, RP, w.now());
    const config = { origin, rpId: RP, profile: 'solo', port, agentPort, hosts: ['127.0.0.1', '::1'] };
    const issuer = issuerClient({ host: '127.0.0.1', port: issuerSrv.address().port, tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });
    const logs = [];
    const svc = approverService({ config, tls: { key: privatePem(page.privateKey), cert }, agentCa: pem('ca.cert.pem'), issuer, owner: { policy: w.iss.policy.payload, mandate: w.iss.mandate.payload }, now: w.now, log: (m) => logs.push(m), mode, ttl, enroll, closeGraceMs });
    try { await svc.listen(); } catch (e) { await svc.close(); await new Promise((r) => { issuerSrv.close(r); }); throw e; }
    return { port, agentPort, origin, w, issuerSrv, cert, page, logs, svc };
  }, START_ATTEMPTS, { ipv6: true }); // m23-ports: free on 127.0.0.1 and ::1, where the service listens
  const pageTls = { tls: { ca: cert } };
  const agentTls = { tls: { ca: cert, key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem') } };
  const browser = (method, path, body, extra = {}) => call(port, method, path, { body, headers: { host: `${RP}:${port}`, ...(method === 'POST' ? { origin } : {}), ...extra }, ...pageTls });
  const agent = (method, path, body) => call(agentPort, method, path, { body, ...agentTls });
  const close = async () => { await svc.close(); await new Promise((r) => issuerSrv.close(r)); };
  return { w, svc, port, agentPort, origin, cert, pageKey: privatePem(page.privateKey), browser, agent, logs, close };
}

test('audit-3 H3 the approver service\'s http-api path (the agent API, POST /v1/requests): a multipart body with role and delete_all outside the parts gets no approval request: 422 E_NOT_APPROVABLE, and the service logs no request', async () => {
  const t = await world();
  try {
    const b64 = (x) => Buffer.from(x).toString('base64');
    const material = { ...MATERIALS.multipart_match, body: { ...MATERIALS.multipart_match.body, request: { ...MATERIALS.multipart_match.body.request, body: { multipart: [{ name: 'a.txt', data: b64('hello'), rendered_sha256: createHash('sha256').update('hello').digest('hex') }], role: 'admin', delete_all: true } } } };
    const s = sealMaterials(t.w, [material]);
    const r = await t.agent('POST', '/v1/requests', { package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material, count: 1 });
    assert.equal(r.status, 422, r.text);
    assert.match(r.text, /E_NOT_APPROVABLE/);
    assert.equal(t.logs.some((l) => /^approval request /.test(l)), false, t.logs.join('\n'));
  } finally { await t.close(); }
});

test('issuer-sweep-1 (4) approver service: the same security key with the same sign count on a second request is refused at once (E_SIGN_COUNT, the issuer\'s rule checkSignCount); a greater sign count is accepted; the issuer\'s table stays the deciding one', async () => {
  const t = await world();
  try {
    const put = async () => {
      const s = sealMaterials(t.w, [MATERIALS.git]);
      const r = await t.agent('POST', '/v1/requests', { package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: 1 });
      assert.equal(r.status, 201, r.text);
      return r.json.id;
    };
    const approve = async (id, signCount) => {
      const o = await t.browser('POST', `/api/requests/${id}/options`, {});
      return t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver1, o.json.publicKey, { origin: t.origin, signCount }));
    };
    const n = nextSignCount(t.w.K.approver1) + 100;
    const firstId = await put();
    const first = await approve(firstId, n);
    assert.equal(first.status, 200, first.text);
    const ready = await t.agent('GET', `/v1/requests/${firstId}`);
    assert.deepEqual([ready.json.state, ready.json.records_hex.length], ['ready', 1], 'the accepted record is handed over');
    const sameId = await put();
    const same = await approve(sameId, n);
    assert.equal(same.status, 422, same.text);
    assert.match(same.json.error, /^E_SIGN_COUNT: the sign count \d+ is not greater than the last one seen \(\d+\) for this credential: a cloned or replayed authenticator$/);
    // e2e-fix-1: the agent API after the refused approval: the request stays pending, no records_hex (the shape the e2e test reads)
    assert.deepEqual((await t.agent('GET', `/v1/requests/${sameId}`)).json, { id: sameId, state: 'pending' });
    const next = await approve(await put(), n + 1);
    assert.equal(next.status, 200, next.text);
  } finally { await t.close(); }
});

test('approver-2 service: the agent puts down the binding, the page shows the service\'s own render, two security-key approvals on fresh issuer nonces, the agent takes the records once, the issuer issues the Permit', async () => {
  const t = await world();
  try {
    const s = sealMaterials(t.w, [MATERIALS.git]);
    const put = await t.agent('POST', '/v1/requests', { package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: 2 });
    assert.equal(put.status, 201, put.text);
    const id = put.json.id;
    // the page: the list, rendered by the service (the agent sent no text)
    const html = await t.browser('GET', '/');
    assert.equal(html.status, 200);
    assert.match(html.headers['content-security-policy'], /default-src 'none'; script-src 'self'/);
    const list = await t.browser('GET', '/api/requests');
    const view = list.json.requests[0];
    assert.equal(view.id, id);
    assert.match(view.sentence, /binding/i);
    assert.ok(view.details.some((l) => l.startsWith('translator: git/')), view.details.join('|'));
    assert.match(view.display_digest, /^[0-9a-f]{64}$/);
    // first approval: the options of the service
    const o1 = await t.browser('POST', `/api/requests/${id}/options`, {});
    assert.equal(o1.status, 200, o1.text);
    assert.deepEqual([o1.json.publicKey.rpId, o1.json.publicKey.userVerification, o1.json.publicKey.allowCredentials.length], [RP, 'required', 2]);
    assert.equal(o1.json.publicKey.uiMode, undefined, 'no immediate UI: the external key path stays open');
    const a1 = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver1, o1.json.publicKey, { origin: t.origin }));
    assert.equal(a1.status, 200, a1.text);
    assert.match(a1.json.message, /Approval 1 of 2 recorded/);
    // the agent asks too early: pending
    assert.deepEqual((await t.agent('GET', `/v1/requests/${id}`)).json, { id, state: 'pending' });
    // the same key again: refused; the used key is not offered any more
    const o2 = await t.browser('POST', `/api/requests/${id}/options`, {});
    assert.deepEqual(o2.json.publicKey.allowCredentials.map((c) => c.id), [b64u(Buffer.from(t.w.K.approver2.webauthn.credential_id_hex, 'hex'))]);
    const dup = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver1, o2.json.publicKey, { origin: t.origin }));
    assert.deepEqual([dup.status, /^E_APPROVER_DUPLICATE: /.test(dup.json.error)], [409, true]);
    // a nonce is used once: the failed attempt closed the prompt
    const again = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver2, o2.json.publicKey, { origin: t.origin }));
    assert.deepEqual([again.status, /^E_APPROVER_NONCE: /.test(again.json.error)], [409, true]);
    const o3 = await t.browser('POST', `/api/requests/${id}/options`, {});
    const a2 = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver2, o3.json.publicKey, { origin: t.origin }));
    assert.equal(a2.status, 200, a2.text);
    // the agent takes the records once
    const done = await t.agent('GET', `/v1/requests/${id}`);
    assert.equal(done.json.state, 'ready');
    const records = done.json.records_hex.map((h) => decode(new Uint8Array(Buffer.from(h, 'hex'))));
    assert.equal(records.length, 2);
    assert.equal((await t.agent('GET', `/v1/requests/${id}`)).status, 404, 'handed over once');
    // the issuer issues the Permit from them (its own checks: origin, RP ID, UP, UV, BE, sign count, nonce)
    const r = issue(t.w, s, { approvals: records, displayDigest: new Uint8Array(Buffer.from(view.display_digest, 'hex')) });
    assert.ok(r.payload, r.rejection?.message);
  } finally { await t.close(); }
});

test('approver-2 service: the Host and Origin rules of the page, a wrong origin in the client data, an expired request, the agent API without a client certificate, a port in use', async () => {
  const t = await world({ ttl: 60 });
  try {
    assert.equal((await t.browser('GET', '/', undefined, { host: `evil.example:${t.port}` })).status, 421, 'a rebound name does not reach the page');
    const s = sealMaterials(t.w, [MATERIALS.git]);
    const { json: { id } } = await t.agent('POST', '/v1/requests', { package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: 1 });
    const noOrigin = await call(t.port, 'POST', `/api/requests/${id}/options`, { body: {}, headers: { host: `${RP}:${t.port}`, origin: 'https://evil.example' }, tls: { ca: t.cert } });
    assert.deepEqual([noOrigin.status, /^E_APPROVER_ORIGIN: /.test(noOrigin.json.error)], [403, true]);
    const o = await t.browser('POST', `/api/requests/${id}/options`, {});
    const bad = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver1, o.json.publicKey, { origin: 'https://approve.riftseal.invalid:1' }));
    assert.deepEqual([bad.status, bad.json.error.startsWith('E_ASSERTION_MISMATCH: E_ORIGIN: ')], [422, true]);
    const noUp = await t.browser('POST', `/api/requests/${id}/options`, {});
    const up = await t.browser('POST', `/api/requests/${id}/assertion`, browserAssertion(t.w.K.approver1, noUp.json.publicKey, { origin: t.origin, flags: 0x04 }));
    assert.deepEqual([up.status, up.json.error.startsWith('E_ASSERTION_MISMATCH: E_UP: ')], [422, true]);
    // expired: gone from the list and from the agent API
    t.w.clock.t += 61;
    assert.deepEqual((await t.browser('GET', '/api/requests')).json.requests, []);
    assert.equal((await t.agent('GET', `/v1/requests/${id}`)).status, 404);
    // the agent API without a client certificate: the TLS handshake is refused
    await assert.rejects(() => call(t.agentPort, 'GET', `/v1/requests/${id}`, { tls: { ca: t.cert } }));
    // a port in use: the second service does not start, and does not move to another port
    const second = approverService({ config: { origin: t.origin, rpId: RP, profile: 'solo', port: t.port, agentPort: await freePort({ ipv6: true }), hosts: ['127.0.0.1'] }, tls: { key: t.pageKey, cert: t.cert }, agentCa: pem('ca.cert.pem'), issuer: null, owner: { policy: t.w.iss.policy.payload, mandate: t.w.iss.mandate.payload }, now: t.w.now, mode: 'serve' });
    await assert.rejects(() => second.listen(), (e) => e.syscall === 'listen' && e.code === 'EADDRINUSE');
  } finally { await t.close(); }
});

test('approver-2 enroll: the creation options (rp.id, the server challenge, excludeCredentials, a discoverable credential, UV required, cross-platform, direct attestation, ES256 only); the attested response is checked with checkRegistration and appended to the credentials file as key_class A packed; a stale challenge and a software (none) attestation are refused', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-enroll-'));
  const credentialsPath = join(dir, 'credentials.json');
  const aaguid = new Uint8Array(16).fill(0x2a);
  const probe = attestationFixture({ label: 'enroll-1', aaguid, rpId: RP, clientDataJSON: new Uint8Array(1) });
  const t = await world({ mode: 'enroll', enroll: { mds: probe.mds, credentialsPath } });
  try {
    const o = await t.browser('POST', '/api/enroll/options', { label: 'Key one' });
    const pk = o.json.publicKey;
    assert.deepEqual([pk.rp.id, pk.attestation, pk.pubKeyCredParams, pk.excludeCredentials, pk.authenticatorSelection], [RP, 'direct', [{ type: 'public-key', alg: -7 }], [], { residentKey: 'required', requireResidentKey: true, userVerification: 'required', authenticatorAttachment: 'cross-platform' }]);
    const cdj = (challenge) => new TextEncoder().encode(JSON.stringify({ type: 'webauthn.create', challenge, origin: t.origin, crossOrigin: false }));
    const reg = attestationFixture({ label: 'enroll-1', aaguid, rpId: RP, clientDataJSON: cdj(pk.challenge) });
    const v = await t.browser('POST', '/api/enroll/verify', reg.response);
    assert.equal(v.status, 200, `${v.text} ${t.logs.join(' | ')}`);
    const file = JSON.parse(readFileSync(credentialsPath, 'utf8'));
    assert.deepEqual(file.map((c) => [c.role, c.key_class, c.attestation_format, c.attestation_type, c.aaguid_hex]), [['approver', 'A', 'packed', 'basic_full', '2a'.repeat(16)]]);
    // installer-1: the entry names the RP ID it was registered for (the provision sign step refuses one for another RP ID)
    assert.equal(file[0].rp_id, RP);
    // the provision sign step reads this file as it is (key_class A, packed, the measured type)
    const [entry] = credentialEntries(file, t.w.now());
    assert.deepEqual([entry.get('key_class'), entry.get('attestation_format'), entry.get('attestation_type'), entry.get('role')], ['A', 'packed', 'basic_full', 'approver']);
    // the same challenge again: refused (used once)
    assert.deepEqual([(await t.browser('POST', '/api/enroll/verify', reg.response)).status], [409]);
    // the next options exclude the enrolled key
    const o2 = await t.browser('POST', '/api/enroll/options', { label: 'Key two' });
    assert.deepEqual(o2.json.publicKey.excludeCredentials.map((c) => c.id), [reg.response.rawId]);
    // a self-attested (no x5c) registration: checkRegistration refuses it
    const self = attestationFixture({ label: 'enroll-1', aaguid, rpId: RP, self: true, clientDataJSON: cdj(o2.json.publicKey.challenge) });
    const r2 = await t.browser('POST', '/api/enroll/verify', self.response);
    assert.deepEqual([r2.status, r2.json.error.startsWith('E_SELF_ATTESTATION: ')], [422, true]);
    assert.equal(JSON.parse(readFileSync(credentialsPath, 'utf8')).length, 1);
  } finally { await t.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('render-hardening-1 F1 (audit-5-review, MIP 1.2at U-214) enroll over HTTP: a clientDataJSON carrying an invalid UTF-8 byte (in a member, in the challenge, in a key, outside the strings) is 422 E_CLIENT_DATA, the message of checkClientData, never an exception or a 500; the enrollment it names stays open', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-enroll-utf8-'));
  const credentialsPath = join(dir, 'credentials.json');
  const aaguid = new Uint8Array(16).fill(0x2b);
  const probe = attestationFixture({ label: 'enroll-utf8', aaguid, rpId: RP, clientDataJSON: new Uint8Array(1) });
  const t = await world({ mode: 'enroll', enroll: { mds: probe.mds, credentialsPath } });
  try {
    const got = {};
    let last = null;
    for (const at of ['member', 'challenge', 'key', 'outside']) {
      const { challenge } = (await t.browser('POST', '/api/enroll/options', { label: 'Key utf8' })).json.publicKey;
      last = challenge;
      const text = JSON.stringify({ type: 'webauthn.create', challenge, origin: t.origin, crossOrigin: false, x: 'a' });
      const cut = { member: text.indexOf('"a"}') + 1, challenge: text.indexOf(challenge) + 1, key: 2, outside: text.length }[at];
      const cdj = new Uint8Array(Buffer.concat([Buffer.from(text.slice(0, cut)), Buffer.from([0xff]), Buffer.from(text.slice(cut))]));
      const r = await t.browser('POST', '/api/enroll/verify', attestationFixture({ label: 'enroll-utf8', aaguid, rpId: RP, clientDataJSON: cdj }).response);
      got[at] = [r.status, r.json?.error ?? r.text];
    }
    const want = [422, 'E_CLIENT_DATA: the clientDataJSON is not webauthn.create'];
    assert.deepEqual(got, { member: want, challenge: want, key: want, outside: want });
    // the last enrollment was not used up by the refused response: its valid response enrolls
    const cdj = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.create', challenge: last, origin: t.origin, crossOrigin: false }));
    const ok = await t.browser('POST', '/api/enroll/verify', attestationFixture({ label: 'enroll-utf8', aaguid, rpId: RP, clientDataJSON: cdj }).response);
    assert.equal(ok.status, 200, ok.text);
  } finally { await t.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('audit-7 (3, MIP 1.2at U-217) enroll over HTTP: a clientDataJSON that names a key twice (type, challenge or origin, the second one in escaped form for challenge) is 422 E_CLIENT_DATA, the message of checkClientData (src/approver/service.js, the parseJsonBytes path); the enrollment it names stays open, and its valid response enrolls', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-enroll-dup-'));
  const credentialsPath = join(dir, 'credentials.json');
  const aaguid = new Uint8Array(16).fill(0x2c);
  const probe = attestationFixture({ label: 'enroll-dup', aaguid, rpId: RP, clientDataJSON: new Uint8Array(1) });
  const t = await world({ mode: 'enroll', enroll: { mds: probe.mds, credentialsPath } });
  try {
    const got = {};
    let last = null;
    for (const at of ['type', 'challenge', 'origin']) {
      const { challenge } = (await t.browser('POST', '/api/enroll/options', { label: 'Key dup' })).json.publicKey;
      last = challenge;
      const head = `{"type":"webauthn.create","challenge":${JSON.stringify(challenge)},"origin":${JSON.stringify(t.origin)},"crossOrigin":false`;
      const again = { type: '"type":"webauthn.create"', challenge: `"\\u0063hallenge":${JSON.stringify(challenge)}`, origin: `"origin":${JSON.stringify(t.origin)}` }[at];
      const cdj = new TextEncoder().encode(`${head},${again}}`);
      const r = await t.browser('POST', '/api/enroll/verify', attestationFixture({ label: 'enroll-dup', aaguid, rpId: RP, clientDataJSON: cdj }).response);
      got[at] = [r.status, r.json?.error ?? r.text];
    }
    const want = [422, 'E_CLIENT_DATA: the clientDataJSON is not webauthn.create'];
    assert.deepEqual(got, { type: want, challenge: want, origin: want });
    const cdj = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.create', challenge: last, origin: t.origin, crossOrigin: false }));
    const ok = await t.browser('POST', '/api/enroll/verify', attestationFixture({ label: 'enroll-dup', aaguid, rpId: RP, clientDataJSON: cdj }).response);
    assert.equal(ok.status, 200, ok.text);
  } finally { await t.close(); rmSync(dir, { recursive: true, force: true }); }
});

// live-pr-app-1 (l14): hand-built client connections to the agent API; each one ends only its own connection, the refused TLS
// clients are logged, and the service answers the next valid request
import { connect as tlsConnect } from 'node:tls';
import { connect as netConnect } from 'node:net';
import { createServer as httpsServer } from 'node:https';
import { boundedAfter } from './bounded-after.js';
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

test('live-pr-app-1 approver agent API: a TCP connection closed at once, a half ClientHello, a wrong client certificate, no client certificate, a valid certificate closed right after the handshake and a request cut off in its body each end only that connection; the refusals are logged; the service answers the next request', async () => {
  const t = await world();
  try {
    const wrong = p256();
    const wrongCert = approverPageCertificate(wrong.material, RP, t.w.now()); // self-signed: not issued by the agent CA
    const tls = (o, then) => { const s = tlsConnect({ port: t.agentPort, host: '127.0.0.1', servername: RP, ca: t.cert, ...o }); s.on('error', () => {}); s.on('secureConnect', () => then(s)); return s; };
    const valid = { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem') };
    const attacks = [
      () => { const s = netConnect(t.agentPort, '127.0.0.1', () => s.destroy()); s.on('error', () => {}); },
      () => { const s = netConnect(t.agentPort, '127.0.0.1', () => { s.write(Buffer.from('16030100c8010000c40303', 'hex')); setTimeout(() => s.destroy(), 30); }); s.on('error', () => {}); },
      () => tls({ key: privatePem(wrong.privateKey), cert: wrongCert }, (s) => s.write('GET /v1/requests/AAAAAAAAAAAAAAAA HTTP/1.1\r\nhost: a\r\n\r\n')),
      () => tls({}, (s) => s.write('GET /v1/requests/AAAAAAAAAAAAAAAA HTTP/1.1\r\nhost: a\r\n\r\n')),
      () => tls(valid, (s) => s.destroy()),
      () => tls(valid, (s) => { s.write('POST /v1/requests HTTP/1.1\r\nhost: a\r\ncontent-type: application/json\r\ncontent-length: 1000\r\n\r\n{"package_hex":"a'); setTimeout(() => s.destroy(), 30); }),
    ];
    for (const a of attacks) { a(); await pause(150); }
    assert.ok(t.svc.servers.every((s) => s.listening), 'every server still listens');
    const refused = t.logs.filter((l) => /^TLS client refused \(/.test(l));
    assert.ok(refused.length >= 2, t.logs.join(' | '));
    const s = sealMaterials(t.w, [MATERIALS.git]);
    const put = await t.agent('POST', '/v1/requests', { package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: 2 });
    assert.equal(put.status, 201, put.text);
  } finally { await t.close(); }
});

test('ci-flake-2 approver service: the stop is bounded: a connection that holds its request open (the agent API body never ends) does not hold svc.close(); after closeGraceMs the open connections are closed and the log names them', async () => {
  const t = await world({ closeGraceMs: 300 });
  const sock = tlsConnect({ host: '127.0.0.1', port: t.agentPort, servername: RP, ca: t.cert, key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem') });
  try {
    await new Promise((r, j) => { sock.once('secureConnect', r); sock.once('error', j); });
    sock.write(`POST /v1/requests HTTP/1.1\r\nHost: ${RP}:${t.agentPort}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{`);
    await new Promise((r) => setTimeout(r, 200));
    const started = Date.now();
    const outcome = await Promise.race([t.svc.close().then(() => 'closed'), new Promise((r) => { setTimeout(() => r('held'), 3000).unref(); })]);
    assert.equal(outcome, 'closed', 'svc.close() ended within 3 s');
    assert.ok(Date.now() - started >= 250, 'the open request had its grace');
    assert.ok(t.logs.some((l) => /^stop: \d+ connection\(s\) still open 300 ms after the stop on 127\.0\.0\.1:\d+; closed$/.test(l)), t.logs.join('\n'));
  } finally {
    sock.destroy();
    await t.close();
  }
});

test('live-pr-app-1 approver: a server error after the listen resolves the service\'s fatal with its line (the CLI then exits 1), never silently', async () => {
  const t = await world();
  try {
    t.svc.servers[1].emit('error', Object.assign(new Error('injected'), { code: 'EINJECTED' }));
    const e = await Promise.race([t.svc.fatal, pause(1000).then(() => null)]);
    assert.equal(e?.code, 'EINJECTED');
    assert.ok(t.logs.includes('server error: EINJECTED; the service stops'), t.logs.join(' | '));
  } finally { await t.close(); }
});

test('live-pr-app-1 issuer client (the approver\'s and the agent\'s): a body that is not CBOR rejects the call (it threw out of the event handler and ended the approver process), and a response cut off before its end rejects instead of hanging', async () => {
  for (const mode of ['badcbor', 'cut']) {
    const srv = httpsServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem') }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/cbor', 'content-length': mode === 'badcbor' ? 3 : 100 });
      if (mode === 'badcbor') res.end(Buffer.from([0xff, 0xff, 0xff]));
      else { res.write(Buffer.from([0xa1])); setTimeout(() => req.socket.destroy(), 30); }
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const c = issuerClient({ port: srv.address().port, tls: { ca: pem('ca.cert.pem') }, timeoutMs: 3000 });
      const r = await Promise.race([c.call('POST', '/v1/approval', new Map([['kind', 'nonce']])).then(() => 'resolved', (e) => e.message), pause(2000).then(() => 'hung')]);
      assert.match(r, mode === 'badcbor' ? /^POST \/v1\/approval: the response body is not CBOR \(E_/ : /^POST \/v1\/approval: the response (was cut off before its end|failed \()/, mode);
    } finally { await new Promise((r) => srv.close(r)); }
  }
});

test('live-pr-app-2 approver client (the self-test side, jsonCall): a body that is not JSON rejects, a response cut off before its end rejects instead of hanging, an empty body is null', async () => {
  const { approverPageClient } = await import('../src/approver/client.js');
  const page = p256();
  const cert = approverPageCertificate(page.material, RP, Math.floor(Date.now() / 1000));
  for (const mode of ['notjson', 'cut', 'empty']) {
    const srv = httpsServer({ key: privatePem(page.privateKey), cert }, (req, res) => {
      if (mode === 'notjson') { res.writeHead(200, { 'content-type': 'application/json', 'content-length': 5 }); res.end('<html'); }
      if (mode === 'cut') { res.writeHead(200, { 'content-type': 'application/json', 'content-length': 100 }); res.write('{"requests":'); setTimeout(() => req.socket.destroy(), 30); }
      if (mode === 'empty') { res.writeHead(204); res.end(); }
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const c = approverPageClient({ port: srv.address().port, rpId: RP, origin: `https://${RP}`, ca: cert });
      const r = await Promise.race([c.requests().then((x) => x, (e) => e.message), pause(2000).then(() => 'hung')]);
      if (mode === 'empty') assert.deepEqual(r, { status: 204, json: null });
      else assert.match(r, mode === 'notjson' ? /^GET \/api\/requests on the approver service: the response body is not JSON \(/ : /^GET \/api\/requests on the approver service: the response (was cut off before its end|failed \()/, mode);
    } finally { await new Promise((r) => srv.close(r)); }
  }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
