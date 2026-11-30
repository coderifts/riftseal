// The approver e2e of approver-2 (npm run test:e2e; not part of npm test): a real Chromium (Playwright) with the CDP WebAuthn virtual
// authenticator (ctap2, usb, resident key, user verification) against the approver service (src/approver/service.js) and the issuer
// (its mTLS endpoint). Measured: whether Chromium accepts the RP ID approve.riftseal.invalid (Peter's decision D2; the fallback
// would be http://localhost); the enrollment page (navigator.credentials.create from the server's options, checkRegistration on the
// server) for two keys, the second excluding the first; the approval page (navigator.credentials.get), two touches, the agent takes
// the records, the issuer issues the Permit; the replay of a record, an assertion from another origin, a sign count that falls back
// and an assertion without the UP bit are refused.
// The virtual authenticator's packed attestation is a self-signed "Chromium Batch Certificate", which no FIDO MDS3 BLOB lists: the
// test reads it from a first registration on a scratch page and gives it to the service as its MDS entry (configuration, the
// product code has no switch). What this does not prove: a real hardware key, Safari, Firefox, the display in front of a person.
// e2e-exit-1: the browser and every server the file opens are closed in its after hook with a bound (src/bounded-stop.js: the
// browser's own close, then SIGKILL to its process group after CLOSE_MS; a server's connections closed, then its close, bounded),
// and the hook fails by name when an active resource is left beyond the baseline, so the run exits or says why it cannot.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { createServer as netServer } from 'node:net';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { xltWorld, sealMaterials } from '../test/p5b/xlt-world.js';
import { issue } from '../test/p2a/world.js';
import { pem } from '../test/p3/github-mock.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';
import { createIssuerServer } from '../src/issuer/server.js';
import { issuerClient } from '../src/executor/client.js';
import { approverService } from '../src/approver/service.js';
import { loadMds } from '../src/approver/registration.js';
import { approverAgentClient, approverPageClient } from '../src/approver/client.js';
import { credentialEntries } from '../src/provision/objects.js';
import { approverPageCertificate, p256, privatePem } from '../src/provision/material.js';
import { attestWith } from '../src/fixtures/webauthn-attestation.js';
import { createHash } from 'node:crypto';
import { encode, decode } from '../src/cbor.js';
import { boundedStop, killGroup } from '../src/bounded-stop.js';
import { listenZero } from '../test/free-port.js';

const RP = 'approve.riftseal.invalid';
const OTHER = `sub.${RP}`; // a page on another origin (its host has the RP ID as a suffix, so WebAuthn lets it assert)
const freePort = () => new Promise((resolve) => { const s = netServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });
/** The bound of each close step in the after hook (the browser's close, a context's close, a server's close), in milliseconds. */
const CLOSE_MS = 5000;
/**
 * The active resources of a test file of this runner that opens nothing (measured on macOS, Node 24, an empty test file importing
 * playwright, in its after hook: its two stdio pipes); anything beyond them after the cleanup keeps the process from exiting.
 */
const BASELINE = Object.freeze(['PipeWrap', 'PipeWrap']);
/** Everything the file opens: the browsers and the servers, closed in the after hook. */
const OPEN = { browsers: [], servers: [] };
const say = (line) => process.stderr.write(`e2e cleanup: ${line}\n`);

/** `promise` within `ms` (the timer cleared either way); @returns { done, value } */
function within(promise, ms) {
  let timer;
  return Promise.race([
    Promise.resolve(promise).then((value) => ({ done: true, value }), (e) => ({ done: true, error: e })),
    new Promise((r) => { timer = setTimeout(() => r({ done: false }), ms); }),
  ]).finally(() => clearTimeout(timer));
}

/**
 * Every context closed (each bounded), then the browser's close: the connection, then the browser server (its graceful close of
 * the browser process); after CLOSE_MS the browser's process group is killed, and the line says so. The browser runs as a
 * Playwright browser server because only that exposes the browser's ChildProcess (BrowserServer.process(); Playwright 1.65's
 * Browser of chromium.launch() has no process()).
 */
async function closeBrowser({ browser, server }) {
  for (const c of browser.contexts()) if (!(await within(c.close(), CLOSE_MS)).done) say(`a browser context did not close within ${CLOSE_MS} ms`);
  const child = server.process();
  let closing = null;
  const r = await boundedStop(child, {
    graceMs: CLOSE_MS,
    begin: () => { closing = browser.close().then(() => server.close()); return closing; },
    kill: () => killGroup(child),
    onKill: () => say(`browser.close did not finish within ${CLOSE_MS} ms; the browser's process group (pid ${child.pid}) was killed with SIGKILL`),
  });
  if (closing && !(await within(closing, CLOSE_MS)).done) say(`browser.close still pending ${CLOSE_MS} ms after the browser process ended`);
  return r;
}

/** A server's open connections closed, then the server itself, within CLOSE_MS (an already closed server only loses its connections). */
function closeServer(srv) {
  return new Promise((resolve) => {
    srv.closeAllConnections?.();
    if (!srv.listening) { resolve(); return; }
    const timer = setTimeout(() => { say(`a server did not close within ${CLOSE_MS} ms`); resolve(); }, CLOSE_MS);
    srv.close(() => { clearTimeout(timer); resolve(); });
  });
}

/** The entries of `now` beyond the baseline (by type and count). */
function beyondBaseline(now) {
  const left = [...BASELINE];
  return now.filter((x) => { const i = left.indexOf(x); if (i === -1) return true; left.splice(i, 1); return false; });
}

after(async () => {
  for (const b of OPEN.browsers) {
    const r = await closeBrowser(b);
    say(`browser closed (${r.killed ? 'killed after the bound' : 'its own close'}, process exited: ${r.exited})`);
  }
  for (const s of OPEN.servers) await closeServer(s);
  // the callbacks the closes scheduled (Immediate entries of the stream cleanup) run first: up to 1 s in 10 ms turns; a handle that
  // keeps the process alive (a server, a socket, a process, a timer) is still there after it, and the line below names it
  let left = beyondBaseline(process.getActiveResourcesInfo());
  for (let turn = 0; left.length && turn < 100; turn += 1) {
    await new Promise((r) => setTimeout(r, 10));
    left = beyondBaseline(process.getActiveResourcesInfo());
  }
  say(`${OPEN.browsers.length} browser(s), ${OPEN.servers.length} server(s) closed; active resources beyond the baseline (${BASELINE.join(', ')}): ${left.length ? left.join(', ') : 'none'}`);
  if (left.length) assert.fail(`e2e cleanup: active resources left after closing the browser and the servers, beyond the baseline (${BASELINE.join(', ')}): ${left.join(', ')}`);
});

const AUTH = { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };

async function browserFor() {
  const server = await chromium.launchServer({ args: [`--host-resolver-rules=MAP ${RP} 127.0.0.1, MAP ${OTHER} 127.0.0.1`] });
  const browser = await chromium.connect(server.wsEndpoint());
  OPEN.browsers.push({ browser, server });
  const context = await browser.newContext({ ignoreHTTPSErrors: true }); // the test certificate; the trust step is the next round
  const page = await context.newPage();
  const log = [];
  page.on('console', (m) => log.push(`console ${m.type()}: ${m.text()}`));
  page.on('pageerror', (e) => log.push(`pageerror: ${e.message}`));
  page.on('response', (r) => { if (r.status() >= 400) log.push(`HTTP ${r.status()} ${r.url()}`); });
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const add = async (credential) => {
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: AUTH });
    if (credential) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
    return authenticatorId;
  };
  const remove = (authenticatorId) => cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  const credentials = async (authenticatorId) => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
  page.riftLog = log;
  return { browser, page, add, remove, credentials, log };
}

/** The virtual authenticator's attestation root: a registration on a scratch https page with the same RP ID (the D2 measurement too). */
async function measureAttestation(b, cert, key) {
  // audit-5 F1 (M23): a server of the test listens on port 0 and takes its port from address()
  const srv = createServer({ key, cert }, (q, s) => { s.writeHead(200, { 'content-type': 'text/html' }); s.end('<!doctype html><title>scratch</title>'); });
  const port = await listenZero(srv);
  OPEN.servers.push(srv);
  const id = await b.add();
  try {
    await b.page.goto(`https://${RP}:${port}/`);
    const out = await b.page.evaluate(async ([rpId]) => {
      const run = async (id) => {
        try {
          const c = await navigator.credentials.create({ publicKey: { challenge: new Uint8Array(32), rp: { id, name: 'scratch' }, user: { id: new Uint8Array(16).fill(9), name: 'scratch', displayName: 'scratch' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], attestation: 'direct', authenticatorSelection: { residentKey: 'required', userVerification: 'required' } } });
          return { ok: true, attestationObject: c.toJSON().response.attestationObject };
        } catch (e) { return { ok: false, name: e.name }; }
      };
      return { invalid: await run(rpId), localhost: await run('localhost'), parse: typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' && typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' };
    }, [RP]);
    assert.equal(out.invalid.ok, true, `Chromium refused the RP ID ${RP}: ${out.invalid.name}`);
    assert.equal(out.parse, true, 'parseCreationOptionsFromJSON / parseRequestOptionsFromJSON are native');
    const att = decode(new Uint8Array(Buffer.from(out.invalid.attestationObject, 'base64url')));
    const ad = att.get('authData');
    return { fmt: att.get('fmt'), x5c: att.get('attStmt').get('x5c'), aaguid: Buffer.from(ad.subarray(37, 53)).toString('hex'), flags: ad[32], localhost: out.localhost };
  } finally { await b.remove(id); await closeServer(srv); }
}

const statusOf = (page) => page.locator('#status').textContent();
const clearStatus = (page) => page.evaluate(() => { document.querySelector('#status').textContent = ''; });
async function waitStatus(page, re) {
  try { await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('#status')?.textContent ?? ''), re.source, { timeout: 20000 }); } catch {
    throw new Error(`no status matching ${re} (status: ${await statusOf(page)}); browser log: ${(page.riftLog ?? []).join(' | ')}`);
  }
  return statusOf(page);
}

test('approver-2 e2e: Chromium accepts the RP ID approve.riftseal.invalid; two hardware keys enroll (the second excludes the first), two touches approve, the issuer issues the Permit; replay, another origin, a fallen sign count and a missing UP bit are refused', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-e2e-'));
  const b = await browserFor();
  try {
    const now = () => Math.floor(Date.now() / 1000);
    const pageKey = p256();
    const cert = approverPageCertificate(pageKey.material, RP, now());
    const key = privatePem(pageKey.privateKey);
    // D2: the RP ID under .invalid, and what the virtual authenticator attests
    const m = await measureAttestation(b, cert, key);
    assert.equal(m.fmt, 'packed');
    assert.equal(m.x5c.length, 1);
    assert.equal(m.localhost.ok, false, 'the localhost RP ID is not usable from the .invalid page (the fallback would be its own origin)');
    console.log(`measured: RP ID ${RP} accepted; fmt ${m.fmt}, x5c ${m.x5c.length} certificate (self-signed), AAGUID ${m.aaguid}, flags 0x${m.flags.toString(16)}; RP ID localhost from this page: ${m.localhost.name}`);
    // measured: the batch certificate has no id-fido-gen-ce-aaguid extension for this AAGUID, so checkRegistration refuses it
    // (E_AAGUID, checked below on the real page); the bridge: the test re-attests the browser's own authData with the test chain
    // (attestWith) and lists the test root as the MDS entry: configuration of the test, the service code has no switch
    const bridge = attestWith({ label: 'e2e', authData: new Uint8Array(32 + 5 + 16).fill(0).map((x, i) => (i >= 37 ? Buffer.from(m.aaguid, 'hex')[i - 37] : x)), clientDataHash: new Uint8Array(32) });
    const mdsPath = join(dir, 'mds.json');
    writeFileSync(mdsPath, JSON.stringify(bridge.mds.map((e) => ({ ...e, roots: e.roots.map((r) => Buffer.from(r).toString('base64')) }))));

    // ---- enrollment: two keys, the second excludes the first ----
    const port = await freePort(); const agentPort = await freePort();
    const origin = `https://${RP}:${port}`;
    const config = { origin, rpId: RP, profile: 'solo', port, agentPort, hosts: ['127.0.0.1', '::1'] };
    const credentialsPath = join(dir, 'credentials.json');
    const w0 = xltWorld({ config: { profile: 'solo', approvalOrigin: origin, rpId: RP } });
    const enroll = approverService({ config, tls: { key, cert }, owner: { policy: w0.iss.policy.payload, mandate: w0.iss.mandate.payload }, now, mode: 'enroll', enroll: { mds: loadMds(mdsPath), credentialsPath } });
    await enroll.listen();
    OPEN.servers.push(...enroll.servers);
    const a1 = await b.add();
    await b.page.goto(`${origin}/`);
    // first without the bridge: the virtual authenticator's own attestation is refused by checkRegistration
    await clearStatus(b.page); await b.page.click('#enroll');
    assert.equal(await waitStatus(b.page, /E_|Enrolled/), 'E_AAGUID: the AAGUID does not match the leaf certificate extension');
    await b.page.route(`${origin}/api/enroll/verify`, async (route) => {
      const body = route.request().postDataJSON();
      const att = decode(new Uint8Array(Buffer.from(body.response.attestationObject, 'base64url')));
      const cdh = createHash('sha256').update(Buffer.from(body.response.clientDataJSON, 'base64url')).digest();
      const { attStmt } = attestWith({ label: 'e2e', authData: att.get('authData'), clientDataHash: cdh });
      const attestationObject = Buffer.from(encode(new Map([['fmt', 'packed'], ['attStmt', attStmt], ['authData', att.get('authData')]]))).toString('base64url');
      await route.continue({ postData: JSON.stringify({ ...body, response: { ...body.response, attestationObject } }) });
    });
    // the refused registration left a resident credential on the authenticator: a fresh authenticator for key one
    await b.remove(a1);
    const a1b = await b.add();
    await b.page.fill('#label', 'Key one');
    await clearStatus(b.page); await b.page.click('#enroll');
    assert.match(await waitStatus(b.page, /Enrolled|failed|already|cancelled/), /^Enrolled\. 1 credential\(s\)/);
    await clearStatus(b.page); await b.page.click('#enroll'); // the same key again: excludeCredentials
    assert.equal(await waitStatus(b.page, /already enrolled|Enrolled\. 2/), 'This security key is already enrolled.');
    const cred1 = (await b.credentials(a1b))[0];
    await b.remove(a1b);
    const a2 = await b.add();
    await b.page.fill('#label', 'Key two');
    await clearStatus(b.page); await b.page.click('#enroll');
    assert.match(await waitStatus(b.page, /Enrolled\. 2|failed|already/), /^Enrolled\. 2 credential\(s\)/);
    const cred2 = (await b.credentials(a2))[0];
    await b.remove(a2);
    for (const s of enroll.servers) await closeServer(s); // the serve mode below listens on the same ports
    const enrolled = JSON.parse(readFileSync(credentialsPath, 'utf8'));
    assert.deepEqual(enrolled.map((c) => [c.role, c.key_class, c.attestation_format, c.attestation_type, c.aaguid_hex]), [['approver', 'A', 'packed', 'basic_full', m.aaguid], ['approver', 'A', 'packed', 'basic_full', m.aaguid]]);

    // ---- the deployment with the two enrolled keys in the owner-signed mandate ----
    const w = xltWorld({
      config: { profile: 'solo', approvalOrigin: origin, rpId: RP },
      mandate: (md) => { md.set('credentials', [...credentialEntries(enrolled, now()), ...md.get('credentials').filter((c) => c.get('role') === 'owner')]); return md; },
    });
    const issuerSrv = createIssuerServer(w.iss, { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') }, { routes: ['/v1/permit', '/v1/approval', 'snapshots'] });
    await new Promise((r) => issuerSrv.listen(0, '127.0.0.1', r));
    OPEN.servers.push(issuerSrv);
    const issuer = issuerClient({ host: '127.0.0.1', port: issuerSrv.address().port, tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });
    const svc = approverService({ config, tls: { key, cert }, agentCa: pem('ca.cert.pem'), issuer, owner: { policy: w.iss.policy.payload, mandate: w.iss.mandate.payload }, now, mode: 'serve' });
    await svc.listen();
    OPEN.servers.push(...svc.servers);
    const agent = approverAgentClient({ port: agentPort, rpId: RP, ca: cert, key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem') });
    const pageApi = approverPageClient({ port, rpId: RP, origin, ca: cert });

    /** One request approved by the given keys through the page (one virtual authenticator at a time); @returns { s, id, records } */
    const approveWith = async (creds) => {
      const s = sealMaterials(w, [MATERIALS.git], { domain: `github:o/r#e2e-${Math.random().toString(16).slice(2, 8)}` });
      const put = await agent.submit({ package_hex: Buffer.from(encode(s.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: creds.length });
      assert.equal(put.status, 201);
      await b.page.goto(`${origin}/`);
      const said = [];
      for (const c of creds) {
        const id = await b.add(c);
        await clearStatus(b.page);
        await b.page.locator(`button[data-approve="${put.json.id}"]`).click();
        said.push(await waitStatus(b.page, /Approv|failed|E_|cancelled/));
        await b.remove(id);
      }
      const done = await agent.take(put.json.id);
      return { s, id: put.json.id, said, done };
    };

    // ---- two touches approve; the issuer issues the Permit ----
    const one = await approveWith([cred1, cred2]);
    assert.deepEqual(one.said, ['Approval 1 of 2 recorded; another approver key is needed.', 'Approved. The agent can now collect the approval.']);
    assert.equal(one.done.json.state, 'ready');
    const records = one.done.json.records_hex.map((h) => decode(new Uint8Array(Buffer.from(h, 'hex'))));
    const view = records[0].get('content')[2];
    const permit = issue(w, one.s, { approvals: records, displayDigest: view });
    assert.ok(permit.payload, permit.rejection?.message);

    // ---- the replay of the records (the same nonces) for another package: refused by the issuer ----
    const other = sealMaterials(w, [MATERIALS.git], { domain: 'github:o/r#e2e-replay' });
    const replay = issue(w, other, { approvals: records, displayDigest: view });
    assert.match(replay.rejection?.hint ?? '', /invalid approval \(E_NONCE_REUSED\)/);

    // ---- a fallen sign count: key one comes back with its counter reset. e2e-fix-1: since issuer-sweep-1 (4) the approver service
    // checks the sign count with the issuer's rule (checkSignCount) and refuses it at once (E_SIGN_COUNT, HTTP 422), so the record
    // is not taken and the request is not handed over; the issuer's own table stays the deciding one (MIP-CONF-863,
    // test/assertion-checks.test.js) ----
    const fallen = await approveWith([{ ...cred1, signCount: 0 }, { ...cred2, signCount: 1000 }]);
    assert.match(fallen.said[0], /^E_SIGN_COUNT: the sign count \d+ is not greater than the last one seen \(\d+\) for this credential: a cloned or replayed authenticator$/);
    assert.equal(fallen.said[1], 'Approval 1 of 2 recorded; another approver key is needed.');
    assert.deepEqual(fallen.done.json, { id: fallen.id, state: 'pending' }, 'no records handed over');

    // ---- an assertion from another origin (sub.approve.riftseal.invalid): the service refuses it (E_ORIGIN) ----
    const s3 = sealMaterials(w, [MATERIALS.git], { domain: 'github:o/r#e2e-origin' });
    const put3 = await agent.submit({ package_hex: Buffer.from(encode(s3.pkg)).toString('hex'), binding_index: 0, material: MATERIALS.git, count: 1 });
    const opts = await pageApi.options(put3.json.id);
    const otherSrv = createServer({ key, cert }, (q, sres) => { sres.writeHead(200, { 'content-type': 'text/html' }); sres.end('<!doctype html><title>other</title>'); });
    const otherPort = await listenZero(otherSrv);
    OPEN.servers.push(otherSrv);
    const id3 = await b.add({ ...cred1, signCount: 5000 });
    await b.page.goto(`https://${OTHER}:${otherPort}/`);
    const foreign = await b.page.evaluate(async (json) => (await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json) })).toJSON(), opts.json.publicKey);
    await b.remove(id3);
    const wrong = await pageApi.assertion(put3.json.id, foreign);
    assert.deepEqual([wrong.status, wrong.json.error.startsWith('E_ASSERTION_MISMATCH: E_ORIGIN: ')], [422, true]);

    // ---- an assertion without the UP bit (Chromium always sets UP; the flag cleared in the browser's own response): E_UP ----
    const opts2 = await pageApi.options(put3.json.id);
    const id4 = await b.add({ ...cred1, signCount: 6000 });
    await b.page.goto(`${origin}/`);
    const real = await b.page.evaluate(async (json) => (await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json) })).toJSON(), opts2.json.publicKey);
    await b.remove(id4);
    const ad = Buffer.from(real.response.authenticatorData, 'base64url'); ad[32] &= ~0x01;
    const noUp = await pageApi.assertion(put3.json.id, { ...real, response: { ...real.response, authenticatorData: ad.toString('base64url') } });
    assert.deepEqual([noUp.status, noUp.json.error.startsWith('E_ASSERTION_MISMATCH: E_UP: ')], [422, true]);
    console.log('measured: enroll x2 (the second excluded the first), approve x2, Permit issued; replay, another origin, a fallen sign count and a cleared UP refused');
  } finally {
    // e2e-exit-1: the browser and the servers are closed in the after hook, with a bound
    rmSync(dir, { recursive: true, force: true });
  }
});
