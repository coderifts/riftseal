// Covers: sweep-1 (1), the whole deadline of every GitHub call (src/issuer/github/rest.js wholeDeadline, GITHUB_CALL_TIMEOUT_MS): a
// call whose answer trickles in byte by byte (the socket never idle) stops at the deadline with its named cause; a reused keep-alive
// socket does not shorten it; the prefetch, the Permit chain publication, the receipt ref publication, the poll and the webhook probe
// all stop on a held GitHub answer within the deadline, the cause named in their own text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { restClient, GITHUB_CALL_TIMEOUT_MS } from '../src/issuer/github/rest.js';
import { GithubApp } from '../src/issuer/github/app.js';
import { hostedMaterialSource } from '../src/issuer/github/runtime.js';
import { publishPermit, ChainError } from '../src/executor/github-hook/permit-chain.js';
import { publishReceiptBundle } from '../src/executor/github-hook/receipt-ref.js';
import { openPullsMissingCheck } from '../src/executor/github-hook/fallback.js';
import { probeWebhook } from '../src/executor/github-hook/probe.js';
import { githubWorld, SCOPE, CHAIN } from './p3/github-world.js';
import { pem } from './p3/github-mock.js';
import { boundedAfter } from './bounded-after.js';

const DEADLINE = 300;
const CA = pem('ca.cert.pem');

/** A TLS server of the test CA; `handle(req, res)` answers. @returns { port, connections (accepted sockets), close } */
async function server(handle) {
  const s = createServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem') }, handle);
  const state = { connections: 0 };
  s.on('secureConnection', () => { state.connections += 1; });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { port: s.address().port, state, close: () => new Promise((r) => { s.closeAllConnections(); s.close(() => r()); }) };
}

test('sweep-1 the whole deadline: an answer that trickles in (a byte every 50 ms, never idle) stops at the deadline, status 0, cause timeout, the call and the deadline named; the client default is GITHUB_CALL_TIMEOUT_MS', async () => {
  const srv = await server((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    const t = setInterval(() => res.write(' '), 50);
    res.on('close', () => clearInterval(t));
  });
  try {
    const rest = restClient({ baseUrl: `https://127.0.0.1:${srv.port}`, ca: CA, timeoutMs: DEADLINE });
    const t0 = Date.now();
    const r = await rest.call('GET', '/repos/o/r/git/ref/heads/main');
    const ms = Date.now() - t0;
    assert.deepEqual([r.status, r.cause], [0, 'timeout']);
    assert.equal(r.error, `timeout: the GitHub call GET /repos/o/r/git/ref/heads/main got no complete answer within ${DEADLINE} ms (the whole call, from the connection to the end of the answer)`);
    assert.ok(ms >= DEADLINE - 20 && ms < DEADLINE + 700, `${ms} ms`);
    assert.equal(GITHUB_CALL_TIMEOUT_MS, 5000);
  } finally { await srv.close(); }
});

test('sweep-1 a reused keep-alive socket does not shorten the deadline: two quick answers, then a held one on the same connection waits the whole deadline', async () => {
  const srv = await server((req, res) => {
    if (req.url === '/fast') { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{}'); }
    // /hold: no answer
  });
  try {
    const rest = restClient({ baseUrl: `https://127.0.0.1:${srv.port}`, ca: CA, timeoutMs: DEADLINE });
    assert.equal((await rest.call('GET', '/fast')).status, 200);
    await new Promise((r) => setTimeout(r, 200)); // the socket idles between the calls
    assert.equal((await rest.call('GET', '/fast')).status, 200);
    const t0 = Date.now();
    const r = await rest.call('GET', '/hold');
    const ms = Date.now() - t0;
    assert.equal(srv.state.connections, 1, 'the three calls went over one kept-alive connection');
    assert.deepEqual([r.status, r.cause], [0, 'timeout']);
    assert.ok(ms >= DEADLINE - 20 && ms < DEADLINE + 700, `the whole deadline from the reused socket's request: ${ms} ms`);
  } finally { await srv.close(); }
});

test('sweep-1 the flows on a held GitHub answer: the prefetch, the Permit chain publication, the receipt ref publication and the poll stop within the deadline with the cause in their text; the webhook probe has the same whole deadline', async () => {
  const gw = await githubWorld();
  try {
    const rest = restClient({ baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, timeoutMs: DEADLINE });
    const appOf = (a) => new GithubApp({ name: a.name ?? 'app', slug: a.slug, appId: a.appId, installationId: a.installationId, privateKey: a.privateKey, rest, now: gw.now });
    const check = appOf(gw.apps.check); const executor = appOf(gw.apps.executor);
    // every installation call is held 1.5 s (the token request is not, so the calls reach GitHub)
    gw.mock.faults = { delay: (e) => (e.path.endsWith('/access_tokens') ? 0 : 1500) };
    const named = new RegExp(`no answer \\(timeout: the GitHub call GET \\S+ got no complete answer within ${DEADLINE} ms`);
    const timed = async (fn) => { const t0 = Date.now(); const v = await fn(); return { v, ms: Date.now() - t0 }; };
    // the prefetch (the issuer's own read of the binding material, MIP-XLT-10)
    const source = hostedMaterialSource({ iss: gw.iss, config: { scope: SCOPE }, clients: { check }, now: gw.now });
    const pkg = new Map([['bindings', []]]);
    const body = new Map([['package', pkg], ['binding_index', 0], ['git_tree_oid', new Uint8Array(20).fill(1)]]);
    const pre = await timed(() => source.prefetch(body));
    const { digest } = await import('../src/digest.js'); const { encode } = await import('../src/cbor.js');
    const why = source.missing(digest('package-hash', encode(pkg)), 0);
    assert.match(why, /^the issuer's read of GET \/repos\/o\/r\/git\/ref\/heads\/main through the check App got no answer \(timeout: the GitHub call GET \/repos\/o\/r\/git\/ref\/heads\/main got no complete answer within 300 ms/);
    assert.ok(pre.ms < DEADLINE + 900, `prefetch ${pre.ms} ms`);
    // the Permit chain publication (its first read, the chain ref)
    const chain = await timed(() => publishPermit(executor, CHAIN, { permitBytes: new Uint8Array([1]), packagePayload: new Map() }).catch((e) => e));
    assert.ok(chain.v instanceof ChainError, String(chain.v));
    assert.match(chain.v.message, named);
    assert.ok(chain.ms < DEADLINE + 900, `chain ${chain.ms} ms`);
    // the receipt ref publication
    const ref = await timed(() => publishReceiptBundle(executor, CHAIN, { jti: 'a1'.repeat(16), bytes: new Uint8Array([1]) }).catch((e) => e));
    assert.ok(ref.v instanceof ChainError, String(ref.v));
    assert.match(ref.v.message, /^the receipt ref cannot be read \(no answer \(timeout: the GitHub call GET \/repos\/o\/r-permits\/git\/ref\/heads\/coderifts\/receipts got no complete answer within 300 ms/);
    assert.ok(ref.ms < DEADLINE + 900, `receipt ref ${ref.ms} ms`);
    // the poll (the open PRs of the protected branch)
    const poll = await timed(() => openPullsMissingCheck({ app: check, scope: SCOPE }));
    assert.match(poll.v.error, /^GET \/repos\/o\/r\/pulls got no answer \(timeout: the GitHub call GET \/repos\/o\/r\/pulls got no complete answer within 300 ms/);
    assert.ok(poll.ms < DEADLINE + 900, `poll ${poll.ms} ms`);
  } finally { gw.mock.faults = {}; await gw.close(); }
  // the webhook probe (the public URL, not GitHub): the same whole deadline on a listener that never answers
  const silent = await server(() => {});
  try {
    const t0 = Date.now();
    const p = await probeWebhook({ url: `https://127.0.0.1:${silent.port}/webhook`, secret: 'x', ca: CA, timeoutMs: DEADLINE });
    assert.equal(p.detail, `no answer from https://127.0.0.1:${silent.port}/webhook (timeout: the webhook probe of https://127.0.0.1:${silent.port}/webhook got no complete answer within ${DEADLINE} ms (the whole call, from the connection to the end of the answer))`);
    assert.ok(Date.now() - t0 < DEADLINE + 700);
  } finally { await silent.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
