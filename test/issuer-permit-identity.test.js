// Covers: no CONF row; MIP-PROTO-7 on the issuer endpoint: the workload identity of the TLS client is read when the Permit request
// arrives, not after the asynchronous work of the route. Measured live 2026-11-19 (the first self-test): the hosted runtime's GitHub
// prefetch (MIP-XLT-10) took about 6 s, the client gave up at its 5 s timeout, getPeerCertificate() of the destroyed socket returned
// null, and the issuance rejected E_MANDATE_SCOPE (workload_id) for a client whose SPIFFE ID was in scope. Also the client timeout
// message (route and limit) and the rejection outcome with field_path and hint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createIssuerServer } from '../src/issuer/server.js';
import { issuerClient } from '../src/executor/client.js';
import { makeWorld, seal, request } from './p2a/world.js';
import { pem } from './p2a/net.js';
import { boundedAfter } from './bounded-after.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** An issuer endpoint whose Permit route first awaits a slow prefetch (the hosted runtime's GitHub fetch, here a delay). */
async function slowServer(w, delayMs) {
  const outcomes = [];
  let waiter = null;
  // the xlt source exists only during the prefetch (the P2a world has no translator registry, so the display check stays off)
  let prefetching = true;
  Object.defineProperty(w.iss.config, 'xlt', { configurable: true, get: () => (prefetching ? { prefetch: async () => { await sleep(delayMs); prefetching = false; } } : undefined) });
  const srv = createIssuerServer(w.iss, { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') }, {
    onPermit: (r) => { outcomes.push(r); waiter?.(); },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const next = () => (outcomes.length ? Promise.resolve() : new Promise((r) => { waiter = r; }));
  return { port: srv.address().port, outcomes, next, close: () => new Promise((r) => srv.close(r)) };
}

const tls = () => ({ key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') });

test('issuer endpoint: the client identity is captured before the Permit route awaits; a client that gave up during a slow prefetch does not turn the request into E_MANDATE_SCOPE (workload_id)', async () => {
  const w = makeWorld();
  const s = await slowServer(w, 300);
  try {
    const c = issuerClient({ port: s.port, tls: tls(), timeoutMs: 60 });
    await assert.rejects(() => c.call('POST', '/v1/permit', request(w, seal(w))), /^Error: timeout: POST \/v1\/permit got no response within 60 ms$/);
    await s.next();
    assert.deepEqual(s.outcomes, [{ ok: true }], 'the request was judged on the identity of the client that sent it');
  } finally { await s.close(); }
});

test('issuer endpoint: a per-call timeout overrides the client default; the rejection outcome carries code, field_path and hint (no jti, no task_id)', async () => {
  const w = makeWorld();
  const s = await slowServer(w, 150);
  try {
    const c = issuerClient({ port: s.port, tls: tls(), timeoutMs: 50 });
    const r = await c.call('POST', '/v1/permit', request(w, seal(w)), { timeoutMs: 5000 });
    assert.equal(r.status, 200);
    // an out-of-scope client certificate: the outcome names the field and the hint
    const out = issuerClient({ port: s.port, tls: { key: pem('client-out-of-scope.key.pem'), cert: pem('client-out-of-scope.cert.pem'), ca: pem('ca.cert.pem') } });
    const bad = await out.call('POST', '/v1/permit', request(w, seal(w)));
    assert.equal(bad.status, 422);
    assert.deepEqual(s.outcomes.at(-1), { ok: false, code: 'E_MANDATE_SCOPE', fieldPath: 'workload_id', hint: 'the client certificate SPIFFE ID is outside the mandate scope (MIP-PROTO-7)' });
  } finally { await s.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
