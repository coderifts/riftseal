// Covers: no CONF row; issuer-sweep-1 (7): the time limits of the issuer endpoint (src/issuer/server.js, createIssuerServer). The
// server carries an explicit requestTimeout and headersTimeout (named constants, not the Node defaults of 300 s and 60 s), and the
// body read has a limit of its own: a client that sends the headers of a POST and never its body is closed after the limit, with a
// named log line, and nothing is issued.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:tls';
import { makeWorld } from './p2a/world.js';
import * as server from '../src/issuer/server.js';
import { pem } from './p3/github-mock.js';
import { boundedAfter, trackServer } from './bounded-after.js';

// read through the namespace, so that the file runs (and its tests fail by value) on a tree without the constants
const { createIssuerServer, REQUEST_TIMEOUT_MS, HEADERS_TIMEOUT_MS, BODY_TIMEOUT_MS } = server;

const TLS = { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') };

test('issuer-sweep-1 (7) createIssuerServer: requestTimeout and headersTimeout are the named constants, and the body read has its own limit below them', () => {
  const s = createIssuerServer(makeWorld().iss, TLS);
  try {
    assert.equal(s.requestTimeout, REQUEST_TIMEOUT_MS);
    assert.equal(s.headersTimeout, HEADERS_TIMEOUT_MS);
    assert.ok(HEADERS_TIMEOUT_MS <= REQUEST_TIMEOUT_MS && BODY_TIMEOUT_MS < REQUEST_TIMEOUT_MS, `${HEADERS_TIMEOUT_MS} ${BODY_TIMEOUT_MS} ${REQUEST_TIMEOUT_MS}`);
    assert.ok(REQUEST_TIMEOUT_MS < 300000, 'below the Node default');
  } finally { s.close(); }
});

test('issuer-sweep-1 (7) a slow client that sends the headers of a Permit request and never its body: the connection is closed after the body limit, with a named log line; nothing is issued', async () => {
  const w = makeWorld();
  const logs = [];
  const LIMIT = 300;
  const s = trackServer(createIssuerServer(w.iss, TLS, { bodyTimeoutMs: LIMIT, log: (l) => logs.push(l) }));
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try {
    const t0 = Date.now();
    const closed = await new Promise((resolve, reject) => {
      const c = connect({ host: '127.0.0.1', port: s.address().port, servername: 'localhost', key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') }, () => {
        c.write('POST /v1/permit HTTP/1.1\r\nHost: issuer\r\nContent-Type: application/cbor\r\nContent-Length: 64\r\n\r\n');
      });
      let got = '';
      c.on('data', (b) => { got += b; });
      c.on('close', () => resolve({ ms: Date.now() - t0, got }));
      c.on('error', () => {});
      setTimeout(() => { c.destroy(); reject(new Error(`still open after 5 s (${got})`)); }, 5000).unref();
    });
    assert.ok(closed.ms >= LIMIT - 50 && closed.ms < 3000, `${closed.ms} ms`);
    assert.deepEqual(logs, [`issuer: the body of POST /v1/permit did not arrive within ${LIMIT} ms; the connection is closed`]);
    assert.equal(w.iss.permits.size, 0);
  } finally { await new Promise((r) => s.close(r)); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
