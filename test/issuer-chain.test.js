// Covers: no CONF row; the client certificate chain at the issuer endpoint (MIP-PROTO-7, MIP-WIRE-18), measured against the class of
// defect of the Incus advisory GHSA-xg75-xf37-cph9 (a server that compared every certificate of the presented chain against its
// trust store, so a client could authenticate as a trusted certificate by appending its public part to its own chain). Here the TLS
// layer verifies the presented chain against the client CA (requestCert, rejectUnauthorized), and the workload identity is read
// only from the verified leaf (getPeerCertificate()), never from another chain element.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, pem } from './p2a/net.js';
import { makeWorld, seal, request } from './p2a/world.js';
import { issuerClient } from '../src/executor/client.js';
import { keyMaterial, buildCertificate, name, toPem, OIDS } from '../src/fixtures/x509.js';
import { scalarFromLabel } from '../src/fixtures/ecdsa-p256.js';
import { SPIFFE_IN_SCOPE } from '../src/fixtures/make-certs.js';

const NOT_BEFORE = 1767225600;
const NOT_AFTER = 2082758400;
const CA_NAME = name([[OIDS.o, 'RiftSeal test material'], [OIDS.cn, 'RiftSeal test CA']]);
const chain = (...pems) => Buffer.concat(pems.map((p) => Buffer.from(p)));

/** A leaf with the CA's issuer name and the in-scope SPIFFE SAN, signed by the client's own key (not by the client CA). */
function rogueLeaf() {
  const k = keyMaterial(scalarFromLabel('tls-rogue-chain'));
  const der = buildCertificate({
    serial: 77, issuer: CA_NAME, subject: name([[OIDS.o, 'RiftSeal test material'], [OIDS.cn, 'wl-test-1']]), notBefore: NOT_BEFORE, notAfter: NOT_AFTER,
    subjectKey: k, issuerKey: k, ca: false, eku: [OIDS.clientAuth], san: [{ uri: SPIFFE_IN_SCOPE }],
  });
  return { cert: toPem(der), key: k.pem };
}

async function withServer(fn) {
  const w = makeWorld();
  const s = await startServer(w.iss);
  try { await fn(w, s.port); } finally { await s.close(); }
}

test('client chain: a leaf signed by the client\'s own key, with the CA-signed in-scope certificate appended, is rejected at the TLS level (no HTTP response)', async () => {
  await withServer(async (w, port) => {
    const rogue = rogueLeaf();
    const client = issuerClient({ port, tls: { key: rogue.key, cert: chain(rogue.cert, pem('client-in-scope.cert.pem')), ca: pem('ca.cert.pem') } });
    // TLS 1.3: the server rejects the client certificate after the handshake messages, the client sees the connection reset
    await assert.rejects(() => client.call('POST', '/v1/permit', request(w, seal(w))), (e) => e.code === 'ECONNRESET' && !('status' in e), 'the server resets the connection; there is no HTTP status');
    // control: the CA-signed in-scope certificate with its own key is accepted
    const good = issuerClient({ port, tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });
    assert.equal((await good.call('POST', '/v1/permit', request(w, seal(w)))).status, 200);
  });
});

test('client chain: a CA-signed leaf with another, CA-signed SPIFFE certificate appended: the workload ID is the leaf\'s, the appended certificate is not an identity', async () => {
  await withServer(async (w, port) => {
    // leaf out of scope + appended in scope: E_MANDATE_SCOPE, the appended in-scope SAN is not read
    const outLeaf = issuerClient({ port, tls: { key: pem('client-out-of-scope.key.pem'), cert: chain(pem('client-out-of-scope.cert.pem'), pem('client-in-scope.cert.pem')), ca: pem('ca.cert.pem') } });
    const r = await outLeaf.call('POST', '/v1/permit', request(w, seal(w)));
    assert.equal(r.status, 422);
    assert.equal(r.body.get('code'), 'E_MANDATE_SCOPE');
    // leaf in scope + appended out of scope: issued, the leaf decides
    const inLeaf = issuerClient({ port, tls: { key: pem('client-in-scope.key.pem'), cert: chain(pem('client-in-scope.cert.pem'), pem('client-out-of-scope.cert.pem')), ca: pem('ca.cert.pem') } });
    assert.equal((await inLeaf.call('POST', '/v1/permit', request(w, seal(w)))).status, 200);
  });
});
