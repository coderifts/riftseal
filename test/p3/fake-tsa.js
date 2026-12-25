// semakor-a-4 (T4b): a loopback RFC 3161 TSA for the hosted runtime tests (no network beyond 127.0.0.1). It reads the TimeStampReq
// (src/issuer/github/tsa-client.js timeStampReq), signs a token with the fixture builder (src/fixtures/tsa-build.js) and the conformance
// test TSA key (conformance/keys/anchor-tsa.esp256.json, the policy's tsa element in the fixture policy), and answers a TimeStampResp.
// The options make the faults of the tests: another signer, another nonce, a refused status, another HTTP status, and (release-021-1)
// a reply of the test's own bytes in place of the TimeStampResp, and (semakor-b-2) `token`, more options of the token builder (src/fixtures/
// tsa-build.js: signerKey, sid, iasCertificate, certificates).
import { createServer } from 'node:http';
import { parse, sequence, integer, octets } from '../../src/der.js';
import { buildTsaToken } from '../../src/fixtures/tsa-build.js';
import { seq, int } from '../../src/fixtures/der-write.js';

/** @param o { now () => s, signer ('anchorTsa'), nonce (n) => n, status (0), http (200), reply (null: the TimeStampResp), token ({}: more buildTsaToken options) } @returns { url, requests, close } */
export async function fakeTsa(keys, { now, signer = 'anchorTsa', nonce = (n) => n, status = 0, http = 200, reply: given = null, token: more = {} } = {}) {
  const requests = [];
  const server = createServer((req, res) => {
    const parts = [];
    req.on('data', (c) => parts.push(c));
    req.on('end', () => {
      const body = new Uint8Array(Buffer.concat(parts));
      const r = sequence(parse(body));
      const imprint = octets(sequence(r[1])[1]);
      const n = integer(r[2]);
      requests.push({ type: req.headers['content-type'], imprint, nonce: n });
      const token = buildTsaToken(keys, null, { signer, imprint, genTime: now(), nonce: nonce(n), ...more });
      const reply = given ?? (status === 0 ? seq(seq(int(0)), token) : seq(seq(int(status))));
      res.writeHead(http, { 'content-type': 'application/timestamp-reply' });
      res.end(Buffer.from(reply));
    });
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  return { url: `http://127.0.0.1:${server.address().port}/tsa`, requests, close: () => new Promise((done) => { server.close(done); server.closeAllConnections(); }) };
}
