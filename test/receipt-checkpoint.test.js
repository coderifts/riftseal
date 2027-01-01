// Covers: MIP-CONF-910, MIP-CONF-911 (semakor-a-4, T4a, MIP-PROTO-49), MIP-CONF-913, MIP-CONF-914 (T4b, MIP-PROTO-50), the units: the
// signed receipt-chain checkpoint record (src/issuer/github/receipt-checkpoint.js): its message, its chain and signature, the start's
// check against the receipt chain (a changed line stops it; a record one checkpoint behind or missing is continued); and the RFC 3161
// client (src/issuer/github/tsa-client.js) against a loopback TSA: a token over the imprint with the request's nonce, checked with the
// verifier's reader; an unreachable TSA, another signer, another nonce and a refused status give no token. The hosted runs are in
// test/github-runtime-3.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { openReceiptCheckpoints, readCheckpoints, checkpointMessage, checkpointDigest, pinHeadOf, RECEIPT_CHECKPOINTS_FILE, CHECKPOINT_FORMAT } from '../src/issuer/github/receipt-checkpoint.js';
import { requestToken, imprintOf, E_TSA_UNAVAILABLE } from '../src/issuer/github/tsa-client.js';
import { signerOf } from '../src/issuer/github/runtime.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { M } from '../src/fixtures/build.js';
import { verifyTsaToken } from '../src/anchor-tsa.js';
import { fakeTsa } from './p3/fake-tsa.js';

const K = loadKeys();
const issuer = signerOf(K.issuer.privateKey);
const head = (n) => Buffer.from(`${n}`.padStart(64, '0')).toString('hex').slice(0, 64);
const lines = (dir) => readFileSync(join(dir, RECEIPT_CHECKPOINTS_FILE), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const withDir = (fn) => { const dir = mkdtempSync(join(tmpdir(), 'rs-cp-')); try { return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); } };

test('MIP-CONF-910 a checkpoint after every receipt: receipt_count, chain_head, prev_checkpoint (the previous message\'s SHA-256, zeros first), issued_at, the issuer\'s signature over the domain-separated message; the record reads back verified and its last line is the pin head', () => withDir((dir) => {
  const cp = openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain: { seq: 0, previousCoreDigest: null, lastIat: null } });
  for (const n of [1, 2, 3]) cp.append({ receiptCount: n, chainHead: head(n), issuedAt: 1000 + n });
  const got = readCheckpoints(join(dir, RECEIPT_CHECKPOINTS_FILE), [issuer.publicKey]);
  assert.deepEqual(got.map((c) => [c.format, c.receipt_count, c.chain_head, c.issued_at]), [1, 2, 3].map((n) => [CHECKPOINT_FORMAT, n, head(n), 1000 + n]));
  assert.equal(got[0].prev_checkpoint, '0'.repeat(64));
  assert.equal(got[1].prev_checkpoint, checkpointDigest(got[0]));
  assert.ok(checkpointMessage(got[2]).toString('utf8').startsWith('riftseal receipt-chain checkpoint\u0000["riftseal-receipt-checkpoint/1",3,'));
  assert.deepEqual(pinHeadOf(got[2]), { receipt_seq: 2, receipt_digest: head(3), as_of: 1003 });
  // the start over this record and a chain at its head: nothing appended
  const again = openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain: { seq: 3, previousCoreDigest: head(3), lastIat: 1003 } });
  assert.equal(again.lines.length, 3);
}));

test('MIP-CONF-911 a changed record stops the start (E_RECEIPT_CHECKPOINT): a field, the prev_checkpoint chain, the signature, a record ahead of or behind the chain by more than one; one checkpoint behind (a stop after the chain record) and a missing record are continued from the last receipt\'s iat', () => withDir((dir) => {
  const file = join(dir, RECEIPT_CHECKPOINTS_FILE);
  const cp = openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain: { seq: 0, previousCoreDigest: null, lastIat: null } });
  for (const n of [1, 2]) cp.append({ receiptCount: n, chainHead: head(n), issuedAt: 1000 + n });
  const good = readFileSync(file, 'utf8');
  const refuses = (text, chain, re) => {
    writeFileSync(file, text);
    assert.throws(() => openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain }), (e) => e.code === 'E_RECEIPT_CHECKPOINT' && re.test(e.message), re.source);
  };
  const at2 = { seq: 2, previousCoreDigest: head(2), lastIat: 1002 };
  const [l1, l2] = good.trim().split('\n').map((l) => JSON.parse(l));
  const text = (...ls) => `${ls.map((l) => JSON.stringify(l)).join('\n')}\n`;
  refuses(text(l1, { ...l2, issued_at: 9 }), at2, /signature is not the issuer's/);
  refuses(text(l1, { ...l2, prev_checkpoint: '1'.repeat(64) }), at2, /prev_checkpoint is not the digest/);
  refuses(text({ ...l1, signature: l1.signature.replace(/^./, (c) => (c === '0' ? '1' : '0')) }, l2), at2, /signature is not the issuer's/);
  refuses(text(l2), at2, /prev_checkpoint is not the digest/);
  refuses(good.slice(0, -1), at2, /not complete/);
  refuses(good, { seq: 4, previousCoreDigest: head(4), lastIat: 1004 }, /does not match the receipt chain/);
  refuses(good, { seq: 0, previousCoreDigest: null, lastIat: null }, /names 2 receipt\(s\), the receipt chain none/);
  // a signer other than the issuer
  writeFileSync(file, good);
  assert.throws(() => readCheckpoints(file, [signerOf(K.executor.privateKey).publicKey]), (e) => e.code === 'E_RECEIPT_CHECKPOINT');
  // one behind: continued with the receipt's iat
  writeFileSync(file, text(l1));
  const logged = [];
  const cont = openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain: at2, log: (m) => logged.push(m) });
  assert.deepEqual([cont.lines.length, cont.head().receipt_count, cont.head().issued_at], [2, 2, 1002]);
  assert.match(logged[0], /the checkpoint of receipt 1 was missing/);
  // missing: begins at the head
  rmSync(file);
  const begun = openReceiptCheckpoints({ storeDir: dir, signer: issuer, chain: at2, log: (m) => logged.push(m) });
  assert.deepEqual([begun.lines.length, begun.head().prev_checkpoint], [1, '0'.repeat(64)]);
  assert.match(logged[1], /no checkpoint record; it begins at the current head \(receipt 1\)/);
}));

const SIG = new Uint8Array(64).fill(7);
const sources = [M([['kind', 'tsa'], ['name', 'tsa-test'], ['public_key', K.anchorTsa.coseKey]])];
const closedPort = () => new Promise((done) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); }); });

test('MIP-CONF-913 the RFC 3161 client: a TimeStampReq (application/timestamp-query, SHA-256 imprint of the signature field, a nonce) to the loopback TSA; the token carries the request\'s nonce and verifies with the verifier\'s reader against the policy\'s tsa key', async () => {
  const tsa = await fakeTsa(K, { now: () => 1794355300 });
  try {
    const token = await requestToken({ url: tsa.url, signatureField: SIG, anchorSources: sources });
    assert.equal(tsa.requests.length, 1);
    assert.equal(tsa.requests[0].type, 'application/timestamp-query');
    assert.deepEqual(Buffer.from(tsa.requests[0].imprint), Buffer.from(imprintOf(SIG)));
    assert.equal(verifyTsaToken(token, SIG, sources).time, 1794355300);
  } finally { await tsa.close(); }
});

test('MIP-CONF-914 no token from the RFC 3161 client: no URL, an unreachable TSA, a refused status, another HTTP status (E_TSA_UNAVAILABLE), another nonce (E_TSA_UNAVAILABLE), another signer (the verifier\'s E_ANCHOR_SOURCE)', async () => {
  const fails = async (o, code, re) => {
    await assert.rejects(requestToken({ signatureField: SIG, anchorSources: sources, ...o }), (e) => e.code === code && re.test(e.message), `${code} ${re.source}`);
  };
  await fails({ url: null }, E_TSA_UNAVAILABLE, /names no TSA URL/);
  await fails({ url: `http://127.0.0.1:${await closedPort()}/tsa` }, E_TSA_UNAVAILABLE, /cannot be reached/);
  for (const [o, code, re] of [[{ status: 2 }, E_TSA_UNAVAILABLE, /did not grant the token \(PKIStatus 2\)/], [{ http: 500 }, E_TSA_UNAVAILABLE, /answered HTTP 500/],
    [{ nonce: (n) => n + 1n }, E_TSA_UNAVAILABLE, /nonce is not the request's/], [{ signer: 'def18' }, 'E_ANCHOR_SOURCE', /does not verify/]]) {
    const tsa = await fakeTsa(K, { now: () => 1794355300, ...o });
    try { await fails({ url: tsa.url }, code, re); } finally { await tsa.close(); }
  }
});

test('fix-041 the RFC 3161 client has a whole deadline from the request\'s start beside the inactivity limit: a loopback TSA that sends one byte every 50 ms and never ends the reply is E_TSA_UNAVAILABLE after timeoutMs, not held open by its trickle', async () => {
  const server = createHttpServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'content-type': 'application/timestamp-reply' });
    const tick = setInterval(() => res.write(Buffer.from([0x30])), 50);
    res.on('close', () => clearInterval(tick));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const t0 = Date.now();
    await assert.rejects(requestToken({ url: `http://127.0.0.1:${port}/tsa`, signatureField: SIG, anchorSources: sources, timeoutMs: 400 }),
      (e) => e.code === E_TSA_UNAVAILABLE && /no complete reply within 400 ms of the request's start/.test(e.message));
    const took = Date.now() - t0;
    assert.ok(took >= 380 && took < 2000, `${took} ms`);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
});
