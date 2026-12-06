// Covers: no new CONF row; audit-9-f1 (2): the two raw ESP256 signers outside src/cose.js write the low-S form (src/cose.js lowS):
// the runtime signer (src/issuer/github/runtime.js signerOf: Permits, countersignatures, owner objects, the Permit-book head) and
// the software head (src/store/soft/head.js makeHead). 500 signatures from each, none with S above n/2; a receipt signed with the
// runtime signer and a software head pass the JS and the Python verifier (the verifiers are unchanged and take both forms).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encode, decode } from '../src/cbor.js';
import { signWith, verify as coseVerify } from '../src/cose.js';
import { signerOf } from '../src/issuer/github/runtime.js';
import { makeHead, verifySoftHead } from '../src/store/soft/head.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const sOf = (sig) => BigInt(`0x${Buffer.from(sig.subarray(32, 64)).toString('hex')}`);
const RECEIPT_TYP = 'application/vnd.riftseal.receipt.v1+cwt';
const RECEIPT = encode(new Map([[1, 'executor.example'], [7, new Uint8Array(16)], ['package_digest', new Uint8Array(32)], ['outcome', 'REQUEST_DISPATCHED']]));
const bytes = (label, n) => new Uint8Array(Buffer.alloc(n, label));

const head = (signingKey, counter) => makeHead({
  ids: { counterId: 1, chainId: 2 }, counter, chain: bytes(3, 32), prevChain: bytes(4, 32), storeRoot: bytes(5, 32), size: counter,
  writerEpoch: 1, inFlight: null, signingKey,
});

test('audit-9-f1 (2) the runtime signer (signerOf, P-256): 500 signatures, none with S above n/2', () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signer = signerOf(privateKey);
  assert.equal(signer.alg, -9);
  let high = 0;
  for (let i = 0; i < 500; i += 1) {
    const sig = signer.signRaw(new TextEncoder().encode(`m${i}`));
    assert.equal(sig.length, 64);
    if (sOf(sig) > N / 2n) high += 1;
  }
  assert.equal(high, 0);
});

test('audit-9-f1 (2) the software head (makeHead, P-256 executor key): 500 heads, none with S above n/2, each passes verifySoftHead', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let high = 0;
  for (let i = 1; i <= 500; i += 1) {
    const h = head(privateKey, i);
    if (sOf(h.signature) > N / 2n) high += 1;
    assert.equal(verifySoftHead(h, publicKey), true, `head ${i}`);
  }
  assert.equal(high, 0);
});

test('audit-9-f1 (2) a receipt signed with the runtime signer and a software head pass the JS and the Python verifier', (t) => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signer = signerOf(privateKey);
  const receipt = signWith({ alg: signer.alg, kid: signer.kid, typ: RECEIPT_TYP, payload: RECEIPT }, signer.signRaw);
  assert.ok(sOf(decode(receipt)[3]) <= N / 2n);
  assert.deepEqual(Buffer.from(coseVerify(receipt, publicKey, { expectedTyp: RECEIPT_TYP }).payload), Buffer.from(RECEIPT), 'JS COSE verifier');
  const h = head(privateKey, 7);
  assert.ok(sOf(h.signature) <= N / 2n);
  assert.equal(verifySoftHead(h, publicKey), true, 'JS head check');
  const python = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => spawnSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }).status === 0);
  if (!python) { t.diagnostic('audit-9-f1 (2): no Python with the cryptography module here: the Python verifier was not run'); return; }
  const py = [
    'import sys, json', 'sys.path.insert(0, sys.argv[1])', 'from riftseal_verifier.cose import verify, raw_verify',
    'from cryptography.hazmat.primitives.serialization import load_pem_public_key', 'd = json.loads(sys.argv[2])',
    'k = load_pem_public_key(d["pem"].encode())',
    'r = verify(bytes.fromhex(d["receipt"]), k, expected_typ=d["typ"])["payload"].hex()',
    'print(json.dumps([r, raw_verify(-9, bytes.fromhex(d["qd"]), k, bytes.fromhex(d["sig"]))]))',
  ].join('\n');
  const arg = JSON.stringify({
    pem: publicKey.export({ type: 'spki', format: 'pem' }), typ: RECEIPT_TYP, receipt: Buffer.from(receipt).toString('hex'),
    qd: Buffer.from(h.qualifyingData).toString('hex'), sig: Buffer.from(h.signature).toString('hex'),
  });
  // not -I: the interpreter's own site-packages carry the cryptography module (the pattern of test/audit-5-parity.test.js)
  const r = spawnSync(python, ['-c', py, join(ROOT, 'python'), arg], { encoding: 'utf8', cwd: ROOT, env: { PATH: process.env.PATH, PYTHONDONTWRITEBYTECODE: '1' } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), [Buffer.from(RECEIPT).toString('hex'), true], 'the Python verifier: the receipt and the head signature over its qualifyingData');
});
