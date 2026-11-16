// P2a: conformance/issuer-conf.v1.json (from the 12.9 Component column and the P2 survey breakdown) and the full-record
// golden leaf vector (conformance/vectors/consume-record.v1.leaves.json) with independent recomputation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { issuerConfText, issuerConf } from '../src/fixtures/issuer-conf.js';
import { consumeVectorText } from '../src/fixtures/consume-vector.js';
import { MIP_AS_FILE } from '../src/fixtures/mip-pin.js';
import { mth } from '../src/fixtures/merkle.js';
import { decode } from '../src/cbor.js';
import { validateRecord } from '../src/store/soft/record.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const sha256 = (...p) => createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

test('conformance/issuer-conf.v1.json is derivable from the MIP 1.2ao 12.9 Component column and the P2 survey breakdown (122 issuer, 105 store)', () => {
  assert.equal(read('conformance/issuer-conf.v1.json'), issuerConfText());
  const d = issuerConf();
  assert.deepEqual(d.counts, { issuer: 122, store: 105, p2a: 179, p2b: 23, p3: 25 });
  assert.equal(d.p2a.issuer_stub.length, 82); // 75 + MIP-CONF-800, 801, 803, 804, 805 (MIP 1.2an) + 806, 807 (MIP 1.2ao)
  assert.equal(d.p2a.issuer_soft_store.length, 15);
  assert.equal(d.p2a.store_soft.length, 82); // 80 + MIP-CONF-799, 802
});

test('each of the 179 P2a, 23 P2b and 25 P3 ids has a test whose name starts with the 12.2 id', () => {
  const names = new Set();
  for (const f of readdirSync(new URL('test/', ROOT)).filter((x) => x.endsWith('.test.js'))) {
    for (const m of read(`test/${f}`).matchAll(/test\('(MIP-CONF-\d+)/g)) names.add(m[1]);
  }
  const d = issuerConf();
  const covered = [...d.p2a.issuer_stub, ...d.p2a.issuer_soft_store, ...d.p2a.store_soft, ...d.p2b.store_tpm, ...d.p3.github];
  assert.deepEqual(covered.filter((id) => !names.has(id)), []);
  assert.equal(d.p3.github.length, 25);
});

test('MIP-CONF-799: the full-record golden leaf vector is the current generator output, matches an independent recomputation (leaf, root, head chain), and the final store_root is the one named by the MIP', async () => {
  const text = read('conformance/vectors/consume-record.v1.leaves.json');
  const named = /five records, final `store_root` `([0-9a-f]{64})`, MIP-CONF-799/.exec(read(MIP_AS_FILE));
  assert.ok(named, 'MIP 2.1 names the vector');
  assert.equal(JSON.parse(text).store_root, named[1]);
  assert.equal(text, await consumeVectorText());
  const v = JSON.parse(text);
  const data = v.records.map((r) => fromHex(r.cbor_hex));
  v.records.forEach((r, i) => {
    validateRecord(decode(data[i]));
    assert.equal(Buffer.from(sha256([0x00], data[i])).toString('hex'), r.leaf, `leaf ${r.seq}`);
    assert.equal(Buffer.from(mth(data.slice(0, i + 1))).toString('hex'), r.store_root_after, `root ${r.seq}`);
  });
  assert.equal(v.store_root, v.records.at(-1).store_root_after);
  // the head chain: E_0 = SHA-256(32 × 0 ‖ P), E_k = SHA-256(E_k−1 ‖ SHA-256(store_root_k ‖ writer_epoch 8 bytes))
  const P = sha256(new TextEncoder().encode('MIP head-chain provisioning v1'));
  let e = sha256(new Uint8Array(32), P);
  assert.equal(Buffer.from(e).toString('hex'), v.head_chain[0].chain);
  const epoch = Buffer.alloc(8); epoch.writeBigUInt64BE(BigInt(v.writer_epoch));
  for (const h of v.head_chain.slice(1)) {
    e = sha256(e, sha256(fromHex(h.store_root), epoch));
    assert.equal(Buffer.from(e).toString('hex'), h.chain);
  }
  const states = v.records.map((r) => r.state);
  assert.deepEqual(states, ['ATTEMPTED', 'COMMITTED', 'ATTEMPTED', 'REJECTED', 'COMMITTED']);
  const rejected = decode(data[3]);
  assert.equal(rejected.get('reason'), 'wire_mismatch');
  assert.equal(Buffer.from(rejected.get('wire_evidence_hash')).toString('hex'), Buffer.from(sha256(Buffer.from('riftseal-mip/1.0/input\0'), fromHex(v.wire_evidence_preimage_hex))).toString('hex'));
});
