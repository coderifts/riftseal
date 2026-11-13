// P2a: a conformance/issuer-conf.v1.json (a 12.9 Komponens-oszlopából és a P2-felmérés bontásából) és a teljes rekordú
// arany levél-vektor (conformance/vectors/consume-record.v1.leaves.json) független újraszámolással.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { issuerConfText, issuerConf } from '../src/fixtures/issuer-conf.js';
import { consumeVectorText } from '../src/fixtures/consume-vector.js';
import { mth } from '../src/fixtures/merkle.js';
import { decode } from '../src/cbor.js';
import { validateRecord } from '../src/store/soft/record.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const sha256 = (...p) => createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

test('a conformance/issuer-conf.v1.json a MIP 1.2an 12.9 Komponens-oszlopából és a P2-felmérés bontásából származtatható (118 issuer, 102 store)', () => {
  assert.equal(read('conformance/issuer-conf.v1.json'), issuerConfText());
  const d = issuerConf();
  assert.deepEqual(d.counts, { issuer: 118, store: 102, p2a: 177, deferred_p3: 23, deferred_p2b: 20 });
  assert.equal(d.p2a.issuer_stub.length, 80); // 75 + MIP-CONF-800, 801, 803, 804, 805 (MIP 1.2an)
  assert.equal(d.p2a.issuer_soft_store.length, 15);
  assert.equal(d.p2a.store_soft.length, 82); // 80 + MIP-CONF-799, 802
});

test('a P2a 177 azonosítójának mindegyikéhez tartozik a 12.2 azonosítójával kezdődő nevű teszt, a P3 és a P2b azonosítóihoz nem', () => {
  const names = new Set();
  for (const f of readdirSync(new URL('test/', ROOT)).filter((x) => x.endsWith('.test.js'))) {
    for (const m of read(`test/${f}`).matchAll(/test\('(MIP-CONF-\d+)/g)) names.add(m[1]);
  }
  const d = issuerConf();
  const p2a = [...d.p2a.issuer_stub, ...d.p2a.issuer_soft_store, ...d.p2a.store_soft];
  assert.deepEqual(p2a.filter((id) => !names.has(id)), []);
  assert.deepEqual([...d.deferred.p3_github, ...d.deferred.p2b_tpm].filter((id) => names.has(id)), []);
});

test('MIP-CONF-799: a teljes rekordú arany levél-vektor a generátor mostani kimenete, független újraszámolással egyezik (levél, gyökér, fejlánc), és a végső store_root a MIP által nevezett', async () => {
  const text = read('conformance/vectors/consume-record.v1.leaves.json');
  const named = /öt rekord, a végső `store_root` `([0-9a-f]{64})`, MIP-CONF-799/.exec(read('spec/mip/riftseal-mip-v1.2an.md'));
  assert.ok(named, 'a MIP 2.1 a vektort nevezi');
  assert.equal(JSON.parse(text).store_root, named[1]);
  assert.equal(text, await consumeVectorText());
  const v = JSON.parse(text);
  const data = v.records.map((r) => fromHex(r.cbor_hex));
  v.records.forEach((r, i) => {
    validateRecord(decode(data[i]));
    assert.equal(Buffer.from(sha256([0x00], data[i])).toString('hex'), r.leaf, `levél ${r.seq}`);
    assert.equal(Buffer.from(mth(data.slice(0, i + 1))).toString('hex'), r.store_root_after, `gyökér ${r.seq}`);
  });
  assert.equal(v.store_root, v.records.at(-1).store_root_after);
  // a fejlánc: E_0 = SHA-256(32 × 0 ‖ P), E_k = SHA-256(E_k−1 ‖ SHA-256(store_root_k ‖ writer_epoch 8 bájt))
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
