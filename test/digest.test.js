import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DIGEST_KINDS, prefix, digest, WIRE_ID } from '../src/digest.js';

const toHex = (b) => Buffer.from(b).toString('hex');
import { MIP_AS_FILE } from '../src/fixtures/mip-pin.js';

// MIP 1.2as: the 2.2 table of the current English edition
const MIP = readFileSync(new URL(`../${MIP_AS_FILE}`, import.meta.url), 'utf8');
// MIP 1.2aq U-123: the `dsn` kind is new; the golden prefix vector (byte-unchanged) covers the 16 kinds of 1.2ao, `dsn` is measured by MIP-CONF-850
const AQ_KINDS = ['dsn'];
const VECTOR = JSON.parse(readFileSync(new URL('../conformance/vectors/digest-prefix.v1.json', import.meta.url), 'utf8'));

test('the list of digest kinds equals the MIP 2.2 table (order included), the exception rows are not in it', () => {
  const sec = MIP.slice(MIP.indexOf('### 2.2'), MIP.indexOf('**Exceptions'));
  const fromMip = [...sec.matchAll(/`riftseal-mip\/1\.0\/([a-z-]+)`/g)].map((m) => m[1]);
  assert.deepEqual([...DIGEST_KINDS], fromMip);
  assert.equal(DIGEST_KINDS.length, 17);
});

test('the bytes of every prefix: ASCII "riftseal-mip/1.0/<kind>" and a single 0x00', () => {
  for (const kind of DIGEST_KINDS) {
    const p = prefix(kind);
    const s = `${WIRE_ID}/${kind}`;
    assert.equal(p.length, s.length + 1);
    assert.equal(p[p.length - 1], 0x00);
    assert.equal(Buffer.from(p.subarray(0, -1)).toString('ascii'), s);
    assert.ok(!p.subarray(0, -1).includes(0x00));
  }
  assert.throws(() => prefix('kid'));
});

test('golden vector conformance/vectors/digest-prefix.v1.json (computed with Python hashlib): byte-identical', () => {
  assert.deepEqual(VECTOR.cases.map((c) => c.kind), DIGEST_KINDS.filter((k) => !AQ_KINDS.includes(k)));
  for (const c of VECTOR.cases) {
    assert.equal(toHex(prefix(c.kind)), c.prefix_hex, c.name);
    assert.equal(toHex(digest(c.kind, new Uint8Array(Buffer.from(c.preimage_hex, 'hex')))), c.digest_hex, c.name);
  }
});

test('the prefix separates domains: the same preimage under another kind gives another digest', () => {
  const pre = new TextEncoder().encode('abc');
  const all = new Set(DIGEST_KINDS.map((k) => toHex(digest(k, pre))));
  assert.equal(all.size, DIGEST_KINDS.length);
});
