import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DIGEST_KINDS, prefix, digest, WIRE_ID } from '../src/digest.js';

const toHex = (b) => Buffer.from(b).toString('hex');
import { MIP_AQ_FILE } from '../src/fixtures/mip-pin.js';

const MIP = readFileSync(new URL(`../${MIP_AQ_FILE}`, import.meta.url), 'utf8');
// MIP 1.2aq U-123: a `dsn` fajta új; a golden prefix-vektor (bájtra változatlan) az 1.2ao 16 fajtáját fedi, a `dsn`-t a MIP-CONF-850 méri
const AQ_KINDS = ['dsn'];
const VECTOR = JSON.parse(readFileSync(new URL('../conformance/vectors/digest-prefix.v1.json', import.meta.url), 'utf8'));

test('a digestfajták listája azonos a MIP 2.2 táblájával (sorrend is), a kivétel-sorok nincsenek benne', () => {
  const sec = MIP.slice(MIP.indexOf('### 2.2'), MIP.indexOf('**Kivételek'));
  const fromMip = [...sec.matchAll(/`riftseal-mip\/1\.0\/([a-z-]+)`/g)].map((m) => m[1]);
  assert.deepEqual([...DIGEST_KINDS], fromMip);
  assert.equal(DIGEST_KINDS.length, 17);
});

test('minden prefix bájtsora: ASCII "riftseal-mip/1.0/<fajta>" és egyetlen 0x00', () => {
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

test('arany vektor conformance/vectors/digest-prefix.v1.json (Python hashlib-bal számolva): bájtra egyezik', () => {
  assert.deepEqual(VECTOR.cases.map((c) => c.kind), DIGEST_KINDS.filter((k) => !AQ_KINDS.includes(k)));
  for (const c of VECTOR.cases) {
    assert.equal(toHex(prefix(c.kind)), c.prefix_hex, c.name);
    assert.equal(toHex(digest(c.kind, new Uint8Array(Buffer.from(c.preimage_hex, 'hex')))), c.digest_hex, c.name);
  }
});

test('a prefix domén-szeparál: ugyanaz a preimage más fajtán más digest', () => {
  const pre = new TextEncoder().encode('abc');
  const all = new Set(DIGEST_KINDS.map((k) => toHex(digest(k, pre))));
  assert.equal(all.size, DIGEST_KINDS.length);
});
