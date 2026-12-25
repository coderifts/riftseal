// The src/der.js DER reader with own vectors (RFC 3161 and RFC 5652 give only ASN.1, no byte examples; measured in the
// P1-4 report): element types, explicit and implicit tags, rejection of non-DER forms, and reading back an RFC 3161 §2.4.2
// TSTInfo structure (encoded with the fixture DER writer).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse, sequence, set, explicit, expect, integer, oid, octets, bitString, boolean, nul, time, DerError, TAG, MAX_DEPTH } from '../src/der.js';
import { seq, setOf, octet, ctx, int, oid as woid, genTime } from '../src/fixtures/der-write.js';

const h = (s) => new Uint8Array(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof DerError) return e.code; throw e; } return null; };

test('INTEGER: 0, 127, 128, 256, −1, −129 and a 160-bit value', () => {
  assert.equal(integer(parse(h('020100'))), 0n);
  assert.equal(integer(parse(h('02017f'))), 127n);
  assert.equal(integer(parse(h('02020080'))), 128n);
  assert.equal(integer(parse(h('02020100'))), 256n);
  assert.equal(integer(parse(h('0201ff'))), -1n);
  assert.equal(integer(parse(h('0202ff7f'))), -129n);
  const big = (1n << 159n) + 5n;
  assert.equal(integer(parse(int(big))), big);
});

test('OID: 1.2.840.113549.1.7.2, 2.16.840.1.101.3.4.2.1, 1.3.101.112, 2.999.1', () => {
  assert.equal(oid(parse(h('06092a864886f70d010702'))), '1.2.840.113549.1.7.2');
  for (const o of ['2.16.840.1.101.3.4.2.1', '1.3.101.112', '2.999.1', '1.2.840.10045.4.3.2']) assert.equal(oid(parse(woid(o))), o);
});

test('OCTET STRING, BIT STRING, BOOLEAN, NULL, long length field', () => {
  assert.deepEqual([...octets(parse(h('0403010203')))], [1, 2, 3]);
  assert.deepEqual(bitString(parse(h('030300ff00'))), { unused: 0, bytes: h('ff00') });
  assert.equal(boolean(parse(h('0101ff'))), true);
  assert.equal(boolean(parse(h('010100'))), false);
  assert.equal(nul(parse(h('0500'))), null);
  const long = new Uint8Array(200).fill(7);
  assert.equal(octets(parse(octet(long))).length, 200);
  assert.equal(parse(octet(long)).bytes[1], 0x81);
});

test('GeneralizedTime and UTCTime → Unix seconds', () => {
  assert.equal(time(parse(genTime(1794355200))), 1794355200);
  assert.equal(time(parse(new Uint8Array([0x18, 15, ...Buffer.from('20261111000000Z')]))), 1794355200);
  assert.equal(time(parse(new Uint8Array([0x17, 13, ...Buffer.from('261111000000Z')]))), 1794355200);
  assert.equal(time(parse(new Uint8Array([0x18, 17, ...Buffer.from('20261111000000.5Z')]))), 1794355200);
});

test('SEQUENCE, SET, explicit [0] and implicit [0]', () => {
  const tree = parse(seq(int(1), setOf(int(2)), ctx(0, int(3)), ctx(0, h('aa'), false)));
  const [a, b, c, d] = sequence(tree);
  assert.equal(integer(a), 1n);
  assert.equal(integer(set(b)[0]), 2n);
  assert.equal(integer(explicit(c, 0)), 3n);
  assert.deepEqual([...expect(d, 0, { cls: 'context', constructed: false }).value], [0xaa]);
});

test('non-DER form rejected: indefinite, non-minimal length, non-minimal INTEGER, bad BOOLEAN, trailing bytes, overrun', () => {
  assert.equal(code(() => parse(h('3080020100 0000'))), 'E_DER_INDEFINITE');
  assert.equal(code(() => parse(h('04810101'))), 'E_DER_LENGTH');
  assert.equal(code(() => parse(h('0482000101'))), 'E_DER_LENGTH');
  assert.equal(code(() => integer(parse(h('0202007f')))), 'E_DER_INTEGER');
  assert.equal(code(() => integer(parse(h('0202ff80')))), 'E_DER_INTEGER');
  assert.equal(code(() => boolean(parse(h('010101')))), 'E_DER_BOOLEAN');
  assert.equal(code(() => parse(h('02010000'))), 'E_DER_TRAILING');
  assert.equal(code(() => parse(h('3004020100'))), 'E_DER_TRUNCATED');
  assert.equal(integer(sequence(parse(h('3003020100')))[0]), 0n);
  assert.equal(code(() => parse(h('300402030101'))), 'E_DER_TRUNCATED');
  assert.equal(code(() => oid(parse(h('06028001')))), 'E_DER_OID');
  assert.equal(code(() => bitString(parse(h('030201ff')))), 'E_DER_BITSTRING');
  assert.equal(code(() => time(parse(new Uint8Array([0x18, 17, ...Buffer.from('20261111000000.0Z')])))), 'E_DER_TIME');
  assert.equal(code(() => time(parse(new Uint8Array([0x18, 15, ...Buffer.from('20260230000000Z')])))), 'E_DER_TIME');
  assert.equal(code(() => expect(parse(h('020100')), TAG.SEQUENCE)), 'E_DER_UNEXPECTED');
});

// release-021-1: the nesting limit (src/der.js MAX_DEPTH, 32): 32 nested SEQUENCEs are read, 33 are refused with E_DER_UNEXPECTED
const nested = (levels) => { let b = seq(); for (let i = 1; i < levels; i += 1) b = seq(b); return b; };
const levels = (n) => (n.children?.length ? 1 + levels(n.children[0]) : 1);

test('nesting limit: 32 nested SEQUENCEs read, 33 refused (E_DER_UNEXPECTED), 5000 refused', () => {
  assert.equal(MAX_DEPTH, 32);
  assert.equal(levels(parse(nested(32))), 32);
  assert.equal(code(() => parse(nested(33))), 'E_DER_UNEXPECTED');
  assert.throws(() => parse(nested(33)), /nesting deeper than 32 levels/);
  // a deep input built by hand (its length fields grow): refused at level 33, not read further
  let deep = Uint8Array.of(0x30, 0x00);
  for (let i = 1; i < 5000; i += 1) deep = seq(deep);
  assert.equal(code(() => parse(deep)), 'E_DER_UNEXPECTED');
});

test('RFC 3161 §2.4.2 TSTInfo structure: version, policy, messageImprint, serialNumber, genTime read back', () => {
  const imprint = new Uint8Array(32).fill(0x11);
  const der = seq(int(1), woid('2.999.1'), seq(seq(woid('2.16.840.1.101.3.4.2.1')), octet(imprint)), int(42), genTime(1794355400));
  const [v, policy, mi, serial, gt] = sequence(parse(der));
  assert.equal(integer(v), 1n);
  assert.equal(oid(policy), '2.999.1');
  const [alg, hashed] = sequence(mi);
  assert.equal(oid(sequence(alg)[0]), '2.16.840.1.101.3.4.2.1');
  assert.deepEqual(octets(hashed), imprint);
  assert.equal(integer(serial), 42n);
  assert.equal(time(gt), 1794355400);
});
