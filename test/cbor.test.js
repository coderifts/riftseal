import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { encode, decode, CborError } from '../src/cbor.js';

const hex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const A = JSON.parse(readFileSync(new URL('./vectors/rfc8949-appendix-a.json', import.meta.url), 'utf8'));

// Expected values of the supported rows of RFC 8949 Appendix A (the index is the fixture row number).
const big = (s) => BigInt(s);
const EXPECTED = new Map([
  [0, 0], [1, 1], [2, 10], [3, 23], [4, 24], [5, 25], [6, 100], [7, 1000], [8, 1000000], [9, 1000000000000],
  [10, big('18446744073709551615')], [12, big('-18446744073709551616')],
  [14, -1], [15, -10], [16, -100], [17, -1000],
  [40, false], [41, true], [42, null],
  [52, new Uint8Array(0)], [53, hex('01020304')],
  [54, ''], [55, 'a'], [56, 'IETF'], [57, '"\\'], [58, 'ü'], [59, '水'], [60, '𐅑'],
  [61, []], [62, [1, 2, 3]], [63, [1, [2, 3], [4, 5]]],
  [64, Array.from({ length: 25 }, (_, i) => i + 1)],
  [65, new Map()], [66, new Map([[1, 2], [3, 4]])], [67, new Map([['a', 1], ['b', [2, 3]]])],
  [68, ['a', new Map([['b', 'c']])]],
  [69, new Map([['a', 'A'], ['b', 'B'], ['c', 'C'], ['d', 'D'], ['e', 'E']])],
]);

test('RFC 8949 Appendix A: the 37 supported rows byte for byte (encoding and decoding)', () => {
  const supported = A.rows.filter((r) => r.supported);
  assert.equal(supported.length, 37);
  for (const r of supported) {
    assert.ok(EXPECTED.has(r.index), `expected value missing: ${r.index} ${r.diag}`);
    const want = EXPECTED.get(r.index);
    assert.equal(toHex(encode(want)), r.hex, `encoding: ${r.diag}`);
    assert.deepEqual(decode(hex(r.hex)), want, `decoding: ${r.diag}`);
  }
});

test('RFC 8949 Appendix A: the decoder rejects the 44 unsupported rows (float, tag, simple, undefined, indefinite length)', () => {
  const rest = A.rows.filter((r) => !r.supported);
  assert.equal(rest.length, 44);
  const codes = { float: 'E_FLOAT', tag: 'E_TAG', simple: 'E_SIMPLE', undefined: 'E_SIMPLE', indefinite: 'E_INDEFINITE' };
  for (const r of rest) {
    assert.throws(() => decode(hex(r.hex)), (e) => e instanceof CborError && e.code === codes[r.reason], `${r.diag} (${r.reason})`);
  }
});

const rejects = (h, code) => assert.throws(() => decode(hex(h)), (e) => e instanceof CborError && e.code === code, h);

test('non-shortest length encoding: rejected', () => {
  rejects('1817', 'E_NON_PREFERRED');            // 23 in one extra byte
  rejects('190017', 'E_NON_PREFERRED');          // 23 in two bytes
  rejects('1a0000ffff', 'E_NON_PREFERRED');      // 65535 in four bytes
  rejects('1b00000000ffffffff', 'E_NON_PREFERRED');
  rejects('580161', 'E_NON_PREFERRED');          // bstr length 1 in one extra byte
  rejects('790001' + '61', 'E_NON_PREFERRED');   // tstr length 1 in two bytes
  rejects('980100', 'E_NON_PREFERRED');          // array length 1
  rejects('b8010000', 'E_NON_PREFERRED');        // map length 1
});

test('map: duplicate key and non-bytewise-lexicographic order rejected', () => {
  rejects('a201020103', 'E_DUPLICATE_KEY');      // {1: 2, 1: 3}
  rejects('a203040102', 'E_KEY_ORDER');          // {3: 4, 1: 2}
  rejects('a2616201616102', 'E_KEY_ORDER');      // {"b": 1, "a": 2}
  rejects('a2616101206102', 'E_KEY_ORDER');      // {"a": 1, -1: …}: the integer (0x20) sorts before the text (0x61)
  rejects('a1f401', 'E_KEY_TYPE');               // bool key
  rejects('a1400a', 'E_KEY_TYPE');               // bstr key
});

test('tag, float, simple, undefined, break, indefinite length: rejected', () => {
  rejects('c11a514b67b0', 'E_TAG');
  rejects('d2840a', 'E_TAG');                    // tag 18
  rejects('f93c00', 'E_FLOAT');
  rejects('f7', 'E_SIMPLE');
  rejects('f0', 'E_SIMPLE');
  rejects('ff', 'E_INDEFINITE');
  rejects('9fff', 'E_INDEFINITE');
  rejects('5f42010243030405ff', 'E_INDEFINITE');
  rejects('bf6161 01ff'.replace(' ', ''), 'E_INDEFINITE');
  rejects('1c', 'E_RESERVED');
});

test('UTF-8 validity, truncated input, trailing extra bytes', () => {
  rejects('62c328', 'E_UTF8');                   // invalid UTF-8 continuation byte
  rejects('63eda080', 'E_UTF8');                 // surrogate encoded in UTF-8 (CESU)
  rejects('62c0af', 'E_UTF8');                   // overlong form
  rejects('1a0001', 'E_TRUNCATED');
  rejects('8301', 'E_TRUNCATED');
  rejects('0001', 'E_TRAILING');
});

test('the encoder does not produce a form that is not allowed', () => {
  const throwsCode = (v, code) => assert.throws(() => encode(v), (e) => e instanceof CborError && e.code === code);
  throwsCode(1.5, 'E_TYPE');
  throwsCode(Number.MAX_SAFE_INTEGER + 2, 'E_TYPE');
  throwsCode(undefined, 'E_TYPE');
  throwsCode('\ud800', 'E_UTF8');
  throwsCode(new Map([[1, 'a'], [1n, 'b']]), 'E_DUPLICATE_KEY');
  throwsCode(new Map([[true, 1]]), 'E_KEY_TYPE');
  throwsCode(1n << 64n, 'E_RANGE');
  throwsCode(-(1n << 64n) - 1n, 'E_RANGE');
  // key order follows the encoded bytes: integer keys before text, shorter before longer
  assert.equal(toHex(encode(new Map([['b', 1], [10, 2], ['a', 3], [-1, 4], [100, 5]]))), 'a50a0218640520046161036162' + '01');
});

test('round trip: the decoded value re-encoded is byte-identical', () => {
  const v = new Map([[1, -19], [4, hex('00'.repeat(32))], [16, 'application/vnd.riftseal.permit.v1+cwt'], ['x', [null, true, false, '', new Uint8Array(0)]]]);
  const b = encode(v);
  assert.equal(toHex(encode(decode(b))), toHex(b));
});
