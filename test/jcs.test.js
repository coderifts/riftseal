// The own examples of RFC 8785 (test/vectors/rfc8785-examples.json, extracted from the live rfc-editor.org text):
// the §3.2.2–3.2.3 sample, the §3.2.4 UTF-8 bytes, the §3.2.3 sorting sample, the 26 number rows of Appendix B; and the strict
// (integer-only) mode that the verifier output uses.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonicalize, canonicalBytes, JcsError } from '../src/jcs.js';

const V = JSON.parse(readFileSync(new URL('./vectors/rfc8785-examples.json', import.meta.url), 'utf8'));
const full = { integersOnly: false };
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof JcsError) return e.code; throw e; } return null; };

test('RFC 8785 §3.2.2–3.2.4: the canonical UTF-8 bytes of the sample', () => {
  const out = canonicalBytes(JSON.parse(V.sample.input_json), full);
  assert.equal(Buffer.from(out).toString('hex'), V.utf8.hex);
});

test('RFC 8785 §3.2.3: sorting of property names by UTF-16', () => {
  // the order is measured in the output text (JSON.parse would move the integer-like "1" key to the front)
  const text = canonicalize(V.sorting.values, full);
  const positions = V.sorting.expected_order.map((s) => text.indexOf(JSON.stringify(s)));
  assert.deepEqual([...positions].sort((a, b) => a - b), positions);
});

test(`RFC 8785 Appendix B: ${V.number_samples.length} number rows`, () => {
  assert.equal(V.number_samples.length, 26);
  for (const s of V.number_samples) {
    const n = Buffer.from(s.ieee754, 'hex').readDoubleBE(0);
    if (s.json === null) assert.equal(code(() => canonicalize(n, full)), 'E_NUMBER', s.comment);
    else assert.equal(canonicalize(n, full), s.json, s.ieee754);
  }
});

test('strict mode: the verifier output serializes only safe integers', () => {
  assert.equal(canonicalize({ b: 1, a: [0, -0, 9007199254740991] }), '{"a":[0,0,9007199254740991],"b":1}');
  assert.equal(code(() => canonicalize(4.5)), 'E_NUMBER');
  assert.equal(code(() => canonicalize(9007199254740992)), 'E_NUMBER');
  assert.equal(code(() => canonicalize(JSON.parse(V.sample.input_json))), 'E_NUMBER');
});

test('lone surrogate and non-JSON value: error', () => {
  assert.equal(code(() => canonicalize('\udead')), 'E_SURROGATE');
  assert.equal(code(() => canonicalize({ a: undefined })), 'E_TYPE');
  assert.equal(code(() => canonicalize(new Map())), 'E_TYPE');
});
