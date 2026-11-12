// RFC 8785 saját példái (test/vectors/rfc8785-examples.json, az élő rfc-editor.org szövegből kivonva):
// §3.2.2–3.2.3 minta, §3.2.4 UTF-8 bájtok, §3.2.3 rendezési minta, B függelék 26 számsora; és a szigorú
// (csak egész) mód, amelyet a verifier-kimenet használ.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonicalize, canonicalBytes, JcsError } from '../src/jcs.js';

const V = JSON.parse(readFileSync(new URL('./vectors/rfc8785-examples.json', import.meta.url), 'utf8'));
const full = { integersOnly: false };
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof JcsError) return e.code; throw e; } return null; };

test('RFC 8785 §3.2.2–3.2.4: a minta kanonikus UTF-8 bájtjai', () => {
  const out = canonicalBytes(JSON.parse(V.sample.input_json), full);
  assert.equal(Buffer.from(out).toString('hex'), V.utf8.hex);
});

test('RFC 8785 §3.2.3: a tulajdonságnevek UTF-16 szerinti rendezése', () => {
  // a sorrendet a kimeneti szövegben mérjük (a JSON.parse az egész-alakú "1" kulcsot előre venné)
  const text = canonicalize(V.sorting.values, full);
  const positions = V.sorting.expected_order.map((s) => text.indexOf(JSON.stringify(s)));
  assert.deepEqual([...positions].sort((a, b) => a - b), positions);
});

test(`RFC 8785 B függelék: ${V.number_samples.length} számsor`, () => {
  assert.equal(V.number_samples.length, 26);
  for (const s of V.number_samples) {
    const n = Buffer.from(s.ieee754, 'hex').readDoubleBE(0);
    if (s.json === null) assert.equal(code(() => canonicalize(n, full)), 'E_NUMBER', s.comment);
    else assert.equal(canonicalize(n, full), s.json, s.ieee754);
  }
});

test('szigorú mód: a verifier-kimenet csak biztonságos egészt sorosít', () => {
  assert.equal(canonicalize({ b: 1, a: [0, -0, 9007199254740991] }), '{"a":[0,0,9007199254740991],"b":1}');
  assert.equal(code(() => canonicalize(4.5)), 'E_NUMBER');
  assert.equal(code(() => canonicalize(9007199254740992)), 'E_NUMBER');
  assert.equal(code(() => canonicalize(JSON.parse(V.sample.input_json))), 'E_NUMBER');
});

test('magányos surrogate és nem JSON-érték: hiba', () => {
  assert.equal(code(() => canonicalize('\udead')), 'E_SURROGATE');
  assert.equal(code(() => canonicalize({ a: undefined })), 'E_TYPE');
  assert.equal(code(() => canonicalize(new Map())), 'E_TYPE');
});
