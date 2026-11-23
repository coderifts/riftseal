// Covers: MIP-CONF-868 (schema-2, MIP 1.2as U-197): the consume leaf record of the offline verifier is the 2.1 consume record, by the
// store writer's own rule. One JS source (src/consume-record.js) serves the store writer (E_SCHEMA) and the verifier
// (E_CONSUME_LEAF_SCHEMA); its field sets and closed enums equal the MIP 2.1 row and the MIP-OBJ-26 / MIP-OBJ-34 texts (read here
// independently of the Python generator) and the generated Python table (python/riftseal_verifier/verifier/consume_record21.py). The
// three proof-consistent golden bundles (conformance/bundles/consume-leaf-record-*) are MALFORMED in both verifiers (parity in
// python/tests/test_parity.py); the texts are pinned here and in python/tests/test_consume_record.py.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decode } from '../src/cbor.js';
import * as rule from '../src/consume-record.js';
import { validateRecord, RecordError, jtiRecord } from '../src/store/soft/record.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { MIP_AR_FILE, MIP_AS_FILE } from '../src/fixtures/mip-pin.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const ticks = (s) => [...s.matchAll(/`([^`]+)`/g)].map((m) => m[1]);

function fromMip(file) {
  const text = read(file);
  const head = '**Consume record and store leaf (CBOR)**';
  const sec = text.slice(text.indexOf(head), text.indexOf('\n**', text.indexOf(head) + head.length));
  const rows = sec.split('\n').filter((l) => /^\| `[a-z_]+` \| `[a-z_]+` \(tstr\) \|/.test(l)).map((l) => l.split('|').slice(1, -1).map((c) => c.trim()));
  const key = (r) => ticks(r[1])[0];
  const desc = (k) => rows.find((r) => key(r) === k)[3];
  const ruleLine = (id) => text.split('\n').find((l) => l.startsWith(`| ${id} | MUST | `));
  const enumOf = (rx, s) => ticks(rx.exec(s)[1]);
  return {
    jti: rows.map(key).filter((k) => k !== 'list_hash'),
    canary: ticks(sec.split('\n').find((l) => l.startsWith('The fields of the `CANARY_IMPORT` leaf:')).split(':')[1].split(';')[0]),
    mutation: enumOf(/`mutation_type` ∈ \{([^}]*)\}/, desc('id')),
    states: enumOf(/the store state `state` ∈ \{([^}]*)\}/, ruleLine('MIP-OBJ-34')),
    outcomes: enumOf(/the receipt `outcome` ∈ \{([^}]*)\}/, ruleLine('MIP-OBJ-34')),
    reasons: enumOf(/the `reason` is from the closed \{([^}]*)\} enum/, ruleLine('MIP-OBJ-26')),
    evidence: enumOf(/on the releasing leaf of (`[^`]+` and of `[^`]+`)/, desc('wire_evidence_hash')),
  };
}

const JS = {
  jti: rule.JTI_KEYS, canary: rule.CANARY_KEYS, mutation: rule.MUTATION_TYPES, states: rule.STATES, outcomes: rule.OUTCOMES,
  reasons: rule.REASONS, evidence: rule.EVIDENCE_REASONS,
};

test('MIP-CONF-868 the one source of the rule: its field sets and enums are the MIP 2.1 consume record row and the MIP-OBJ-26 / MIP-OBJ-34 enums (1.2ar and 1.2as), and the generated Python table', () => {
  for (const f of [MIP_AR_FILE, MIP_AS_FILE]) assert.deepEqual(Object.fromEntries(Object.entries(JS).map(([k, v]) => [k, [...v]])), fromMip(f), f);
  const py = read('python/riftseal_verifier/verifier/consume_record21.py');
  const tuple = (name) => ticks(new RegExp(`^${name} = \\((.*)\\)$`, 'm').exec(py)[1].replace(/'/g, '`'));
  const names = { jti: 'JTI_KEYS', canary: 'CANARY_KEYS', mutation: 'MUTATION_TYPES', states: 'STATES', outcomes: 'OUTCOMES', reasons: 'REASONS', evidence: 'EVIDENCE_REASONS' };
  for (const [k, n] of Object.entries(names)) assert.deepEqual(tuple(n), [...JS[k]], n);
});

test('MIP-CONF-868 the store writer and the verifier share the rule: the store writer throws the E_SCHEMA of the same text', () => {
  const rec = jtiRecord({ jti: new Uint8Array(16).fill(1), type: 'COMMITTED', seq: 1, packageDigest: new Uint8Array(32), bindingIndex: 0, writerEpoch: 1, attemptedAt: 10, timeErrorBound: 120 });
  assert.equal(rule.consumeRecordIssue(rec), null);
  const extra = new Map(rec).set('extra_inner', 1);
  assert.equal(rule.consumeRecordIssue(extra), 'the consume record field set must be the 2.1 row');
  assert.throws(() => validateRecord(extra), (e) => e instanceof RecordError && e.code === 'E_SCHEMA' && e.message === 'E_SCHEMA: the consume record field set must be the 2.1 row');
});

test('MIP-CONF-868 the three proof-consistent golden bundles: MALFORMED, exit 2, the one reason E_CONSUME_LEAF_SCHEMA with the store writer text; the unchanged record passes', () => {
  const cases = [
    ['consume-leaf-record-extra-key', 'the consume record field set must be the 2.1 row'],
    ['consume-leaf-record-missing-outcome', 'the consume record field set must be the 2.1 row'],
    ['consume-leaf-record-reason-not-in-enum', 'reason must be from the closed enum with REJECTED, otherwise null (not_in_enum)'],
  ];
  for (const [name, text] of cases) {
    const b = loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname);
    assert.equal(rule.consumeRecordIssue(decode(decode(b.consumeLeaf).get('record'))), text, name);
    const v = verifyBundle(b);
    assert.equal(v.exitCode, 2, name);
    assert.equal(v.output.receipt_verdict, 'MALFORMED', name);
    assert.deepEqual(v.detail.reasons, [{ object: 'consume-leaf', code: 'E_CONSUME_LEAF_SCHEMA', message: `the consume leaf record is not the 2.1 consume record: ${text} (MIP-VER-30, MIP-OBJ-26)` }], name);
  }
  const ok = verifyBundle(loadBundleDir(new URL('conformance/bundles/consume-leaf-committed/', ROOT).pathname));
  assert.equal(ok.exitCode, 0);
});

test('schema-3: the value a text names is its CBOR type name (bstr, array, map) or the scalar, the same in both verifiers: the eight branches of the Grok schema-2 review (python/tests/test_consume_record.py pins the same strings)', () => {
  const jti = new Uint8Array(16).fill(1);
  const base = (type) => jtiRecord({ jti, type, seq: 1, packageDigest: new Uint8Array(32), bindingIndex: 0, writerEpoch: 1, attemptedAt: 10, timeErrorBound: 120, reason: type === 'REJECTED' ? 'other' : null });
  const withId = (t) => new Map(base('COMMITTED')).set('id', [jti, t, new Uint8Array(8)]);
  const set = (type, k, v) => new Map(base(type)).set(k, v);
  const cases = [
    ['type-unknown-bstr', withId(new Uint8Array([9, 9])), 'unknown mutation_type: bstr'],
    ['type-unknown-array', withId([1, 2]), 'unknown mutation_type: array'],
    ['type-unknown-map', withId(new Map([['a', 1]])), 'unknown mutation_type: map'],
    ['reason-rejected-bstr', set('REJECTED', 'reason', new Uint8Array([3, 3])), 'reason must be from the closed enum with REJECTED, otherwise null (bstr)'],
    ['reason-rejected-array', set('REJECTED', 'reason', [1, 2]), 'reason must be from the closed enum with REJECTED, otherwise null (array)'],
    ['outcome-bstr', set('COMMITTED', 'outcome', new Uint8Array([5, 5])), 'unknown outcome: bstr'],
    ['outcome-array', set('COMMITTED', 'outcome', [1, 2]), 'unknown outcome: array'],
    ['outcome-map', set('COMMITTED', 'outcome', new Map([['a', 1]])), 'unknown outcome: map'],
  ];
  for (const [name, rec, text] of cases) assert.equal(rule.consumeRecordIssue(rec), text, name);
  // the scalars stay themselves
  assert.equal(rule.consumeRecordIssue(set('COMMITTED', 'outcome', 7)), 'unknown outcome: 7');
  assert.equal(rule.consumeRecordIssue(set('COMMITTED', 'outcome', true)), 'unknown outcome: true');
  assert.equal(rule.consumeRecordIssue(set('COMMITTED', 'reason', 'x')), 'reason must be from the closed enum with REJECTED, otherwise null (x)');
});
