// A P1-3 verifier: minden conformance/bundles/<név>/ eset a kézzel rögzített várt eredménnyel (expect.json); a
// valid.v1 JCS-kimenete a verifier-output.v1.json arany fájl; az 5.1 kimenet alakja (MIP-CONF-796); a receipt-mag
// és a Permit mezőnkénti elrontása (MIP-CONF-330, -117); a claims-enum a MIP-OBJ-41 listája; a generátorok
// bájt-azonossága; a lefedettségi riport frissessége.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { CLAIMS, V } from '../src/verifier/constants.js';
import { SCHEMA21 } from '../src/verifier/schema21.js';
import { canonicalize } from '../src/jcs.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { generateBundles, toBundle } from '../src/fixtures/bundles.js';
import { coverageMarkdown } from '../src/fixtures/coverage.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const BUNDLES = readdirSync(new URL('conformance/bundles/', ROOT)).sort();
const VERDICTS = new Set(Object.values(V));
const FIELDS_51 = ['as_of', 'countersign', 'inputs', 'key_status_evaluation', 'log_completeness', 'mandate_status_evaluation', 'mip_version', 'receipt_verdict', 'signers', 'verifier_version'];

function checkExpect(r, e) {
  assert.equal(r.exitCode, e.exit, `exit; indokok: ${JSON.stringify(r.detail.reasons)}`);
  if (e.exit === 3) { assert.equal(r.output, null); return; }
  const o = r.output;
  if (e.executor) assert.equal(o.signers.executor, e.executor);
  if (e.issuer) assert.equal(o.signers.issuer, e.issuer);
  if (e.countersign) assert.equal(o.countersign, e.countersign);
  if (e.key) assert.equal(o.key_status_evaluation, e.key);
  if (e.mandate) assert.equal(o.mandate_status_evaluation, e.mandate);
  if (e.source) assert.equal(o.as_of.source, e.source);
  if (e.proves) assert.equal(r.detail.proves, e.proves);
  if (e.csSigner) assert.equal(r.detail.countersignature_signer, e.csSigner);
  for (const code of e.reasons ?? []) assert.ok(r.detail.reasons.some((x) => x.code === code), `hiányzó indok ${code}: ${JSON.stringify(r.detail.reasons)}`);
}

test(`a bundle-készlet: ${BUNDLES.length} eset, köztük a valid.v1`, () => {
  assert.ok(BUNDLES.includes('valid.v1'));
  assert.ok(BUNDLES.length >= 120);
});

for (const name of BUNDLES) {
  const { conf, expect } = JSON.parse(read(`conformance/bundles/${name}/expect.json`));
  test(`bundle ${name}${conf.length ? ` (${conf.join(', ')})` : ''}`, () => {
    checkExpect(verifyBundle(loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname)), expect);
  });
}

test('verifier-output.v1.json: a valid.v1 JCS-kimenete és exit kódja (MIP-VER-25 alapja)', () => {
  const golden = JSON.parse(read('conformance/vectors/verifier-output.v1.json'));
  const r = verifyBundle(loadBundleDir(new URL(`${golden.bundle}/`, ROOT).pathname));
  assert.equal(r.exitCode, golden.exit_code);
  assert.equal(r.json, golden.output_jcs);
  assert.equal(golden.exit_code, 0);
});

test('verifier: MIP-CONF-796 az 5.1 kimenet mezői, JCS-alak, verdikt-nevek és az exit kód a négy feltételre', () => {
  const exits = new Set();
  for (const name of BUNDLES) {
    const r = verifyBundle(loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname));
    exits.add(r.exitCode);
    if (r.exitCode === 3) { assert.equal(r.json, null); continue; }
    const o = r.output;
    assert.deepEqual(Object.keys(o).sort(), FIELDS_51, name);
    assert.equal(r.json, canonicalize(JSON.parse(r.json)), name);
    assert.deepEqual(Object.keys(o.signers), ['executor', 'issuer'], name);
    assert.ok(VERDICTS.has(o.signers.executor) && VERDICTS.has(o.signers.issuer), name);
    assert.equal(o.receipt_verdict, o.signers.executor, `${name}: MIP-VER-9`);
    assert.ok(['nts', 'anchored', 'self_asserted'].includes(o.as_of.source));
    assert.ok(['valid', 'pending', 'lapsed'].includes(o.countersign));
    const keys = o.inputs.map((x) => `${x.typ}\u0000${x.digest}`);
    assert.deepEqual(keys, [...keys].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))), `${name}: inputs rendezése`);
    const accepting = ['SIGNATURE_VALID', 'RETIRED_KEY_VALID_AT_ISSUE'];
    const expected = [o.signers.executor, o.signers.issuer].some((v) => v === 'MALFORMED' || v === 'UNKNOWN_PROFILE_VERSION') ? 2
      : [o.signers.executor, o.signers.issuer].every((v) => accepting.includes(v)) ? 0 : 1;
    assert.equal(r.exitCode, expected, name);
  }
  assert.deepEqual([...exits].sort(), [0, 1, 2, 3]);
});

const keys = loadKeys();

test('verifier: MIP-CONF-330 receipt-mag mezőnként (32 mező) egy elrontott példány → MALFORMED', () => {
  const fields = SCHEMA21.receipt.fields.filter((f) => !f.path.includes('.'));
  assert.equal(fields.length, 32);
  for (const f of fields) {
    const k = f.key.int ?? f.key.text;
    const { files } = buildBundle(keys, { receipt: (m) => { const c = new Map(m); c.delete(k); return c; } });
    const r = verifyBundle(toBundle(files));
    assert.equal(r.exitCode, 2, f.path);
    assert.equal(r.output.receipt_verdict, 'MALFORMED', f.path);
  }
});

test('verifier: MIP-CONF-117 Permit-mezőnként (26 mező) egy elrontott példány → elutasítva', () => {
  const fields = SCHEMA21.permit.fields.filter((f) => !f.path.includes('.'));
  assert.equal(fields.length, 22);
  const nested = SCHEMA21.permit.fields.filter((f) => f.path.includes('.'));
  assert.equal(fields.length + nested.length, 26);
  for (const f of SCHEMA21.permit.fields) {
    const [top, sub] = f.path.split('.');
    const k = SCHEMA21.permit.fields.find((x) => x.path === top).key;
    const key = k.int ?? k.text;
    const drop = (m) => {
      const c = new Map(m);
      if (!sub) c.delete(key);
      else { const inner = new Map(c.get(key)); inner.delete(sub); c.set(key, inner); }
      return c;
    };
    const r = verifyBundle(toBundle(buildBundle(keys, { permit: drop }).files));
    assert.notEqual(r.exitCode, 0, f.path);
    assert.equal(r.output.signers.issuer, 'SIGNATURE_OR_PERMIT_INVALID', f.path);
  }
});

test('verifier: a claims-enum pontosan a MIP-OBJ-41 tizenegy kódja (az enum tiltott kódot nem tartalmaz)', () => {
  const mip = read('spec/mip/riftseal-mip-v1.2ai.md');
  const row = mip.split('\n').find((l) => l.startsWith('| MIP-OBJ-41 |'));
  // a kódok a „kód ↔ alap” párok bal oldalán állnak (a pontosvesszővel tagolt felsorolásban)
  const fromMip = [...new Set(row.split(';').filter((part) => part.includes('↔'))
    .flatMap((part) => [...part.split('↔')[0].matchAll(/`([A-Z_]+)`/g)].map((m) => m[1])))];
  assert.equal(fromMip.length, 11);
  assert.deepEqual([...CLAIMS].sort(), [...fromMip].sort());
});

test('két bundle-generátor-futás bájt-azonos, és egyezik a commitolt fájlokkal', () => {
  const a = generateBundles();
  const b = generateBundles();
  assert.deepEqual(Object.keys(a), Object.keys(b));
  for (const p of Object.keys(a)) {
    assert.deepEqual(Buffer.from(a[p]), Buffer.from(b[p]), p);
    assert.deepEqual(readFileSync(new URL(p, ROOT)), Buffer.from(a[p]), p);
  }
});

test('docs/reports/p1-3-coverage.md a generátor mostani kimenete, és mind a 142 azonosító besorolt', () => {
  const md = coverageMarkdown();
  assert.equal(read('docs/reports/p1-3-coverage.md'), md);
  assert.equal(md.split('\n').filter((l) => /^\| MIP-CONF-\d+ \| (fedett|pending)/.test(l)).length, 142);
  assert.ok(!md.includes('NINCS OK'));
});
