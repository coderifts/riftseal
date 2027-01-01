// The P1-3 verifier: every conformance/bundles/<name>/ case with the hand-recorded expected result (expect.json); the
// valid.v1 JCS output is the verifier-output.v1.json golden file; the shape of the 5.1 output (MIP-CONF-796); per-field
// corruption of the receipt core and the Permit (MIP-CONF-330, -117); the claims enum is the MIP-OBJ-41 list; byte identity
// of the generators; freshness of the coverage report.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { CLAIMS, V, PROVES, PROVES_CEILINGS } from '../src/verifier/constants.js';
import { SCHEMA21 } from '../src/verifier/schema21.js';
import { canonicalize } from '../src/jcs.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { generateBundles, toBundle } from '../src/fixtures/bundles.js';
import { coverageMarkdown } from '../src/fixtures/coverage.js';
import { generateExpectedOutputs } from '../src/fixtures/expected-outputs.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const BUNDLES = readdirSync(new URL('conformance/bundles/', ROOT)).sort();
const VERDICTS = new Set(Object.values(V));
const FIELDS_51 = ['anchor', 'as_of', 'countersign', 'countersign_time', 'inputs', 'key_status_evaluation', 'log_completeness', 'mandate_status_evaluation', 'mip_version', 'proves', 'proves_ceiling', 'receipt_verdict', 'signers', 'verifier_version'];

function checkExpect(r, e) {
  assert.equal(r.exitCode, e.exit, `exit; reasons: ${JSON.stringify(r.detail.reasons)}`);
  if (e.exit === 3) { assert.equal(r.output, null); return; }
  const o = r.output;
  if (e.executor) assert.equal(o.signers.executor, e.executor);
  if (e.issuer) assert.equal(o.signers.issuer, e.issuer);
  if (e.countersign) assert.equal(o.countersign, e.countersign);
  if (e.key) assert.equal(o.key_status_evaluation, e.key);
  if (e.mandate) assert.equal(o.mandate_status_evaluation, e.mandate);
  if (e.source) assert.equal(o.as_of.source, e.source);
  if (e.proves) assert.equal(o.proves, e.proves);
  if (e.ceiling) assert.equal(o.proves_ceiling, e.ceiling);
  if (e.countersigner !== undefined) assert.equal(o.signers.countersigner, e.countersigner);
  if (e.log) assert.equal(o.log_completeness, e.log);
  if (e.solo !== undefined) assert.deepEqual(o.solo, e.solo); // MIP 1.2aq U-164
  if (e.chainHead !== undefined) assert.deepEqual(o.receipt_chain_head, e.chainHead); // MIP 1.2av MIP-VER-32
  for (const code of e.reasons ?? []) assert.ok(r.detail.reasons.some((x) => x.code === code), `missing reason ${code}: ${JSON.stringify(r.detail.reasons)}`);
}

test(`the bundle set: ${BUNDLES.length} cases, including valid.v1`, () => {
  assert.ok(BUNDLES.includes('valid.v1'));
  assert.ok(BUNDLES.length >= 120);
});

for (const name of BUNDLES) {
  const { conf, expect } = JSON.parse(read(`conformance/bundles/${name}/expect.json`));
  test(`bundle ${name}${conf.length ? ` (${conf.join(', ')})` : ''}`, () => {
    checkExpect(verifyBundle(loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname)), expect);
  });
}

test('verifier-output.v1.json: the JCS output and exit code of valid.v1 (basis of MIP-VER-25)', () => {
  const golden = JSON.parse(read('conformance/vectors/verifier-output.v1.json'));
  const r = verifyBundle(loadBundleDir(new URL(`${golden.bundle}/`, ROOT).pathname));
  assert.equal(r.exitCode, golden.exit_code);
  assert.equal(r.json, golden.output_jcs);
  assert.equal(golden.exit_code, 0);
});

test('verifier: MIP-CONF-796 the 5.1 output fields, JCS form, verdict names and the exit code for the four conditions', () => {
  const exits = new Set();
  for (const name of BUNDLES) {
    const r = verifyBundle(loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname));
    exits.add(r.exitCode);
    if (r.exitCode === 3) { assert.equal(r.json, null); continue; }
    const o = r.output;
    // MIP 1.2ao 5.1: `failure_report` is an optional row; present only for a bundle carrying failure-report.cbor, never elsewhere
    const hasReport = existsSync(new URL(`conformance/bundles/${name}/failure-report.cbor`, ROOT));
    assert.equal('failure_report' in o, hasReport, `${name}: failure_report`);
    // MIP 1.2aq U-164 (MIP-VER-29): `solo` is an optional, non-verdict row; present only for a receipt with a `solo` field
    const hasSolo = JSON.parse(read(`conformance/bundles/${name}/expect.json`)).expect.solo !== undefined;
    assert.equal('solo' in o, hasSolo, `${name}: solo`);
    // MIP 1.2av (MIP-VER-32): `receipt_chain_head` is an optional row; present only when the pin carries the head and the receipt is placed against it
    const hasHead = JSON.parse(read(`conformance/bundles/${name}/expect.json`)).expect.chainHead !== undefined;
    assert.equal('receipt_chain_head' in o, hasHead, `${name}: receipt_chain_head`);
    assert.deepEqual(Object.keys(o).filter((k) => k !== 'failure_report' && k !== 'solo' && k !== 'receipt_chain_head').sort(), FIELDS_51, name);
    assert.equal(r.json, canonicalize(JSON.parse(r.json)), name);
    assert.deepEqual(Object.keys(o.signers), ['countersigner', 'executor', 'issuer'], name);
    assert.ok(VERDICTS.has(o.signers.executor) && VERDICTS.has(o.signers.issuer), name);
    assert.ok(o.signers.countersigner === null || VERDICTS.has(o.signers.countersigner), name);
    assert.ok(PROVES.includes(o.proves) && PROVES_CEILINGS.includes(o.proves_ceiling), name);
    assert.ok(['evaluated', 'not_evaluated'].includes(o.key_status_evaluation) && ['evaluated', 'not_evaluated'].includes(o.mandate_status_evaluation), name);
    assert.ok(['proven', 'unproven'].includes(o.log_completeness), name);
    assert.equal(o.receipt_verdict, o.signers.executor, `${name}: MIP-VER-9`);
    assert.ok(['nts', 'anchored', 'self_asserted'].includes(o.as_of.source));
    assert.ok(['valid', 'pending', 'lapsed'].includes(o.countersign));
    const cmp = (x, y) => Buffer.compare(Buffer.from(x.typ), Buffer.from(y.typ)) || Buffer.compare(Buffer.from(x.digest, 'base64url'), Buffer.from(y.digest, 'base64url'));
    assert.deepEqual(o.inputs, [...o.inputs].sort(cmp), `${name}: inputs ordering (typ, then the digest bytes)`);
    assert.ok(o.inputs.every((x) => /^[A-Za-z0-9_-]{43}$/.test(x.digest)), `${name}: base64url digest`);
    const accepting = ['SIGNATURE_VALID', 'RETIRED_KEY_VALID_AT_ISSUE'];
    const expected = [o.signers.executor, o.signers.issuer].some((v) => v === 'MALFORMED' || v === 'UNKNOWN_PROFILE_VERSION') ? 2
      : [o.signers.executor, o.signers.issuer].every((v) => accepting.includes(v)) ? 0 : 1;
    assert.equal(r.exitCode, expected, name);
  }
  assert.deepEqual([...exits].sort(), [0, 1, 2, 3]);
});

const keys = loadKeys();

test('verifier: MIP-CONF-330 one corrupted instance per receipt core field (38 fields) → MALFORMED', () => {
  // MIP 1.2aq: a missing optional `solo` field (MIP-SOLO-8) is not an error; each of the 38 required fields is
  const fields = SCHEMA21.receipt.fields.filter((f) => !f.path.includes('.') && !f.type.optional);
  assert.equal(fields.length, 38);
  for (const f of fields) {
    const k = f.key.int ?? f.key.text;
    const { files } = buildBundle(keys, { receipt: (m) => { const c = new Map(m); c.delete(k); return c; } });
    const r = verifyBundle(toBundle(files));
    assert.equal(r.exitCode, 2, f.path);
    assert.equal(r.output.receipt_verdict, 'MALFORMED', f.path);
  }
});

test('verifier: MIP-CONF-117 one corrupted instance per Permit field (26 fields) → rejected', () => {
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

test('verifier: the claims enum is exactly the eleven MIP-OBJ-41 codes (the enum contains no forbidden code)', () => {
  const mip = read('spec/mip/riftseal-mip-v1.2ao.md');
  const row = mip.split('\n').find((l) => l.startsWith('| MIP-OBJ-41 |'));
  // the codes stand on the left side of the "code ↔ basis" pairs (in the semicolon-separated list)
  const fromMip = [...new Set(row.split(';').filter((part) => part.includes('↔'))
    .flatMap((part) => [...part.split('↔')[0].matchAll(/`([A-Z_]+)`/g)].map((m) => m[1])))];
  assert.equal(fromMip.length, 11);
  assert.deepEqual([...CLAIMS].sort(), [...fromMip].sort());
});

test('conformance/verifier-conf.v1.json is derivable from the MIP 1.2ao 12.9 component column (147 verifier tests)', () => {
  const mip = read('spec/mip/riftseal-mip-v1.2ao.md');
  const sec = mip.slice(mip.indexOf('### 12.9'), mip.indexOf('## 13.'));
  const comp = new Map(); const byTest = new Map();
  for (const m of sec.matchAll(/^\| (MIP-[A-Z]+-\d+) \| MUST(?: NOT)? \| (.*?) \| .*? \| .*? \| .*? \| (.*?) \|$/gm)) {
    comp.set(m[1], m[3]);
    for (const t of m[2].match(/MIP-CONF-\d+/g) ?? []) byTest.set(t, [...(byTest.get(t) ?? []), m[1]]);
  }
  const verifier = [];
  for (const [t, rules] of byTest) {
    const counts = {};
    for (const r of rules) counts[comp.get(r)] = (counts[comp.get(r)] ?? 0) + 1;
    const top = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    const c = top.length > 1 && top[0][1] === top[1][1] ? 'integration' : top[0][0];
    if (c === 'verifier') verifier.push(t);
  }
  verifier.sort((a, b) => Number(a.slice(9)) - Number(b.slice(9)));
  const doc = JSON.parse(read('conformance/verifier-conf.v1.json'));
  assert.equal(verifier.length, 147);
  assert.deepEqual(verifier, doc.ids);
});

test('verifier: the closed list and order of proves_ceiling follow 5.1', () => {
  // semakor-a-3b: the current edition (MIP 1.2av, with decision_auto, MIP-VER-33); before it the Hungarian 1.2ao list
  const sec = read('spec/mip/riftseal-mip-v1.2av.md').split('\n').find((l) => l.startsWith('**The closed list of `proves_ceiling`**'));
  assert.deepEqual([...sec.matchAll(/`([a-z_]+)` →/g)].map((m) => m[1]), [...PROVES_CEILINGS]);
});

test('verifier: MIP-CONF-334 versioned check of a receipt with a registered old MIP version (not UNKNOWN_PROFILE_VERSION)', () => {
  const old = 'riftseal-mip/0.9';
  const { files } = buildBundle(keys, { receipt: (m) => new Map(m).set('mip_version', old), permit: (m) => new Map(m).set('mip_version', old) });
  const unregistered = verifyBundle(toBundle(files));
  assert.equal(unregistered.exitCode, 2);
  assert.equal(unregistered.output.receipt_verdict, 'UNKNOWN_PROFILE_VERSION');
  const r = verifyBundle(toBundle(files), { mipVersions: ['riftseal-mip/1.0', old] });
  assert.equal(r.exitCode, 0, JSON.stringify(r.detail.reasons));
  assert.equal(r.output.mip_version, old);
  assert.equal(r.output.receipt_verdict, 'SIGNATURE_VALID');
  assert.equal(r.output.proves, 'request');
});

test('MIP-CONF-116: conformance/expected-outputs: the current JS output for every bundle (basis of the Python parity test, MIP-VER-25)', () => {
  const files = generateExpectedOutputs();
  assert.equal(Object.keys(files).length, BUNDLES.length);
  for (const [p, c] of Object.entries(files)) assert.equal(read(p), c, p);
});

test('two bundle generator runs are byte-identical and match the committed files', () => {
  const a = generateBundles();
  const b = generateBundles();
  assert.deepEqual(Object.keys(a), Object.keys(b));
  for (const p of Object.keys(a)) {
    assert.deepEqual(Buffer.from(a[p]), Buffer.from(b[p]), p);
    assert.deepEqual(readFileSync(new URL(p, ROOT)), Buffer.from(a[p]), p);
  }
});

test('docs/reports/p1-3-coverage.md is the current generator output, and all 147 ids are classified', () => {
  const md = coverageMarkdown();
  assert.equal(read('docs/reports/p1-3-coverage.md'), md);
  assert.equal(md.split('\n').filter((l) => /^\| MIP-CONF-\d+ \| (covered|pending)/.test(l)).length, 147);
  assert.ok(!md.includes('NO REASON'));
});
