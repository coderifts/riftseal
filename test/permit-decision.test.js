// Covers: MIP-CONF-904…MIP-CONF-909 (semakor-a-3b, MIP 1.2av, MIP-VER-33): the Permit `decision` of table version 1.2av. The golden
// bundles conformance/bundles/{auto-listed-decision-only, auto-pattern-unlisted, auto-pattern-flags-missing, permit-decision-missing,
// human-with-auto-pattern, receipt-decision-mismatch} carry the verdicts (parity with the Python verifier in python/tests/test_parity.py
// and python/tests/test_permit_decision.py); here the reason codes, the decision_auto ceiling, the issuer's decision and auto_pattern
// fields (C2), and the interactive pattern element of the 1.2av policy table (C2b).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { decode } from '../src/cbor.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { scenarios, bindKeys } from '../src/fixtures/scenarios.js';
import { toBundle } from '../src/fixtures/bundles.js';
import { makeWorld, seal, issue, M } from './p2a/world.js';

const bundle = (name) => loadBundleDir(new URL(`../conformance/bundles/${name}/`, import.meta.url).pathname);
const codes = (r) => [...new Set(r.detail.reasons.map((x) => x.code))];
const invalidWith = (name, code) => {
  const r = verifyBundle(bundle(name));
  assert.equal(r.exitCode, 1, `${name}: ${JSON.stringify(r.detail.reasons)}`);
  assert.deepEqual([r.output.signers.executor, r.output.signers.issuer], ['SIGNATURE_OR_PERMIT_INVALID', 'SIGNATURE_OR_PERMIT_INVALID'], name);
  assert.deepEqual(codes(r).filter((c) => c.startsWith('E_PERMIT_')), [code], name);
  return r;
};

test('MIP-CONF-904 an automatic 1.2av Permit under a listed, idempotent, exact, F2 pattern: valid, proves at most decision with the ceiling decision_auto (the request is not in the bundle)', () => {
  const r = verifyBundle(bundle('auto-listed-decision-only'));
  assert.equal(r.exitCode, 0, JSON.stringify(r.detail.reasons));
  assert.deepEqual([r.output.proves, r.output.proves_ceiling], ['decision', 'decision_auto']);
  assert.ok(r.detail.caps.some((c) => c.code === 'decision_auto' && c.value === 'decision'));
  // the same bundle with a 1.2av policy (the pattern element checked by the 1.2av table): the same verdict
  bindKeys(loadKeys());
  const opts = scenarios().find((s) => s.name === 'auto-listed-decision-only').opts;
  const v = verifyBundle(toBundle(buildBundle(loadKeys(), { ...opts, spec: { permit: '1.2av', policy: '1.2av' } }).files));
  assert.deepEqual([v.exitCode, v.output.proves, v.output.proves_ceiling], [0, 'decision', 'decision_auto'], JSON.stringify(v.detail.reasons));
});

test('MIP-CONF-905 an automatic 1.2av Permit whose auto_pattern the mandate\'s allowlist does not name (the hotfix-011 bundle): E_PERMIT_AUTO, exit 1', () => {
  invalidWith('auto-pattern-unlisted', 'E_PERMIT_AUTO');
});

test('MIP-CONF-906 an automatic 1.2av Permit whose listed pattern is not idempotent, exact and F2 in the policy: E_PERMIT_AUTO, exit 1', () => {
  invalidWith('auto-pattern-flags-missing', 'E_PERMIT_AUTO');
});

test('MIP-CONF-907 a 1.2av Permit without decision: E_PERMIT_DECISION, exit 1; the same Permit without the spec version (1.2ar) is valid as before', () => {
  invalidWith('permit-decision-missing', 'E_PERMIT_DECISION');
  const keys = loadKeys();
  assert.equal(verifyBundle(toBundle(buildBundle(keys, {}).files)).exitCode, 0, 'a Permit of an earlier table version carries no decision');
});

test('MIP-CONF-908 a human 1.2av Permit with an auto_pattern: E_PERMIT_DECISION, exit 1', () => {
  invalidWith('human-with-auto-pattern', 'E_PERMIT_DECISION');
});

test('MIP-CONF-909 a human 1.2av Permit and a receipt with decision auto: E_PERMIT_DECISION, exit 1; with decision human and the approvals the same bundle is valid and proves request', () => {
  invalidWith('receipt-decision-mismatch', 'E_PERMIT_DECISION');
  const keys = loadKeys();
  const human = verifyBundle(toBundle(buildBundle(keys, { spec: { permit: '1.2av' }, permit: (p) => new Map(p).set('decision', 'human') }).files));
  assert.deepEqual([human.exitCode, human.output.proves, human.output.proves_ceiling], [0, 'request', 'request_row'], JSON.stringify(human.detail.reasons));
});

test('semakor-a-3b C2: the issuer writes decision human, and decision auto with the auto_pattern the request names, in a Permit of table version 1.2av', () => {
  const header = (bytes) => decode(decode(bytes)[0]);
  const w = makeWorld({
    policy: (p) => new Map([...p, ['interactive_patterns', [M([['name', 'pat'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']])]]]),
    mandate: (m) => { m.get('scope').set('auto_permit_allowlist', ['pat']); return m; },
  });
  const auto = issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) });
  assert.ok(!auto.rejection);
  assert.deepEqual([auto.payload.get('decision'), auto.payload.get('auto_pattern'), auto.payload.get('approvals_satisfied')], ['auto', 'pat', false]);
  assert.equal(header(auto.bytes).get('spec_version'), '1.2av');
  const h = makeWorld();
  const human = issue(h, seal(h));
  assert.ok(!human.rejection);
  assert.equal(human.payload.get('decision'), 'human');
  assert.equal(human.payload.has('auto_pattern'), false);
});

test('semakor-a-3b C2b: the 1.2av policy table checks the interactive pattern element (a key outside the element and a translator that is not a text are E_SCHEMA on the policy); a policy without the spec version is read with the 1.2ar table, where the element is not checked', () => {
  const keys = loadKeys();
  bindKeys(keys);
  const opts = scenarios().find((s) => s.name === 'auto-listed-decision-only').opts;
  for (const bad of [[['kind', 'dialog']], [['translator', 2]]]) {
    const odd = (p) => new Map(p).set('interactive_patterns', [M([['name', 'ui-confirm'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2'], ...bad])]);
    const v = verifyBundle(toBundle(buildBundle(keys, { ...opts, policy: odd, spec: { permit: '1.2av', policy: '1.2av' } }).files));
    assert.ok(v.detail.reasons.some((x) => x.object === 'policy' && x.code === 'E_SCHEMA'), JSON.stringify(v.detail.reasons));
  }
  const short = (p) => new Map(p).set('interactive_patterns', [M([['name', 'ui-confirm'], ['idempotent', true], ['reversibility', 'exact']])]);
  const v = verifyBundle(toBundle(buildBundle(keys, { ...opts, policy: short, spec: { permit: '1.2av', policy: '1.2av' } }).files));
  assert.ok(!v.detail.reasons.some((x) => x.code === 'E_SCHEMA') && v.detail.reasons.some((x) => x.code === 'E_PERMIT_AUTO'), `a missing translator is E_PERMIT_AUTO: ${JSON.stringify(v.detail.reasons)}`);
  const legacy = verifyBundle(toBundle(buildBundle(keys, { ...opts, policy: short }).files));
  assert.ok(!legacy.detail.reasons.some((x) => x.code === 'E_SCHEMA'), 'the 1.2ar table does not check the element');
  assert.ok(legacy.detail.reasons.some((x) => x.code === 'E_PERMIT_AUTO'), 'the missing translator is E_PERMIT_AUTO there');
});
