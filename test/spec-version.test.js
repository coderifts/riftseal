// Covers: MIP-CONF-867 (schema-1, D8, MIP 1.2as U-196): the spec version of a 2.1 object in its COSE protected header, under `crit`
// (RFC 9052 §3.1). The producers write it on the ten 2.1 objects (the issuer, the executor's receipt, the owner's provisioning
// objects) and on nothing else; the golden corpus keeps the earlier form. The COSE layer accepts exactly the two header forms and
// refuses every half-written one by name; the verifier selects the closed table by the version (an unknown one is
// E_SPEC_VERSION_UNSUPPORTED, UNKNOWN_PROFILE_VERSION) — the bundle cases are in conformance/bundles/spec-version-* (parity with
// the Python verifier there); the same message text in both verifiers is pinned below and in python/tests/test_spec_version.py.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { encode, decode } from '../src/cbor.js';
import { sign, signWith, verify, sigStructure, ALG, CoseError } from '../src/cose.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';
import { CURRENT_SPEC_VERSION, E_SPEC_VERSION_UNSUPPORTED, TABLE_TYPS, unsupportedMessage } from '../src/spec-version.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { signReceipt } from '../src/executor/receipt.js';
import { makeWorld } from './p2a/world.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { scenarios, bindKeys } from '../src/fixtures/scenarios.js';
import { toBundle } from '../src/fixtures/bundles.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const kid = thumbprint(coseKeyFromKeyObject(publicKey));
const RECEIPT = 'application/vnd.riftseal.receipt.v1+cwt';
const OTHER = 'application/vnd.riftseal.failure-report.v1+cwt';
const payload = encode(new Map([[6, 1]]));
const header = (bytes) => decode(decode(bytes)[0]);
const isCose = (code) => (e) => e instanceof CoseError && e.code === code;
/** A COSE_Sign1 with exactly this protected header, signed (to reach the header rules, not the signature check). */
const raw = (entries) => {
  const pb = encode(new Map(entries));
  return encode([pb, new Map(), payload, new Uint8Array(cryptoSign(null, sigStructure(pb, payload), privateKey))]);
};

test('MIP-CONF-867 producers: a 2.1 object gets {2: ["spec_version"], "spec_version": the current version} by default, another object none, spec: null the earlier form; a spec version on another object is refused', () => {
  const versioned = header(sign({ alg: ALG.Ed25519, typ: RECEIPT, payload }, privateKey));
  assert.deepEqual([...versioned.keys()], [1, 2, 4, 16, 'spec_version']);
  assert.deepEqual([versioned.get(2), versioned.get('spec_version')], [['spec_version'], CURRENT_SPEC_VERSION]);
  assert.deepEqual([...header(sign({ alg: ALG.Ed25519, typ: OTHER, payload }, privateKey)).keys()], [1, 4, 16]);
  assert.deepEqual([...header(sign({ alg: ALG.Ed25519, typ: RECEIPT, payload, spec: null }, privateKey)).keys()], [1, 4, 16]);
  assert.throws(() => sign({ alg: ALG.Ed25519, typ: OTHER, payload, spec: '1.2ar' }, privateKey), isCose('E_PROTECTED'));
  assert.equal(header(signWith({ alg: ALG.Ed25519, kid, typ: RECEIPT, payload }, (tbs) => new Uint8Array(cryptoSign(null, tbs, privateKey)))).get('spec_version'), CURRENT_SPEC_VERSION);
  assert.equal(TABLE_TYPS.length, 11); // schema-4 (1.2at U-200): + the key change
});

test('MIP-CONF-867 the production signers write it: the issuer\'s own objects, the executor\'s receipt and the test world\'s owner objects (the default of signWith); the golden corpus keeps the earlier form', async () => {
  const w = makeWorld();
  for (const bytes of [w.iss.keyRegisterObject(), w.iss.revocationSnapshot(), w.iss.latestKeyStatus(), w.policyBytes]) assert.equal(header(bytes).get('spec_version'), CURRENT_SPEC_VERSION);
  assert.equal(header(signReceipt(new Map([[6, 1]]), w.K.executor.privateKey)).get('spec_version'), CURRENT_SPEC_VERSION);
  const { readFileSync } = await import('node:fs');
  for (const f of ['receipt.cbor', 'policy.cbor', 'permit.cbor', 'mandate.cbor']) {
    assert.equal(header(new Uint8Array(readFileSync(new URL(`../conformance/bundles/valid-request.v1/${f}`, import.meta.url)))).has('spec_version'), false, f);
  }
});

test('MIP-CONF-867 the COSE layer: the earlier form (null) and the versioned form are accepted; a spec version without crit, crit without it, a crit with another, an extra or no label, a non-tstr or empty version, and a version on another object are E_PROTECTED', () => {
  assert.equal(verify(raw([[1, -19], [4, kid], [16, RECEIPT]]), publicKey).specVersion, null);
  assert.equal(verify(raw([[1, -19], [2, ['spec_version']], [4, kid], [16, RECEIPT], ['spec_version', '1.2ar']]), publicKey).specVersion, '1.2ar');
  assert.equal(verify(raw([[1, -19], [2, ['spec_version']], [4, kid], [16, RECEIPT], ['spec_version', '9.9zz']]), publicKey).specVersion, '9.9zz', 'the COSE layer does not judge the version, the verifier does');
  const bad = {
    'no crit': [[1, -19], [4, kid], [16, RECEIPT], ['spec_version', '1.2ar']],
    'crit only': [[1, -19], [2, ['spec_version']], [4, kid], [16, RECEIPT]],
    'crit names another label': [[1, -19], [2, ['other']], [4, kid], [16, RECEIPT], ['spec_version', '1.2ar']],
    'crit with an extra label': [[1, -19], [2, ['spec_version', 'other']], [4, kid], [16, RECEIPT], ['spec_version', '1.2ar']],
    'crit empty': [[1, -19], [2, []], [4, kid], [16, RECEIPT], ['spec_version', '1.2ar']],
    'version not tstr': [[1, -19], [2, ['spec_version']], [4, kid], [16, RECEIPT], ['spec_version', 12]],
    'version empty': [[1, -19], [2, ['spec_version']], [4, kid], [16, RECEIPT], ['spec_version', '']],
    'another text label': [[1, -19], [4, kid], [16, RECEIPT], ['other', 'x']],
    'on another object': [[1, -19], [2, ['spec_version']], [4, kid], [16, OTHER], ['spec_version', '1.2ar']],
  };
  for (const [why, entries] of Object.entries(bad)) assert.throws(() => verify(raw(entries), publicKey), isCose('E_PROTECTED'), why);
});

test('MIP-CONF-867 the verifier: an unknown spec version is E_SPEC_VERSION_UNSUPPORTED with the shared text (not E_SCHEMA), the verdict UNKNOWN_PROFILE_VERSION, exit 2; the same for the bundle format version in pin.json', () => {
  for (const [name, object, where] of [['spec-version-unknown-receipt', 'receipt', 'the receipt protected header'], ['spec-version-unknown-pin', 'pin', 'pin.json'],
    ['spec-version-unknown-server-statement', 'server-statement', 'the server-statement protected header']]) {
    const v = verifyBundle(loadBundleDir(new URL(`../conformance/bundles/${name}/`, import.meta.url).pathname));
    assert.equal(v.exitCode, 2, name);
    assert.equal(v.output.receipt_verdict, 'UNKNOWN_PROFILE_VERSION', name);
    const r = v.detail.reasons.find((x) => x.code === E_SPEC_VERSION_UNSUPPORTED);
    assert.deepEqual(r, { object, code: E_SPEC_VERSION_UNSUPPORTED, message: unsupportedMessage(where, '9.9zz') }, name);
    assert.deepEqual(v.detail.reasons.map((x) => x.code), [E_SPEC_VERSION_UNSUPPORTED], name);
    assert.equal(v.detail.reasons.some((x) => x.code === 'E_SCHEMA'), false, name);
  }
  // the shared text (python/tests/test_spec_version.py pins the same string)
  assert.equal(unsupportedMessage('the receipt protected header', '9.9zz'), 'unsupported spec version "9.9zz" in the receipt protected header: this verifier knows 1.2ar, 1.2as, 1.2at, 1.2av (and objects without the field, read as 1.2ar)');
});

test('MIP-CONF-867 a server statement opened after openAll: an unknown spec version on it alone is UNKNOWN_PROFILE_VERSION, also beside a request receipt that needs no trusted transition (before the fix: exit 0, SIGNATURE_VALID)', () => {
  const keys = loadKeys();
  bindKeys(keys);
  const base = scenarios().find((s) => s.name === 'valid-request.v1');
  const bundle = (spec) => toBundle(buildBundle(keys, { ...base.opts, serverStatements: [{}], ...(spec ? { spec: { 'server-statement': spec } } : {}) }).files);
  const known = verifyBundle(bundle('1.2ar'));
  assert.equal(known.exitCode, 0);
  assert.equal(known.output.receipt_verdict, 'SIGNATURE_VALID');
  const v = verifyBundle(bundle('9.9zz'));
  assert.equal(v.exitCode, 2);
  assert.equal(v.output.receipt_verdict, 'UNKNOWN_PROFILE_VERSION');
  assert.equal(v.output.proves, 'none');
  assert.deepEqual(v.detail.reasons.map((x) => x.code), [E_SPEC_VERSION_UNSUPPORTED]);
});

test('MIP-CONF-867 the foreign protected label message: the same text as the Python verifier (python/tests/test_spec_version.py), no quotes', () => {
  assert.throws(() => verify(raw([[1, -19], [4, kid], [16, RECEIPT], ['other', 'x']]), publicKey), (e) => e instanceof CoseError && e.code === 'E_PROTECTED' && e.message.endsWith(': protected key not allowed: other'));
  assert.throws(() => verify(raw([[1, -19], [4, kid], [16, RECEIPT], [7, 'x']]), publicKey), (e) => e instanceof CoseError && e.message.endsWith(': protected key not allowed: 7'));
});
