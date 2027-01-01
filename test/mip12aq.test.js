// Covers: MIP-CONF-850, MIP-CONF-854, MIP-CONF-196, MIP-CONF-853, MIP-CONF-185, MIP-CONF-109, MIP-CONF-112.
// MIP 1.2aq phase 2: the `dsn_hash` formula vector with the 2.2 `dsn` prefix (U-123, MIP-OBJ-40); the adapter-passport checker of
// MIP-SEAL-28 (U-162), positive and negative, directly and on the production path (the sealer's adapter registry used by the MCP
// binding and prepareSqlBinding); the approver app's deployment origin checked against `clientDataJSON.origin`
// (U-147, MIP-SOLO-9) with a team-profile control; the closed 2.1 enums as JSON Schema `enum` and CDDL literal choices that reject
// a forbidden value (U-163, MIP-SEAL-24); and the solo-profile `solo` descriptor filled by the issuer and carried in the receipt
// (U-164, MIP-SOLO-8; the verifier side is the solo-profile-receipt bundle); the revocation-window bundle of U-160 (MIP-PROTO-22).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { digest, prefix } from '../src/digest.js';
import { dsnHash } from '../src/db/adapter.js';
import { checkPassport, AdapterRegistry, DEFAULT_ADAPTERS, BUILTIN_PASSPORTS, KNOWN_PASSPORT_TESTS } from '../src/sealer/passport.js';
import { mcpBinding } from '../src/executor/package.js';
import { prepareSqlBinding } from '../src/db/adapter.js';
import { testNames } from '../src/fixtures/conf-coverage.js';
import { componentsOf } from '../src/fixtures/issuer-conf.js';
import { SealError } from '../src/sealer/errors.js';
import { makeWorld, seal, issue, approvals, keys } from './p2a/world.js';
import { ORIGIN } from '../src/fixtures/build.js';
import { writeReceipt } from '../src/executor/stub.js';
import { decode } from '../src/cbor.js';
import { validate } from './p11/json-subset.js';
import { projectCddl } from './p11/cddl-projection.js';
import { MIP_AQ_FILE, MIP_BJ_FILE as MIP_AZ_FILE } from '../src/fixtures/mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083: the current edition 1.2bi; fix-082: the current edition 1.2bh; fix-081: the current edition 1.2bg; fix-080: the current edition 1.2bf; tool-gate-1: the current edition 1.2be; gitea-gate-1: the current edition 1.2bd; fix-060: 1.2bc; hook-gate-1: 1.2bb; fix-050: 1.2ba
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { T0 } from '../src/fixtures/build.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT));
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Buffer.from(b).toString('hex');

test('MIP-CONF-850: The `dsn_hash` formula vector: the 2.2 `dsn` digest over the UTF-8 bytes of the DSN with a lowercase host; the unprefixed SHA-256 and the uppercase host differ', () => {
  const target = { host: 'DB.Example.Test', port: 5432, database: 'app' };
  const pre = utf8('postgresql://db.example.test:5432/app');
  // the formula with the 2.2 prefix: SHA-256("riftseal-mip/1.0/dsn" ‖ 0x00 ‖ DSN)
  assert.equal(hex(prefix('dsn')), hex(Buffer.concat([Buffer.from('riftseal-mip/1.0/dsn', 'ascii'), Buffer.from([0])])));
  const expected = createHash('sha256').update(Buffer.from('riftseal-mip/1.0/dsn\0', 'latin1')).update(pre).digest('hex');
  assert.equal(hex(dsnHash(target)), expected);
  assert.equal(hex(digest('dsn', pre)), expected);
  // the unprefixed SHA-256 (the 1.2ap form) and the non-lowercased host give other values
  assert.notEqual(hex(dsnHash(target)), createHash('sha256').update(pre).digest('hex'));
  assert.notEqual(hex(dsnHash(target)), hex(digest('dsn', utf8('postgresql://DB.Example.Test:5432/app'))));
  // the MIP 2.2 table names the `dsn` row with the prefix
  assert.match(read(MIP_AQ_FILE).toString('utf8'), /\| `dsn_hash` [^\n]*`riftseal-mip\/1\.0\/dsn`/);
});

const KNOWN = new Set(['MIP-CONF-120', 'MIP-CONF-121', 'MIP-CONF-854']);
const passport = (fields, o = {}) => new Map([['adapter_id', 'db-adapter'], ['consume_store', 'exec-store-1'], ['precondition', 'atomic_on_write'], ['deterministic', true], ['fields', fields], ...Object.entries(o)]);
const field = (name, value, testId) => new Map([['name', name], ['value', value], ['test', testId]]);

test('MIP-CONF-854: Adapter passport whose every field references an existing CONF test and is free of contradictions; accepted', () => {
  const p = passport([field('precondition', 'atomic_on_write', 'MIP-CONF-120'), field('deterministic', 'true', 'MIP-CONF-121'), field('max_rows', '100', 'MIP-CONF-854')]);
  assert.deepEqual(checkPassport(p, { knownTests: KNOWN }), { adapterId: 'db-adapter', fields: 3 });
  // the same field twice with the same value is not a contradiction
  assert.equal(checkPassport(passport([field('max_rows', '100', 'MIP-CONF-120'), field('max_rows', '100', 'MIP-CONF-121')]), { knownTests: KNOWN }).fields, 2);
});

test('MIP-CONF-196: Contradictory or untested passport field; the passport is rejected', () => {
  const rejects = (p, code) => assert.throws(() => checkPassport(p, { knownTests: KNOWN }), (e) => e instanceof SealError && e.code === code && /MIP-SEAL-28/.test(e.message));
  // untested: missing, non-CONF-shaped and unknown reference; missing field list
  rejects(passport([new Map([['name', 'max_rows'], ['value', '100']])]), 'E_PASSPORT_UNTESTED');
  rejects(passport([field('max_rows', '100', 'T47')]), 'E_PASSPORT_UNTESTED');
  rejects(passport([field('max_rows', '100', 'MIP-CONF-9999')]), 'E_PASSPORT_UNTESTED');
  rejects(new Map([['adapter_id', 'x']]), 'E_PASSPORT_UNTESTED');
  // contradictory: the same field with different values; the field list contradicts the head precondition / deterministic value
  rejects(passport([field('max_rows', '100', 'MIP-CONF-120'), field('max_rows', '1000', 'MIP-CONF-121')]), 'E_PASSPORT_CONTRADICTION');
  rejects(passport([field('precondition', 'none', 'MIP-CONF-120')]), 'E_PASSPORT_CONTRADICTION');
  rejects(passport([field('deterministic', 'true', 'MIP-CONF-120')], { deterministic: false }), 'E_PASSPORT_CONTRADICTION');
});

test('MIP-CONF-853: The `clientDataJSON.origin` of the approver assertion is not the deployment origin of the approver app; rejected (E_ORIGIN)', () => {
  // the fixture assertions have origin ORIGIN; the deployment approval_origin is different
  const other = makeWorld({ config: { approvalOrigin: 'https://phishing.riftseal.test' } });
  const s = seal(other);
  const r = issue(other, s, { approvals: approvals(other, s.digest) });
  assert.equal(r.rejection?.code, 'E_HUMAN_PENDING');
  assert.match(r.rejection?.hint ?? '', /E_ORIGIN/);
  // control: accepted with the own origin, and also without a deployment origin (existing deployments)
  for (const config of [{ approvalOrigin: ORIGIN }, {}]) {
    const w = makeWorld({ config });
    const t = seal(w);
    assert.ok(issue(w, t, { approvals: approvals(w, t.digest) }).payload, JSON.stringify(config));
  }
});

/** JSON projection of the COSE object payload per MIP-SEAL-24 (integer key → decimal text, bstr → base64url). */
function projectJson(v) {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('base64url');
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [String(k), projectJson(x)]));
  if (Array.isArray(v)) return v.map(projectJson);
  if (typeof v === 'bigint') return Number(v);
  return v;
}
const receiptOf = (bundle) => projectJson(decode(decode(read(`conformance/bundles/${bundle}/receipt.cbor`))[2]));

test('MIP-CONF-185: A forbidden value missing from the JSON Schema / CDDL enum (SEAL-24 schema conformance) fails the schema check', () => {
  const json = JSON.parse(read('schemas/receipt.v1.schema.json'));
  const cddl = projectCddl(read('schemas/receipt.v1.cddl').toString('utf8'));
  // schema-3 (1.2as U-198): schemas/ follows table version 1.2as, so it is measured on a 1.2as receipt (with the four fields of D8);
  // a 1.2ar receipt lacks them (required) and is checked by the 1.2ar table of the verifier
  const as12 = receiptOf('receipt-1.2as-enforce');
  for (const schema of [json, cddl]) {
    const ok = as12;
    assert.deepEqual(validate(schema, ok), []);
    assert.ok(validate(schema, receiptOf('valid-request.v1')).some((e) => /writers_outside_executor_at_consumption/.test(e)), 'a 1.2ar receipt lacks the 1.2as fields');
    assert.deepEqual(validate(schema, { ...as12, solo: receiptOf('solo-profile-receipt').solo }), [], 'also with the optional `solo` field');
    // forbidden values: outcome, claims element, proves outside the enum, and the `solo` substitute
    for (const [k, bad] of [['outcome', 'RESOURCE_TRANSITION'], ['proves', 'everything'], ['claims', [...ok.claims, 'FORGED_CLAIM']], ['enforcement', 'none']]) {
      const errs = validate(schema, { ...ok, [k]: bad });
      assert.ok(errs.some((e) => e.startsWith(`$.${k}`) && /enum/.test(e)), `${k}: ${errs}`);
    }
    const solo = { ...as12, solo: receiptOf('solo-profile-receipt').solo };
    assert.ok(validate(schema, { ...solo, solo: { ...solo.solo, substitutes: ['email_otp'] } }).some((e) => /\$\.solo\.substitutes\[0\].*enum/.test(e)));
    assert.ok(validate(schema, { ...solo, solo: { ...solo.solo, profile: 'team' } }).length > 0);
  }
  // the closed receipt enums stand as `enum` in the JSON Schema (U-163)
  const enums = Object.entries(json.properties).filter(([, s]) => s.enum).map(([k]) => k);
  assert.ok(enums.includes('outcome') && enums.includes('decision') && enums.includes('proves'), enums.join());
});

test('MIP-CONF-109: Solo profile with the second hardware key and time lock; the receipt names the solo profile and the substitute', () => {
  const w = makeWorld({ config: { profile: 'solo' } });
  const s = seal(w);
  const r = issue(w, s, { approvals: approvals(w, s.digest) });
  assert.ok(r.payload, JSON.stringify(r.rejection?.hint));
  const solo = w.iss.soloDescriptor(r.payload.get(7));
  assert.equal(solo.get('profile'), 'solo');
  assert.deepEqual(solo.get('substitutes'), ['second_hardware_key', 'sampling']);
  assert.equal(hex(solo.get('credential_id')), keys().approver2.webauthn.credential_id_hex, 'the second hardware key');
  const rc = writeReceipt({ permit: { payload: r.payload, bytes: r.bytes }, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: w.K.executor.privateKey, decision: 'approve', solo });
  assert.equal(rc.payload.get('solo'), solo);
  assert.deepEqual(validate(JSON.parse(read('schemas/receipt.v1.schema.json')), projectJson(decode(decode(rc.bytes)[2]))), []);
  // control: in the team profile there is no descriptor and the receipt has no `solo` field
  const team = makeWorld();
  const t = seal(team);
  const tr = issue(team, t, { approvals: approvals(team, t.digest) });
  assert.equal(team.iss.soloDescriptor(tr.payload.get(7)), null);
  const trc = writeReceipt({ permit: { payload: tr.payload, bytes: tr.bytes }, outcome: 'REQUEST_DISPATCHED', now: team.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: team.store, lease: team.lease, timeErrorBound: 120, executorKey: team.K.executor.privateKey, decision: 'approve' });
  assert.equal(trc.payload.has('solo'), false);
});

test('MIP-CONF-112: With a revocation within the snapshot age that is not yet in it, activation passes; the vector documents this as passing', () => {
  const dir = 'conformance/bundles/revocation-after-snapshot-within-ttl/';
  const { conf, expect, note } = JSON.parse(read(`${dir}expect.json`));
  assert.deepEqual([conf, expect.exit], [['MIP-CONF-112'], 0]);
  assert.match(note, /T0 \+ 100/);
  // the latest presented snapshot (kss-3) predates the revocation (T0 + 100) and shows the executor as active
  const snaps = [1, 2, 3].map((i) => decode(decode(read(`${dir}key-status-snapshot.${i}.cbor`))[2]));
  const last = snaps.find((p) => p.get('snapshot_id') === 'kss-3');
  assert.ok(last.get(6) < T0 + 100 && last.get(6) > T0, String(last.get(6)));
  assert.ok(last.get('key_states').every((k) => k.get('status') === 'active'));
  const r = verifyBundle(loadBundleDir(new URL(dir, ROOT).pathname));
  assert.equal(r.exitCode, 0, JSON.stringify(r.detail?.reasons));
  assert.equal(r.output.signers.executor, 'SIGNATURE_VALID');
});

const CALL = { method: 'tools/call', name: 'create_issue', arguments: { title: 'x' } };

test('MIP-CONF-854: Adapter passport whose every field references an existing CONF test and is free of contradictions; accepted (in the sealer registry, with the two built-in adapters)', () => {
  // the two built-in passports are checked, and the binding builders request them from the default registry
  for (const id of ['mcp', 'db']) {
    assert.equal(DEFAULT_ADAPTERS.require(id), BUILTIN_PASSPORTS[id]);
    assert.equal(checkPassport(BUILTIN_PASSPORTS[id], { knownTests: KNOWN_PASSPORT_TESTS }).adapterId, id);
  }
  assert.equal(mcpBinding({ call: CALL, domain: 'mcp:x' }).get('form'), 'request');
  // MIP 1.2aq-c: the set of existing CONF tests is every non-deleted 12.9 id (the same as the CONF coverage rows); since 1.2as it is
  // read from the current MIP (1.2as: the 751 ids of 1.2aq without MIP-CONF-212, retired by U-181, and MIP-CONF-857…870; 1.2at:
  // MIP-CONF-871…889 too, path-scope-1's MIP-CONF-890, recovery-pin-1b's MIP-CONF-891, verifier-sweep-1's MIP-CONF-892 and mip-window-1's MIP-CONF-893 and MIP-CONF-894, render-hardening-1's MIP-CONF-895, semakor-1's MIP-CONF-896 to 898; 1.2av: semakor-a-2's MIP-CONF-899 to 903, semakor-a-3b's MIP-CONF-904 to 909, semakor-a-4's MIP-CONF-910 to 914); the type check below stays on the Hungarian 1.2aq
  const text = read(MIP_AQ_FILE).toString('utf8');
  assert.deepEqual([...KNOWN_PASSPORT_TESTS].sort(), [...componentsOf(read(MIP_AZ_FILE).toString('utf8')).keys()].sort());
  assert.deepEqual([...KNOWN_PASSPORT_TESTS].filter((id) => !['MIP-CONF-857', 'MIP-CONF-858', 'MIP-CONF-859', 'MIP-CONF-860', 'MIP-CONF-861', 'MIP-CONF-862', 'MIP-CONF-863', 'MIP-CONF-864', 'MIP-CONF-865', 'MIP-CONF-866', 'MIP-CONF-867', 'MIP-CONF-868', 'MIP-CONF-869', 'MIP-CONF-870', ...Array.from({ length: 271 }, (_, i) => `MIP-CONF-${871 + i}`)].includes(id)).sort(), [...componentsOf(text).keys()].filter((id) => id !== 'MIP-CONF-212').sort());
  assert.equal(KNOWN_PASSPORT_TESTS.size, 1035); // gate-provision-1 and release-085-prep (1.2bj) MIP-CONF-1130…1141; fix-083, fix-084 and release-084-prep (1.2bi) MIP-CONF-1104…1129; fix-082 (1.2bh) MIP-CONF-1086…1103; fix-081 (1.2bg) MIP-CONF-1067…1085; fix-080 (1.2bf) MIP-CONF-1055…1066; tool-gate-1, tool-gate-2 and release-080-prep (1.2be) MIP-CONF-1027…1054; gitea-gate-1 (1.2bd) MIP-CONF-1007…1026; fix-060 (1.2bc) MIP-CONF-995…1006; hook-gate-1 and hook-gate-2 (1.2bb) MIP-CONF-968…994; fix-050 (1.2ba) MIP-CONF-957…967; release-030-prep: 1.2aw adds MIP-CONF-915…926; t6b-sidecar (1.2ax) MIP-CONF-927…931, t6d-sidecar-verify MIP-CONF-932…941; fix-041 (1.2ay) MIP-CONF-942…946; deploy-gate-1 (1.2az) MIP-CONF-947…956
  // the 9 references of the built-in passports (7 distinct ids) are part of it, and each is named by a test
  const refs = Object.values(BUILTIN_PASSPORTS).flatMap((p) => p.get('fields').map((f) => f.get('test')));
  assert.deepEqual([refs.length, new Set(refs).size], [9, 7]);
  const named = testNames();
  for (const id of refs) {
    assert.ok(KNOWN_PASSPORT_TESTS.has(id), id);
    assert.match(text, new RegExp(`\\| ${id} \\| (pozitív|negatív|hibainjektálás|mérés|meta) \\|`), id);
    assert.ok(named.has(id), `${id}: named by a test`);
  }
  // a foreign passport referencing an existing CONF test not in a built-in passport (MIP-CONF-300) can be registered
  assert.ok(new AdapterRegistry().register(passport([field('max_rows', '100', 'MIP-CONF-300')], { adapter_id: 'third-party' })).require('third-party'));
  // a third adapter with a checked passport can be registered and gets a binding
  const reg = new AdapterRegistry().register(passport([field('precondition', 'atomic_on_write', 'MIP-CONF-101')], { adapter_id: 'mcp' }));
  assert.equal(mcpBinding({ call: CALL, domain: 'mcp:x', adapters: reg }).get('form'), 'request');
});

test('MIP-CONF-196: Contradictory or untested passport field; the passport is rejected (on the production path: registration and binding)', async () => {
  const code = (c) => (e) => e instanceof SealError && e.code === c && /MIP-SEAL-28/.test(e.message);
  // contradictory and untested passport, and an adapter without a passport: cannot be registered
  assert.throws(() => new AdapterRegistry().register(passport([field('precondition', 'none', 'MIP-CONF-101')], { adapter_id: 'db' })), code('E_PASSPORT_CONTRADICTION'));
  assert.throws(() => new AdapterRegistry().register(passport([field('max_rows', '100', 'MIP-CONF-9999')], { adapter_id: 'db' })), code('E_PASSPORT_UNTESTED')); // fix-060: 999 is a test id of 1.2bc now
  // a passport referencing a deleted CONF id (MIP-CONF-338, 1.2aq U-161) cannot be registered either; a rule id is not a test
  for (const id of ['MIP-CONF-338', 'MIP-CONF-9']) assert.throws(() => new AdapterRegistry().register(passport([field('window', 'ttl', id)], { adapter_id: 'x' })), code('E_PASSPORT_UNTESTED'), id);
  assert.throws(() => new AdapterRegistry().register(null), code('E_PASSPORT_UNTESTED'));
  // after the failed registration the adapter gets no binding either: the MCP binding and prepareSqlBinding (it does not touch the probe)
  const reg = new AdapterRegistry();
  assert.throws(() => reg.register(passport([field('precondition', 'none', 'MIP-CONF-101')], { adapter_id: 'mcp' })), code('E_PASSPORT_CONTRADICTION'));
  assert.throws(() => mcpBinding({ call: CALL, domain: 'mcp:x', adapters: reg }), code('E_PASSPORT_UNTESTED'));
  const probe = new Proxy({}, { get: () => { throw new Error('must not touch the probe'); } });
  await assert.rejects(prepareSqlBinding(probe, { statements: [], tables: [] }, { adapters: reg }), code('E_PASSPORT_UNTESTED'));
});
