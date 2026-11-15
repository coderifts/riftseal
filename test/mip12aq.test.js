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
import { MIP_AQ_FILE } from '../src/fixtures/mip-pin.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { T0 } from '../src/fixtures/build.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT));
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Buffer.from(b).toString('hex');

test('MIP-CONF-850: A `dsn_hash` képlet-vektora: a 2.2 `dsn` digest a kisbetűs hosztú DSN UTF-8 bájtjain; a prefix nélküli SHA-256 és a nagybetűs hoszt más', () => {
  const target = { host: 'DB.Example.Test', port: 5432, database: 'app' };
  const pre = utf8('postgresql://db.example.test:5432/app');
  // a képlet a 2.2 prefixszel: SHA-256("riftseal-mip/1.0/dsn" ‖ 0x00 ‖ DSN)
  assert.equal(hex(prefix('dsn')), hex(Buffer.concat([Buffer.from('riftseal-mip/1.0/dsn', 'ascii'), Buffer.from([0])])));
  const expected = createHash('sha256').update(Buffer.from('riftseal-mip/1.0/dsn\0', 'latin1')).update(pre).digest('hex');
  assert.equal(hex(dsnHash(target)), expected);
  assert.equal(hex(digest('dsn', pre)), expected);
  // a prefix nélküli SHA-256 (az 1.2ap alak) és a kisbetűsítés nélküli hoszt más érték
  assert.notEqual(hex(dsnHash(target)), createHash('sha256').update(pre).digest('hex'));
  assert.notEqual(hex(dsnHash(target)), hex(digest('dsn', utf8('postgresql://DB.Example.Test:5432/app'))));
  // a MIP 2.2 táblája a `dsn` sort a prefixszel nevezi
  assert.match(read(MIP_AQ_FILE).toString('utf8'), /\| `dsn_hash` [^\n]*`riftseal-mip\/1\.0\/dsn`/);
});

const KNOWN = new Set(['MIP-CONF-120', 'MIP-CONF-121', 'MIP-CONF-854']);
const passport = (fields, o = {}) => new Map([['adapter_id', 'db-adapter'], ['consume_store', 'exec-store-1'], ['precondition', 'atomic_on_write'], ['deterministic', true], ['fields', fields], ...Object.entries(o)]);
const field = (name, value, testId) => new Map([['name', name], ['value', value], ['test', testId]]);

test('MIP-CONF-854: Adapter-útlevél, amelynek minden mezője létező CONF-tesztre hivatkozik és ellentmondásmentes; elfogadva', () => {
  const p = passport([field('precondition', 'atomic_on_write', 'MIP-CONF-120'), field('deterministic', 'true', 'MIP-CONF-121'), field('max_rows', '100', 'MIP-CONF-854')]);
  assert.deepEqual(checkPassport(p, { knownTests: KNOWN }), { adapterId: 'db-adapter', fields: 3 });
  // ugyanaz a mező kétszer azonos értékkel nem ellentmondás
  assert.equal(checkPassport(passport([field('max_rows', '100', 'MIP-CONF-120'), field('max_rows', '100', 'MIP-CONF-121')]), { knownTests: KNOWN }).fields, 2);
});

test('MIP-CONF-196: Ellentmondásos vagy teszt nélküli útlevél-mező; az útlevél elutasítva', () => {
  const rejects = (p, code) => assert.throws(() => checkPassport(p, { knownTests: KNOWN }), (e) => e instanceof SealError && e.code === code && /MIP-SEAL-28/.test(e.message));
  // teszt nélküli: hiányzó, nem CONF-alakú és ismeretlen hivatkozás; hiányzó mezőlista
  rejects(passport([new Map([['name', 'max_rows'], ['value', '100']])]), 'E_PASSPORT_UNTESTED');
  rejects(passport([field('max_rows', '100', 'T47')]), 'E_PASSPORT_UNTESTED');
  rejects(passport([field('max_rows', '100', 'MIP-CONF-999')]), 'E_PASSPORT_UNTESTED');
  rejects(new Map([['adapter_id', 'x']]), 'E_PASSPORT_UNTESTED');
  // ellentmondásos: ugyanaz a mező eltérő értékkel; a mezőlista a fej precondition / deterministic értékével ellentétes
  rejects(passport([field('max_rows', '100', 'MIP-CONF-120'), field('max_rows', '1000', 'MIP-CONF-121')]), 'E_PASSPORT_CONTRADICTION');
  rejects(passport([field('precondition', 'none', 'MIP-CONF-120')]), 'E_PASSPORT_CONTRADICTION');
  rejects(passport([field('deterministic', 'true', 'MIP-CONF-120')], { deterministic: false }), 'E_PASSPORT_CONTRADICTION');
});

test('MIP-CONF-853: A jóváhagyói assertion `clientDataJSON.origin`-je nem a jóváhagyó app telepítési originje; elutasítva (E_ORIGIN)', () => {
  // a fixture-assertionök originje ORIGIN; a telepítési approval_origin más
  const other = makeWorld({ config: { approvalOrigin: 'https://phishing.riftseal.test' } });
  const s = seal(other);
  const r = issue(other, s, { approvals: approvals(other, s.digest) });
  assert.equal(r.rejection?.code, 'E_HUMAN_PENDING');
  assert.match(r.rejection?.hint ?? '', /E_ORIGIN/);
  // kontroll: a saját originnel elfogadva, és telepítési origin nélkül (a meglévő telepítések) is
  for (const config of [{ approvalOrigin: ORIGIN }, {}]) {
    const w = makeWorld({ config });
    const t = seal(w);
    assert.ok(issue(w, t, { approvals: approvals(w, t.digest) }).payload, JSON.stringify(config));
  }
});

/** A COSE-objektum payloadjának JSON-vetítése a MIP-SEAL-24 szerint (egész kulcs → decimális szöveg, bstr → base64url). */
function projectJson(v) {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('base64url');
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [String(k), projectJson(x)]));
  if (Array.isArray(v)) return v.map(projectJson);
  if (typeof v === 'bigint') return Number(v);
  return v;
}
const receiptOf = (bundle) => projectJson(decode(decode(read(`conformance/bundles/${bundle}/receipt.cbor`))[2]));

test('MIP-CONF-185: A JSON Schema / CDDL enumjából hiányzó tiltó érték (SEAL-24 séma-konformancia) a séma-ellenőrzésen bukik', () => {
  const json = JSON.parse(read('schemas/receipt.v1.schema.json'));
  const cddl = projectCddl(read('schemas/receipt.v1.cddl').toString('utf8'));
  for (const schema of [json, cddl]) {
    const ok = receiptOf('valid-request.v1');
    assert.deepEqual(validate(schema, ok), []);
    assert.deepEqual(validate(schema, receiptOf('solo-profile-receipt')), [], 'az opcionális `solo` mezővel is');
    // tiltó értékek: az enumon kívüli outcome, claims-elem, proves, és a `solo` helyettesítője
    for (const [k, bad] of [['outcome', 'RESOURCE_TRANSITION'], ['proves', 'everything'], ['claims', [...ok.claims, 'FORGED_CLAIM']], ['enforcement', 'none']]) {
      const errs = validate(schema, { ...ok, [k]: bad });
      assert.ok(errs.some((e) => e.startsWith(`$.${k}`) && /enum/.test(e)), `${k}: ${errs}`);
    }
    const solo = receiptOf('solo-profile-receipt');
    assert.ok(validate(schema, { ...solo, solo: { ...solo.solo, substitutes: ['email_otp'] } }).some((e) => /\$\.solo\.substitutes\[0\].*enum/.test(e)));
    assert.ok(validate(schema, { ...solo, solo: { ...solo.solo, profile: 'team' } }).length > 0);
  }
  // a receipt zárt enumjai a JSON Schemában `enum`-ként állnak (U-163)
  const enums = Object.entries(json.properties).filter(([, s]) => s.enum).map(([k]) => k);
  assert.ok(enums.includes('outcome') && enums.includes('decision') && enums.includes('proves'), enums.join());
});

test('MIP-CONF-109: Szóló profil a második hardverkulccsal, időzárral; a receipt a szóló profilt és a helyettesítőt megnevezi', () => {
  const w = makeWorld({ config: { profile: 'solo' } });
  const s = seal(w);
  const r = issue(w, s, { approvals: approvals(w, s.digest) });
  assert.ok(r.payload, JSON.stringify(r.rejection?.hint));
  const solo = w.iss.soloDescriptor(r.payload.get(7));
  assert.equal(solo.get('profile'), 'solo');
  assert.deepEqual(solo.get('substitutes'), ['second_hardware_key', 'sampling']);
  assert.equal(hex(solo.get('credential_id')), keys().approver2.webauthn.credential_id_hex, 'a második hardverkulcs');
  const rc = writeReceipt({ permit: { payload: r.payload, bytes: r.bytes }, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: w.K.executor.privateKey, decision: 'approve', solo });
  assert.equal(rc.payload.get('solo'), solo);
  assert.deepEqual(validate(JSON.parse(read('schemas/receipt.v1.schema.json')), projectJson(decode(decode(rc.bytes)[2]))), []);
  // kontroll: csapat-profilban nincs leíró, és a receipt `solo` mező nélküli
  const team = makeWorld();
  const t = seal(team);
  const tr = issue(team, t, { approvals: approvals(team, t.digest) });
  assert.equal(team.iss.soloDescriptor(tr.payload.get(7)), null);
  const trc = writeReceipt({ permit: { payload: tr.payload, bytes: tr.bytes }, outcome: 'REQUEST_DISPATCHED', now: team.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: team.store, lease: team.lease, timeErrorBound: 120, executorKey: team.K.executor.privateKey, decision: 'approve' });
  assert.equal(trc.payload.has('solo'), false);
});

test('MIP-CONF-112: A pillanatkép korán belüli, rajta még nem szereplő visszavonás mellett az élesítés átmegy; a vektor ezt átmenőként dokumentálja', () => {
  const dir = 'conformance/bundles/revocation-after-snapshot-within-ttl/';
  const { conf, expect, note } = JSON.parse(read(`${dir}expect.json`));
  assert.deepEqual([conf, expect.exit], [['MIP-CONF-112'], 0]);
  assert.match(note, /T0 \+ 100/);
  // a legújabb bemutatott pillanatkép (kss-3) a visszavonás (T0 + 100) előtti, és a végrehajtót aktívnak mutatja
  const snaps = [1, 2, 3].map((i) => decode(decode(read(`${dir}key-status-snapshot.${i}.cbor`))[2]));
  const last = snaps.find((p) => p.get('snapshot_id') === 'kss-3');
  assert.ok(last.get(6) < T0 + 100 && last.get(6) > T0, String(last.get(6)));
  assert.ok(last.get('key_states').every((k) => k.get('status') === 'active'));
  const r = verifyBundle(loadBundleDir(new URL(dir, ROOT).pathname));
  assert.equal(r.exitCode, 0, JSON.stringify(r.detail?.reasons));
  assert.equal(r.output.signers.executor, 'SIGNATURE_VALID');
});

const CALL = { method: 'tools/call', name: 'create_issue', arguments: { title: 'x' } };

test('MIP-CONF-854: Adapter-útlevél, amelynek minden mezője létező CONF-tesztre hivatkozik és ellentmondásmentes; elfogadva (a lezáró regiszterében, a két beépített adapterrel)', () => {
  // a két beépített útlevél ellenőrzött, és a kötés-építők az alapértelmezett regiszterből kérik
  for (const id of ['mcp', 'db']) {
    assert.equal(DEFAULT_ADAPTERS.require(id), BUILTIN_PASSPORTS[id]);
    assert.equal(checkPassport(BUILTIN_PASSPORTS[id], { knownTests: KNOWN_PASSPORT_TESTS }).adapterId, id);
  }
  assert.equal(mcpBinding({ call: CALL, domain: 'mcp:x' }).get('form'), 'request');
  // MIP 1.2aq-c: a létező CONF-tesztek halmaza a 12.9 minden nem törölt azonosítója (ugyanaz, mint a CONF-lefedettség sorai)
  const text = read(MIP_AQ_FILE).toString('utf8');
  assert.deepEqual([...KNOWN_PASSPORT_TESTS].sort(), [...componentsOf(text).keys()].sort());
  assert.equal(KNOWN_PASSPORT_TESTS.size, 751);
  // a beépített útlevelek 9 hivatkozása (7 különböző azonosító) ennek része, és mindegyiket teszt nevezi
  const refs = Object.values(BUILTIN_PASSPORTS).flatMap((p) => p.get('fields').map((f) => f.get('test')));
  assert.deepEqual([refs.length, new Set(refs).size], [9, 7]);
  const named = testNames();
  for (const id of refs) {
    assert.ok(KNOWN_PASSPORT_TESTS.has(id), id);
    assert.match(text, new RegExp(`\\| ${id} \\| (pozitív|negatív|hibainjektálás|mérés|meta) \\|`), id);
    assert.ok(named.has(id), `${id}: teszt nevezi`);
  }
  // idegen útlevél egy beépített útlevélben nem szereplő, de létező CONF-tesztre (MIP-CONF-300) hivatkozva regisztrálható
  assert.ok(new AdapterRegistry().register(passport([field('max_rows', '100', 'MIP-CONF-300')], { adapter_id: 'third-party' })).require('third-party'));
  // harmadik adapter ellenőrzött útlevéllel regisztrálható, és kötést kap
  const reg = new AdapterRegistry().register(passport([field('precondition', 'atomic_on_write', 'MIP-CONF-101')], { adapter_id: 'mcp' }));
  assert.equal(mcpBinding({ call: CALL, domain: 'mcp:x', adapters: reg }).get('form'), 'request');
});

test('MIP-CONF-196: Ellentmondásos vagy teszt nélküli útlevél-mező; az útlevél elutasítva (a termelési úton: a regisztráció és a kötés)', async () => {
  const code = (c) => (e) => e instanceof SealError && e.code === c && /MIP-SEAL-28/.test(e.message);
  // ellentmondásos és teszt nélküli útlevél, illetve útlevél nélküli adapter: nem regisztrálható
  assert.throws(() => new AdapterRegistry().register(passport([field('precondition', 'none', 'MIP-CONF-101')], { adapter_id: 'db' })), code('E_PASSPORT_CONTRADICTION'));
  assert.throws(() => new AdapterRegistry().register(passport([field('max_rows', '100', 'MIP-CONF-999')], { adapter_id: 'db' })), code('E_PASSPORT_UNTESTED'));
  // törölt CONF-azonosítóra (MIP-CONF-338, 1.2aq U-161) hivatkozó útlevél sem regisztrálható; a szabály-azonosító sem teszt
  for (const id of ['MIP-CONF-338', 'MIP-CONF-9']) assert.throws(() => new AdapterRegistry().register(passport([field('window', 'ttl', id)], { adapter_id: 'x' })), code('E_PASSPORT_UNTESTED'), id);
  assert.throws(() => new AdapterRegistry().register(null), code('E_PASSPORT_UNTESTED'));
  // a bukott regisztráció után az adapter kötést sem kap: az MCP-kötés és a prepareSqlBinding (a próbához sem nyúl)
  const reg = new AdapterRegistry();
  assert.throws(() => reg.register(passport([field('precondition', 'none', 'MIP-CONF-101')], { adapter_id: 'mcp' })), code('E_PASSPORT_CONTRADICTION'));
  assert.throws(() => mcpBinding({ call: CALL, domain: 'mcp:x', adapters: reg }), code('E_PASSPORT_UNTESTED'));
  const probe = new Proxy({}, { get: () => { throw new Error('a próbához nem nyúlhat'); } });
  await assert.rejects(prepareSqlBinding(probe, { statements: [], tables: [] }, { adapters: reg }), code('E_PASSPORT_UNTESTED'));
});
