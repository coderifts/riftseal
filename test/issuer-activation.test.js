// P2a, kibocsátó: az aktiválási szakasz (MIP-PROTO-42, MIP-PROTO-16, MIP-PROTO-17, MIP-PROTO-13), a tesztnevek a 12.2
// CONF-azonosítói. A fogyasztási pont a végrehajtó-stub része (src/executor/consumption-point.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { makeWorld, seal, issue, consume, consumptionPoint, M, TARGET_SCOPE, DB_SCOPE } from './p2a/world.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { encode, decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { BadRequest } from '../src/issuer/rejection.js';

const hex = (b) => Buffer.from(b).toString('hex');

function evidence(w, p, o = {}) {
  return activationEvidence({
    jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: o.packageDigest ?? p.payload.get('package_digest'),
    consumptionPointId: o.cp ?? 'cp-broker-1', targetScopeHash: o.tsh ?? targetScopeHash(p.payload.get('target_scope')), nonce: o.nonce ?? new Uint8Array(randomBytes(16)),
  }, w.K.executor.privateKey);
}

function activation(w, p, o = {}) {
  return M([
    ['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', o.evidence ?? evidence(w, p, o)], ['package_digest', o.reqPackageDigest ?? p.payload.get('package_digest')],
    ['store_id', o.storeId ?? 'exec-store-1'], ['writer_epoch', o.epoch ?? w.lease.epoch], ['check', o.check ?? 'consume'], ['run_id', o.runId ?? null], ['git', o.git ?? null],
  ]);
}

const denied = (r, retry) => {
  assert.equal(r.get('activated'), false);
  assert.equal(r.get('reason'), 'activation_denied');
  if (retry) assert.equal(r.get('retry'), retry);
};

test('MIP-CONF-439: aktiválási bizonyíték nonce nélkül, vagy git-úton nem parent_oid ‖ new_tip_oid, hosztolt úton nem parent_oid ‖ tree_oid nonce-szal: elutasítva', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p, { nonce: new Uint8Array(15) });
  assert.throws(() => w.iss.activate(activation(w, p, { evidence: ev })), BadRequest);
  const parent = new Uint8Array(20).fill(1); const tip = new Uint8Array(20).fill(2); const tree = new Uint8Array(20).fill(3); // nyers 20 bájtos OID-k (MIP 1.2an 2.2)
  const git = M([['parent_oid', parent], ['new_tip_oid', tip]]);
  denied(w.iss.activate(activation(w, p, { cp: 'cp-git-1', git, nonce: new Uint8Array(randomBytes(40)) })), 'none');
  const hosted = M([['parent_oid', parent], ['tree_oid', tree]]);
  denied(w.iss.activate(activation(w, p, { cp: 'cp-hosted-1', git: hosted, nonce: new Uint8Array(Buffer.concat([parent, tip])) })), 'none');
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
  assert.throws(() => w.iss.activate(activation(w, p, { cp: 'cp-git-1', git: M([['parent_oid', parent]]) })), BadRequest); // hiányzó new_tip_oid: 400, nem kivétel
  // a helyes származtatott nonce mellett az aktiválás sikerül (a negatívok nem vakok)
  const ok = w.iss.activate(activation(w, p, { cp: 'cp-git-1', git, nonce: new Uint8Array(Buffer.concat([parent, tip])) }));
  assert.equal(ok.get('activated'), true);
});

test('MIP-CONF-514: a broker és a DB-adapter jti-nként eltérő, friss, legalább 128 bites nonce-ot ad: a bizonyítékok elfogadva, a nonce-ok különböznek', () => {
  const w = makeWorld();
  const a = issue(w, seal(w)); const b = issue(w, seal(w, { domain: 'db:accounts' }), { targetScope: DB_SCOPE });
  const na = new Uint8Array(randomBytes(16)); const nb = new Uint8Array(randomBytes(16));
  assert.notDeepEqual(na, nb);
  assert.equal(w.iss.activate(activation(w, a, { nonce: na })).get('activated'), true);
  assert.equal(w.iss.activate(activation(w, b, { cp: 'cp-db-1', nonce: nb })).get('activated'), true);
  // ugyanaz a nonce egy másik jti-n már nem friss
  const c = issue(w, seal(w, { n: 2 }));
  denied(w.iss.activate(activation(w, c, { nonce: na })), 'none');
});

test('MIP-CONF-515: a bizonyíték target_scope_hash-e MCP/HTTP- vagy DB-mezőben eltér a fogyasztóétól: elutasítva', async () => {
  for (const [scope, field, value, cpId] of [[TARGET_SCOPE, 'host', 'evil.example', 'cp-broker-1'], [TARGET_SCOPE, 'route_template', '/x', 'cp-broker-1'], [TARGET_SCOPE, 'provider', 'gitlab', 'cp-broker-1'], [DB_SCOPE, 'tables', ['public.other'], 'cp-db-1'], [DB_SCOPE, 'dsn_hash', new Uint8Array(32)]]) {
    const w = makeWorld();
    const p = issue(w, seal(w), { targetScope: scope });
    const other = new Map(scope); other.set(field, value);
    // a fogyasztó helyi egyeztetése (MIP-PROTO-11 (0)(b)): fogyasztás és kibocsátói kérelem nélkül
    const cp = consumptionPoint(w, w.store, () => w.lease, { id: cpId ?? 'cp-db-1', targetScope: other });
    const r = await consume(w, p, { cp });
    assert.equal(r.result.activated, false, field);
    assert.equal(w.store.records.length, 0);
    // a kibocsátó a Permit target_scope-jához méri: végleges elutasítás és visszavonás
    denied(w.iss.activate(activation(w, p, { cp: cpId ?? 'cp-db-1', tsh: targetScopeHash(other) })), 'none');
    assert.ok(w.iss.revokedJtis.has(hex(p.payload.get(7))), field);
  }
});

test('MIP-CONF-547: a required check ugyanarra a bizonyítékra pull_request, merge_group és újrafuttatás: egy fogyasztás, a többi idempotens olvasás', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  assert.equal(w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-1' })).get('activated'), true);
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  const first = await consume(w, p, { effect });
  assert.equal(first.result.state, 'COMMITTED');
  const rerun = await consume(w, p, { effect });
  assert.equal(rerun.result.idempotent, true);
  assert.equal(effects, 1);
  assert.equal(w.store.records.filter((r) => r.get('jti') && hex(r.get('jti')) === hex(p.payload.get(7))).length, 2); // ATTEMPTED + COMMITTED
});

test('MIP-CONF-653: az olvasó (pull_request) check ismétlése ugyanarra a bizonyítékra, azonos futáson belül: az első döntés, riasztás nincs', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  const a = w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-7' }));
  const b = w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-7' }));
  assert.deepEqual(encode(a), encode(b));
  assert.equal(w.iss.alerts.length, 0);
});

test('MIP-CONF-652: második aktiválási kérelem ugyanarra a jti-re más bizonyítékkal: activation_denied, a tulajdonosnak riasztás', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  assert.equal(w.iss.activate(activation(w, p)).get('activated'), true);
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'second_activation').length, 1);
});

test('MIP-CONF-668: a Permit visszavonva, és ugyanaz a bizonyíték újra bemutatva: elutasítva, a gyorsítótárazott első döntés nem érvényes rá', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  assert.equal(w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'r' })).get('activated'), true);
  w.iss.revoke(hex(p.payload.get(7)));
  denied(w.iss.activate(activation(w, p, { evidence: ev })), 'none');
});

test('MIP-CONF-665: átmeneti aktiválási elutasítás (a leltár unknown): activation_denied, retry: allowed, a jti nem vonódik vissza, a tisztulás után sikerül', () => {
  let inv = 'unknown';
  const w = makeWorld({ config: { inventory: () => inv } });
  inv = 'clean';
  const p = issue(w, seal(w));
  inv = 'unknown';
  denied(w.iss.activate(activation(w, p)), 'allowed');
  assert.equal(w.iss.revokedJtis.has(hex(p.payload.get(7))), false);
  inv = 'clean';
  assert.equal(w.iss.activate(activation(w, p)).get('activated'), true);
});

test('MIP-CONF-666: végleges aktiválási elutasítás (tainted leltár): retry: none, a jti visszavonva, ismételt aktiválás elutasítva, a kötésre új Permit kérhető', () => {
  let inv = 'clean';
  const w = makeWorld({ config: { inventory: () => inv } });
  const s = seal(w);
  const p = issue(w, s);
  inv = 'tainted';
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.ok(w.iss.revokedJtis.has(hex(p.payload.get(7))));
  inv = 'clean';
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.ok(issue(w, s).payload, 'új Permit a kötésre');
});

test('MIP-CONF-632: a kibocsátó a kanári-egyeztetésre nem válaszol: nincs aktiválás, a jti nem fogy', async () => {
  const w = makeWorld({ canaryCheck: () => { throw new Error('a kanári-szolgáltatás nem válaszol'); } });
  const p = issue(w, seal(w));
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(w.cp.audit.at(-1).reason, 'issuer_unreachable');
  assert.equal(w.store.records.length, 0);
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
});

test('MIP-CONF-635: hash-lekérdezés a kanári-egyeztetésre jti és aktiválási bizonyíték nélkül: a kibocsátó nem válaszol', () => {
  const w = makeWorld();
  const canary = seal(w); const p = issue(w, canary);
  w.iss.updateCanary([canary.digest]);
  const noEvidence = activation(w, p); noEvidence.delete('evidence');
  assert.throws(() => w.iss.activate(noEvidence), BadRequest);
  const bogus = activation(w, p, { evidence: new Uint8Array([0x84, 0x40, 0xa0, 0x40, 0x40]) });
  assert.throws(() => w.iss.activate(bogus), BadRequest);
  assert.equal(w.iss.alerts.length, 0);
  assert.equal(w.iss.revokedJtis.size, 0);
});

test('MIP-CONF-636: teljes aktiválási kérelem, de a bizonyíték package_digest-je eltér a Permitben aláírttól: activation_denied, riasztás a próbálkozásról', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  denied(w.iss.activate(activation(w, p, { packageDigest: new Uint8Array(32).fill(9) })), 'none');
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'package_digest_mismatch').length, 1);
});

function canaryWorld() {
  const w = makeWorld();
  const real = seal(w); const canary = seal(w, { domain: 'github:o/r-decoy' }); // csalicél a policy névterében
  const pr = issue(w, real); const pc = issue(w, canary);
  w.iss.updateCanary([canary.digest]); // a lista frissítése a kanári Permitjének kiadása után
  return { w, real, canary, pr, pc };
}

test('MIP-CONF-637, MIP-CONF-649: a lista frissítése előtt kiadott, kanárira szóló Permit aktiválása: visszavonás, riasztó receipt, activation_denied, tárrekord nincs, a riasztás nem a fogyasztási ponté', async () => {
  const { w, pc } = canaryWorld();
  const before = w.store.backup();
  const r = await consume(w, pc);
  assert.equal(r.result.activated, false);
  assert.equal(r.result.reason, 'activation_denied');
  assert.ok(w.iss.revokedJtis.has(hex(pc.payload.get(7))));
  assert.equal(w.iss.alertReceipts.length, 1);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_activation').length, 1);
  assert.deepEqual(w.store.backup().records, before.records);
  // a fogyasztási pont audit-rekordja nem hordozza a kanárit, és a riasztást nem tudja elhallgatni
  assert.deepEqual(Object.keys(w.cp.audit.at(-1)).sort(), ['at', 'jti', 'package_digest', 'reason', 'retry']);
  w.cp.audit.length = 0;
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_activation').length, 1);
});

test('MIP-CONF-631: aktiválás kanári package_digest-sel: a kibocsátó HMAC-egyeztetése elutasítja, a végrehajtó activation_denied-et lát, blokklistát, HMAC-kulcsot vagy ellenőrző komponenst nem kap', () => {
  const { w, pc } = canaryWorld();
  const r = w.iss.activate(activation(w, pc));
  denied(r, 'none');
  assert.deepEqual([...r.keys()].sort(), ['activated', 'mip_version', 'reason', 'retry']);
  const bytes = Buffer.from(encode(r));
  assert.equal(bytes.indexOf(Buffer.from(w.iss.canary.hmacKey)), -1);
  for (const e of w.iss.canary.entries) assert.equal(bytes.indexOf(Buffer.from(e)), -1);
});

test('MIP-CONF-645: kanári-találat és nem-kanári aktiválási elutasítás: a végrehajtó felé adott ok bájtra azonos (activation_denied)', () => {
  let inv = 'clean';
  const { w, pc } = canaryWorld();
  const canary = w.iss.activate(activation(w, pc));
  const w2 = makeWorld({ config: { inventory: () => inv } });
  const p2 = issue(w2, seal(w2));
  inv = 'tainted';
  const other = w2.iss.activate(activation(w2, p2));
  assert.deepEqual(encode(canary), encode(other));
});

test('MIP-CONF-669: kanári és más végleges ok miatti visszavonás: a pillanatkép-bejegyzés bájtra azonos alakú (okot nem hordoz), mindkettő retry: none', () => {
  let inv = 'clean';
  const w = makeWorld({ config: { inventory: () => inv } });
  const canary = seal(w); const other = seal(w, { domain: 'github:o/other' });
  const pc = issue(w, canary); const po = issue(w, other);
  w.iss.updateCanary([canary.digest]);
  const a = w.iss.activate(activation(w, pc));
  inv = 'tainted';
  const b = w.iss.activate(activation(w, po));
  assert.equal(a.get('retry'), 'none'); assert.equal(b.get('retry'), 'none');
  const snap = decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload);
  const entries = snap.get('revoked_jtis');
  assert.deepEqual(entries.map(hex).sort(), [hex(pc.payload.get(7)), hex(po.payload.get(7))].sort());
  // a bejegyzés maga a 16 bájtos jti: azonos CBOR-alak, ok nélkül; a pillanatkép mezőkészlete a 2.1 sora
  assert.ok(entries.every((e) => e instanceof Uint8Array && e.length === 16));
  assert.deepEqual([...snap.keys()].map(String).sort(), ['1', '6', 'mandate_epoch', 'policy_epoch', 'revoked_jtis', 'revoked_writer_epochs']);
});

test('MIP-CONF-281: a kanári (a valódi csomag mutációja csalicélponttal) és a valódi csomag a fogyasztó oldalán megkülönböztethetetlen', async () => {
  const { w, pr, pc } = canaryWorld();
  const shape = (p) => [...p.payload.keys()].map(String).sort();
  assert.deepEqual(shape(pr), shape(pc));
  assert.equal(pc.payload.get('enforcement'), pr.payload.get('enforcement'));
  let inv = 'clean';
  const w2 = makeWorld({ config: { inventory: () => inv } });
  const p2 = issue(w2, seal(w2));
  inv = 'tainted';
  const real = await consume(w2, p2);
  const can = await consume(w, pc);
  assert.deepEqual(real.result, can.result);
  assert.equal(w.store.records.length, w2.store.records.length);
});
