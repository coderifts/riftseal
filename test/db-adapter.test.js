// Covers: MIP-CONF-255, MIP-CONF-258, MIP-CONF-344, MIP-CONF-345, MIP-CONF-366, MIP-CONF-367, MIP-CONF-421, MIP-CONF-444, MIP-CONF-518, MIP-CONF-587, MIP-CONF-851.
// P10: the DB adapter (MIP-DB) against a real PostgreSQL 16 through the minimal wire-protocol client (src/db/pg-client.js): the (b′)
// path with the probe-source row diff and its cascades, the switch to (c) when a (b′) precondition is missing, the tables outside
// `target_scope.tables`, the version-column CAS, the lost COMMIT response, the foreign `cnf` key and the unpinned server, the
// consumption order at the consumption point (MIP-PROTO-11), and the receipt judged by the verifier (`proves` at most `request`).
// MIP 1.2aq: no write outside a transaction, neither (b′) nor (c) (U-128); the pin comes from the policy `db_servers` (U-135).
// The server is a fresh postgres:16-alpine container of this file (or RIFTSEAL_PG_URL); without either the tests are skipped.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PG_SKIP } from './p10/pg-server.js';
import { setupServer, schemaWorld, dbFlow, rowsOf, verifyDbReceipt } from './p10/db-world.js';
import { miniPooler } from './p10/mini-pooler.js';
import { consumptionConformance } from '../src/executor/consumption-point.js';
import { PROVES } from '../src/verifier/constants.js';
import { PgClient, PgError, PgClientError } from '../src/db/pg-client.js';
import { dsnHash, prepareSqlBinding } from '../src/db/adapter.js';
import { PreSealError } from '../src/sealer/errors.js';

const T = { skip: PG_SKIP };
let srv = null;
before(async () => { if (!PG_SKIP) srv = await setupServer('adapter'); });
after(async () => { if (srv) await srv.pg.stop(); });

const cascade = (s) => `create table ${s}.parent (id int primary key, name text not null, version int not null);
  create table ${s}.child (id int primary key, parent_id int not null references ${s}.parent(id) on delete cascade);
  insert into ${s}.parent values (1, 'a', 1), (2, 'b', 1); insert into ${s}.child values (10, 1), (11, 1), (20, 2);`;
const accounts = (s) => `create table ${s}.accounts (id int primary key, balance int not null, version int not null);
  insert into ${s}.accounts values (1, 100, 1), (2, 50, 1);`;
const deleteParent = (sw) => ({
  statements: [{ sql: `delete from ${sw.t('parent')} where id = $1`, params: ['1'] }], tables: [sw.t('child'), sw.t('parent')],
  base: { kind: 'version', table: sw.t('parent'), key: { id: '1' }, column: 'version', expected: 1 },
});
const debit = (sw, o = {}) => ({
  statements: [{ sql: `update ${sw.t('accounts')} set balance = balance - $1, version = version + 1 where id = $2`, params: ['10', '1'] }],
  tables: [sw.t('accounts')], base: { kind: 'version', table: sw.t('accounts'), key: { id: '1' }, column: 'version', expected: 1 }, ...o,
});
const requestOnly = (v) => PROVES.indexOf(v.output.proves) <= PROVES.indexOf('request');

async function withSchema(setup, fn, o) {
  const sw = await schemaWorld(srv, setup, o);
  try { return await fn(sw); } finally { await sw.close(); }
}

test('P10 kliens: SCRAM-SHA-256 startup, simple és extended query paraméterekkel, SQLSTATE a hibán, tranzakció-állapot, hibás jelszó 28P01', T, async () => {
  const c = await PgClient.connect(srv.exec());
  try {
    assert.ok(Number.isSafeInteger(c.backendPid) && c.backendPid > 0);
    assert.equal(c.txStatus, 'I');
    const r = await c.query('select $1::int + 1 as n, $2::text as t', ['41', null]);
    assert.deepEqual([r.fields.map((f) => f.name), r.rows], [['n', 't'], [['42', null]]]);
    assert.deepEqual((await c.simple('select 1; select 2')).map((x) => x.rows[0][0]), ['1', '2']);
    await assert.rejects(c.simple('select * from nope_nope'), (e) => e instanceof PgError && e.code === '42P01');
    await c.simple('begin');
    assert.equal(c.txStatus, 'T');
    await assert.rejects(c.simple('select 1/0'), (e) => e.code === '22012');
    assert.equal(c.txStatus, 'E');
    await c.simple('rollback');
    assert.equal(c.txStatus, 'I');
  } finally { await c.close(); }
  await assert.rejects(PgClient.connect({ ...srv.exec(), password: 'wrong' }), (e) => e instanceof PgError && e.code === '28P01');
});

test('MIP-CONF-421: kaszkádot érintő tranzakció, amelynek kaszkád-hatása egyezik a jóváhagyottal; commit', T, () => withSchema(cascade, async (sw) => {
  const f = await dbFlow(srv, deleteParent(sw));
  assert.deepEqual(Object.keys(f.diff), [sw.t('child'), sw.t('parent')], 'a jóváhagyott diff a kaszkádot is tartalmazza (MIP-DB-11)');
  const r = await f.run();
  assert.deepEqual([r.path, r.result.state, r.written], ['b_prime', 'COMMITTED', true], JSON.stringify(r.cReasons));
  assert.deepEqual(await rowsOf(sw.live, `select id from ${sw.t('child')} order by id`), [['20']]);
  assert.deepEqual(f.cp.steps.map((s) => s.step), ['activated', 'attempted', 'effect'], 'a hatás az ATTEMPTED extendje után (MIP-PROTO-11)');
  assert.deepEqual(consumptionConformance(f.cp.steps), []);
  const { v } = await verifyDbReceipt(f);
  assert.equal(v.exitCode, 0, JSON.stringify(v.output));
  assert.ok(requestOnly(v), v.output.proves);
}));

test('MIP-CONF-366: kaszkádot érintő tranzakció, amelynek kaszkád-hatása eltér a jóváhagyottól; `state: REJECTED`, `reason: diff_mismatch`, rollback', T, () => withSchema(cascade, async (sw) => {
  const f = await dbFlow(srv, deleteParent(sw));
  // élesben a szülőnek egy harmadik gyereke is van: a céltábla (parent) diffje azonos, csak a kaszkád tér el
  await sw.live.simple(`insert into ${sw.t('child')} values (12, 1)`);
  const r = await f.run();
  assert.deepEqual([r.path, r.result.state, r.result.reason], ['b_prime', 'REJECTED', 'diff_mismatch']);
  assert.deepEqual(r.diff[sw.t('parent')], f.diff[sw.t('parent')], 'a csak céltáblás összevetés egyezést látna');
  assert.notDeepEqual(r.diff[sw.t('child')], f.diff[sw.t('child')]);
  assert.deepEqual(await rowsOf(sw.live, `select count(*) from ${sw.t('child')}`), [['4']], 'rollback');
  const rec = f.w.store.recordOf(f.permit.payload.get(7));
  assert.deepEqual([rec.get('state'), rec.get('reason')], ['REJECTED', 'diff_mismatch']);
}));

test('MIP-CONF-258: a címke determinisztikus, de a futás közbeni sor-diff eltér; rollback, `state: REJECTED`, `reason: diff_mismatch`', T, () => withSchema(accounts, async (sw) => {
  // a verzió-oszlop változatlan, az egyenleg élesben más: a futás közbeni összevetés a címkétől független (MIP-DB-9)
  const f = await dbFlow(srv, debit(sw));
  await sw.live.simple(`update ${sw.t('accounts')} set balance = 90 where id = 1`);
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.reason], ['REJECTED', 'diff_mismatch']);
  assert.deepEqual(await rowsOf(sw.live, `select balance, version from ${sw.t('accounts')} where id = 1`), [['90', '1']]);
  // OBJ-26: a DB-célon bizonyítékos felszabadítás nincs; a kötés a REJECTED után is tartott
  const b = Object.values(f.w.store.disk.bindings)[0];
  assert.deepEqual([b.targetKind, b.evidenceVerified, b.released], ['db', false, false]);
}));

test('MIP-CONF-518: a tranzakció kaszkádja a `target_scope.tables` listán kívüli táblát érint; `state: REJECTED`, `reason: diff_mismatch`', T, () => withSchema(cascade, async (sw) => {
  const f = await dbFlow(srv, deleteParent(sw), { scopeTables: [sw.t('parent')] });
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.reason, r.result.detail.outside], ['REJECTED', 'diff_mismatch', [sw.t('child')]]);
  assert.deepEqual(await rowsOf(sw.live, `select count(*) from ${sw.t('child')}`), [['3']]);
}));

test('P10 (MIP-PROTO-14, atomic_on_write): a verzió-oszlop CAS élesben elmozdult; REJECTED `cas_conflict`, a PROTO-14 válasz a friss alappal, írás nincs', T, () => withSchema(accounts, async (sw) => {
  const f = await dbFlow(srv, debit(sw));
  await sw.live.simple(`update ${sw.t('accounts')} set version = 7 where id = 1`);
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.reason], ['REJECTED', 'cas_conflict']);
  const rej = r.result.rejection;
  assert.deepEqual([rej.get('code'), rej.get('fresh_base'), rej.get('retry')], ['E_CAS_CONFLICT', '7', 'human']);
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['100']]);
}));

test('MIP-CONF-367: DB-adapter: a COMMIT elment, a válasz elveszett; `outcome: UNCERTAIN`, `state: RECONCILING`', T, () => withSchema(accounts, async (sw) => {
  const f = await dbFlow(srv, debit(sw), { adapter: { faults: { dropCommitResponse: true } } });
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.outcome], ['RECONCILING', 'UNCERTAIN']);
  assert.equal(f.w.store.recordOf(f.permit.payload.get(7)).get('state'), 'RECONCILING');
  // a szerveren a COMMIT lefutott: a hatás megtörtént, csak a végrehajtó nem tudja
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['90']]);
}));

test('MIP-CONF-444: DB-adapter idegen `cnf`-kulccsal aláírt bizonyítékot kap; nem fogyaszt', T, () => withSchema(accounts, async (sw) => {
  const f = await dbFlow(srv, debit(sw));
  const r = await f.run({ evidence: f.evidenceBy(f.w.K.rogueWebauthn.privateKey) });
  assert.deepEqual([r.consumed, r.written, r.reason], [false, false, 'E_EVIDENCE_CNF']);
  assert.deepEqual([f.cp.steps, f.w.store.recordOf(f.permit.payload.get(7))], [[], null], 'nincs aktiválás, nincs tárrekord');
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['100']]);
  assert.equal((await f.run()).result.state, 'COMMITTED', 'a saját cnf-kulccsal ugyanaz a Permit fogyasztható');
}));

test('MIP-CONF-587: írás pin nélküli DB-szerverre; nincs írás (és pinelt szerverre sem, amíg a pinelt TLS transport csak váz, MIP-DB-15)', T, () => withSchema(accounts, async (sw) => {
  // megadott transport nélkül az adapter a src/db/transport.js tlsPinnedTransport-ja: a policy `db_servers` bejegyzése nélkül el sem
  // indul (E_DB_UNPINNED), bejegyzéssel a plaintext szerver SSLRequest-re adott `N`-je E_DB_TRANSPORT (MIP 1.2aq U-135)
  const entry = { dsn_hash: dsnHash(srv.exec(srv.liveDb)), spki_sha256: new Uint8Array(32).fill(1) };
  for (const [servers, reason] of [[[], 'E_DB_UNPINNED'], [[entry], 'E_DB_TRANSPORT']]) {
    const f = await dbFlow(srv, debit(sw), { adapter: { transport: null }, servers });
    const r = await f.run();
    assert.deepEqual([r.consumed, r.written, r.reason], [false, false, reason]);
    assert.equal(f.w.store.recordOf(f.permit.payload.get(7)), null);
  }
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['100']]);
}));

async function assertPathC(f, reason) {
  const r = await f.run();
  assert.deepEqual([r.path, r.result.state], ['c', 'COMMITTED'], JSON.stringify(r));
  assert.ok(r.cReasons.some((x) => x === reason || x.startsWith(`${reason}:`)), JSON.stringify(r.cReasons));
  const { v } = await verifyDbReceipt(f);
  assert.equal(v.exitCode, 0, JSON.stringify(v.output));
  assert.ok(requestOnly(v), v.output.proves);
  return r;
}

async function resetAccounts(sw) { await sw.live.simple(`update ${sw.t('accounts')} set balance = 100, version = 1 where id = 1`); }

test('MIP-CONF-255: Eltérő szerepkör vagy session-beállítás, vagy nem zárolt alapállapot; (b′) nem támogatott, (c), `proves: request`', T, () => withSchema(accounts, async (sw) => {
  // eltérő szerepkör: a próba egy másik (ugyanígy jogosított) végrehajtói szerepkörrel futott
  await assertPathC(await dbFlow(srv, debit(sw), { probeTarget: srv.exec2(srv.probeDb) }), 'role');
  // eltérő session-beállítás: élesben más TimeZone
  const admin = await srv.adminOn(srv.liveDb);
  try {
    await admin.simple(`alter role ${srv.role} in database ${srv.liveDb} set timezone = 'Asia/Tokyo'`);
    await resetAccounts(sw);
    await assertPathC(await dbFlow(srv, debit(sw)), 'setting');
  } finally {
    await admin.simple(`alter role ${srv.role} in database ${srv.liveDb} reset timezone`);
    await admin.close();
  }
  // nem zárolt (sem verziózott, sem sor-zárolt) alapállapot; a tranzakción kívüli környezet nem (c), hanem elutasítás (MIP-CONF-851)
  await resetAccounts(sw);
  await assertPathC(await dbFlow(srv, debit(sw, { base: { kind: 'none' } })), 'unlocked_base');
}));

test('MIP-CONF-851: Tranzakción kívüli (autocommit) környezet; sem (b′), sem (c), nincs írás (E_DB_NO_TRANSACTION)', T, () => withSchema(accounts, async (sw) => {
  // a lezáró elutasítja (MIP-DB-2): a terv nem kerül csomagba
  const probe = await PgClient.connect(srv.exec(srv.probeDb));
  try {
    await assert.rejects(prepareSqlBinding(probe, { ...debit(sw, { transactional: false }), domain: 'db:rs_live' }), (e) => e instanceof PreSealError && e.rule === 'MIP-DB-2' && /E_DB_NO_TRANSACTION/.test(e.message));
  } finally { await probe.close(); }
  // a lezárón kívül összeállított anyagot az adapter is elutasítja: nincs fogyasztás, nincs (c), nincs írás
  const f = await dbFlow(srv, debit(sw, { transactional: false }), { crafted: true });
  const r = await f.run();
  assert.deepEqual([r.consumed, r.written, r.reason, r.path], [false, false, 'E_DB_NO_TRANSACTION', undefined], JSON.stringify(r));
  assert.deepEqual([f.cp.steps, f.w.store.recordOf(f.permit.payload.get(7))], [[], null]);
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['100']]);
  // kontroll: ugyanaz a terv tranzakcióban (b′)
  assert.equal((await (await dbFlow(srv, debit(sw))).run()).path, 'b_prime');
}));

test('MIP-CONF-344: pooler mögötti session; (b′) nem támogatott, (c)', T, () => withSchema(accounts, async (sw) => {
  const pool = await miniPooler(srv.exec());
  try {
    assert.notEqual(pool.pids[0], pool.pids[1]);
    await assertPathC(await dbFlow(srv, debit(sw), { liveTarget: { ...srv.exec(), host: '127.0.0.1', port: pool.port } }), 'pooler');
  } finally { await pool.close(); }
  // pooler nélkül ugyanaz a terv (b′)
  assert.equal((await (await dbFlow(srv, debit(sw, { base: { kind: 'version', table: sw.t('accounts'), key: { id: '1' }, column: 'version', expected: 2 } }))).run()).path, 'b_prime');
}));

test('MIP-CONF-345: READ COMMITTED izoláció; (b′) nem támogatott, (c)', T, () => withSchema(accounts, async (sw) => {
  await assertPathC(await dbFlow(srv, debit(sw, { isolation: 'read committed' })), 'isolation');
  // READ COMMITTED sor-zárral (MIP-DB-5: SERIALIZABLE vagy sor-zár) a (b′) feltétele teljesül
  await resetAccounts(sw);
  const locked = await (await dbFlow(srv, debit(sw, { isolation: 'read committed', base: { kind: 'lock', table: sw.t('accounts'), key: { id: '1' } } }))).run();
  assert.deepEqual([locked.path, locked.result.state], ['b_prime', 'COMMITTED'], JSON.stringify(locked.cReasons));
}));

test('P10 kliens: a hibainjektált válaszvesztés a kliens saját kódja (E_PG_RESPONSE_LOST), és utána a kliens zárt', T, async () => {
  const c = await PgClient.connect(srv.exec());
  await assert.rejects(c.simple('select 1', { dropResponse: true }), (e) => e instanceof PgClientError && e.code === 'E_PG_RESPONSE_LOST');
  await assert.rejects(c.simple('select 1'), (e) => e instanceof PgClientError);
});
