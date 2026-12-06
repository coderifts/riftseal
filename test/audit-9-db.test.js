// Covers: no new CONF row; audit-9 (the measurements of fb06665, grok-audit-9-pre 3 and -f1 3b, 3f), the DB adapter against a real
// PostgreSQL 16 (the test/db-adapter.test.js pattern):
// (2) a DEFERRABLE INITIALLY DEFERRED constraint trigger fires inside the measured transaction (SET CONSTRAINTS ALL IMMEDIATE after the
//     statements), so its write to another table is in the counters before the decision: rollback, REJECTED diff_mismatch;
// (3) a table the transaction writes that is not in the plan's tables (a cascade target the Permit lists) is the diff_mismatch
//     rollback, and the probe refuses to seal it (MIP-DB-11);
// (4b) a COMMIT the server refuses after a matching diff: 40001 and 40P01 REJECTED cas_conflict, any other SQLSTATE (23503)
//     REJECTED diff_mismatch, nothing committed (the pair of MIP-CONF-367);
// (5) a constraint trigger made between the catalog check and the BEGIN is found inside the transaction after its LOCK TABLE:
//     REJECTED, and a LISTEN client gets no notification;
// (6) DO, CALL, SET, SET LOCAL, RESET, LISTEN, NOTIFY, UNLISTEN, setval and currval: one vector each, at sealing and in the adapter.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PG_SKIP } from './p10/pg-server.js';
import { setupServer, schemaWorld, dbFlow, rowsOf } from './p10/db-world.js';
import { commitFaultProxy } from './p10/commit-fault-proxy.js';
import { PgClient } from '../src/db/pg-client.js';
import { findings, prepareSqlBinding } from '../src/db/adapter.js';
import { tableFindings } from '../src/db/catalog.js';
import { touchedTables, writeCounters } from '../src/db/diff.js';
import { PreSealError } from '../src/sealer/errors.js';

const T = { skip: PG_SKIP };
let srv = null;
before(async () => { if (!PG_SKIP) srv = await setupServer('audit9'); });
after(async () => { if (srv) await srv.pg.stop(); });

async function withSchema(setup, fn, o) {
  const sw = await schemaWorld(srv, setup, o);
  try { return await fn(sw); } finally { await sw.close(); }
}

const sleep = (ms) => new Promise((ok) => { setTimeout(ok, ms); });
const count = async (sw, table) => (await rowsOf(sw.live, `select count(*) from ${sw.t(table)}`))[0][0];

// parent ← child (ON DELETE CASCADE), and an audit table for the deferred trigger's write
const cascade = (s) => `create table ${s}.parent (id int primary key, name text not null, version int not null);
  create table ${s}.child (id int primary key, parent_id int not null references ${s}.parent(id) on delete cascade);
  create table ${s}.audit (id int primary key);
  insert into ${s}.parent values (1, 'a', 1), (2, 'b', 1); insert into ${s}.child values (10, 1), (11, 1), (20, 2);`;
/** The plan of grok-audit-9-pre-f1 3b: the plan names the parent only, the DELETE cascades into the child. */
const deleteParentOnly = (sw) => ({
  statements: [{ sql: `delete from ${sw.t('parent')} where id = $1`, params: ['1'] }], tables: [sw.t('parent')],
  base: { kind: 'version', table: sw.t('parent'), key: { id: '1' }, column: 'version', expected: 1 },
});
/** The probe without the cascade (the live server has it): the parent-only plan seals there. */
const probeWithoutCascade = (sw) => sw.probe.simple(`alter table ${sw.t('child')} drop constraint child_parent_id_fkey`);

test('audit-9 (3, MIP-DB-11, MIP-OBJ-40) the plan names the parent, the Permit the parent and the child, the DELETE cascades: REJECTED diff_mismatch with the child as unplanned, rollback (the child keeps its rows); the probe does not seal the parent-only plan when the cascade is there', T, () => withSchema(cascade, async (sw) => {
  // the probe side: the cascade is measured by the counters, outside the plan, so no SEALED package
  const probe = await PgClient.connect(srv.exec(srv.probeDb));
  try {
    await assert.rejects(prepareSqlBinding(probe, { ...deleteParentOnly(sw), domain: 'db:rs_live' }),
      (e) => e instanceof PreSealError && e.rule === 'MIP-DB-11' && e.message.includes(`the transaction writes tables outside the plan: ${sw.t('child')}`));
  } finally { await probe.close(); }
  // the live side: sealed on a probe without the cascade, run on the live server with it
  await probeWithoutCascade(sw);
  const f = await dbFlow(srv, deleteParentOnly(sw), { scopeTables: [sw.t('parent'), sw.t('child')] });
  assert.deepEqual(Object.keys(f.diff), [sw.t('parent')]);
  const r = await f.run();
  assert.deepEqual([r.path, r.result.state, r.result.reason], ['b_prime', 'REJECTED', 'diff_mismatch'], JSON.stringify(r.result.detail));
  assert.deepEqual([r.result.detail.unplanned, r.result.detail.outside], [[sw.t('child')], []]);
  assert.deepEqual([await count(sw, 'child'), await count(sw, 'parent')], ['3', '2'], 'rollback');
  const rec = f.w.store.recordOf(f.permit.payload.get(7));
  assert.deepEqual([rec.get('state'), rec.get('reason')], ['REJECTED', 'diff_mismatch']);
}));

test('audit-9 (2, MIP-DB-11) a DEFERRABLE INITIALLY DEFERRED constraint trigger on the cascade-reached child writes into the audit table: its write is measured before the decision (SET CONSTRAINTS ALL IMMEDIATE), the audit table is outside the Permit, rollback, REJECTED diff_mismatch, the audit table keeps its row count; the catalog names the trigger deferrable', T, () => withSchema(cascade, async (sw) => {
  const fn = `${sw.schema}.audit_fn`;
  await sw.live.simple(`create function ${fn}() returns trigger language plpgsql as $$ begin insert into ${sw.t('audit')} values (old.id); return null; end $$;
    revoke execute on function ${fn}() from public;
    create constraint trigger audit_later after delete on ${sw.t('child')} deferrable initially deferred for each row execute function ${fn}()`);
  // the catalog check reads tgdeferrable and tginitdeferred (the trigger is on the child, which this plan does not name)
  const tf = await tableFindings(sw.live, [sw.t('child')]);
  assert.ok(tf.some((x) => x.cls === 'trigger' && x.detail === `${sw.t('child')}: trigger audit_later → ${fn} (deferrable, initially deferred)`), JSON.stringify(tf));
  // the mechanism on the server: the deferred write is in the counters only after SET CONSTRAINTS ALL IMMEDIATE
  await sw.live.simple('begin');
  const base = await writeCounters(sw.live);
  await sw.live.simple(`delete from ${sw.t('parent')} where id = 2`);
  const beforeImmediate = await touchedTables(sw.live, base);
  await sw.live.simple('set constraints all immediate');
  const afterImmediate = await touchedTables(sw.live, base);
  await sw.live.simple('rollback');
  assert.deepEqual([beforeImmediate, afterImmediate], [[sw.t('child'), sw.t('parent')], [sw.t('audit'), sw.t('child'), sw.t('parent')]]);
  // the adapter
  await probeWithoutCascade(sw);
  const f = await dbFlow(srv, deleteParentOnly(sw), { scopeTables: [sw.t('parent'), sw.t('child')] });
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.reason], ['REJECTED', 'diff_mismatch'], JSON.stringify(r.result.detail));
  assert.deepEqual(r.result.detail.outside, [sw.t('audit')], 'the deferred write is measured: the audit table is outside the Permit');
  assert.deepEqual(r.result.detail.unplanned, [sw.t('audit'), sw.t('child')]);
  assert.deepEqual([await count(sw, 'audit'), await count(sw, 'child')], ['0', '3'], 'rollback: the second table has its row count');
}));

const accounts = (s) => `create table ${s}.accounts (id int primary key, balance int not null, version int not null);
  insert into ${s}.accounts values (1, 100, 1), (2, 50, 1);
  create function ${s}.tell() returns trigger language plpgsql as $$ begin perform pg_notify('a9_${s}', 'committed'); return null; end $$;`;
const debit = (sw) => ({
  statements: [{ sql: `update ${sw.t('accounts')} set balance = balance - $1, version = version + 1 where id = $2`, params: ['10', '1'] }],
  tables: [sw.t('accounts')], base: { kind: 'version', table: sw.t('accounts'), key: { id: '1' }, column: 'version', expected: 1 },
});

test('audit-9 (4b, U-221) the pair of MIP-CONF-367: after a matching diff the server refuses the COMMIT (ErrorResponse C 40001, 40P01, 23503): nothing is committed, the record is REJECTED, cas_conflict for 40001 and 40P01 (with the PROTO-14 response), diff_mismatch for 23503', T, () => withSchema(accounts, async (sw) => {
  const target = srv.exec();
  for (const [code, reason] of [['40001', 'cas_conflict'], ['40P01', 'cas_conflict'], ['23503', 'diff_mismatch']]) {
    const proxy = await commitFaultProxy(target, { code });
    try {
      const f = await dbFlow(srv, debit(sw), { liveTarget: { ...target, host: '127.0.0.1', port: proxy.port } });
      const r = await f.run();
      assert.deepEqual([r.path, r.result.state, r.result.reason, r.result.detail.sqlstate, r.result.detail.at], ['b_prime', 'REJECTED', reason, code, 'commit'], JSON.stringify(r.result.detail));
      assert.equal(proxy.refused, 1, `${code}: one COMMIT refused`);
      const rec = f.w.store.recordOf(f.permit.payload.get(7));
      assert.deepEqual([rec.get('state'), rec.get('reason'), rec.get('outcome')], ['REJECTED', reason, 'APPROVED_REQUEST'], code);
      if (reason === 'cas_conflict') assert.deepEqual([r.result.rejection.get('code'), r.result.rejection.get('retry')], ['E_CAS_CONFLICT', 'human'], code);
      else assert.equal(r.result.rejection, undefined, code);
      assert.deepEqual(await rowsOf(sw.live, `select balance, version from ${sw.t('accounts')} where id = 1`), [['100', '1']], `${code}: nothing committed`);
    } finally { await proxy.close(); }
  }
  // control: the lost COMMIT response is still RECONCILING (MIP-CONF-367, unchanged)
  const lost = await (await dbFlow(srv, debit(sw), { adapter: { faults: { dropCommitResponse: true } } })).run();
  assert.deepEqual([lost.result.state, lost.result.outcome], ['RECONCILING', 'UNCERTAIN']);
}));

test('audit-9 (5, MIP-DB-7) a constraint trigger made between the catalog check and the BEGIN (the test fault point db:before-begin): the check inside the transaction, after its LOCK TABLE, finds it; REJECTED, rollback, and the LISTEN client gets no notification', T, () => withSchema(accounts, async (sw) => {
  const listener = await srv.adminOn(srv.liveDb);
  const points = [];
  try {
    await listener.simple(`listen a9_${sw.schema}`);
    const faults = { at: async (point) => {
      points.push(point);
      if (point === 'db:before-begin') await sw.live.simple(`create constraint trigger tell_later after update on ${sw.t('accounts')} deferrable initially deferred for each row execute function ${sw.schema}.tell()`);
    } };
    const f = await dbFlow(srv, debit(sw), { adapter: { faults } });
    const r = await f.run();
    assert.deepEqual(points, ['db:before-begin']);
    assert.deepEqual([r.result.state, r.result.reason], ['REJECTED', 'diff_mismatch'], JSON.stringify(r.result.detail));
    assert.ok(r.result.detail.issues.some((x) => x.cls === 'trigger' && x.detail.includes('tell_later') && x.detail.includes('deferrable')), JSON.stringify(r.result.detail.issues));
    assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')} where id = 1`), [['100']]);
    await sleep(300);
    await listener.simple('select 1');
    assert.deepEqual(listener.notifications, [], 'no notification');
    // control: the same trigger fires and notifies on a committed update outside the adapter (the LISTEN client hears it)
    await sw.live.simple(`update ${sw.t('accounts')} set balance = balance where id = 2`);
    await sleep(300);
    await listener.simple('select 1');
    assert.deepEqual(listener.notifications.map((n) => [n.channel, n.payload]), [[`a9_${sw.schema}`, 'committed']]);
  } finally { await listener.close(); }
}));

// ---- (6) the lexer forms on the server ----

const rulesBase = (s) => `create table ${s}.a (id int primary key, n int not null);
  insert into ${s}.a values (1, 1);
  create sequence ${s}.sq;
  create procedure ${s}.p() language sql as $$ update ${s}.a set n = n + 1 $$;`;

test('audit-9 (6) DO, CALL, SET, SET LOCAL, RESET, LISTEN, NOTIFY, UNLISTEN, setval and currval, one vector each: no SEALED package, and the adapter refuses a package assembled without sealing before consumption (no activation, no record, no write)', T, () => withSchema(rulesBase, async (sw) => {
  const cases = [
    [`do $$ begin update ${sw.t('a')} set n = n + 1; end $$`, 'ddl', 'MIP-DB-6'],
    [`call ${sw.schema}.p()`, 'procedure', 'MIP-DB-7'],
    [`set search_path = ${sw.schema}`, 'session_variable', 'MIP-DB-7'],
    ["set local statement_timeout = '1s'", 'session_variable', 'MIP-DB-7'],
    ['reset search_path', 'session_variable', 'MIP-DB-7'],
    ['listen ch', 'pg_notify', 'MIP-DB-7'],
    ["notify ch, 'x'", 'pg_notify', 'MIP-DB-7'],
    ['unlisten ch', 'pg_notify', 'MIP-DB-7'],
    [`select setval('${sw.t('sq')}', 5)`, 'undeclared_sequence', 'MIP-DB-10'],
    [`select currval('${sw.t('sq')}')`, 'undeclared_sequence', 'MIP-DB-10'],
  ];
  const probe = await PgClient.connect(srv.exec(srv.probeDb));
  try {
    for (const [sql, cls, rule] of cases) {
      const plan = { statements: [{ sql, params: [] }], tables: [sw.t('a')] };
      const all = await findings(probe, plan);
      assert.ok(all.some((x) => x.cls === cls && x.rule === rule), `${sql}: ${JSON.stringify(all)}`);
      await assert.rejects(prepareSqlBinding(probe, { ...plan, domain: 'db:rs_live' }), (e) => e instanceof PreSealError && e.code === 'E_SEAL_REJECTED', sql);
      const f = await dbFlow(srv, plan, { crafted: true });
      const r = await f.run();
      assert.deepEqual([r.consumed, r.written, r.reason], [false, false, 'E_DB_B_PRIME_REJECTED'], sql);
      assert.ok(r.issues.some((x) => x.cls === cls && x.rule === rule), `${sql}: ${JSON.stringify(r.issues)}`);
      assert.deepEqual([f.cp.steps, f.w.store.recordOf(f.permit.payload.get(7))], [[], null], sql);
    }
    // a declared sequence: setval and currval stay with the catalog's decision (pg_proc volatile, MIP-DB-7)
    for (const sql of [`select setval('${sw.t('sq')}', 5)`, `select currval('${sw.t('sq')}')`]) {
      const all = await findings(probe, { statements: [{ sql, params: [] }], tables: [sw.t('a')], sequences: [sw.t('sq')] });
      assert.deepEqual(all.map((x) => `${x.rule}:${x.cls}`), ['MIP-DB-7:volatile'], sql);
    }
  } finally { await probe.close(); }
  assert.deepEqual(await rowsOf(sw.live, `select id, n from ${sw.t('a')} order by id`), [['1', '1']]);
}));
