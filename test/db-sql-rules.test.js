// Covers: MIP-CONF-256, MIP-CONF-257, MIP-CONF-259, MIP-CONF-346, MIP-CONF-347, MIP-CONF-348, MIP-CONF-349, MIP-CONF-350, MIP-CONF-351, MIP-CONF-352, MIP-CONF-353, MIP-CONF-354, MIP-CONF-355, MIP-CONF-356, MIP-CONF-357, MIP-CONF-358, MIP-CONF-359, MIP-CONF-360, MIP-CONF-361, MIP-CONF-362, MIP-CONF-363, MIP-CONF-364, MIP-CONF-365, MIP-CONF-428.
// P10: the (b′) rejections of the DB adapter against a real PostgreSQL 16: the MIP-DB-7 deny list one vector per CONF row, DDL, the
// EXECUTE right and the missing statement_timeout of the role (MIP-DB-6), the catalog decision column by column (MIP-DB-8), the
// undeclared sequence consumption (MIP-DB-10) and the generated column value in the package (MIP-DB-13). Every deny-list vector is
// measured twice: at sealing on the probe source (no SEALED package) and in the adapter's own check before consumption on a
// package assembled without the sealing checks (no activation, no store record, no write).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PG_SKIP } from './p10/pg-server.js';
import { setupServer, schemaWorld, dbFlow, rowsOf } from './p10/db-world.js';
import { PgClient } from '../src/db/pg-client.js';
import { findings, prepareSqlBinding } from '../src/db/adapter.js';
import { PreSealError } from '../src/sealer/errors.js';

const T = { skip: PG_SKIP };
let srv = null;
before(async () => { if (!PG_SKIP) srv = await setupServer('rules'); });
after(async () => { if (srv) await srv.pg.stop(); });

const base = (s) => `create table ${s}.a (id int primary key, n int not null, ts timestamptz, u uuid, note text);
  insert into ${s}.a values (1, 1, null, null, 'x');
  create function ${s}.vf() returns int volatile language sql as 'select 1';
  create function ${s}.sidefx() returns int volatile language plpgsql as $$ begin insert into ${s}.a values (99, 99, null, null, 'side'); return 1; end $$;
  create procedure ${s}.p() language sql as $$ update ${s}.a set n = n + 1 $$;`;

async function withSchema(setup, fn, o) {
  const sw = await schemaWorld(srv, setup, o);
  try { return await fn(sw); } finally { await sw.close(); }
}

async function onProbe(fn) {
  const probe = await PgClient.connect(srv.exec(srv.probeDb));
  try { return await fn(probe); } finally { await probe.close(); }
}

/** Sealing rejects (not SEALED), and the findings include the expected class with the expected rule. */
async function sealRejects(plan, cls, rule) {
  await onProbe(async (probe) => {
    const all = await findings(probe, plan);
    assert.ok(all.some((x) => x.cls === cls && x.rule === rule), `${cls}/${rule}: ${JSON.stringify(all)}`);
    await assert.rejects(prepareSqlBinding(probe, { ...plan, domain: 'db:rs_live' }), (e) => e instanceof PreSealError && e.code === 'E_SEAL_REJECTED');
  });
}

/** The adapter also rejects a package assembled without sealing, before consumption: no activation, store record or write. */
async function adapterRejects(sw, plan, cls) {
  const before = await rowsOf(sw.live, `select id, n, note from ${sw.t('a')} order by id`);
  const f = await dbFlow(srv, plan, { crafted: true });
  const r = await f.run();
  assert.deepEqual([r.consumed, r.written, r.reason], [false, false, 'E_DB_B_PRIME_REJECTED']);
  assert.ok(r.issues.some((x) => x.cls === cls), `${cls}: ${JSON.stringify(r.issues)}`);
  assert.deepEqual([f.cp.steps, f.w.store.recordOf(f.permit.payload.get(7))], [[], null]);
  assert.deepEqual(await rowsOf(sw.live, `select id, n, note from ${sw.t('a')} order by id`), before);
}

const plan = (sw, sql, o = {}) => ({ statements: [{ sql, params: o.params ?? [] }], tables: o.tables ?? [sw.t('a')], ...o.extra });

async function denyVector(sw, sql, cls, rule = 'MIP-DB-7', o = {}) {
  const p = plan(sw, sql, o);
  await sealRejects(p, cls, rule);
  await adapterRejects(sw, p, cls);
}

/** The cases of one deny-list CONF row on a fresh schema (the title is a literal in the test() call: coverage reads the source). */
const vectors = (cases, o = {}) => () => withSchema(base, async (sw) => {
  for (const [sql, cls, rule] of cases(sw)) await denyVector(sw, sql, cls, rule);
}, o);

test('MIP-CONF-346: DDL in the (b′) transaction; rejected', T, vectors((sw) => [
  [`create table ${sw.schema}.x (id int)`, 'ddl', 'MIP-DB-6'], [`alter table ${sw.t('a')} add column z int`, 'ddl', 'MIP-DB-6'], [`truncate ${sw.t('a')}`, 'ddl', 'MIP-DB-6'],
]));
test('MIP-CONF-349: MIP-DB-7 deny list, separate vector: `now()` and its family (`current_timestamp`, `current_date`, `localtimestamp`, `statement_timestamp()` …) in the (b′) transaction; rejected', T, vectors((sw) => [
  [`update ${sw.t('a')} set ts = now() where id = 1`, 'now'], [`update ${sw.t('a')} set ts = current_timestamp where id = 1`, 'now'],
  // MIP 1.2aq U-126: the other members of the family too
  [`update ${sw.t('a')} set ts = current_date where id = 1`, 'now'], [`update ${sw.t('a')} set ts = localtimestamp where id = 1`, 'now'],
  [`update ${sw.t('a')} set ts = statement_timestamp() where id = 1`, 'now'], [`update ${sw.t('a')} set ts = clock_timestamp() where id = 1`, 'now'],
]));
test('MIP-CONF-350: MIP-DB-7 deny list, separate vector: `random()` in the (b′) transaction; rejected', T, vectors((sw) => [[`update ${sw.t('a')} set n = (random() * 10)::int where id = 1`, 'random']]));
test('MIP-CONF-351: MIP-DB-7 deny list, separate vector: `gen_random_uuid()`, `uuidv4()` or `uuidv7()` in the (b′) transaction; rejected', T, vectors((sw) => [
  [`update ${sw.t('a')} set u = gen_random_uuid() where id = 1`, 'random_uuid'], [`update ${sw.t('a')} set u = uuidv4() where id = 1`, 'random_uuid'], [`update ${sw.t('a')} set u = uuidv7() where id = 1`, 'random_uuid'],
]));
test('MIP-CONF-352: MIP-DB-7 deny list, separate vector: `uuid_generate_v4()` in the (b′) transaction; rejected', T, vectors((sw) => [[`update ${sw.t('a')} set u = uuid_generate_v4() where id = 1`, 'uuid_ossp']], { extensions: ['uuid-ossp'] }));
test('MIP-CONF-353: MIP-DB-7 deny list, separate vector: `pg_notify` in the (b′) transaction; rejected', T, vectors((sw) => [[`select pg_notify('rs', 'x') from ${sw.t('a')}`, 'pg_notify'], ["notify rs, 'x'", 'pg_notify']]));
test('MIP-CONF-354: MIP-DB-7 deny list, separate vector: `dblink` in the (b′) transaction; rejected', T, vectors((sw) => [
  [`update ${sw.t('a')} set note = (select x from dblink('dbname=rs_live', 'select 1::text') as t(x text)) where id = 1`, 'dblink'],
], { extensions: ['dblink'] }));
test('MIP-CONF-355: MIP-DB-7 deny list, separate vector: `COPY … PROGRAM` in the (b′) transaction; rejected', T, vectors((sw) => [[`copy ${sw.t('a')} from program 'id'`, 'copy_program']]));
test('MIP-CONF-356: MIP-DB-7 deny list, separate vector: `data-modifying CTE` in the (b′) transaction; rejected', T, vectors((sw) => [[`with d as (delete from ${sw.t('a')} where id = 1 returning id) select count(*) from d`, 'data_modifying_cte']]));
test('MIP-CONF-357: MIP-DB-7 deny list, separate vector: `FOR UPDATE SKIP LOCKED` in the (b′) transaction; rejected', T, vectors((sw) => [[`select id from ${sw.t('a')} where id = 1 for update skip locked`, 'skip_locked']]));
test('MIP-CONF-358: MIP-DB-7 deny list, separate vector: `volatile function in a subquery` in the (b′) transaction; rejected', T, vectors((sw) => [[`update ${sw.t('a')} set n = (select ${sw.schema}.vf()) where id = 1`, 'volatile_in_subquery']]));
test('MIP-CONF-359: MIP-DB-7 deny list, separate vector: `function with side effects or volatile function` in the (b′) transaction; rejected', T, vectors((sw) => [
  [`update ${sw.t('a')} set n = ${sw.schema}.vf() where id = 1`, 'volatile'], [`update ${sw.t('a')} set n = ${sw.schema}.sidefx() where id = 1`, 'volatile'],
]));
test('MIP-CONF-361: MIP-DB-7 deny list, separate vector: `ON CONFLICT` in the (b′) transaction; rejected', T, vectors((sw) => [[`insert into ${sw.t('a')} values (2, 2, null, null, 'y') on conflict do nothing`, 'on_conflict']]));
test('MIP-CONF-362: MIP-DB-7 deny list, separate vector: `MERGE` in the (b′) transaction; rejected', T, vectors((sw) => [[`merge into ${sw.t('a')} t using (select 1 as id) src on t.id = src.id when matched then update set n = 2`, 'merge']]));
test('MIP-CONF-363: MIP-DB-7 deny list, separate vector: `stored procedure` in the (b′) transaction; rejected', T, vectors((sw) => [[`call ${sw.schema}.p()`, 'procedure'], [`select ${sw.schema}.p()`, 'procedure']]));
test('MIP-CONF-365: MIP-DB-7 deny list, separate vector: `session variable` in the (b′) transaction; rejected', T, vectors((sw) => [
  ['set search_path = public', 'session_variable'], [`select set_config('rs.x', '1', false) from ${sw.t('a')}`, 'session_variable'], [`update ${sw.t('a')} set note = current_setting('rs.x', true) where id = 1`, 'session_variable'],
]));

test('MIP-CONF-360: MIP-DB-7 deny list, separate vector: `trigger` in the (b′) transaction; rejected', T, () => withSchema((s) => `${base(s)}
  create function ${s}.trg() returns trigger language plpgsql as $$ begin new.n := new.n + 1; return new; end $$;
  create trigger t_a before update on ${s}.a for each row execute function ${s}.trg();`, async (sw) => {
  await denyVector(sw, `update ${sw.t('a')} set n = 5 where id = 1`, 'trigger');
}));

test('MIP-CONF-364: MIP-DB-7 deny list, separate vector: `RLS` in the (b′) transaction; rejected', T, () => withSchema((s) => `${base(s)}
  alter table ${s}.a enable row level security; create policy p_a on ${s}.a using (true);`, async (sw) => {
  await denyVector(sw, `update ${sw.t('a')} set n = 5 where id = 1`, 'rls');
}));

test('MIP-CONF-347: role with `EXECUTE` privilege; rejected', T, () => withSchema(base, async (sw) => {
  for (const c of [sw.live, sw.probe]) await c.simple(`grant execute on function ${sw.schema}.vf() to ${srv.role}`);
  await denyVector(sw, `update ${sw.t('a')} set n = 5 where id = 1`, 'execute_privilege', 'MIP-DB-6');
  for (const c of [sw.live, sw.probe]) await c.simple(`revoke execute on function ${sw.schema}.vf() from ${srv.role}`);
  await onProbe(async (probe) => assert.deepEqual(await findings(probe, plan(sw, `update ${sw.t('a')} set n = 5 where id = 1`)), [], 'no finding without the privilege'));
}));

test('MIP-CONF-348: missing `statement_timeout`; rejected', T, () => withSchema(base, async (sw) => {
  const admin = await srv.adminOn('postgres');
  try {
    await admin.simple(`alter role ${srv.role} set statement_timeout = 0`);
    await denyVector(sw, `update ${sw.t('a')} set n = 5 where id = 1`, 'no_statement_timeout', 'MIP-DB-6');
  } finally {
    await admin.simple(`alter role ${srv.role} set statement_timeout = '5s'`);
    await admin.close();
  }
}));

test('MIP-CONF-256: data-modifying CTE, `FOR UPDATE SKIP LOCKED`, volatile function in a subquery, trigger, `ON CONFLICT`, `MERGE`; (b′) rejected', T, () => withSchema((s) => `${base(s)}
  create table ${s}.tr (id int primary key, n int not null); insert into ${s}.tr values (1, 1);
  create function ${s}.trg() returns trigger language plpgsql as $$ begin return new; end $$;
  create trigger t_tr before update on ${s}.tr for each row execute function ${s}.trg();`, async (sw) => {
  const cases = [
    [`with d as (update ${sw.t('a')} set n = 2 where id = 1 returning id) select count(*) from d`, 'data_modifying_cte'],
    [`select id from ${sw.t('a')} for update skip locked`, 'skip_locked'],
    [`update ${sw.t('a')} set n = (select ${sw.schema}.vf()) where id = 1`, 'volatile_in_subquery'],
    [`update ${sw.t('tr')} set n = 2 where id = 1`, 'trigger', [sw.t('tr')]],
    [`insert into ${sw.t('a')} values (1, 1, null, null, 'x') on conflict (id) do update set n = 3`, 'on_conflict'],
    [`merge into ${sw.t('a')} t using (select 1 as id) src on t.id = src.id when matched then delete`, 'merge'],
  ];
  for (const [sql, cls, tables] of cases) {
    const p = plan(sw, sql, { tables });
    await sealRejects(p, cls, 'MIP-DB-7');
    await adapterRejects(sw, p, cls);
  }
}));

test('MIP-CONF-257: the catalog check finds a forbidden element column by column (provolatile, prokind, adbin, tgfoid, relrowsecurity, pg_policy, pg_sequence, indisunique); (b′) cannot be granted', T, () => withSchema((s) => `${base(s)}
  create table ${s}.t_trg (id int primary key, n int); create function ${s}.trg() returns trigger language plpgsql as $$ begin return new; end $$;
  create trigger t1 before insert on ${s}.t_trg for each row execute function ${s}.trg();
  create table ${s}.t_rls (id int primary key); alter table ${s}.t_rls enable row level security;
  create table ${s}.t_pol (id int primary key); create policy p1 on ${s}.t_pol using (true);
  create table ${s}.t_def (id int primary key, r float8 default random());
  create table ${s}.t_seq (id serial primary key, n int);
  create table ${s}.t_nouniq (n int);`, async (sw) => {
  const tables = ['t_trg', 't_rls', 't_pol', 't_def', 't_seq', 't_nouniq'].map(sw.t);
  const p = { statements: [{ sql: `select ${sw.schema}.vf()`, params: [] }, { sql: `select ${sw.schema}.p()`, params: [] }], tables };
  await onProbe(async (probe) => {
    const cols = [...new Set((await findings(probe, p)).map((x) => x.column))].sort();
    assert.deepEqual(cols, ['pg_attrdef.adbin', 'pg_class.relrowsecurity', 'pg_index.indisunique', 'pg_policy', 'pg_proc.prokind', 'pg_proc.provolatile', 'pg_sequence', 'pg_trigger.tgfoid']);
    await assert.rejects(prepareSqlBinding(probe, { ...p, domain: 'db:rs_live' }), PreSealError);
    // the declared sequence removes the pg_sequence finding, the rest remain
    const declared = (await findings(probe, { ...p, sequences: [`${sw.schema}.t_seq_id_seq`] })).map((x) => x.column);
    assert.ok(!declared.includes('pg_sequence') && declared.includes('pg_index.indisunique'));
  });
}));

test('MIP-CONF-259: sequence consumption not declared in the package; not SEALED', T, () => withSchema((s) => `create table ${s}.ident (id int generated always as identity primary key, name text not null);
  create table ${s}.ser (id serial primary key, name text not null);`, async (sw) => {
  await onProbe(async (probe) => {
    // IDENTITY: no default expression; consumption shows in the sequence position measured on the probe (nextval is not lost on ROLLBACK)
    const ident = { statements: [{ sql: `insert into ${sw.t('ident')} (name) values ($1)`, params: ['x'] }], tables: [sw.t('ident')] };
    await assert.rejects(prepareSqlBinding(probe, { ...ident, domain: 'db:rs_live' }), (e) => e instanceof PreSealError && e.rule === 'MIP-DB-10' && /ident_id_seq/.test(e.message));
    const seq = (await probe.query('select pg_catalog.pg_get_serial_sequence($1, $2)', [sw.t('ident'), 'id'])).rows[0][0];
    const ok = await prepareSqlBinding(probe, { ...ident, sequences: [seq], domain: 'db:rs_live' });
    assert.deepEqual(ok.material.get('sequences'), [seq], 'declared: SEALED, the sequence is in the package (MIP-DB-10)');
    // serial: the catalog (pg_attrdef + pg_sequence) decides
    const ser = { statements: [{ sql: `insert into ${sw.t('ser')} (name) values ($1)`, params: ['x'] }], tables: [sw.t('ser')] };
    await assert.rejects(prepareSqlBinding(probe, { ...ser, domain: 'db:rs_live' }), (e) => e instanceof PreSealError && e.rule === 'MIP-DB-10');
    // nextval in the statement
    await assert.rejects(prepareSqlBinding(probe, { statements: [{ sql: `insert into ${sw.t('ident')} (name) values (nextval('${sw.schema}.ser_id_seq')::text)`, params: [] }], tables: [sw.t('ident')], domain: 'db:rs_live' }), (e) => e.rule === 'MIP-DB-10');
  });
}));

test('MIP-CONF-428: a generated column value obtained on the clone is in the package; not SEALED', T, () => withSchema((s) => `create table ${s}.o (id int primary key, qty int not null, total int generated always as (qty * 2) stored);`, async (sw) => {
  const p = { statements: [{ sql: `insert into ${sw.t('o')} (id, qty) values ($1, $2)`, params: ['5', '3'] }], tables: [sw.t('o')] };
  await onProbe(async (probe) => {
    await assert.rejects(prepareSqlBinding(probe, { ...p, intent: [{ table: sw.t('o'), values: { id: 5, qty: 3, total: 6 } }], domain: 'db:rs_live' }),
      (e) => e instanceof PreSealError && e.rule === 'MIP-DB-13' && e.fieldPath === '$.intent[0].values.total');
    const ok = await prepareSqlBinding(probe, { ...p, intent: [{ table: sw.t('o'), values: { id: 5, qty: 3 } }], domain: 'db:rs_live' });
    assert.deepEqual(ok.diff, { [sw.t('o')]: { deleted: [], inserted: ['["5", "3"]'] } }, 'the diff without the generated column (MIP-DB-4, MIP-DB-13)');
  });
}));
