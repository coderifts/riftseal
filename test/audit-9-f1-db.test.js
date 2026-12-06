// Covers: no new CONF row; audit-9-f1 (1), the DB adapter against a real PostgreSQL 16 (the test/audit-9-db.test.js pattern): inside
// the live transaction, after its LOCK TABLE, the whole catalog check of the plan runs again (tableFindings: trigger, RLS and
// pg_policy, adbin defaults by funcid volatility, pg_sequence, indisunique; functionFindings: the functions the statements call), with
// the diff_mismatch rollback of the trigger check of audit-9 (5). The change is made at the test fault point db:before-begin, after
// the check before the BEGIN (which stays: the early refusal without consumption).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PG_SKIP } from './p10/pg-server.js';
import { setupServer, schemaWorld, dbFlow, rowsOf } from './p10/db-world.js';

const T = { skip: PG_SKIP };
let srv = null;
before(async () => { if (!PG_SKIP) srv = await setupServer('audit9f1'); });
after(async () => { if (srv) await srv.pg.stop(); });

async function withSchema(setup, fn) {
  const sw = await schemaWorld(srv, setup);
  try { return await fn(sw); } finally { await sw.close(); }
}

const accounts = (s) => `create table ${s}.accounts (id int primary key, balance int not null, version int not null);
  insert into ${s}.accounts values (1, 100, 1), (2, 50, 1);`;
const debit = (sw, amount = 'balance - $1') => ({
  statements: [{ sql: `update ${sw.t('accounts')} set balance = ${amount}, version = version + 1 where id = $2`, params: ['10', '1'] }],
  tables: [sw.t('accounts')], base: { kind: 'version', table: sw.t('accounts'), key: { id: '1' }, column: 'version', expected: 1 },
});
const atBeforeBegin = (sql, points) => ({ at: async (point) => { points.push(point); if (point === 'db:before-begin') await sql(); } });
const state = async (sw) => rowsOf(sw.live, `select balance, version from ${sw.t('accounts')} where id = 1`);
/** The abs plan run with the faults; returns the execute result with its flow as `f`. */
const f0 = async (sw, faults) => { const f = await dbFlow(srv, debit(sw, 'balance - abs($1::int)'), { adapter: { faults } }); return { ...(await f.run()), f }; };
const record = (f) => { const r = f.w.store.recordOf(f.permit.payload.get(7)); return [r.get('state'), r.get('reason'), r.get('outcome')]; };

test('audit-9-f1 (1, MIP-DB-7) a volatile DEFAULT put on a written column between the catalog check and the BEGIN: the check inside the transaction finds it (volatile_default), rollback, REJECTED diff_mismatch, nothing committed; the next execute is refused by the check before the BEGIN, without consumption', T, () => withSchema(accounts, async (sw) => {
  const points = [];
  const faults = atBeforeBegin(() => sw.live.simple(`alter table ${sw.t('accounts')} alter column balance set default (random() * 100)::int`), points);
  const f = await dbFlow(srv, debit(sw), { adapter: { faults } });
  const r = await f.run();
  assert.deepEqual(points, ['db:before-begin']);
  assert.deepEqual([r.path, r.result.state, r.result.reason], ['b_prime', 'REJECTED', 'diff_mismatch'], JSON.stringify(r.result.detail));
  const issues = r.result.detail.issues;
  assert.ok(issues.some((x) => x.rule === 'MIP-DB-7' && x.cls === 'volatile_default' && x.path === '$.tables' && x.detail.startsWith(`${sw.t('accounts')}.balance: default`)), JSON.stringify(issues));
  assert.deepEqual(record(f), ['REJECTED', 'diff_mismatch', 'APPROVED_REQUEST']);
  assert.deepEqual(await state(sw), [['100', '1']], 'rollback: nothing committed');
  // the check before the BEGIN stays: with the default already there, a new execute is refused before consumption
  const g = await dbFlow(srv, debit(sw));
  const early = await g.run();
  assert.deepEqual([early.consumed, early.written, early.reason], [false, false, 'E_DB_B_PRIME_REJECTED']);
  assert.ok(early.issues.some((x) => x.cls === 'volatile_default'));
  assert.equal(g.w.store.recordOf(g.permit.payload.get(7)), null, 'no record');
  assert.deepEqual(await state(sw), [['100', '1']]);
}));

test('audit-9-f1 (1, MIP-DB-7) a volatile function with the name of a function the statement calls, made between the catalog check and the BEGIN: functionFindings inside the transaction finds it (any variant decides), rollback, REJECTED diff_mismatch, nothing committed', T, () => withSchema(accounts, async (sw) => {
  const points = [];
  const faults = atBeforeBegin(() => sw.live.simple(`create function ${sw.schema}.abs(int) returns int language sql volatile as $$ select $1 $$;
    revoke execute on function ${sw.schema}.abs(int) from public`), points);
  // functionFindings matches the name in any schema: the function is dropped in any case, so it does not reach the other tests
  const r = await f0(sw, faults).finally(() => sw.live.simple(`drop function if exists ${sw.schema}.abs(int)`));
  const { f } = r;
  assert.deepEqual(points, ['db:before-begin']);
  assert.deepEqual([r.path, r.result.state, r.result.reason], ['b_prime', 'REJECTED', 'diff_mismatch'], JSON.stringify(r.result.detail));
  assert.ok(r.result.detail.issues.some((x) => x.rule === 'MIP-DB-7' && x.cls === 'volatile' && x.path === '$.statements' && x.detail === 'abs: volatile'), JSON.stringify(r.result.detail.issues));
  assert.deepEqual(record(f), ['REJECTED', 'diff_mismatch', 'APPROVED_REQUEST']);
  assert.deepEqual(await state(sw), [['100', '1']], 'rollback: nothing committed');
}));

for (const amount of ['balance - $1', 'balance - abs($1::int)']) {
  test(`audit-9-f1 (1) control: without a change at db:before-begin the plan (balance = ${amount}) commits (the check inside the transaction finds nothing on an unchanged catalog)`, T, () => withSchema(accounts, async (sw) => {
    const f = await dbFlow(srv, debit(sw, amount));
    const r = await f.run();
    assert.deepEqual([r.path, r.result.state], ['b_prime', 'COMMITTED'], JSON.stringify(r.result.detail));
    assert.deepEqual(record(f).slice(0, 1), ['COMMITTED']);
    assert.deepEqual(await state(sw), [['90', '2']]);
  }));
}
