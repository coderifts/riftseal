// Measuring the transactional effect in the DB adapter (MIP-DB-4, MIP-DB-11, MIP-DB-13, MIP-OBJ-40): the contents of the approved
// tables read back inside the transaction, without generated columns (GENERATED and IDENTITY), and the tables actually written from
// the `pg_stat_xact_user_tables` counters (including rows written by internal cascade triggers). The diff is per table the sorted
// multiset of deleted and inserted rows; an update is delete + insert. The counters are taken as increments inside the transaction (below).
import { PgClient } from './pg-client.js';

const quote = (id) => `"${id.replace(/"/g, '""')}"`;
const splitTable = (t) => { const i = t.indexOf('.'); return i < 0 ? ['public', t] : [t.slice(0, i), t.slice(i + 1)]; };

/** The table columns: { name, generated } (generated: attgenerated or attidentity is non-empty). */
export async function columnsOf(client, table) {
  const [schema, name] = splitTable(table);
  const r = await client.query(
    'select a.attname, a.attgenerated::text as g, a.attidentity::text as i from pg_catalog.pg_attribute a join pg_catalog.pg_class c on c.oid = a.attrelid join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and a.attnum > 0 and not a.attisdropped order by a.attnum',
    [schema, name],
  );
  return PgClient.objects(r).map((x) => ({ name: x.attname, generated: x.g !== '' || x.i !== '' }));
}

/** Snapshot of the tables without generated columns: { table: [row JSON, ...] } (sorted). */
export async function snapshot(client, tables) {
  const out = {};
  for (const t of tables) {
    const cols = (await columnsOf(client, t)).filter((c) => !c.generated);
    const [schema, name] = splitTable(t);
    const r = await client.query(`select pg_catalog.json_build_array(${cols.map((c) => `${quote(c.name)}::text`).join(', ')})::text as row from ${quote(schema)}.${quote(name)}`);
    out[t] = r.rows.map((x) => x[0]).sort();
  }
  return out;
}

function minus(a, b) {
  const left = new Map();
  for (const x of b) left.set(x, (left.get(x) ?? 0) + 1);
  const out = [];
  for (const x of a) {
    const n = left.get(x) ?? 0;
    if (n > 0) left.set(x, n - 1); else out.push(x);
  }
  return out.sort();
}

/** The difference of two snapshots: { table: { deleted, inserted } } (changed tables only). */
export function rowDiff(before, after) {
  const out = {};
  for (const t of Object.keys(after).sort()) {
    const deleted = minus(before[t] ?? [], after[t]);
    const inserted = minus(after[t], before[t] ?? []);
    if (deleted.length || inserted.length) out[t] = { deleted, inserted };
  }
  return out;
}

/** Whether two diffs are byte-identical (the JSON form is deterministic: sorted tables and rows). */
export const sameDiff = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** The write counters at the current point of the transaction (`schema.table` → n_tup_ins + n_tup_upd + n_tup_del). */
export async function writeCounters(client) {
  const r = await client.query("select schemaname || '.' || relname as t, (n_tup_ins + n_tup_upd + n_tup_del)::text as n from pg_catalog.pg_stat_xact_user_tables");
  return Object.fromEntries(r.rows.map(([t, n]) => [t, Number(n)]));
}

/**
 * The tables actually written in the transaction (`schema.table`, sorted): the counter increments relative to the baseline taken
 * inside the transaction. The `pg_stat_xact_*` view can also show counts of earlier, not yet flushed transactions (PostgreSQL 15+
 * shared statistics, measured on 16.15), so the measurement is the baseline after BEGIN versus the state after the effect; no flush in a transaction.
 */
export async function touchedTables(client, baseline) {
  const now = await writeCounters(client);
  return Object.keys(now).filter((t) => now[t] > (baseline[t] ?? 0)).sort();
}

/** The sequence state (`schema.seq` → last_value or null). */
export async function sequenceState(client) {
  const r = await client.query("select schemaname || '.' || sequencename as s, coalesce(last_value::text, '') as v from pg_catalog.pg_sequences");
  return Object.fromEntries(r.rows.map(([s, v]) => [s, v]));
}
