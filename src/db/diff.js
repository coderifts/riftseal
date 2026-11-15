// A tranzakciós hatás mérése a DB-adapterben (MIP-DB-4, MIP-DB-11, MIP-DB-13, MIP-OBJ-40): a jóváhagyott táblák tartalma a
// tranzakción belül visszaolvasva, a generált oszlopok (GENERATED és IDENTITY) nélkül, és a tényleges írások táblái a
// `pg_stat_xact_user_tables` számlálóiból (a kaszkád belső triggerei által írt sorokkal együtt). A diff táblánként a törölt és
// a beszúrt sorok rendezett multihalmaza; a módosítás törlés + beszúrás. A számlálók a tranzakción belüli növekményként (lent).
import { PgClient } from './pg-client.js';

const quote = (id) => `"${id.replace(/"/g, '""')}"`;
const splitTable = (t) => { const i = t.indexOf('.'); return i < 0 ? ['public', t] : [t.slice(0, i), t.slice(i + 1)]; };

/** A tábla oszlopai: { name, generated } (a generált: attgenerated vagy attidentity nem üres). */
export async function columnsOf(client, table) {
  const [schema, name] = splitTable(table);
  const r = await client.query(
    'select a.attname, a.attgenerated::text as g, a.attidentity::text as i from pg_catalog.pg_attribute a join pg_catalog.pg_class c on c.oid = a.attrelid join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and a.attnum > 0 and not a.attisdropped order by a.attnum',
    [schema, name],
  );
  return PgClient.objects(r).map((x) => ({ name: x.attname, generated: x.g !== '' || x.i !== '' }));
}

/** A táblák pillanatképe a generált oszlopok nélkül: { table: [sor-JSON, ...] } (rendezve). */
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

/** A két pillanatkép különbsége: { table: { deleted, inserted } } (csak a változott táblák). */
export function rowDiff(before, after) {
  const out = {};
  for (const t of Object.keys(after).sort()) {
    const deleted = minus(before[t] ?? [], after[t]);
    const inserted = minus(after[t], before[t] ?? []);
    if (deleted.length || inserted.length) out[t] = { deleted, inserted };
  }
  return out;
}

/** Két diff bájtra azonos-e (a JSON-alak determinisztikus: rendezett táblák és sorok). */
export const sameDiff = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Az írás-számlálók a tranzakció mostani pontján (`schema.table` → n_tup_ins + n_tup_upd + n_tup_del). */
export async function writeCounters(client) {
  const r = await client.query("select schemaname || '.' || relname as t, (n_tup_ins + n_tup_upd + n_tup_del)::text as n from pg_catalog.pg_stat_xact_user_tables");
  return Object.fromEntries(r.rows.map(([t, n]) => [t, Number(n)]));
}

/**
 * A tranzakcióban ténylegesen írt táblák (`schema.table`, rendezve): a számlálók növekménye a tranzakción belül felvett alaphoz
 * képest. A `pg_stat_xact_*` nézet a korábbi, még nem kiírt tranzakciók számait is mutathatja (PostgreSQL 15+ megosztott
 * statisztika, mérve 16.15-ön), ezért a mérés a BEGIN utáni alap és a hatás utáni állás különbsége; tranzakción belül nincs kiírás.
 */
export async function touchedTables(client, baseline) {
  const now = await writeCounters(client);
  return Object.keys(now).filter((t) => now[t] > (baseline[t] ?? 0)).sort();
}

/** A szekvenciák állása (`schema.seq` → last_value vagy null). */
export async function sequenceState(client) {
  const r = await client.query("select schemaname || '.' || sequencename as s, coalesce(last_value::text, '') as v from pg_catalog.pg_sequences");
  return Object.fromEntries(r.rows.map(([s, v]) => [s, v]));
}
