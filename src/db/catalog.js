// The catalog check of the DB adapter (MIP-DB-8) and the role / session conditions (MIP-DB-1, MIP-DB-3, MIP-DB-6): the decision comes
// from the server catalog, with the MIP-DB-8 columns (pg_proc.provolatile, pg_proc.prokind, pg_attrdef.adbin, pg_trigger.tgfoid,
// pg_class.relrowsecurity, pg_policy, pg_sequence, pg_index.indisunique). A finding is { rule, cls, column, detail }.
import { PgClient } from './pg-client.js';

const rows = (r) => PgClient.objects(r);
const splitTable = (t) => { const i = t.indexOf('.'); return i < 0 ? ['public', t] : [t.slice(0, i), t.slice(i + 1)]; };

/** The pg_proc of the function calls: volatile (`v`) and procedure (`p`) per MIP-DB-7 (with overloads any variant decides). */
export async function functionFindings(client, calls) {
  if (!calls.length) return [];
  const names = [...new Set(calls.map((c) => c.name))];
  const procs = rows(await client.query(
    'select p.proname, n.nspname, p.provolatile, p.prokind from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where p.proname = any($1::text[])',
    [`{${names.map((x) => `"${x.replace(/["\\]/g, '\\$&')}"`).join(',')}}`],
  ));
  const out = [];
  for (const c of calls) {
    const hit = procs.filter((p) => p.proname === c.name && (!c.schema || p.nspname === c.schema));
    if (hit.some((p) => p.prokind === 'p')) out.push({ rule: 'MIP-DB-7', cls: 'procedure', column: 'pg_proc.prokind', detail: `${c.name}: procedure` });
    else if (hit.some((p) => p.provolatile === 'v')) out.push({ rule: 'MIP-DB-7', cls: c.inSubquery ? 'volatile_in_subquery' : 'volatile', column: 'pg_proc.provolatile', detail: `${c.name}: volatile${c.inSubquery ? ', in a subquery' : ''}` });
  }
  return out;
}

const relOf = async (client, schema, name) => rows(await client.query('select c.oid::text as oid, c.relrowsecurity::text as rls from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in (\'r\', \'p\')', [schema, name]))[0];

/**
 * The user triggers of one table (MIP-DB-7), a constraint trigger included; audit-9 (2): with `tgdeferrable` and `tginitdeferred`, so a
 * finding names a trigger whose writes the server defers to the COMMIT (DEFERRABLE INITIALLY DEFERRED).
 */
async function triggersOf(client, t, oid) {
  const found = rows(await client.query('select t.tgname, t.tgfoid::regproc::text as fn, t.tgdeferrable::text as deferrable, t.tginitdeferred::text as initdeferred from pg_catalog.pg_trigger t where t.tgrelid = $1::oid and not t.tgisinternal', [oid]));
  return found.map((tr) => {
    const when = tr.deferrable === 'true' ? ` (deferrable${tr.initdeferred === 'true' ? ', initially deferred' : ''})` : '';
    return { rule: 'MIP-DB-7', cls: 'trigger', column: 'pg_trigger.tgfoid', detail: `${t}: trigger ${tr.tgname} → ${tr.fn}${when}` };
  });
}

/** audit-9 (5): the trigger findings of the tables alone (MIP-DB-7), for the check inside the live transaction after its LOCK TABLE. */
export async function triggerFindings(client, tables) {
  const out = [];
  for (const t of tables) {
    const rel = await relOf(client, ...splitTable(t));
    if (!rel) { out.push({ rule: 'MIP-DB-8', cls: 'unknown_table', column: 'pg_class', detail: `${t}: no such table` }); continue; }
    out.push(...await triggersOf(client, t, rel.oid));
  }
  return out;
}

/**
 * The catalog findings of the approved tables: trigger, RLS and policy, a default that is volatile or consumes an undeclared sequence,
 * and a missing unique index needed for row identification.
 * @param tables the target_scope.tables (`schema.table`)
 */
export async function tableFindings(client, tables, { declaredSequences = [] } = {}) {
  const out = [];
  for (const t of tables) {
    const rel = await relOf(client, ...splitTable(t));
    if (!rel) { out.push({ rule: 'MIP-DB-8', cls: 'unknown_table', column: 'pg_class', detail: `${t}: no such table` }); continue; }
    out.push(...await triggersOf(client, t, rel.oid));
    if (rel.rls === 'true') out.push({ rule: 'MIP-DB-7', cls: 'rls', column: 'pg_class.relrowsecurity', detail: `${t}: row-level security` });
    const pol = rows(await client.query('select count(*)::text as n from pg_catalog.pg_policy where polrelid = $1::oid', [rel.oid]))[0];
    if (pol.n !== '0') out.push({ rule: 'MIP-DB-7', cls: 'rls', column: 'pg_policy', detail: `${t}: ${pol.n} policy` });
    const defs = rows(await client.query(
      'select a.attname, d.adbin::text as bin, pg_catalog.pg_get_expr(d.adbin, d.adrelid) as expr from pg_catalog.pg_attrdef d join pg_catalog.pg_attribute a on a.attrelid = d.adrelid and a.attnum = d.adnum where d.adrelid = $1::oid',
      [rel.oid],
    ));
    for (const d of defs) {
      const ids = [...d.bin.matchAll(/:funcid (\d+)/g)].map((m) => m[1]);
      if (!ids.length) continue;
      const fns = rows(await client.query('select p.proname, p.provolatile from pg_catalog.pg_proc p where p.oid = any($1::oid[])', [`{${ids.join(',')}}`]));
      for (const f of fns.filter((x) => x.provolatile === 'v')) {
        if (f.proname !== 'nextval') { out.push({ rule: 'MIP-DB-7', cls: 'volatile_default', column: 'pg_attrdef.adbin', detail: `${t}.${d.attname}: default ${d.expr}` }); continue; }
        const seq = /nextval\('([^']+)'/.exec(d.expr)?.[1] ?? null;
        const known = seq ? rows(await client.query('select count(*)::text as n from pg_catalog.pg_sequence s where s.seqrelid = $1::regclass', [seq]))[0].n === '1' : false;
        const declared = seq && declaredSequences.some((x) => x === seq || x.endsWith(`.${seq}`) || seq.endsWith(`.${x}`));
        if (!known || !declared) out.push({ rule: 'MIP-DB-10', cls: 'undeclared_sequence', column: 'pg_sequence', detail: `${t}.${d.attname}: ${seq ?? d.expr} undeclared sequence` });
      }
    }
    const uniq = rows(await client.query('select count(*)::text as n from pg_catalog.pg_index where indrelid = $1::oid and indisunique', [rel.oid]))[0];
    if (uniq.n === '0') out.push({ rule: 'MIP-DB-8', cls: 'no_unique_index', column: 'pg_index.indisunique', detail: `${t}: no unique index (row diff identification)` });
  }
  return out;
}

/** The role conditions (MIP-DB-6): EXECUTE privilege on functions of non-system schemas, and a set `statement_timeout`. */
export async function roleFindings(client) {
  const out = [];
  const ex = rows(await client.query("select count(*)::text as n from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where n.nspname not in ('pg_catalog', 'information_schema') and n.nspname not like 'pg\\_%' and pg_catalog.has_function_privilege(p.oid, 'EXECUTE')"))[0];
  if (ex.n !== '0') out.push({ rule: 'MIP-DB-6', cls: 'execute_privilege', column: 'pg_proc', detail: `the role has EXECUTE privilege on ${ex.n} non-system functions` });
  const st = rows(await client.query("select pg_catalog.current_setting('statement_timeout') as v"))[0];
  if (st.v === '0') out.push({ rule: 'MIP-DB-6', cls: 'no_statement_timeout', column: 'statement_timeout', detail: 'statement_timeout = 0' });
  return out;
}

const SESSION_SETTINGS = ['search_path', 'TimeZone', 'DateStyle', 'IntervalStyle', 'statement_timeout', 'default_transaction_isolation', 'standard_conforming_strings', 'client_encoding'];

/** The session fingerprint (MIP-DB-1: the same role and session settings on the probe source and live). */
export async function sessionFingerprint(client) {
  const who = rows(await client.query('select current_user as cu, session_user as su, pg_catalog.pg_backend_pid()::text as pid'))[0];
  const settings = {};
  for (const s of SESSION_SETTINGS) settings[s] = rows(await client.query('select pg_catalog.current_setting($1) as v', [s]))[0].v;
  return { role: who.cu, sessionUser: who.su, pid: Number(who.pid), settings };
}
