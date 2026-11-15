// A DB-adapter katalógus-ellenőrzése (MIP-DB-8) és a szerepkör / session feltételei (MIP-DB-1, MIP-DB-3, MIP-DB-6): a döntés a
// szerver katalógusából, a MIP-DB-8 oszlopaival (pg_proc.provolatile, pg_proc.prokind, pg_attrdef.adbin, pg_trigger.tgfoid,
// pg_class.relrowsecurity, pg_policy, pg_sequence, pg_index.indisunique). A lelet { rule, cls, column, detail }.
import { PgClient } from './pg-client.js';

const rows = (r) => PgClient.objects(r);
const splitTable = (t) => { const i = t.indexOf('.'); return i < 0 ? ['public', t] : [t.slice(0, i), t.slice(i + 1)]; };

/** A függvényhívások pg_proc-ja: volatilis (`v`) és eljárás (`p`) a MIP-DB-7 szerint (túlterhelésnél bármelyik változat dönt). */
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
    if (hit.some((p) => p.prokind === 'p')) out.push({ rule: 'MIP-DB-7', cls: 'procedure', column: 'pg_proc.prokind', detail: `${c.name}: eljárás` });
    else if (hit.some((p) => p.provolatile === 'v')) out.push({ rule: 'MIP-DB-7', cls: c.inSubquery ? 'volatile_in_subquery' : 'volatile', column: 'pg_proc.provolatile', detail: `${c.name}: volatilis${c.inSubquery ? ', subquery-ben' : ''}` });
  }
  return out;
}

/**
 * A jóváhagyott táblák katalógus-lelete: trigger, RLS és policy, volatilis vagy nem deklarált szekvenciát fogyasztó alapérték, és a
 * sor-azonosításhoz szükséges egyedi index hiánya.
 * @param tables a target_scope.tables (`schema.table`)
 */
export async function tableFindings(client, tables, { declaredSequences = [] } = {}) {
  const out = [];
  for (const t of tables) {
    const [schema, name] = splitTable(t);
    const rel = rows(await client.query('select c.oid::text as oid, c.relrowsecurity::text as rls from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in (\'r\', \'p\')', [schema, name]))[0];
    if (!rel) { out.push({ rule: 'MIP-DB-8', cls: 'unknown_table', column: 'pg_class', detail: `${t}: nincs ilyen tábla` }); continue; }
    for (const tr of rows(await client.query('select t.tgname, t.tgfoid::regproc::text as fn from pg_catalog.pg_trigger t where t.tgrelid = $1::oid and not t.tgisinternal', [rel.oid]))) {
      out.push({ rule: 'MIP-DB-7', cls: 'trigger', column: 'pg_trigger.tgfoid', detail: `${t}: trigger ${tr.tgname} → ${tr.fn}` });
    }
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
        if (f.proname !== 'nextval') { out.push({ rule: 'MIP-DB-7', cls: 'volatile_default', column: 'pg_attrdef.adbin', detail: `${t}.${d.attname}: alapérték ${d.expr}` }); continue; }
        const seq = /nextval\('([^']+)'/.exec(d.expr)?.[1] ?? null;
        const known = seq ? rows(await client.query('select count(*)::text as n from pg_catalog.pg_sequence s where s.seqrelid = $1::regclass', [seq]))[0].n === '1' : false;
        const declared = seq && declaredSequences.some((x) => x === seq || x.endsWith(`.${seq}`) || seq.endsWith(`.${x}`));
        if (!known || !declared) out.push({ rule: 'MIP-DB-10', cls: 'undeclared_sequence', column: 'pg_sequence', detail: `${t}.${d.attname}: ${seq ?? d.expr} nem deklarált szekvencia` });
      }
    }
    const uniq = rows(await client.query('select count(*)::text as n from pg_catalog.pg_index where indrelid = $1::oid and indisunique', [rel.oid]))[0];
    if (uniq.n === '0') out.push({ rule: 'MIP-DB-8', cls: 'no_unique_index', column: 'pg_index.indisunique', detail: `${t}: nincs egyedi index (a sor-diff azonosítása)` });
  }
  return out;
}

/** A szerepkör feltételei (MIP-DB-6): EXECUTE-jog a nem rendszer-sémák függvényein, és a beállított `statement_timeout`. */
export async function roleFindings(client) {
  const out = [];
  const ex = rows(await client.query("select count(*)::text as n from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where n.nspname not in ('pg_catalog', 'information_schema') and n.nspname not like 'pg\\_%' and pg_catalog.has_function_privilege(p.oid, 'EXECUTE')"))[0];
  if (ex.n !== '0') out.push({ rule: 'MIP-DB-6', cls: 'execute_privilege', column: 'pg_proc', detail: `a szerepkör ${ex.n} nem rendszer-függvényen EXECUTE-jogú` });
  const st = rows(await client.query("select pg_catalog.current_setting('statement_timeout') as v"))[0];
  if (st.v === '0') out.push({ rule: 'MIP-DB-6', cls: 'no_statement_timeout', column: 'statement_timeout', detail: 'statement_timeout = 0' });
  return out;
}

const SESSION_SETTINGS = ['search_path', 'TimeZone', 'DateStyle', 'IntervalStyle', 'statement_timeout', 'default_transaction_isolation', 'standard_conforming_strings', 'client_encoding'];

/** A session ujjlenyomata (MIP-DB-1: azonos szerepkör és session-beállítás a próba-forráson és élesben). */
export async function sessionFingerprint(client) {
  const who = rows(await client.query('select current_user as cu, session_user as su, pg_catalog.pg_backend_pid()::text as pid'))[0];
  const settings = {};
  for (const s of SESSION_SETTINGS) settings[s] = rows(await client.query('select pg_catalog.current_setting($1) as v', [s]))[0].v;
  return { role: who.cu, sessionUser: who.su, pid: Number(who.pid), settings };
}
