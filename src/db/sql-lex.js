// A jóváhagyott SQL statikus vizsgálata a DB-adapterben (MIP-DB-6, MIP-DB-7, MIP-DB-10): tokenizálás (megjegyzések, szöveg-,
// escape- és dollár-literálok, idézett azonosítók, paraméterek), az utasítás fajtája, és a tiltott szerkezetek osztályai. A
// függvényhívások neve a katalógus-ellenőrzés (src/db/catalog.js) bemenete: a volatilitást és a `prokind`-ot a szerver pg_proc-ja
// dönti el, nem ez a fájl. Egy elem egy utasítás; a `;` utáni további utasítás elutasítás.

const DDL = new Set(['create', 'alter', 'drop', 'truncate', 'grant', 'revoke', 'comment', 'reindex', 'vacuum', 'cluster', 'refresh', 'security', 'do', 'import', 'analyze', 'discard', 'reassign']);
const NOT_DML = new Set(['begin', 'start', 'commit', 'end', 'rollback', 'abort', 'savepoint', 'release', 'prepare', 'execute', 'deallocate', 'lock', 'load', 'checkpoint', 'fetch', 'move', 'declare', 'close', 'explain', 'show', 'table', 'values']);
const DML = new Set(['insert', 'update', 'delete', 'select', 'with']);
// a `(` előtt álló, nem függvény kulcsszavak
const NOT_CALL = new Set(['in', 'exists', 'values', 'any', 'all', 'some', 'select', 'as', 'on', 'using', 'from', 'join', 'where', 'and', 'or', 'not', 'row', 'array', 'cast', 'coalesce', 'nullif', 'greatest', 'least', 'into', 'set', 'returning', 'over', 'filter', 'within', 'by', 'when', 'then', 'else', 'case', 'is', 'like', 'between', 'with', 'recursive', 'lateral', 'conflict', 'do', 'update', 'insert', 'delete', 'default', 'primary', 'key', 'references', 'check', 'unique', 'partition', 'window', 'group', 'order', 'having', 'limit', 'offset', 'union', 'intersect', 'except']);
// név szerinti tiltólista (MIP-DB-7): a CONF-sorok osztályai; a `now()` családjába a zárójel nélküli SQL-időfüggvények is
const NAMED = new Map([
  ['now', 'now'], ['statement_timestamp', 'now'], ['transaction_timestamp', 'now'], ['clock_timestamp', 'now'], ['timeofday', 'now'],
  ['random', 'random'], ['random_normal', 'random'], ['setseed', 'random'],
  ['gen_random_uuid', 'random_uuid'], ['uuidv4', 'random_uuid'], ['uuidv7', 'random_uuid'],
  ['uuid_generate_v1', 'uuid_ossp'], ['uuid_generate_v1mc', 'uuid_ossp'], ['uuid_generate_v4', 'uuid_ossp'],
  ['pg_notify', 'pg_notify'], ['set_config', 'session_variable'], ['current_setting', 'session_variable'],
]);
const TIME_KEYWORDS = new Set(['current_timestamp', 'current_time', 'current_date', 'localtimestamp', 'localtime']);

export class SqlLexError extends Error {
  constructor(message) { super(message); this.name = 'SqlLexError'; }
}

/** @returns [{ t: 'word' | 'qid' | 'str' | 'num' | 'param' | 'op', v }] (a `word` kisbetűs) */
export function tokenize(sql) {
  const out = [];
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    if (/\s/.test(c)) { i += 1; continue; }
    if (c === '-' && sql[i + 1] === '-') { while (i < n && sql[i] !== '\n') i += 1; continue; }
    if (c === '/' && sql[i + 1] === '*') {
      let depth = 1; i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') { depth += 1; i += 2; } else if (sql[i] === '*' && sql[i + 1] === '/') { depth -= 1; i += 2; } else i += 1;
      }
      if (depth) throw new SqlLexError('lezáratlan /* megjegyzés');
      continue;
    }
    if (c === "'" || ((c === 'e' || c === 'E') && sql[i + 1] === "'")) {
      const esc = c !== "'";
      i += esc ? 2 : 1;
      let v = '';
      for (;;) {
        if (i >= n) throw new SqlLexError('lezáratlan szöveg-literál');
        if (esc && sql[i] === '\\') { v += sql[i + 1] ?? ''; i += 2; continue; }
        if (sql[i] === "'") { if (sql[i + 1] === "'") { v += "'"; i += 2; continue; } i += 1; break; }
        v += sql[i]; i += 1;
      }
      out.push({ t: 'str', v });
      continue;
    }
    if (c === '"') {
      let v = ''; i += 1;
      for (;;) {
        if (i >= n) throw new SqlLexError('lezáratlan idézett azonosító');
        if (sql[i] === '"') { if (sql[i + 1] === '"') { v += '"'; i += 2; continue; } i += 1; break; }
        v += sql[i]; i += 1;
      }
      out.push({ t: 'qid', v });
      continue;
    }
    if (c === '$') {
      const p = /^\$(\d+)/.exec(sql.slice(i));
      if (p) { out.push({ t: 'param', v: Number(p[1]) }); i += p[0].length; continue; }
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (!tag) throw new SqlLexError('érvénytelen $ a szövegben');
      const end = sql.indexOf(tag[0], i + tag[0].length);
      if (end < 0) throw new SqlLexError('lezáratlan dollár-literál');
      out.push({ t: 'str', v: sql.slice(i + tag[0].length, end) });
      i = end + tag[0].length;
      continue;
    }
    const w = /^[A-Za-z_][A-Za-z0-9_$]*/.exec(sql.slice(i));
    if (w) { out.push({ t: 'word', v: w[0].toLowerCase() }); i += w[0].length; continue; }
    const num = /^\d+(\.\d+)?([eE][+-]?\d+)?/.exec(sql.slice(i));
    if (num) { out.push({ t: 'num', v: num[0] }); i += num[0].length; continue; }
    out.push({ t: 'op', v: c });
    i += 1;
  }
  return out;
}

const isName = (tok) => tok && (tok.t === 'word' || tok.t === 'qid');
const nameOf = (tok) => (tok.t === 'qid' ? tok.v : tok.v);

/**
 * Egy utasítás statikus vizsgálata.
 * @param o { declaredSequences: ['schema.seq', ...] }
 * @returns { kind, issues: [{ rule, cls, detail }], calls: [{ name, schema, inSubquery }] }
 */
export function analyzeStatement(sql, { declaredSequences = [] } = {}) {
  const issues = [];
  const calls = [];
  const add = (rule, cls, detail) => issues.push({ rule, cls, detail });
  let tokens;
  try { tokens = tokenize(sql); } catch (e) {
    if (e instanceof SqlLexError) return { kind: null, issues: [{ rule: 'MIP-DB-6', cls: 'unparsable', detail: e.message }], calls };
    throw e;
  }
  const semi = tokens.findIndex((x) => x.t === 'op' && x.v === ';');
  if (semi >= 0 && semi < tokens.length - 1) add('MIP-DB-6', 'multiple_statements', 'egy elem egy utasítás');
  const body = semi >= 0 ? tokens.slice(0, semi) : tokens;
  const lead = body[0]?.t === 'word' ? body[0].v : null;
  if (!lead) return { kind: null, issues: [{ rule: 'MIP-DB-6', cls: 'empty', detail: 'üres utasítás' }], calls };
  if (DDL.has(lead)) add('MIP-DB-6', 'ddl', `DDL: ${lead.toUpperCase()}`);
  else if (lead === 'copy') add(body.some((x) => x.t === 'word' && x.v === 'program') ? 'MIP-DB-7' : 'MIP-DB-6', body.some((x) => x.t === 'word' && x.v === 'program') ? 'copy_program' : 'not_dml', 'COPY');
  else if (lead === 'merge') add('MIP-DB-7', 'merge', 'MERGE');
  else if (lead === 'call') add('MIP-DB-7', 'procedure', 'CALL (tárolt eljárás)');
  else if (lead === 'set' || lead === 'reset') add('MIP-DB-7', 'session_variable', `${lead.toUpperCase()} (session-változó)`);
  else if (['notify', 'listen', 'unlisten'].includes(lead)) add('MIP-DB-7', 'pg_notify', lead.toUpperCase());
  else if (NOT_DML.has(lead) || !DML.has(lead)) add('MIP-DB-6', 'not_dml', `nem DML: ${lead.toUpperCase()}`);

  const stack = []; // nyitott zárójelek: true, ha subquery
  let afterInto = false;
  for (let k = 0; k < body.length; k += 1) {
    const tok = body[k];
    const next = body[k + 1];
    const prev = body[k - 1];
    if (tok.t === 'op' && tok.v === '(') { stack.push(next?.t === 'word' && (next.v === 'select' || next.v === 'with')); continue; }
    if (tok.t === 'op' && tok.v === ')') { stack.pop(); continue; }
    if (tok.t !== 'word' && tok.t !== 'qid') continue;
    const w = tok.t === 'word' ? tok.v : null;
    if (w === 'into') { afterInto = true; continue; }
    if (w && ['insert', 'update', 'delete', 'merge'].includes(w) && stack.length > 0 && prev?.v !== 'for' && prev?.v !== 'do') add('MIP-DB-7', 'data_modifying_cte', `adatmódosító ${w.toUpperCase()} beágyazva`);
    if (w === 'on' && next?.t === 'word' && next.v === 'conflict') add('MIP-DB-7', 'on_conflict', 'ON CONFLICT');
    if (w === 'skip' && next?.t === 'word' && next.v === 'locked') add('MIP-DB-7', 'skip_locked', 'FOR UPDATE SKIP LOCKED');
    if (w && TIME_KEYWORDS.has(w)) add('MIP-DB-7', 'now', `${w.toUpperCase()} (a now() családja)`);
    // függvényhívás: név (vagy séma.név) és utána `(`
    let schema = null;
    let name = nameOf(tok);
    let j = k;
    if (body[k + 1]?.t === 'op' && body[k + 1].v === '.' && isName(body[k + 2])) { schema = name; name = nameOf(body[k + 2]); j = k + 2; }
    if (afterInto) { afterInto = false; k = j; continue; }
    if (!(body[j + 1]?.t === 'op' && body[j + 1].v === '(')) { k = j; continue; }
    if (tok.t === 'word' && !schema && NOT_CALL.has(w)) continue;
    const inSubquery = stack.includes(true);
    if (name.startsWith('dblink')) add('MIP-DB-7', 'dblink', `${name}()`);
    else if (NAMED.has(name)) add('MIP-DB-7', NAMED.get(name), `${name}()`);
    else if (name === 'nextval') {
      const arg = body[j + 2];
      const seq = arg?.t === 'str' ? arg.v : null;
      const declared = seq && declaredSequences.some((d) => d === seq || d.endsWith(`.${seq}`) || seq.endsWith(`.${d}`));
      if (!declared) add('MIP-DB-10', 'undeclared_sequence', `nextval(${seq ?? '?'}) nem deklarált szekvencia`);
    } else calls.push({ name, schema, inSubquery });
    k = j;
  }
  return { kind: lead, issues, calls };
}
