// The SQL translator, version 2 (F1, MIP-XLT-12, MIP-DB; render-hardening-1, MIP 1.2at U-215, audit M17). Version 1
// (src/xlt/others.js) read a single `statement`, which the DB adapter's material (src/db/adapter.js sqlMaterial) does not have, so a
// DB binding was never renderable; it stays byte for byte, for the render.v1 vectors. Version 2 renders the whole DB material:
// every statement with its parameters, the tables, the declared sequences, the logical intent, the row diff measured on the probe,
// the probe's session, the base state, the isolation and the transaction; any other field is unrendered (U-212). Text is escaped
// (src/xlt/visible.js) and the first line counts the bidi and invisible characters. The warnings of version 1 stand per statement.
import { esc, hiddenCounter } from './visible.js';

const FIELDS = ['kind', 'statements', 'tables', 'sequences', 'intent', 'diff', 'session', 'base', 'isolation', 'transactional'];
const TABLES = /\b(?:from|into|update|table|join)\s+([A-Za-z_][\w.]*)/gi;
const json = (v) => JSON.stringify(v ?? null);

export function renderSql2(m) {
  const count = hiddenCounter();
  const unrendered = Object.keys(m ?? {}).filter((k) => !FIELDS.includes(k)).sort().map((k) => `${esc(k)}: field outside the rendered SQL material, not shown`);
  if (m?.kind !== 'sql') unrendered.push(`kind: ${esc(json(m?.kind))} is not sql`);
  const statements = Array.isArray(m?.statements) && m.statements.every((s) => typeof s?.sql === 'string' && (s.params === undefined || Array.isArray(s.params))) ? m.statements : null;
  if (!statements) unrendered.push('statements: not a list of { sql, params }, not shown');
  const body = [];
  const warnings = [];
  (statements ?? []).forEach((s, i) => {
    unrendered.push(...Object.keys(s).filter((k) => !['sql', 'params'].includes(k)).sort().map((k) => `statements[${i}].${esc(k)}: field outside the rendered statement, not shown`));
    const tables = [...new Set([...s.sql.matchAll(TABLES)].map((x) => x[1]))];
    body.push(`statement ${i + 1}: ${count.add(s.sql)}`, `  statement ${i + 1} tables: ${tables.map(esc).join(', ') || 'none named'}`);
    (s.params ?? []).forEach((p, k) => body.push(`  statement ${i + 1} parameter $${k + 1} = ${count.add(json(p))}`));
    if (/\b(drop|truncate)\b/i.test(s.sql)) warnings.push(`statement ${i + 1}: DROP / TRUNCATE`);
    if (/\b(delete|update)\b/i.test(s.sql) && !/\bwhere\b/i.test(s.sql)) warnings.push(`statement ${i + 1}: DELETE / UPDATE without WHERE`);
  });
  const list = (v) => (Array.isArray(v) ? v.map((x) => count.add(String(x))).join(', ') || 'none' : count.add(json(v)));
  return {
    sections: [
      count.line(), `SQL statements: ${statements ? statements.length : 'not given'}`, ...body,
      `tables: ${list(m?.tables)}`, `sequences (declared consumption): ${list(m?.sequences)}`,
      `intent: ${count.add(json(m?.intent))}`, `row diff (measured on the probe): ${count.add(typeof m?.diff === 'string' ? m.diff : json(m?.diff))}`,
      `session: ${count.add(json(m?.session))}`, `base: ${count.add(json(m?.base))}`,
      `isolation: ${count.add(json(m?.isolation))}`, `transactional: ${count.add(json(m?.transactional))}`,
    ],
    warnings, unrendered, level: 'F1',
  };
}
