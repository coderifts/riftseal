// The git, dependency and SQL translators (F1, MIP-XLT-12). The git binding shows the MIP-GIT-9 array; the dependency translator shows
// package manager changes (new, removed, version change; a major version jump is a warning); the SQL translator shows the escaped
// statement, the affected tables, and warnings for DELETE / UPDATE without WHERE, DROP and TRUNCATE.
import { escapeVisible } from './text.js';

export function renderGit(m) {
  return {
    sections: [`git: repository ${m.repository_id}, ${escapeVisible(m.ref)}`, `parent ${m.parent_oid} → tree sha256 ${m.tree_sha256}`],
    warnings: m.force ? ['non-fast-forward ref update'] : [], unrendered: [], level: 'F1',
  };
}

const major = (v) => Number(String(v ?? '').replace(/^[^\d]*/, '').split('.')[0]);

export function renderDependency(m) {
  const out = { sections: [`dependency manifest: ${escapeVisible(m.manifest)}`], warnings: [], unrendered: [], level: 'F1' };
  for (const c of m.changes) {
    const name = escapeVisible(c.name);
    if (c.from == null) out.sections.push(`new: ${name} ${escapeVisible(c.to)} (${escapeVisible(c.registry)})`);
    else if (c.to == null) out.sections.push(`removed: ${name} ${escapeVisible(c.from)}`);
    else out.sections.push(`version: ${name} ${escapeVisible(c.from)} → ${escapeVisible(c.to)}`);
    if (c.from != null && c.to != null && major(c.to) > major(c.from)) out.warnings.push(`major version jump: ${name} ${escapeVisible(c.from)} → ${escapeVisible(c.to)}`);
  }
  return out;
}

const TABLES = /\b(?:from|into|update|table|join)\s+([A-Za-z_][\w.]*)/gi;

export function renderSql(m) {
  const sql = m.statement;
  const tables = [...new Set([...sql.matchAll(TABLES)].map((x) => x[1]))];
  const out = { sections: [`SQL: ${escapeVisible(sql)}`, `tables: ${tables.join(', ') || '—'}`, ...(m.params ?? []).map((p, i) => `parameter $${i + 1} = ${escapeVisible(JSON.stringify(p))}`)], warnings: [], unrendered: [], level: 'F1' };
  if (/\b(drop|truncate)\b/i.test(sql)) out.warnings.push('DROP / TRUNCATE');
  if (/\b(delete|update)\b/i.test(sql) && !/\bwhere\b/i.test(sql)) out.warnings.push('DELETE / UPDATE without WHERE');
  return out;
}
