// A git-, függőség- és SQL-fordító (F1, MIP-XLT-12). A git-kötés a MIP-GIT-9 tömbjét jeleníti meg; a függőség-fordító a
// csomagkezelő-változásokat (új, eltávolított, verzióváltás; a főverzió-ugrás figyelmeztetés); az SQL-fordító az utasítást escape-elve,
// az érintett táblákat és a WHERE nélküli DELETE / UPDATE, a DROP és a TRUNCATE figyelmeztetését.
import { escapeVisible } from './text.js';

export function renderGit(m) {
  return {
    sections: [`git: repository ${m.repository_id}, ${escapeVisible(m.ref)}`, `szülő ${m.parent_oid} → fa sha256 ${m.tree_sha256}`],
    warnings: m.force ? ['nem fast-forward ref-frissítés'] : [], unrendered: [], level: 'F1',
  };
}

const major = (v) => Number(String(v ?? '').replace(/^[^\d]*/, '').split('.')[0]);

export function renderDependency(m) {
  const out = { sections: [`függőség-manifeszt: ${escapeVisible(m.manifest)}`], warnings: [], unrendered: [], level: 'F1' };
  for (const c of m.changes) {
    const name = escapeVisible(c.name);
    if (c.from == null) out.sections.push(`új: ${name} ${escapeVisible(c.to)} (${escapeVisible(c.registry)})`);
    else if (c.to == null) out.sections.push(`eltávolítva: ${name} ${escapeVisible(c.from)}`);
    else out.sections.push(`verzió: ${name} ${escapeVisible(c.from)} → ${escapeVisible(c.to)}`);
    if (c.from != null && c.to != null && major(c.to) > major(c.from)) out.warnings.push(`főverzió-ugrás: ${name} ${escapeVisible(c.from)} → ${escapeVisible(c.to)}`);
  }
  return out;
}

const TABLES = /\b(?:from|into|update|table|join)\s+([A-Za-z_][\w.]*)/gi;

export function renderSql(m) {
  const sql = m.statement;
  const tables = [...new Set([...sql.matchAll(TABLES)].map((x) => x[1]))];
  const out = { sections: [`SQL: ${escapeVisible(sql)}`, `táblák: ${tables.join(', ') || '—'}`, ...(m.params ?? []).map((p, i) => `paraméter $${i + 1} = ${escapeVisible(JSON.stringify(p))}`)], warnings: [], unrendered: [], level: 'F1' };
  if (/\b(drop|truncate)\b/i.test(sql)) out.warnings.push('DROP / TRUNCATE');
  if (/\b(delete|update)\b/i.test(sql) && !/\bwhere\b/i.test(sql)) out.warnings.push('WHERE nélküli DELETE / UPDATE');
  return out;
}
