// Fájl-diff fordító (F1, MIP-XLT-7, MIP-XLT-14): fájlonként az út, a fajta és a mód-változás; a rejtett Unicode, a bináris, az
// óriásfájl, a symlink, a fájlmód, a submodule és az LFS-mutató láthatóan jelenik meg; a mondat↔hunk strukturális ellenőrzés:
// minden mondat létező hunkra mutat, és minden hunkra mutat mondat.
import { escapeVisible, hasHidden } from './text.js';

export const HUGE_FILE = 1024 * 1024;

export class DiffStructureError extends Error {
  constructor(message) { super(`E_SENTENCE_HUNK: ${message}`); this.name = 'DiffStructureError'; this.code = 'E_SENTENCE_HUNK'; }
}

/** MIP-XLT-7: a mondat↔hunk megfeleltetés strukturális ellenőrzése. */
export function checkSentences(files, sentences) {
  const hunks = new Set(files.flatMap((f) => (f.hunks ?? []).map((h) => h.id)));
  for (const s of sentences) if (!hunks.has(s.hunk)) throw new DiffStructureError(`a mondat nem létező hunkra mutat: ${s.hunk}`);
  const covered = new Set(sentences.map((s) => s.hunk));
  for (const h of hunks) if (!covered.has(h)) throw new DiffStructureError(`a hunkra nem mutat mondat: ${h}`);
}

function fileLines(f, out) {
  const mode = f.mode && f.mode.from !== f.mode.to ? `, mód ${f.mode.from} → ${f.mode.to}` : '';
  out.sections.push(`fájl: ${escapeVisible(f.path)} (${f.kind}${mode})`);
  if (hasHidden(f.path)) out.warnings.push(`rejtett Unicode a fájlnévben: ${escapeVisible(f.path)}`);
  if (f.mode && f.mode.from !== f.mode.to) out.warnings.push(`fájlmód-változás: ${escapeVisible(f.path)} ${f.mode.from} → ${f.mode.to}`);
  if (f.kind === 'binary') out.warnings.push(`bináris fájl: ${escapeVisible(f.path)}, ${f.size} bájt, sha256 ${f.sha256}`);
  if (f.kind === 'symlink') out.warnings.push(`symlink: ${escapeVisible(f.path)} → ${escapeVisible(f.target)}`);
  if (f.kind === 'submodule') out.warnings.push(`submodule: ${escapeVisible(f.path)} → ${f.commit}`);
  if (f.kind === 'lfs') out.warnings.push(`LFS-mutató: ${escapeVisible(f.path)} oid ${f.oid}, ${f.size} bájt`);
  if ((f.size ?? 0) > HUGE_FILE) out.warnings.push(`óriásfájl: ${escapeVisible(f.path)}, ${f.size} bájt`);
  for (const h of f.hunks ?? []) {
    out.sections.push(`  hunk ${h.id} ${h.header}`);
    for (const l of h.lines) {
      out.sections.push(`    ${escapeVisible(l)}`);
      if (hasHidden(l)) out.warnings.push(`rejtett Unicode: ${escapeVisible(f.path)} hunk ${h.id}`);
    }
  }
}

/** @param m { files: [...], sentences: [{ text, hunk }] } */
export function renderFileDiff(m) {
  checkSentences(m.files, m.sentences ?? []);
  const out = { sections: [], warnings: [], unrendered: [], level: 'F1' };
  for (const f of m.files) fileLines(f, out);
  for (const s of m.sentences ?? []) out.sections.push(`mondat [${s.hunk}]: ${escapeVisible(s.text)}`);
  return out;
}
