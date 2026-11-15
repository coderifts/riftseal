// File-diff translator (F1, MIP-XLT-7, MIP-XLT-14): per file the path, the kind and the mode change; hidden Unicode, binary,
// huge files, symlinks, file modes, submodules and LFS pointers are shown visibly; the sentence↔hunk structural check:
// every sentence points to an existing hunk, and a sentence points to every hunk.
import { escapeVisible, hasHidden } from './text.js';

export const HUGE_FILE = 1024 * 1024;

export class DiffStructureError extends Error {
  constructor(message) { super(`E_SENTENCE_HUNK: ${message}`); this.name = 'DiffStructureError'; this.code = 'E_SENTENCE_HUNK'; }
}

/** MIP-XLT-7: structural check of the sentence↔hunk mapping. */
export function checkSentences(files, sentences) {
  const hunks = new Set(files.flatMap((f) => (f.hunks ?? []).map((h) => h.id)));
  for (const s of sentences) if (!hunks.has(s.hunk)) throw new DiffStructureError(`the sentence points to a nonexistent hunk: ${s.hunk}`);
  const covered = new Set(sentences.map((s) => s.hunk));
  for (const h of hunks) if (!covered.has(h)) throw new DiffStructureError(`no sentence points to the hunk: ${h}`);
}

function fileLines(f, out) {
  const mode = f.mode && f.mode.from !== f.mode.to ? `, mode ${f.mode.from} → ${f.mode.to}` : '';
  out.sections.push(`file: ${escapeVisible(f.path)} (${f.kind}${mode})`);
  if (hasHidden(f.path)) out.warnings.push(`hidden Unicode in the file name: ${escapeVisible(f.path)}`);
  if (f.mode && f.mode.from !== f.mode.to) out.warnings.push(`file mode change: ${escapeVisible(f.path)} ${f.mode.from} → ${f.mode.to}`);
  if (f.kind === 'binary') out.warnings.push(`binary file: ${escapeVisible(f.path)}, ${f.size} bytes, sha256 ${f.sha256}`);
  if (f.kind === 'symlink') out.warnings.push(`symlink: ${escapeVisible(f.path)} → ${escapeVisible(f.target)}`);
  if (f.kind === 'submodule') out.warnings.push(`submodule: ${escapeVisible(f.path)} → ${f.commit}`);
  if (f.kind === 'lfs') out.warnings.push(`LFS pointer: ${escapeVisible(f.path)} oid ${f.oid}, ${f.size} bytes`);
  if ((f.size ?? 0) > HUGE_FILE) out.warnings.push(`huge file: ${escapeVisible(f.path)}, ${f.size} bytes`);
  for (const h of f.hunks ?? []) {
    out.sections.push(`  hunk ${h.id} ${h.header}`);
    for (const l of h.lines) {
      out.sections.push(`    ${escapeVisible(l)}`);
      if (hasHidden(l)) out.warnings.push(`hidden Unicode: ${escapeVisible(f.path)} hunk ${h.id}`);
    }
  }
}

/** @param m { files: [...], sentences: [{ text, hunk }] } */
export function renderFileDiff(m) {
  checkSentences(m.files, m.sentences ?? []);
  const out = { sections: [], warnings: [], unrendered: [], level: 'F1' };
  for (const f of m.files) fileLines(f, out);
  for (const s of m.sentences ?? []) out.sections.push(`sentence [${s.hunk}]: ${escapeVisible(s.text)}`);
  return out;
}
