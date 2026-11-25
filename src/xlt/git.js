// The git translator, version 2 (F1, MIP-XLT-12; path-scope-1, MIP 1.2at U-202): the git binding (the MIP-GIT-9 array) and, after
// its two lines, the changed paths the approver approves: the symmetric difference of the parent tree and the requested tree
// (`changes` of the material: { path, change ∈ added, removed, modified, mode }), sorted by the path's bytes, at most
// GIT_RENDER_MAX_PATHS lines, then the count of the rest. The issuer renders it from the trees it reads itself and compares the
// display digest (MIP-XLT-10), so a list the agent gives the approver that is not the true difference does not get a Permit. A
// material without the list is not approvable (the list is unrendered). Version 1 (src/xlt/others.js) showed only the two lines.
import { escapeVisible } from './text.js';

/** The most changed paths the render lists one by one. */
export const GIT_RENDER_MAX_PATHS = 50;
export const GIT_CHANGES = Object.freeze(['added', 'removed', 'modified', 'mode']);

const byPath = (a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path));

export function renderGit(m) {
  const sections = [`git: repository ${m.repository_id}, ${escapeVisible(m.ref)}`, `parent ${m.parent_oid} → tree sha256 ${m.tree_sha256}`];
  const ok = Array.isArray(m.changes) && m.changes.every((c) => typeof c?.path === 'string' && GIT_CHANGES.includes(c.change));
  if (!ok) return { sections: [...sections, 'changed paths: not given'], warnings: [], unrendered: ['changes'], level: 'F1' };
  const changes = [...m.changes].sort(byPath);
  const shown = changes.slice(0, GIT_RENDER_MAX_PATHS);
  return {
    sections: [
      ...sections, `changed paths: ${changes.length}`,
      ...shown.map((c) => `${c.change}: ${escapeVisible(c.path)}`),
      ...(changes.length > shown.length ? [`… and ${changes.length - shown.length} more changed paths`] : []),
    ],
    warnings: m.force ? ['non-fast-forward ref update'] : [], unrendered: [], level: 'F1',
  };
}
