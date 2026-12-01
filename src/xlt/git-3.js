// The git translator, version 3 (F1, MIP-XLT-12, MIP-XLT-16; render-hardening-1, MIP 1.2at U-215). Version 2 (src/xlt/git.js)
// stays byte for byte, for the render.v1 vectors. Version 3 renders what version 2 does (the MIP-GIT-9 binding and the changed
// paths, the symmetric difference of the parent tree and the requested tree, sorted by the path's bytes) with two changes: the
// first line counts the bidi and invisible characters, which are `<U+XXXX>` in their place (src/xlt/visible.js), and every
// changed path is listed (version 2 listed the first 50 and the count of the rest, a partial render that U-212 does not allow).
import { esc, hiddenCounter } from './visible.js';
import { GIT_CHANGES } from './git.js';

const byPath = (a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path));

export function renderGit3(m) {
  const count = hiddenCounter();
  const ref = count.add(m.ref ?? '');
  const binding = [`git: repository ${esc(m.repository_id)}, ${ref}`, `parent ${esc(m.parent_oid)} → tree sha256 ${esc(m.tree_sha256)}`];
  const ok = Array.isArray(m.changes) && m.changes.every((c) => typeof c?.path === 'string' && GIT_CHANGES.includes(c.change));
  if (!ok) return { sections: [count.line(), ...binding, 'changed paths: not given'], warnings: [], unrendered: ['changes'], level: 'F1' };
  const paths = [...m.changes].sort(byPath).map((c) => `${c.change}: ${count.add(c.path, c.path)}`);
  return {
    sections: [count.line(), ...binding, `changed paths: ${paths.length}`, ...paths],
    warnings: m.force ? ['non-fast-forward ref update'] : [], unrendered: [], level: 'F1',
  };
}
