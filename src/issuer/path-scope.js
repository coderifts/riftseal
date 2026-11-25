// path-scope-1 (MIP 1.2at U-202, MIP-PROTO-48): the path scope of the mandate. The elements of `scope.visible_paths` name the paths
// of the tree a Permit may change: an element that ends in `/` is a directory prefix (it covers every path that begins with it), any
// other element is an exact path; the comparison is byte for byte on the paths of the MIP-GIT-9 tree encoding, without a glob; the
// single element `/` is the whole tree. The issuer takes the symmetric difference of the parent tree and the requested tree
// (src/executor/github-hook/tree.js changedPaths) and refuses a changed path that no element covers (E_MANDATE_SCOPE).

/** The whole tree. */
export const WHOLE_TREE = '/';

/**
 * The syntax of a path scope list: a non-empty array; the single element `/`, or elements that are relative paths (no leading `/`,
 * no empty, `.` or `..` segment, no NUL, no leading or trailing space), each once. @returns a problem, or null
 */
export function pathScopeIssue(list) {
  if (!Array.isArray(list) || list.length === 0) return 'a non-empty list of paths';
  if (list.includes(WHOLE_TREE)) return list.length === 1 ? null : `\`${WHOLE_TREE}\` is the whole tree and stands alone`;
  for (const p of list) {
    if (typeof p !== 'string' || p === '') return 'each element is a non-empty path';
    if (p !== p.trim() || p.includes('\0')) return `${JSON.stringify(p)}: no leading or trailing space and no NUL`;
    if (p.startsWith('/')) return `${JSON.stringify(p)}: a path of the tree has no leading \`/\` (the single element \`/\` is the whole tree)`;
    const segments = (p.endsWith('/') ? p.slice(0, -1) : p).split('/');
    if (segments.some((x) => x === '' || x === '.' || x === '..')) return `${JSON.stringify(p)}: no empty, \`.\` or \`..\` segment`;
  }
  if (new Set(list).size !== list.length) return 'each path once';
  return null;
}

/** Whether `path` (a path of the tree) is covered: an exact element, or under a directory prefix; `/` covers every path. */
export function covered(path, list) {
  if (list.length === 1 && list[0] === WHOLE_TREE) return true;
  return list.some((e) => (e.endsWith('/') ? path.startsWith(e) : path === e));
}

/** The changed paths no element covers, in their order. */
export function outsideScope(changes, list) {
  return changes.filter((c) => !covered(c.path, list));
}

/** RIFTSEAL_VISIBLE_PATHS (the provisioning's input): comma-separated, each element trimmed. @returns { list } | { error } */
export function parseVisiblePaths(v) {
  const list = String(v ?? '').split(',').map((x) => x.trim()).filter((x) => x !== '');
  const problem = pathScopeIssue(list);
  return problem ? { error: `${problem}; ${SYNTAX}` } : { list };
}

/** The syntax, as the provisioning names it. */
export const SYNTAX = 'comma-separated paths of the tree: an element ending in `/` is a directory prefix (src/), any other an exact path (README.md), byte for byte, no glob; the single element `/` is the whole tree';

/**
 * path-scope-1b: the refusal text of the path scope, the same for the issuer's hint and the agent's early check (the code is
 * E_MANDATE_SCOPE on both sides): the scope's syntax problem, else the changed paths no element covers (at most ten named, the count
 * of the rest), else null.
 */
export function pathScopeRefusal(list, changes) {
  const problem = pathScopeIssue(list);
  if (problem) return `the mandate scope.visible_paths is not a path scope: ${problem} (MIP-PROTO-48)`;
  const out = outsideScope(changes, list);
  if (!out.length) return null;
  return `${out.length} changed path${out.length === 1 ? '' : 's'} outside the mandate scope.visible_paths (${list.join(', ')}): ${out.slice(0, 10).map((c) => `${c.path} (${c.change})`).join(', ')}${out.length > 10 ? `, and ${out.length - 10} more` : ''} (MIP-PROTO-48)`;
}
