// Git objects for the mock (real SHA-1 OIDs, per the git object format): blob, tree (path-scope-1: nested, the leaves with their
// full paths) and commit. The mock uses them for the `sha` fields of the REST responses, so the P3 tests measure with
// git's own ids (the nonce is the two raw 20-byte OIDs, MIP-GIT-2, MIP-GIT-27).
import { createHash } from 'node:crypto';

const sha1 = (type, body) => createHash('sha1').update(`${type} ${body.length}\0`).update(body).digest('hex');

export const MODES = Object.freeze({ blob: '100644', exec: '100755', symlink: '120000', submodule: '160000' });

export function blobOid(content) { return sha1('blob', Buffer.from(content)); }

/**
 * Tree: entries [{ path, mode, content | target | commit }]; path-scope-1: a path may hold `/` (directories), the OID is git's
 * recursive tree OID (a subtree per directory, git's ordering: a directory compares as its name with a trailing `/`), and the
 * entries are the leaves with their full paths, as GitHub's recursive listing gives them.
 * @returns { oid, entries: [{ path, mode, type, sha, content? }] }
 */
export function makeTree(files) {
  const entries = files.map((f) => {
    if (f.path.startsWith('/') || f.path.endsWith('/') || f.path.split('/').some((x) => x === '')) throw new Error(`not a tree path: ${f.path}`);
    const mode = f.mode ?? MODES.blob;
    if (mode === MODES.submodule) return { path: f.path, mode, type: 'commit', sha: f.commit };
    const content = Buffer.from(mode === MODES.symlink ? f.target : f.content);
    return { path: f.path, mode, type: 'blob', sha: blobOid(content), content };
  }).sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return { oid: nestedOid(entries.map((e) => ({ path: e.path, mode: e.mode, sha: e.sha }))), entries };
}

/** The git tree OID of leaves with full paths: one level, the directories as subtrees (mode 40000). */
function nestedOid(leaves) {
  const own = []; const dirs = new Map();
  for (const e of leaves) {
    const i = e.path.indexOf('/');
    if (i < 0) own.push(e);
    else dirs.set(e.path.slice(0, i), [...(dirs.get(e.path.slice(0, i)) ?? []), { ...e, path: e.path.slice(i + 1) }]);
  }
  const rows = [...own.map((e) => ({ name: e.path, key: e.path, mode: e.mode, sha: e.sha })),
    ...[...dirs].map(([name, sub]) => ({ name, key: `${name}/`, mode: '40000', sha: nestedOid(sub) }))]
    .sort((a, b) => Buffer.compare(Buffer.from(a.key), Buffer.from(b.key)));
  return sha1('tree', Buffer.concat(rows.map((e) => Buffer.concat([Buffer.from(`${e.mode} ${e.name}\0`), Buffer.from(e.sha, 'hex')]))));
}

/** OID of a flat tree from ready entries [{ path, mode, sha }] (git ordering: path byte order). */
export function treeOid(entries) {
  const sorted = [...entries].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return sha1('tree', Buffer.concat(sorted.map((e) => Buffer.concat([Buffer.from(`${e.mode} ${e.path}\0`), Buffer.from(e.sha, 'hex')]))));
}

/** @returns oid; the author and time are fixed (the mock is deterministic). */
export function commitOid({ tree, parents, message, time }) {
  const lines = [`tree ${tree}`, ...parents.map((p) => `parent ${p}`), `author RiftSeal Test <test@riftseal.test> ${time} +0000`, `committer RiftSeal Test <test@riftseal.test> ${time} +0000`, '', message];
  return sha1('commit', Buffer.from(lines.join('\n')));
}
