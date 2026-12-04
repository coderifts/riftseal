// The canonical tree encoding (MIP-GIT-9): a deterministic CBOR array, per entry [path tstr, mode uint, kind tstr, value], the
// entries in byte-lexicographic order of path; blob: the 2.2 `input` digest of the bytes as bstr, symlink: the target as tstr,
// submodule: the OID as bstr; `tree_sha256` = SHA-256 over the 2.2 `tree` prefix. The git tree object format is not the tree
// encoding: the hosted check reads the tree from the REST API (git/trees, git/blobs) and recomputes it; the git OID is only a CAS locator.
import { encode } from '../../cbor.js';
import { digest } from '../../digest.js';
import { httpOf } from '../../issuer/github/rest.js';
import { oidBytes, OID_REASON } from '../../git-oid.js';

export const GIT_MODES = Object.freeze({ 100644: 33188, 100755: 33261, 120000: 40960, 160000: 57344 });
const KIND = { 33188: 'blob', 33261: 'blob', 40960: 'symlink', 57344: 'submodule' };

/**
 * A tree that cannot be read or encoded. audit-2 (H7): `transient` marks a GitHub answer that can be read again (no answer, a
 * timeout, 404, 408, 429, 5xx): the bytes were not read, so the tree is not known to differ; a truncated listing, a mode the
 * encoding does not have, or any other answer is not transient.
 */
export class TreeError extends Error {
  constructor(message, { transient = false } = {}) { super(message); this.name = 'TreeError'; this.transient = transient; }
}

/** audit-2 (H7): whether a GitHub status is one a later read can get past (0: no answer; a 404 of a just-created object as well). */
export const transientStatus = (status) => status === 0 || status === 404 || status === 408 || status === 429 || status >= 500;

/** @param entries [{ path, mode ('100644' …), content (bytes) | target (tstr) | oid (20 bytes) }] */
export function treeEncoding(entries) {
  const rows = entries.map((e) => {
    const mode = GIT_MODES[e.mode];
    if (!mode) throw new TreeError(`git mode not encodable in a tree: ${e.mode} (MIP-GIT-9)`);
    const kind = KIND[mode];
    const value = kind === 'blob' ? digest('input', e.content) : kind === 'symlink' ? e.target : e.oid;
    return [e.path, mode, kind, value];
  }).sort((a, b) => Buffer.compare(Buffer.from(a[0]), Buffer.from(b[0])));
  return encode(rows);
}

export const treeSha256 = (entries) => digest('tree', treeEncoding(entries));

/** The tree from the REST API (recursive list, without directory entries) and the blob bytes. */
/**
 * path-scope-1 (MIP-PROTO-48): the tree's entries without blob contents (the recursive list: path, mode, the object OID: the blob
 * of a file or of a symlink target, the commit of a submodule). A truncated list is a TreeError (fail closed).
 * @returns [{ path, mode, oid (hex) }]
 */
export async function fetchTreeListing(app, { owner, repo }, treeOid) {
  const t = await app.call('GET', `/repos/${owner}/${repo}/git/trees/${treeOid}`, { query: { recursive: 1 } });
  if (t.status !== 200 || t.body?.truncated !== false || !Array.isArray(t.body?.tree)) throw new TreeError(`the tree ${treeOid} cannot be listed completely (${httpOf(t)}${t.body?.truncated ? ', truncated' : t.status === 200 && t.body?.truncated !== false ? ', no truncated: false' : ''})`);
  return t.body.tree.filter((x) => x.type !== 'tree').map((e) => ({ path: e.path, mode: e.mode, oid: e.sha }));
}

/** The tree OID of a commit (GET git/commits). */
export async function commitTreeOid(app, { owner, repo }, commitOid) {
  const c = await app.call('GET', `/repos/${owner}/${repo}/git/commits/${commitOid}`);
  if (c.status !== 200 || typeof c.body?.tree?.sha !== 'string') throw new TreeError(`the commit ${commitOid} cannot be read (${httpOf(c)})`);
  return c.body.tree.sha;
}

/**
 * path-scope-1 (MIP-PROTO-48): the symmetric difference of two listings: a path in only one of them (`added`, `removed`), or in
 * both with another object (`modified`: the content, the symlink target, the submodule pointer) or another mode only (`mode`); a
 * rename is a removed and an added path. Sorted by the path's bytes. @returns [{ path, change }]
 */
export function changedPaths(parent, next) {
  const a = new Map(parent.map((e) => [e.path, e])); const b = new Map(next.map((e) => [e.path, e]));
  const out = [];
  for (const [path, e] of a) {
    const n = b.get(path);
    if (!n) out.push({ path, change: 'removed' });
    else if (n.oid !== e.oid) out.push({ path, change: 'modified' });
    else if (String(n.mode) !== String(e.mode)) out.push({ path, change: 'mode' });
  }
  for (const path of b.keys()) if (!a.has(path)) out.push({ path, change: 'added' });
  return out.sort((x, y) => Buffer.compare(Buffer.from(x.path), Buffer.from(y.path)));
}

export async function fetchTree(app, { owner, repo }, treeOid) {
  const t = await app.call('GET', `/repos/${owner}/${repo}/git/trees/${treeOid}`, { query: { recursive: 1 } });
  // path-scope-1b: as strict as the listing: a missing `truncated` flag is not a complete tree either
  if (t.status !== 200 || t.body?.truncated !== false || !Array.isArray(t.body?.tree)) throw new TreeError(`the tree cannot be read completely (${httpOf(t)}${t.body?.truncated ? ', truncated' : t.status === 200 && t.body?.truncated !== false ? ', no truncated: false' : ''})`, { transient: t.status !== 200 && transientStatus(t.status) });
  const out = [];
  for (const e of t.body.tree.filter((x) => x.type !== 'tree')) {
    // path-scope-1: `object` is the entry's git OID (hex) for the listing (changedPaths); the tree encoding does not read it
    if (e.mode === '160000') {
      // audit-7-f1 (U-217): the submodule value of the tree encoding is the 20-byte OID; another form is no encodable tree (not transient)
      const oid = oidBytes(e.sha);
      if (!oid) throw new TreeError(`submodule ${e.path}: ${OID_REASON} (MIP-GIT-9)`);
      out.push({ path: e.path, mode: e.mode, oid, object: e.sha }); continue;
    }
    const b = await app.call('GET', `/repos/${owner}/${repo}/git/blobs/${e.sha}`);
    if (b.status !== 200) throw new TreeError(`blob ${e.sha}: ${httpOf(b)}`, { transient: transientStatus(b.status) });
    const bytes = Buffer.from(b.body.content, 'base64');
    out.push(e.mode === '120000' ? { path: e.path, mode: e.mode, target: bytes.toString('utf8'), object: e.sha } : { path: e.path, mode: e.mode, content: new Uint8Array(bytes), object: e.sha });
  }
  return out;
}
