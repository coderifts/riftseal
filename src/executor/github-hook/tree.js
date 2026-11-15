// The canonical tree encoding (MIP-GIT-9): a deterministic CBOR array, per entry [path tstr, mode uint, kind tstr, value], the
// entries in byte-lexicographic order of path; blob: the 2.2 `input` digest of the bytes as bstr, symlink: the target as tstr,
// submodule: the OID as bstr; `tree_sha256` = SHA-256 over the 2.2 `tree` prefix. The git tree object format is not the tree
// encoding: the hosted check reads the tree from the REST API (git/trees, git/blobs) and recomputes it; the git OID is only a CAS locator.
import { encode } from '../../cbor.js';
import { digest } from '../../digest.js';

export const GIT_MODES = Object.freeze({ 100644: 33188, 100755: 33261, 120000: 40960, 160000: 57344 });
const KIND = { 33188: 'blob', 33261: 'blob', 40960: 'symlink', 57344: 'submodule' };

export class TreeError extends Error {
  constructor(message) { super(message); this.name = 'TreeError'; }
}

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
export async function fetchTree(app, { owner, repo }, treeOid) {
  const t = await app.call('GET', `/repos/${owner}/${repo}/git/trees/${treeOid}`, { query: { recursive: 1 } });
  if (t.status !== 200 || t.body.truncated) throw new TreeError(`the tree cannot be read completely (HTTP ${t.status})`);
  const out = [];
  for (const e of t.body.tree.filter((x) => x.type !== 'tree')) {
    if (e.mode === '160000') { out.push({ path: e.path, mode: e.mode, oid: new Uint8Array(Buffer.from(e.sha, 'hex')) }); continue; }
    const b = await app.call('GET', `/repos/${owner}/${repo}/git/blobs/${e.sha}`);
    if (b.status !== 200) throw new TreeError(`blob ${e.sha}: HTTP ${b.status}`);
    const bytes = Buffer.from(b.body.content, 'base64');
    out.push(e.mode === '120000' ? { path: e.path, mode: e.mode, target: bytes.toString('utf8') } : { path: e.path, mode: e.mode, content: new Uint8Array(bytes) });
  }
  return out;
}
