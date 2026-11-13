// A kanonikus fakódolás (MIP-GIT-9): determinisztikus CBOR-tömb, bejegyzésenként [path tstr, mode uint, kind tstr, érték], a
// bejegyzések a path bájtlexikografikus sorrendjében; blob: a bájtok 2.2 `input`-digestje bstr, symlink: a cél tstr,
// submodule: az OID bstr; a `tree_sha256` = SHA-256 a 2.2 `tree` prefixén. A git tree-objektum formája nem fakódolás: a hosztolt
// check a fát a REST API-ból (git/trees, git/blobs) olvassa és újraszámolja; a git OID csak CAS-lokátor.
import { encode } from '../../cbor.js';
import { digest } from '../../digest.js';

export const GIT_MODES = Object.freeze({ 100644: 33188, 100755: 33261, 120000: 40960, 160000: 57344 });
const KIND = { 33188: 'blob', 33261: 'blob', 40960: 'symlink', 57344: 'submodule' };

export class TreeError extends Error {
  constructor(message) { super(message); this.name = 'TreeError'; }
}

/** @param entries [{ path, mode ('100644' …), content (bytes) | target (tstr) | oid (20 bájt) }] */
export function treeEncoding(entries) {
  const rows = entries.map((e) => {
    const mode = GIT_MODES[e.mode];
    if (!mode) throw new TreeError(`nem fakódolható git-mód: ${e.mode} (MIP-GIT-9)`);
    const kind = KIND[mode];
    const value = kind === 'blob' ? digest('input', e.content) : kind === 'symlink' ? e.target : e.oid;
    return [e.path, mode, kind, value];
  }).sort((a, b) => Buffer.compare(Buffer.from(a[0]), Buffer.from(b[0])));
  return encode(rows);
}

export const treeSha256 = (entries) => digest('tree', treeEncoding(entries));

/** A fa a REST API-ból (rekurzív lista, könyvtár-bejegyzés nélkül) és a blobok bájtjai. */
export async function fetchTree(app, { owner, repo }, treeOid) {
  const t = await app.call('GET', `/repos/${owner}/${repo}/git/trees/${treeOid}`, { query: { recursive: 1 } });
  if (t.status !== 200 || t.body.truncated) throw new TreeError(`a fa nem olvasható teljesen (HTTP ${t.status})`);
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
