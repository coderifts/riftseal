// Git-objektumok a mockhoz (valódi SHA-1 OID-k, a git objektumformátuma szerint): blob, lapos tree (gyökérszintű bejegyzések,
// útvonalban „/” nélkül) és commit. A mock ezekkel adja a REST-válaszok `sha` mezőit; a P3-tesztek így a git saját
// azonosítóival mérnek (a nonce a két nyers 20 bájtos OID, MIP-GIT-2, MIP-GIT-27).
import { createHash } from 'node:crypto';

const sha1 = (type, body) => createHash('sha1').update(`${type} ${body.length}\0`).update(body).digest('hex');

export const MODES = Object.freeze({ blob: '100644', exec: '100755', symlink: '120000', submodule: '160000' });

export function blobOid(content) { return sha1('blob', Buffer.from(content)); }

/**
 * Lapos tree: entries [{ path, mode, content | target | commit }]; @returns { oid, entries: [{ path, mode, type, sha, content? }] }
 */
export function makeTree(files) {
  const entries = files.map((f) => {
    if (f.path.includes('/')) throw new Error('a mock tree-je lapos (útvonal „/” nélkül)');
    const mode = f.mode ?? MODES.blob;
    if (mode === MODES.submodule) return { path: f.path, mode, type: 'commit', sha: f.commit };
    const content = Buffer.from(mode === MODES.symlink ? f.target : f.content);
    return { path: f.path, mode, type: 'blob', sha: blobOid(content), content };
  }).sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  const body = Buffer.concat(entries.map((e) => Buffer.concat([Buffer.from(`${e.mode} ${e.path}\0`), Buffer.from(e.sha, 'hex')])));
  return { oid: sha1('tree', body), entries };
}

/** Lapos tree OID-ja már kész bejegyzésekből [{ path, mode, sha }] (a git rendezése: útvonal bájtsorrendje). */
export function treeOid(entries) {
  const sorted = [...entries].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return sha1('tree', Buffer.concat(sorted.map((e) => Buffer.concat([Buffer.from(`${e.mode} ${e.path}\0`), Buffer.from(e.sha, 'hex')]))));
}

/** @returns oid; a szerző és az idő rögzített (a mock determinisztikus). */
export function commitOid({ tree, parents, message, time }) {
  const lines = [`tree ${tree}`, ...parents.map((p) => `parent ${p}`), `author RiftSeal Test <test@riftseal.test> ${time} +0000`, `committer RiftSeal Test <test@riftseal.test> ${time} +0000`, '', message];
  return sha1('commit', Buffer.from(lines.join('\n')));
}
