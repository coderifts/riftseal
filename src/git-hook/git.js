// A git-objektumok olvasása a hook szerverén: a `git` bináris argv-tömbbel, shell nélkül (execFileSync), a GIT_DIR-rel és a
// receive-pack által átadott karantén-környezettel (GIT_QUARANTINE_PATH, GIT_OBJECT_DIRECTORY, GIT_ALTERNATE_OBJECT_DIRECTORIES:
// a pre-receive alatt a push-olt objektumok még a karanténban vannak). A környezet zárt lista: más változó nem jut a git-hez.
// A fa a kanonikus fakódolás bemenete (src/executor/github-hook/tree.js, MIP-GIT-9): a git tree-objektum formája nem fakódolás.
import { execFileSync } from 'node:child_process';

export const OID = /^[0-9a-f]{40}$/;
export const ZERO_OID = '0'.repeat(40);
/** A receive-pack környezetéből a git-hez továbbadott változók (a push optionök és a push-tanúsítvány a hook-logikáé). */
export const GIT_ENV = Object.freeze(['GIT_DIR', 'GIT_QUARANTINE_PATH', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES']);

export class GitError extends Error {
  constructor(message) { super(message); this.name = 'GitError'; }
}

/** A git futtatása argv-vel; @returns Buffer (stdout). */
export function runGit(args, { gitDir, env = {}, input } = {}) {
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) throw new GitError('a git argv string-tömb');
  const pass = Object.fromEntries(GIT_ENV.filter((k) => typeof env[k] === 'string').map((k) => [k, env[k]]));
  try {
    return execFileSync('git', args, {
      env: { PATH: process.env.PATH, HOME: process.env.HOME ?? '/', LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', ...pass, ...(gitDir ? { GIT_DIR: gitDir } : {}) },
      input, maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (e) {
    throw new GitError(`git ${args[0]}: ${String(e.stderr ?? e.message).trim()}`);
  }
}

const need = (oid) => { if (!OID.test(oid)) throw new GitError(`nem 40 hex OID: ${JSON.stringify(oid)}`); return oid; };

/** A commit-objektum: { tree, parents, message } (a nyers formátum fejléc-sorai, utána üres sor és az üzenet). */
export function parseCommit(raw) {
  const s = raw.toString('utf8');
  const end = s.indexOf('\n\n');
  const head = (end < 0 ? s : s.slice(0, end)).split('\n');
  const tree = head.find((l) => l.startsWith('tree '))?.slice(5);
  const parents = head.filter((l) => l.startsWith('parent ')).map((l) => l.slice(7));
  if (!tree || !OID.test(tree) || !parents.every((p) => OID.test(p))) throw new GitError('hibás commit-objektum');
  return { tree, parents, message: end < 0 ? '' : s.slice(end + 2) };
}

/**
 * A repó olvasója. @param gitDir a bare repó; env a receive-pack környezete (karantén);
 * faults { blob(oid, bytes) → bytes } csak a tesztek hibainjektálásához (SHA-1-ütközés szimulációja, MIP-GIT-10).
 */
export function gitReader(gitDir, { env = {}, faults = null } = {}) {
  const git = (args) => runGit(args, { gitDir, env });
  const blob = (oid) => { const b = new Uint8Array(git(['cat-file', 'blob', need(oid)])); return faults?.blob ? faults.blob(oid, b) : b; };
  return {
    gitDir,
    commit: (oid) => parseCommit(git(['cat-file', 'commit', need(oid)])),
    type: (oid) => git(['cat-file', '-t', need(oid)]).toString('utf8').trim(),
    blob,
    /** A ref aktuális értéke, vagy null. */
    ref(ref) {
      try { return git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]).toString('utf8').trim() || null; } catch { return null; }
    },
    refs(prefix) {
      return git(['for-each-ref', '--format=%(refname)', prefix]).toString('utf8').split('\n').filter(Boolean);
    },
    /** A fa bejegyzései a fakódoláshoz: [{ path, mode, content | target | oid }], rekurzívan, könyvtár-bejegyzés nélkül. */
    treeEntries(treeOid) {
      const out = git(['ls-tree', '-r', '-z', '--full-tree', need(treeOid)]).toString('utf8').split('\0').filter(Boolean);
      return out.map((line) => {
        const tab = line.indexOf('\t');
        const [mode, type, oid] = line.slice(0, tab).split(' ');
        const path = line.slice(tab + 1);
        if (mode === '160000') return { path, mode, oid: new Uint8Array(Buffer.from(need(oid), 'hex')) };
        if (type !== 'blob') throw new GitError(`váratlan fa-bejegyzés: ${type} ${path}`);
        const bytes = blob(oid);
        return mode === '120000' ? { path, mode, target: Buffer.from(bytes).toString('utf8') } : { path, mode, content: bytes };
      });
    },
  };
}
