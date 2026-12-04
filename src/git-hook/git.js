// Reading git objects on the hook server: the `git` binary with an argv array, without a shell (execFileSync), with GIT_DIR and the
// quarantine environment passed by receive-pack (GIT_QUARANTINE_PATH, GIT_OBJECT_DIRECTORY, GIT_ALTERNATE_OBJECT_DIRECTORIES:
// during pre-receive the pushed objects are still in quarantine). The environment is a closed list: no other variable reaches git.
// The tree is the input of the canonical tree encoding (src/executor/github-hook/tree.js, MIP-GIT-9): the git tree object form is not the tree encoding.
import { execFileSync } from 'node:child_process';
import { GIT_TIMEOUT_MS, timedOut } from '../timed-exec.js';

// audit-7-f1: the one 40-hex gate of a git OID (src/git-oid.js), under the name this module's users import
import { OID_HEX } from '../git-oid.js';

export const OID = OID_HEX;
export const ZERO_OID = '0'.repeat(40);
/** The variables passed from the receive-pack environment to git (push options and the push certificate belong to the hook logic). */
export const GIT_ENV = Object.freeze(['GIT_DIR', 'GIT_QUARANTINE_PATH', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES']);

export class GitError extends Error {
  constructor(message) { super(message); this.name = 'GitError'; }
}

/** Runs git with argv; @returns Buffer (stdout). */
export function runGit(args, { gitDir, env = {}, input, timeoutMs = GIT_TIMEOUT_MS } = {}) {
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) throw new GitError('the git argv is a string array');
  const pass = Object.fromEntries(GIT_ENV.filter((k) => typeof env[k] === 'string').map((k) => [k, env[k]]));
  try {
    return execFileSync('git', args, {
      env: { PATH: process.env.PATH, HOME: process.env.HOME ?? '/', LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', ...pass, ...(gitDir ? { GIT_DIR: gitDir } : {}) },
      input, maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'], timeout: timeoutMs,
    });
  } catch (e) {
    // hygiene-2 (7): a git that does not answer within the limit is named (killed with SIGTERM), not a hook that waits forever
    if (timedOut(e)) throw new GitError(`git ${args[0]}: no answer within ${timeoutMs} ms (the time limit, then SIGTERM)`);
    throw new GitError(`git ${args[0]}: ${String(e.stderr ?? e.message).trim()}`);
  }
}

const need = (oid) => { if (!OID.test(oid)) throw new GitError(`not a 40-hex OID: ${JSON.stringify(oid)}`); return oid; };

/** The commit object: { tree, parents, message } (the header lines of the raw format, then an empty line and the message). */
export function parseCommit(raw) {
  const s = raw.toString('utf8');
  const end = s.indexOf('\n\n');
  const head = (end < 0 ? s : s.slice(0, end)).split('\n');
  const tree = head.find((l) => l.startsWith('tree '))?.slice(5);
  const parents = head.filter((l) => l.startsWith('parent ')).map((l) => l.slice(7));
  if (!tree || !OID.test(tree) || !parents.every((p) => OID.test(p))) throw new GitError('malformed commit object');
  return { tree, parents, message: end < 0 ? '' : s.slice(end + 2) };
}

/**
 * The repo reader. @param gitDir the bare repo; env the receive-pack environment (quarantine);
 * faults { blob(oid, bytes) → bytes } only for fault injection in tests (SHA-1 collision simulation, MIP-GIT-10).
 */
export function gitReader(gitDir, { env = {}, faults = null } = {}) {
  const git = (args) => runGit(args, { gitDir, env });
  const blob = (oid) => { const b = new Uint8Array(git(['cat-file', 'blob', need(oid)])); return faults?.blob ? faults.blob(oid, b) : b; };
  return {
    gitDir,
    commit: (oid) => parseCommit(git(['cat-file', 'commit', need(oid)])),
    type: (oid) => git(['cat-file', '-t', need(oid)]).toString('utf8').trim(),
    blob,
    /** The current value of the ref, or null. */
    ref(ref) {
      try { return git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]).toString('utf8').trim() || null; } catch { return null; }
    },
    refs(prefix) {
      return git(['for-each-ref', '--format=%(refname)', prefix]).toString('utf8').split('\n').filter(Boolean);
    },
    /** The tree entries for the tree encoding: [{ path, mode, content | target | oid }], recursive, without directory entries. */
    treeEntries(treeOid) {
      const out = git(['ls-tree', '-r', '-z', '--full-tree', need(treeOid)]).toString('utf8').split('\0').filter(Boolean);
      return out.map((line) => {
        const tab = line.indexOf('\t');
        const [mode, type, oid] = line.slice(0, tab).split(' ');
        const path = line.slice(tab + 1);
        if (mode === '160000') return { path, mode, oid: new Uint8Array(Buffer.from(need(oid), 'hex')) };
        if (type !== 'blob') throw new GitError(`unexpected tree entry: ${type} ${path}`);
        const bytes = blob(oid);
        return mode === '120000' ? { path, mode, target: Buffer.from(bytes).toString('utf8') } : { path, mode, content: bytes };
      });
    },
  };
}
