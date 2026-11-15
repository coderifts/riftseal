// Reading the Permit chain (MIP-GIT-7, MIP-GIT-8) on the self-hosted server: the chain lives in a bare repo separate from the work
// repo, and the hook reuses the chain code of the hosted check (src/executor/github-hook/permit-chain.js: element check, walk, package
// digest) unchanged through a local adapter that serves the four read REST endpoints (git/ref, git/commits, git/trees, git/blobs) from
// the git objects of the bare repo. The lookup is by the jti of the CodeRifts-Permit trailer (MIP-GIT-12; the Permit-Digest trailer is hosted).
import { decode } from '../cbor.js';
import { CHAIN_REF, findPermitBy } from '../executor/github-hook/permit-chain.js';
import { runGit, OID, GitError } from './git.js';

const hex = (b) => Buffer.from(b).toString('hex');
const ok = (body) => ({ status: 200, body });
const missing = { status: 404, body: null };

/** The `app.call` interface of permit-chain.js on the bare repo (GET only). */
export function localChainApp(gitDir) {
  const git = (args) => runGit(args, { gitDir });
  const routes = [
    [/\/git\/ref\/(.+)$/, (ref) => {
      try { const sha = git(['rev-parse', '--verify', '--quiet', `refs/${ref}`]).toString('utf8').trim(); return sha ? ok({ object: { sha } }) : missing; } catch { return missing; }
    }],
    [/\/git\/commits\/([0-9a-f]{40})$/, (oid) => {
      const s = git(['cat-file', 'commit', oid]).toString('utf8').split('\n\n')[0].split('\n');
      return ok({ tree: { sha: s.find((l) => l.startsWith('tree ')).slice(5) }, parents: s.filter((l) => l.startsWith('parent ')).map((l) => ({ sha: l.slice(7) })) });
    }],
    [/\/git\/trees\/([0-9a-f]{40})$/, (oid) => ok({ tree: git(['ls-tree', '-z', oid]).toString('utf8').split('\0').filter(Boolean).map((l) => ({ path: l.slice(l.indexOf('\t') + 1), sha: l.slice(0, l.indexOf('\t')).split(' ')[2] })) })],
    [/\/git\/blobs\/([0-9a-f]{40})$/, (oid) => ok({ content: git(['cat-file', 'blob', oid]).toString('base64') })],
  ];
  return {
    async call(method, path) {
      if (method !== 'GET') return { status: 405, body: null };
      for (const [re, fn] of routes) {
        const m = re.exec(path);
        if (m) { try { return fn(m[1]); } catch (e) { if (e instanceof GitError) return missing; throw e; } }
      }
      return missing;
    },
  };
}

/** @returns { permitBytes, permitPayload, packagePayload, oid, depth } or null */
export async function findPermitByJti(gitDir, jtiHex) {
  if (!/^[0-9a-f]{32}$/.test(jtiHex)) return null;
  return findPermitBy(localChainApp(gitDir), {}, (bytes) => {
    try { return hex(decode(decode(bytes)[2]).get(7)) === jtiHex; } catch { return false; }
  });
}

export { CHAIN_REF, OID };
