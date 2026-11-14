// A Permit-lánc (MIP-GIT-7, MIP-GIT-8) olvasása az önüzemeltetett szerveren: a lánc a munkarepótól külön bare repóban él, és a
// hook a hosztolt check lánc-kódját (src/executor/github-hook/permit-chain.js: elem-ellenőrzés, bejárás, csomag-digest) változatlanul
// használja egy helyi adapteren át, amely a négy olvasott REST-végpontot (git/ref, git/commits, git/trees, git/blobs) a bare repó
// git-objektumaiból adja. A keresés a CodeRifts-Permit trailer jti-je szerint (MIP-GIT-12; a Permit-Digest trailer hosztolt).
import { decode } from '../cbor.js';
import { CHAIN_REF, findPermitBy } from '../executor/github-hook/permit-chain.js';
import { runGit, OID, GitError } from './git.js';

const hex = (b) => Buffer.from(b).toString('hex');
const ok = (body) => ({ status: 200, body });
const missing = { status: 404, body: null };

/** A permit-chain.js `app.call` felülete a bare repón (csak GET). */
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

/** @returns { permitBytes, permitPayload, packagePayload, oid, depth } vagy null */
export async function findPermitByJti(gitDir, jtiHex) {
  if (!/^[0-9a-f]{32}$/.test(jtiHex)) return null;
  return findPermitBy(localChainApp(gitDir), {}, (bytes) => {
    try { return hex(decode(decode(bytes)[2]).get(7)) === jtiHex; } catch { return false; }
  });
}

export { CHAIN_REF, OID };
