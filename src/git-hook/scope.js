// Az önüzemeltetett git-cél `target_scope`-ja (MIP-OBJ-40): `repo_url_hash` = SHA-256 a repó-URL kanonikus alakjának UTF-8
// bájtjain (séma, kisbetűs hoszt, betűhű útvonal, `.git` utótag és záró `/` nélkül); `server_identity_hash` = SHA-256 a szerver
// ed25519 SSH host-kulcsán, ha van, különben a host-kulcsok algoritmusnév szerint rendezett összefűzésén, illetve a pinelt
// TLS-kulcson (a DR-replika más identitás). A `repository_full_name` tájékoztató, nem része a hashnek.
import { createHash } from 'node:crypto';

export class ScopeError extends Error {
  constructor(message) { super(message); this.name = 'ScopeError'; this.code = 'E_TARGET_SCOPE'; }
}

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());

/** A kanonikus alak; az scp-szerű (`user@host:path`) és a séma nélküli alak hiba (1.2ap). */
export function canonicalRepoUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new ScopeError(`nem URL: ${JSON.stringify(url)}`); }
  if (!u.host && u.protocol !== 'file:') throw new ScopeError('a repó-URL hoszt nélküli');
  if (u.search || u.hash) throw new ScopeError('a repó-URL query vagy fragment nélküli');
  // betűhű útvonal: a WHATWG URL szerializált (százalék-kódolt) alakja, dekódolás nélkül (a %2F nem útvonal-elválasztó)
  let path = u.pathname.replace(/\/+$/, '');
  if (path.endsWith('.git')) path = path.slice(0, -4).replace(/\/+$/, '');
  return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${path}`;
}

export const repoUrlHash = (url) => sha256(Buffer.from(canonicalRepoUrl(url), 'utf8'));

/**
 * @param o { hostKeys: [{ alg (pl. ssh-ed25519), key (bájt) }] } vagy { tlsKey (a pinelt kulcs bájtjai) }
 */
export function serverIdentityHash({ hostKeys, tlsKey } = {}) {
  if (hostKeys?.length) {
    const ed = hostKeys.find((k) => k.alg === 'ssh-ed25519');
    if (ed) return sha256(Buffer.from(ed.key));
    const sorted = [...hostKeys].sort((a, b) => Buffer.compare(Buffer.from(a.alg), Buffer.from(b.alg)));
    return sha256(Buffer.concat(sorted.map((k) => Buffer.from(k.key))));
  }
  if (tlsKey) return sha256(Buffer.from(tlsKey));
  throw new ScopeError('a szerver-identitáshoz SSH host-kulcs vagy pinelt TLS-kulcs kell (MIP-OBJ-40)');
}

/** Az önüzemeltetett git-cél target_scope-ja. */
export function selfHostedScope({ repoUrl, identity, ref, fullName = null }) {
  if (!/^refs\/heads\/\S+$/.test(ref ?? '')) throw new ScopeError('a ref teljes alakú (refs/heads/<név>)');
  return new Map([['repo_url_hash', repoUrlHash(repoUrl)], ['server_identity_hash', serverIdentityHash(identity)], ['ref', ref], ...(fullName ? [['repository_full_name', fullName]] : [])]);
}
