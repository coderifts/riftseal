// The `target_scope` of a self-hosted git target (MIP-OBJ-40): `repo_url_hash` = SHA-256 over the UTF-8 bytes of the canonical
// repo URL form (scheme, lowercase host, verbatim path, without a `.git` suffix and trailing `/`); `server_identity_hash` = SHA-256
// over the server's ed25519 SSH host key if present, otherwise over the concatenation of the host keys sorted by algorithm name, or
// over the pinned TLS key (a DR replica is a different identity). `repository_full_name` is informational, not part of the hash.
import { createHash } from 'node:crypto';

export class ScopeError extends Error {
  constructor(message) { super(message); this.name = 'ScopeError'; this.code = 'E_TARGET_SCOPE'; }
}

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());

/** The canonical form; the scp-like (`user@host:path`) form and the form without a scheme are errors (1.2ap). */
export function canonicalRepoUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new ScopeError(`not a URL: ${JSON.stringify(url)}`); }
  if (!u.host && u.protocol !== 'file:') throw new ScopeError('the repo URL has no host');
  if (u.search || u.hash) throw new ScopeError('the repo URL must have no query or fragment');
  // verbatim path: the serialized (percent-encoded) WHATWG URL form, without decoding (%2F is not a path separator)
  let path = u.pathname.replace(/\/+$/, '');
  if (path.endsWith('.git')) path = path.slice(0, -4).replace(/\/+$/, '');
  return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${path}`;
}

export const repoUrlHash = (url) => sha256(Buffer.from(canonicalRepoUrl(url), 'utf8'));

/**
 * @param o { hostKeys: [{ alg (e.g. ssh-ed25519), key (bytes) }] } or { tlsKey (the bytes of the pinned key) }
 */
export function serverIdentityHash({ hostKeys, tlsKey } = {}) {
  if (hostKeys?.length) {
    const ed = hostKeys.find((k) => k.alg === 'ssh-ed25519');
    if (ed) return sha256(Buffer.from(ed.key));
    const sorted = [...hostKeys].sort((a, b) => Buffer.compare(Buffer.from(a.alg), Buffer.from(b.alg)));
    return sha256(Buffer.concat(sorted.map((k) => Buffer.from(k.key))));
  }
  if (tlsKey) return sha256(Buffer.from(tlsKey));
  throw new ScopeError('the server identity requires an SSH host key or a pinned TLS key (MIP-OBJ-40)');
}

/** The target_scope of a self-hosted git target. */
export function selfHostedScope({ repoUrl, identity, ref, fullName = null }) {
  if (!/^refs\/heads\/\S+$/.test(ref ?? '')) throw new ScopeError('the ref must be in full form (refs/heads/<name>)');
  return new Map([['repo_url_hash', repoUrlHash(repoUrl)], ['server_identity_hash', serverIdentityHash(identity)], ['ref', ref], ...(fullName ? [['repository_full_name', fullName]] : [])]);
}
