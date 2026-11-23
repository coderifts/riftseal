// The Permit chain (MIP-GIT-7, MIP-GIT-8, P3b): the append-only chain ref CHAIN_REF, the branch `refs/heads/coderifts/permits`, in a
// repo SEPARATE from the work repo. It is a branch because GitHub rulesets protect only refs/heads/ and refs/tags/ patterns (MIP 1.2as
// U-187: a ruleset with the include pattern refs/coderifts/permits is refused, HTTP 422 "Invalid target patterns", measured 2026-11-19).
// Each chain element is a commit whose flat tree has three files: `permit.cose` (the Permit COSE_Sign1 bytes), `package.cbor`
// (the deterministic CBOR of the EffectPackage) and `previous` (the previous element's 40-hex OID, empty for the first element); the
// commit's single parent is the previous element. Only the executor's publishing App can write (Contents write only on this repo); the
// hosted check reads it and finds the element by the Permit digest of the PR trailer (2.2 `permit-digest`, over the Permit payload).
import { decode, encode } from '../../cbor.js';
import { digest } from '../../digest.js';

/** The single definition of the chain ref (the inventory, the preflight and the self-hosted hook import it). */
export const CHAIN_REF = 'refs/heads/coderifts/permits';
/** The namespace that does not exist in the work repo either (MIP-GIT-8). */
export const RESERVED_NAMESPACE = 'refs/coderifts/';

/**
 * The refs the work repo must not hold (MIP-GIT-8, U-187): anything under refs/coderifts/ and a branch with the chain ref's name.
 * @returns { ok: true, refs: [ref] } or { ok: false, error }
 */
export async function workRepoReservedRefs(app, repo) {
  const base = `/repos/${repo.owner}/${repo.repo}/git`;
  const ns = await app.call('GET', `${base}/matching-refs/coderifts`);
  if (ns.status !== 200) return { ok: false, error: `GET matching-refs/coderifts HTTP ${ns.status}` };
  const branch = await app.call('GET', `${base}/ref/${CHAIN_REF.replace(/^refs\//, '')}`);
  if (branch.status !== 200 && branch.status !== 404) return { ok: false, error: `GET ref/${CHAIN_REF.replace(/^refs\//, '')} HTTP ${branch.status}` };
  return { ok: true, refs: [...ns.body.map((x) => x.ref), ...(branch.status === 200 ? [CHAIN_REF] : [])].sort() };
}
export const CHAIN_FILES = Object.freeze({ permit: 'permit.cose', package: 'package.cbor', previous: 'previous' });
/** The upper bound of the chain walk in elements: beyond it the search is "not found" (the check rejects, it returns no wrong Permit). */
export const CHAIN_WALK_MAX = 1000;

const hex = (b) => Buffer.from(b).toString('hex');

export class ChainError extends Error {
  constructor(message) { super(message); this.name = 'ChainError'; }
}

/** The Permit digest: SHA-256 over the 2.2 `permit-digest` prefix and the bytes of the Permit payload (the CWT claims map). */
export function permitDigest(permitBytes) {
  return digest('permit-digest', decode(permitBytes)[2]);
}

const refPath = (repo) => `/repos/${repo.owner}/${repo.repo}/git/ref/${CHAIN_REF.replace(/^refs\//, '')}`;

/** Retry count when the chain ref moved meanwhile (CAS: the update is `force: false`, another publisher got there first). */
export const PUBLISH_RETRIES = 5;

/**
 * Appends an element (with the executor's publishing App). The ref update is `force: false`: the chain grows only by fast-forward; if
 * another publisher appended meanwhile (HTTP 422), the element is rebuilt on the new head. @returns { oid, previous, permitDigest, attempts }
 */
export async function publishPermit(app, repo, o) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return { ...(await publishOnce(app, repo, o)), attempts: attempt };
    } catch (e) {
      // live-8c: after the last refused CAS the chain ref is where it was, but each attempt left its objects in the repository
      if (e instanceof ChainError && e.status === 422 && attempt >= PUBLISH_RETRIES) {
        throw Object.assign(new ChainError(`chain ref update: HTTP 422 on all ${PUBLISH_RETRIES} attempts (the fast-forward was refused each time): the chain ref did not move; each attempt created its three blobs, its tree and its commit in the repository, without a ref`), { status: 422 });
      }
      if (!(e instanceof ChainError && e.status === 422)) throw e;
    }
  }
}

async function publishOnce(app, repo, { permitBytes, packagePayload }) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const cur = await app.call('GET', refPath(repo));
  if (![200, 404].includes(cur.status)) throw new ChainError(`the chain ref cannot be read (HTTP ${cur.status})`);
  const previous = cur.status === 200 ? cur.body.object.sha : null;
  const files = [[CHAIN_FILES.permit, Buffer.from(permitBytes)], [CHAIN_FILES.package, Buffer.from(encode(packagePayload))], [CHAIN_FILES.previous, Buffer.from(previous ?? '')]];
  const tree = [];
  for (const [path, bytes] of files) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: bytes.toString('base64'), encoding: 'base64' } });
    if (b.status !== 201) throw new ChainError(`blob ${path}: HTTP ${b.status}`);
    tree.push({ path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  const t = await app.call('POST', `${base}/git/trees`, { body: { tree } });
  if (t.status !== 201) throw new ChainError(`tree: HTTP ${t.status}`);
  const pd = hex(permitDigest(permitBytes));
  const c = await app.call('POST', `${base}/git/commits`, { body: { message: `permit ${pd}`, tree: t.body.sha, parents: previous ? [previous] : [] } });
  if (c.status !== 201) throw new ChainError(`commit: HTTP ${c.status}`);
  const r = previous
    ? await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: c.body.sha, force: false } })
    : await app.call('POST', `${base}/git/refs`, { body: { ref: CHAIN_REF, sha: c.body.sha } });
  if (![200, 201].includes(r.status)) throw Object.assign(new ChainError(`chain ref update: HTTP ${r.status}`), { status: r.status });
  return { oid: c.body.sha, previous, permitDigest: pd };
}

async function element(app, repo, oid) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const c = await app.call('GET', `${base}/git/commits/${oid}`);
  if (c.status !== 200) throw new ChainError(`the chain element (${oid}) cannot be read (HTTP ${c.status})`);
  const t = await app.call('GET', `${base}/git/trees/${c.body.tree.sha}`);
  if (t.status !== 200) throw new ChainError(`the chain element tree cannot be read (HTTP ${t.status})`);
  const names = t.body.tree.map((e) => e.path).sort();
  if (names.join(',') !== [CHAIN_FILES.package, CHAIN_FILES.permit, CHAIN_FILES.previous].sort().join(',')) throw new ChainError(`the chain element (${oid}) does not carry the three files`);
  const blob = async (name) => {
    const e = t.body.tree.find((x) => x.path === name);
    const b = await app.call('GET', `${base}/git/blobs/${e.sha}`);
    if (b.status !== 200) throw new ChainError(`blob ${name}: HTTP ${b.status}`);
    return Buffer.from(b.body.content, 'base64');
  };
  const previous = (await blob(CHAIN_FILES.previous)).toString('utf8') || null;
  const parent = c.body.parents[0]?.sha ?? null;
  if (c.body.parents.length > 1 || previous !== parent) throw new ChainError(`the "previous" field of the chain element (${oid}) is not the commit's single parent`);
  return { oid, previous, permit: () => blob(CHAIN_FILES.permit), package: () => blob(CHAIN_FILES.package) };
}

/**
 * The chain integrity walk (MIP 1.2ao, MIP-GIT-7): from the `from` head back along `previous` to the `to` element (exclusive; null:
 * to the start of the chain), at most `max` elements; on every element the three files and `previous` = the commit's single parent.
 * @returns { ok, count, reason? }
 */
export async function walkChain(app, repo, { from, to = null, max = CHAIN_WALK_MAX }) {
  let oid = from; let count = 0;
  try {
    while (oid && oid !== to) {
      if (count >= max) return { ok: false, count, reason: `the chain walk reached the ${max} element limit` };
      oid = (await element(app, repo, oid)).previous; count += 1;
    }
  } catch (e) {
    if (e instanceof ChainError) return { ok: false, count, reason: e.message };
    throw e;
  }
  if (to && oid !== to) return { ok: false, count, reason: 'the chain does not reach back to the earlier head' };
  return { ok: true, count };
}

/**
 * Searches the chain by Permit digest (with the check's read permission). The package digest must be the Permit `package_digest`.
 * @returns { permitBytes, permitPayload, packagePayload, oid, depth } or null (not on the chain, or beyond the limit; agent-auth-3:
 *   with `strict` the limit is a ChainError, so that "not on the chain" means the walk reached the chain's start)
 */
export async function findPermit(app, repo, permitDigestHex, { max = CHAIN_WALK_MAX, strict = false } = {}) {
  return findPermitBy(app, repo, (permitBytes) => hex(permitDigest(permitBytes)) === permitDigestHex, { max, strict });
}

/**
 * Searches the chain by an arbitrary match (P7: the self-hosted hook searches by the jti of the CodeRifts-Permit trailer,
 * because the Permit-Digest trailer is not required there, MIP-GIT-12); the walk and element check are those of findPermit.
 * @param match (permitBytes) => bool
 */
export async function findPermitBy(app, repo, match, { max = CHAIN_WALK_MAX, strict = false } = {}) {
  const head = await app.call('GET', refPath(repo));
  if (head.status === 404) return null;
  if (head.status !== 200) throw new ChainError(`the chain ref cannot be read (HTTP ${head.status})`);
  let oid = head.body.object.sha;
  for (let depth = 0; oid && depth < max; depth += 1) {
    const e = await element(app, repo, oid);
    const permitBytes = new Uint8Array(await e.permit());
    if (match(permitBytes)) {
      const packageBytes = new Uint8Array(await e.package());
      const permitPayload = decode(decode(permitBytes)[2]);
      if (hex(digest('package-hash', packageBytes)) !== hex(permitPayload.get('package_digest'))) throw new ChainError(`the package of the chain element (${oid}) is not the Permit package_digest`);
      return { permitBytes, permitPayload, packagePayload: decode(packageBytes), oid, depth };
    }
    oid = e.previous;
  }
  if (strict && oid) throw new ChainError(`the chain walk reached the ${max} element limit before the chain's start`);
  return null;
}
