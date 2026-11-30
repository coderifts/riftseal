// The Permit chain (MIP-GIT-7, MIP-GIT-8, P3b): the append-only chain ref CHAIN_REF, the branch `refs/heads/coderifts/permits`, in a
// repo SEPARATE from the work repo. It is a branch because GitHub rulesets protect only refs/heads/ and refs/tags/ patterns (MIP 1.2as
// U-187: a ruleset with the include pattern refs/coderifts/permits is refused, HTTP 422 "Invalid target patterns", measured 2026-11-19).
// Each chain element is a commit whose flat tree has three files: `permit.cose` (the Permit COSE_Sign1 bytes), `package.cbor`
// (the deterministic CBOR of the EffectPackage) and `previous` (the previous element's 40-hex OID, empty for the first element); the
// commit's single parent is the previous element. Only the executor's publishing App can write (Contents write only on this repo); the
// hosted check reads it and finds the element by the Permit digest of the PR trailer (2.2 `permit-digest`, over the Permit payload).
// receipt-ref-1 (1.2as U-199): the tree of an element also carries the jti index `index/<jti hex>` of every EARLIER element (a
// deterministic CBOR map { element: the 40-hex commit OID, permit_digest: bstr 32 }): an element commit cannot name its own OID in its
// own tree (the OID is the hash of that tree), so each publication indexes the element before it, and the head element is the one
// the index does not hold. A search with the jti reads the head element and one index path, whatever the chain's length; a chain
// whose head has no index (published before U-199) is walked, and its next publication indexes all of it once (the migration).
import { createHash } from 'node:crypto';
import { decode, encode } from '../../cbor.js';
import { digest } from '../../digest.js';
import { httpOf } from '../../issuer/github/rest.js';
import { transientStatus } from './tree.js';

/** The single definition of the chain ref (the inventory, the preflight and the self-hosted hook import it). */
export const CHAIN_REF = 'refs/heads/coderifts/permits';
/** The namespace that does not exist in the work repo either (MIP-GIT-8). */
export const RESERVED_NAMESPACE = 'refs/coderifts/';

/** receipt-ref-2 (MIP-GIT-30): the receipt ref of the Permit repository (src/executor/github-hook/receipt-ref.js names it as well). */
export const RECEIPT_BRANCH = 'refs/heads/coderifts/receipts';
/** The branches of the Permit repository that the work repo must not hold under the same name. */
export const RESERVED_BRANCHES = Object.freeze([CHAIN_REF, RECEIPT_BRANCH]);

/**
 * The refs the work repo must not hold (MIP-GIT-8, U-187): anything under refs/coderifts/ and a branch with the chain ref's or
 * (receipt-ref-2) the receipt ref's name. @returns { ok: true, refs: [ref] } or { ok: false, error }
 */
export async function workRepoReservedRefs(app, repo) {
  const base = `/repos/${repo.owner}/${repo.repo}/git`;
  const ns = await app.call('GET', `${base}/matching-refs/coderifts`);
  if (ns.status !== 200) return { ok: false, error: `GET matching-refs/coderifts ${httpOf(ns)}` };
  const held = [];
  for (const ref of RESERVED_BRANCHES) {
    const branch = await app.call('GET', `${base}/ref/${ref.replace(/^refs\//, '')}`);
    if (branch.status !== 200 && branch.status !== 404) return { ok: false, error: `GET ref/${ref.replace(/^refs\//, '')} ${httpOf(branch)}` };
    if (branch.status === 200) held.push(ref);
  }
  return { ok: true, refs: [...ns.body.map((x) => x.ref), ...held].sort() };
}
export const CHAIN_FILES = Object.freeze({ permit: 'permit.cose', package: 'package.cbor', previous: 'previous' });
/** The upper bound of the chain walk in elements: beyond it the search is "not found" (the check rejects, it returns no wrong Permit). */
export const CHAIN_WALK_MAX = 1000;
/** receipt-ref-1 (1.2as U-199): the jti index directory of an element's tree; its entries are `index/<jti, 32 lowercase hex>`. */
export const INDEX_DIR = 'index';
export const indexPath = (jtiHex) => `${INDEX_DIR}/${jtiHex}`;
/** The index entry: the deterministic CBOR map { element: 40-hex OID (tstr), permit_digest: bstr 32 }. */
export const indexEntryBytes = (elementOid, permitDigestBytes) => encode(new Map([['element', elementOid], ['permit_digest', permitDigestBytes]]));
const isIndexEntry = (e) => (e.path === INDEX_DIR && e.type === 'tree') || e.path.startsWith(`${INDEX_DIR}/`);
/** receipt-ref-1b: the jti of a chain element's permit.cose, or null when it carries none (the chain's content may be foreign). */
const jtiOrNull = (permitBytes) => {
  try { const j = decode(decode(permitBytes)[2]).get(7); return j instanceof Uint8Array && j.length === 16 ? hex(j) : null; } catch { return null; }
};

const hex = (b) => Buffer.from(b).toString('hex');

export class ChainError extends Error {
  /** audit-3 (H12): `transient` marks a GitHub answer that can be read again (no answer, 404, 408, 429, 5xx): the chain is not read, not broken. */
  constructor(message, { transient = false } = {}) { super(message); this.name = 'ChainError'; this.transient = transient; }
}

/** A read of the chain that GitHub did not answer with 200: transient by its status (audit-3, H12). */
const unread = (what, r) => new ChainError(`${what} (${httpOf(r)})`, { transient: transientStatus(r.status) });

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
        throw Object.assign(new ChainError(`chain ref update: HTTP 422 on all ${PUBLISH_RETRIES} attempts (the fast-forward was refused each time): the chain ref did not move; each attempt created its blobs (the three files and its index entries), its tree and its commit in the repository, without a ref`), { status: 422 });
      }
      if (!(e instanceof ChainError && e.status === 422)) throw e;
    }
  }
}

async function publishOnce(app, repo, { permitBytes, packagePayload }) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const cur = await app.call('GET', refPath(repo));
  if (![200, 404].includes(cur.status)) throw new ChainError(`the chain ref cannot be read (${httpOf(cur)})`);
  const previous = cur.status === 200 ? cur.body.object.sha : null;
  // receipt-ref-1: the element is built on the head's tree (base_tree: the index carries over), and the index gains the head element;
  // a head without an index (a chain published before U-199) has the whole chain indexed in this commit, once
  let baseTree = null; let entries = []; let migrated = 0;
  if (previous) {
    const head = await element(app, repo, previous);
    baseTree = head.tree;
    if (head.indexed) {
      const { jti, pd } = await expectedEntry(head);
      entries = [[jti, previous, pd]];
    } else {
      for (let oid = previous; oid;) {
        if (entries.length >= CHAIN_WALK_MAX) throw new ChainError(`the index migration reached the ${CHAIN_WALK_MAX} element limit before the chain's start`);
        const e = oid === previous ? head : await element(app, repo, oid);
        const { jti, pd } = await expectedEntry(e);
        entries.push([jti, oid, pd]);
        oid = e.previous;
      }
      migrated = entries.length;
    }
  }
  const files = [[CHAIN_FILES.permit, Buffer.from(permitBytes)], [CHAIN_FILES.package, Buffer.from(encode(packagePayload))], [CHAIN_FILES.previous, Buffer.from(previous ?? '')],
    ...entries.map(([jti, oid, d]) => [indexPath(jti), Buffer.from(indexEntryBytes(oid, d))])];
  const tree = [];
  for (const [path, bytes] of files) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: bytes.toString('base64'), encoding: 'base64' } });
    if (b.status !== 201) throw new ChainError(`blob ${path}: ${httpOf(b)}`);
    tree.push({ path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  const t = await app.call('POST', `${base}/git/trees`, { body: baseTree ? { base_tree: baseTree, tree } : { tree } });
  if (t.status !== 201) throw new ChainError(`tree: ${httpOf(t)}`);
  const pd = hex(permitDigest(permitBytes));
  const message = `permit ${pd}${migrated ? `\n\nindex: the ${migrated} earlier element(s) of the chain indexed by jti (the migration of a chain published before 1.2as U-199)` : ''}`;
  const c = await app.call('POST', `${base}/git/commits`, { body: { message, tree: t.body.sha, parents: previous ? [previous] : [] } });
  if (c.status !== 201) throw new ChainError(`commit: ${httpOf(c)}`);
  const r = previous
    ? await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: c.body.sha, force: false } })
    : await app.call('POST', `${base}/git/refs`, { body: { ref: CHAIN_REF, sha: c.body.sha } });
  // live-8d: a refused ref update leaves this attempt's objects in the repository without a ref (a 422 is retried, see publishPermit)
  if (![200, 201].includes(r.status)) throw Object.assign(new ChainError(`chain ref update: ${httpOf(r)}${r.status === 422 ? '' : `: the chain ref did not move; this attempt created its blobs (the three files and its index entries), its tree and its commit ${c.body.sha} in the repository, without a ref`}`), { status: r.status });
  return { oid: c.body.sha, previous, permitDigest: pd, indexed: entries.length, migrated };
}

async function element(app, repo, oid) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const c = await app.call('GET', `${base}/git/commits/${oid}`);
  if (c.status !== 200) throw unread(`the chain element (${oid}) cannot be read`, c);
  const t = await app.call('GET', `${base}/git/trees/${c.body.tree.sha}`);
  if (t.status !== 200) throw unread('the chain element tree cannot be read', t);
  // receipt-ref-1: the three files, and (since U-199) the index directory of the earlier elements
  const names = t.body.tree.filter((e) => !isIndexEntry(e)).map((e) => e.path).sort();
  if (names.join(',') !== [CHAIN_FILES.package, CHAIN_FILES.permit, CHAIN_FILES.previous].sort().join(',')) throw new ChainError(`the chain element (${oid}) does not carry the three files`);
  const indexed = t.body.tree.some(isIndexEntry);
  const blob = async (name) => {
    const e = t.body.tree.find((x) => x.path === name);
    const b = await app.call('GET', `${base}/git/blobs/${e.sha}`);
    if (b.status !== 200) throw new ChainError(`blob ${name}: ${httpOf(b)}`, { transient: transientStatus(b.status) });
    return Buffer.from(b.body.content, 'base64');
  };
  const previous = (await blob(CHAIN_FILES.previous)).toString('utf8') || null;
  const parent = c.body.parents[0]?.sha ?? null;
  if (c.body.parents.length > 1 || previous !== parent) throw new ChainError(`the "previous" field of the chain element (${oid}) is not the commit's single parent`);
  return { oid, previous, tree: c.body.tree.sha, indexed, entries: t.body.tree, permit: () => blob(CHAIN_FILES.permit), package: () => blob(CHAIN_FILES.package) };
}

/** The git blob OID (SHA-1 over "blob <length>\\0" and the bytes): the OID a tree listing gives for a blob of these bytes. */
export const gitBlobOid = (bytes) => createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${bytes.length}\0`), Buffer.from(bytes)])).digest('hex');

/** receipt-ref-1b: the index of an element's tree as jti → blob OID (one more read on a nested tree; the mock lists it flat); null without one. */
async function indexOf(app, repo, e) {
  const dir = e.entries.find((x) => x.path === INDEX_DIR && x.type === 'tree');
  if (dir) {
    const t = await app.call('GET', `/repos/${repo.owner}/${repo.repo}/git/trees/${dir.sha}`);
    if (t.status !== 200) throw unread('the index tree of the head cannot be read', t);
    if (t.body.truncated) throw new ChainError('the index tree of the head was listed truncated');
    return new Map(t.body.tree.map((x) => [x.path, x.sha]));
  }
  const flat = e.entries.filter((x) => x.path.startsWith(`${INDEX_DIR}/`));
  return flat.length ? new Map(flat.map((x) => [x.path.slice(INDEX_DIR.length + 1), x.sha])) : null;
}

/** receipt-ref-1b: the index entry an element should have: its jti and the blob OID of { element, permit_digest }. */
async function expectedEntry(e) {
  const pb = new Uint8Array(await e.permit());
  const jti = jtiOrNull(pb);
  if (!jti) throw new ChainError(`the permit.cose of the chain element (${e.oid}) is not a COSE_Sign1 with a 16-byte jti`);
  const pd = permitDigest(pb);
  return { jti, pd, sha: gitBlobOid(indexEntryBytes(e.oid, pd)) };
}

/**
 * The chain integrity walk (MIP 1.2ao, MIP-GIT-7): from the `from` head back along `previous` to the `to` element (exclusive; null:
 * to the start of the chain), at most `max` elements; on every element the three files and `previous` = the commit's single parent.
 * receipt-ref-1b (1.2as U-199, `index: true`): on an indexed head, every walked element but the head must have its index entry at the
 * head (its jti → the blob of { element: its OID, permit_digest }), and so must the elements of `known` (jti → blob OID, checked on an
 * earlier walk, the earlier head among them): a missing or another entry is an integrity error. One more read per walked element (its
 * Permit), and the head's index read once. A head without an index (a chain published before U-199) is not checked: `indexed: false`.
 * @returns { ok, count, reason?, indexed?, checked?, head?: { jti, sha } (the head's own entry, for the next walk), entries?: Map }
 */
export async function walkChain(app, repo, { from, to = null, max = CHAIN_WALK_MAX, index = false, known = new Map() }) {
  let oid = from; let count = 0;
  let idx = null; let head = null; const checked = new Map();
  try {
    while (oid && oid !== to) {
      if (count >= max) return { ok: false, count, reason: `the chain walk reached the ${max} element limit` };
      const e = await element(app, repo, oid);
      if (index && count === 0) {
        idx = await indexOf(app, repo, e);
        head = await expectedEntry(e);
      } else if (idx) {
        const want = await expectedEntry(e);
        const got = idx.get(want.jti);
        if (!got) return { ok: false, count, reason: `the index of the head ${from} has no entry for jti ${want.jti} (element ${oid})` };
        if (got !== want.sha) return { ok: false, count, reason: `the index entry ${indexPath(want.jti)} at the head ${from} does not name element ${oid} with its permit_digest` };
        checked.set(want.jti, want.sha);
      }
      oid = e.previous; count += 1;
    }
  } catch (e) {
    if (e instanceof ChainError) return { ok: false, count, reason: e.message, transient: e.transient };
    throw e;
  }
  if (to && oid !== to) return { ok: false, count, reason: 'the chain does not reach back to the earlier head' };
  if (!index) return { ok: true, count };
  if (!idx) return { ok: true, count, indexed: false, head };
  // the elements checked on earlier walks (and the earlier head) keep their entries at this head
  for (const [jti, sha] of known) {
    if (idx.get(jti) !== sha) return { ok: false, count, reason: `the index of the head ${from} ${idx.has(jti) ? 'changed' : 'lost'} the entry for jti ${jti}, checked on an earlier read` };
  }
  return { ok: true, count, indexed: true, checked: checked.size + known.size, head, entries: new Map([...known, ...checked]) };
}

/**
 * Searches the chain by Permit digest (with the check's read permission). The package digest must be the Permit `package_digest`.
 * receipt-ref-1: with `jti` (the Permit's, 32 hex) the jti index is used (findPermitBy).
 * @returns { permitBytes, permitPayload, packagePayload, oid, depth, via } or null (not on the chain, or beyond the limit; agent-auth-3:
 *   with `strict` the limit is a ChainError, so that "not on the chain" means the walk reached the chain's start or the index said so)
 */
export async function findPermit(app, repo, permitDigestHex, { max = CHAIN_WALK_MAX, strict = false, jti = null } = {}) {
  return findPermitBy(app, repo, (permitBytes) => hex(permitDigest(permitBytes)) === permitDigestHex, { max, strict, jti });
}

/** The found element: the package must be the Permit's package_digest. */
async function hit(app, repo, e, permitBytes, depth, via) {
  const packageBytes = new Uint8Array(await e.package());
  const permitPayload = decode(decode(permitBytes)[2]);
  if (hex(digest('package-hash', packageBytes)) !== hex(permitPayload.get('package_digest'))) throw new ChainError(`the package of the chain element (${e.oid}) is not the Permit package_digest`);
  return { permitBytes, permitPayload, packagePayload: decode(packageBytes), oid: e.oid, depth, via };
}

/**
 * receipt-ref-1 (1.2as U-199): the index entry `index/<jti>` at the head (one contents read). 404: the Permit is not on the chain (the
 * index holds every element but the head, which the caller read). An entry is not believed without the element: its element is read
 * and must carry a Permit with this jti and the entry's permit_digest that matches the search, and must be an ancestor of the head;
 * anything else is a ChainError.
 */
async function fromIndex(app, repo, headOid, jtiHex, match) {
  const r = await app.call('GET', `/repos/${repo.owner}/${repo.repo}/contents/${indexPath(jtiHex)}`, { query: { ref: headOid } });
  if (r.status === 404) return null;
  if (r.status !== 200 || typeof r.body?.content !== 'string') throw new ChainError(`the index entry ${indexPath(jtiHex)} cannot be read (${httpOf(r)})`);
  let entry;
  try { entry = decode(new Uint8Array(Buffer.from(r.body.content, 'base64'))); } catch { entry = null; }
  const oid = entry instanceof Map ? entry.get('element') : null; const pd = entry instanceof Map ? entry.get('permit_digest') : null;
  if (!(entry instanceof Map) || entry.size !== 2 || typeof oid !== 'string' || !/^[0-9a-f]{40}$/.test(oid) || !(pd instanceof Uint8Array) || pd.length !== 32) {
    throw new ChainError(`the index entry ${indexPath(jtiHex)} is not { element: 40-hex OID, permit_digest: bstr 32 }`);
  }
  const e = await element(app, repo, oid);
  const permitBytes = new Uint8Array(await e.permit());
  if (jtiOrNull(permitBytes) !== jtiHex) throw new ChainError(`the index entry ${indexPath(jtiHex)} names element ${oid}, whose Permit has another jti`);
  if (hex(permitDigest(permitBytes)) !== hex(pd)) throw new ChainError(`the index entry ${indexPath(jtiHex)} names permit_digest ${hex(pd)}, but element ${oid} carries ${hex(permitDigest(permitBytes))}`);
  if (!match(permitBytes)) throw new ChainError(`the index entry ${indexPath(jtiHex)} names element ${oid}, whose Permit is not the one searched (another permit_digest for the same jti)`);
  const cmp = await app.call('GET', `/repos/${repo.owner}/${repo.repo}/compare/${oid}...${headOid}`, { query: { per_page: 1 } });
  if (cmp.status !== 200 || !['ahead', 'identical'].includes(cmp.body?.status)) throw new ChainError(`the index entry ${indexPath(jtiHex)} names element ${oid}, which is not on the chain (compare ${cmp.status === 200 ? cmp.body?.status : `${httpOf(cmp)}`})`);
  return hit(app, repo, e, permitBytes, null, 'index');
}

/**
 * Searches the chain by an arbitrary match (P7: the self-hosted hook searches by the jti of the CodeRifts-Permit trailer,
 * because the Permit-Digest trailer is not required there, MIP-GIT-12); the walk and element check are those of findPermit.
 * receipt-ref-1: with `jti` the head element is read and then the index (no walk); a head without an index is walked as before.
 * @param match (permitBytes) => bool
 */
export async function findPermitBy(app, repo, match, { max = CHAIN_WALK_MAX, strict = false, jti = null } = {}) {
  const head = await app.call('GET', refPath(repo));
  if (head.status === 404) return null;
  if (head.status !== 200) throw new ChainError(`the chain ref cannot be read (${httpOf(head)})`);
  let oid = head.body.object.sha;
  for (let depth = 0; oid && depth < max; depth += 1) {
    const e = await element(app, repo, oid);
    const permitBytes = new Uint8Array(await e.permit());
    if (match(permitBytes)) return hit(app, repo, e, permitBytes, depth, 'walk');
    // receipt-ref-1b: the head (which the index does not hold) carries the same jti with another Permit: not "not on the chain" (a
    // publication would put a second element with this jti on the chain)
    if (depth === 0 && jti && jtiOrNull(permitBytes) === jti) throw new ChainError(`the chain head ${oid} carries jti ${jti} with another permit_digest`);
    // receipt-ref-1: the head element was not it; an indexed head answers for every earlier element
    if (depth === 0 && jti && e.indexed) return fromIndex(app, repo, oid, jti, match);
    oid = e.previous;
  }
  if (strict && oid) throw new ChainError(`the chain walk reached the ${max} element limit before the chain's start`);
  return null;
}
