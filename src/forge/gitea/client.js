// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-1, MIP-FORGE-6, MIP-FORGE-7): the Gitea REST client of the gate, with the bot user's token
// (`Authorization: token <token>`, docs.gitea.com/development/api-usage, measured 2026-12-29) over HTTPS to the configured server
// only, whose TLS public key is pinned: the TLS connection is made first and the server's public key (its SPKI) compared with the
// pin, and only then is the request, with the token, written to it; a server with another key gets nothing. The pin's SHA-256 is the
// target's `server_identity_hash` (MIP-OBJ-40, src/git-hook/scope.js). The certificate chain is not what is checked: the pin is. The routes are those of the Gitea swagger 29.0.0+dev-661
// (gitea.com/swagger.v1.json, measured 2026-12-29 by grok-gitea-api-get-1; the operationId's line in the swagger after each):
//   GET  /user                                            the bot user (its login: the status creator the gate expects)
//   GET  /repos/{owner}/{repo}                            repoGet 6136: id (Repository.id), clone_url, default_branch
//   GET  /repos/{owner}/{repo}/pulls/{index}              repoGetPullRequest 17265: head.sha, base.ref, state, merged, merge_commit_sha
//   POST /repos/{owner}/{repo}/statuses/{sha}             repoCreateStatus 19675: 201 CommitStatus
//   GET  /repos/{owner}/{repo}/commits/{ref}/status       repoGetCombinedStatusByRef 9444: statuses[].context, creator
//   GET  /repos/{owner}/{repo}/branch_protections/{name}  repoGetBranchProtection 8645
//   GET  /repos/{owner}/{repo}/collaborators              repoListCollaborators 9123 (page, limit)
//   GET  /repos/{owner}/{repo}/collaborators/{c}/permission  repoGetRepoPermissions 9303: permission none|read|write|admin|owner
//   GET  /repos/{owner}/{repo}/teams                      repoListTeams 20253: permission
//   GET  /repos/{owner}/{repo}/keys                       repoListKeys 14642 (page, limit): read_only
//   GET  /repos/{owner}/{repo}/hooks                      repoListHooks 10723 (the check's webhook step)
//   GET  /repos/{owner}/{repo}/git/refs/{ref}             repoListGitRefs 10576: ReferenceList
//   GET  /repos/{owner}/{repo}/git/commits/{sha}          repoGetSingleCommit 10370: commit.tree.sha, parents
//   GET  /repos/{owner}/{repo}/git/trees/{sha}            GetTree 10662 (recursive, page, per_page): truncated
//   GET  /repos/{owner}/{repo}/git/blobs/{sha}            GetBlob 10327: content, encoding
// The tree is read in pages (page 1, 2, ...) while `truncated` is true ("true if there are still more items after this page"); a page
// count beyond TREE_PAGES_MAX, or a page without the flag, is refused by name (fail closed). No page size is measured, so none is set.
import http from 'node:http';
import { isIP } from 'node:net';
import { URLSearchParams } from 'node:url';
import tls from 'node:tls';
import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { oidBytes, OID_REASON } from '../../git-oid.js';
import { TreeError, GIT_MODES } from '../../executor/github-hook/tree.js';

export const TREE_PAGES_MAX = 100;
export const LIST_PAGES_MAX = 100;
export const REQUEST_TIMEOUT_MS = 30000;

export class GiteaError extends Error {
  constructor(message, { status = null } = {}) { super(message); this.name = 'GiteaError'; this.status = status; }
}

/** The DER SPKI bytes of a PEM public key or certificate (the pin's form). */
export function spkiOf(pem) {
  const text = String(pem);
  const key = text.includes('BEGIN CERTIFICATE') ? new X509Certificate(text).publicKey : createPublicKey(text);
  return new Uint8Array(key.export({ type: 'spki', format: 'der' }));
}

/** MIP-OBJ-40: the server identity of a pinned TLS key, SHA-256 over its DER SPKI bytes. */
export const tlsKeyIdentity = (spki) => new Uint8Array(createHash('sha256').update(spki).digest());

/** "HTTP <status>" or the error of an answer. */
export const httpOf = (r) => (r.error ? r.error : `HTTP ${r.status}${r.body?.message ? `: ${String(r.body.message).slice(0, 200)}` : ''}`);

/**
 * The HTTPS transport with the pinned key: tls.connect, the peer's SPKI compared with the pin, then the request on that socket.
 * @param o { base (URL), spki (the pin), timeoutMs } @returns async ({ method, path, headers, body }) => { status, headers, text }
 */
export function pinnedTransport({ base, spki, timeoutMs = REQUEST_TIMEOUT_MS }) {
  const url = new URL(base);
  if (url.protocol !== 'https:' || url.username || url.password) throw new GiteaError(`the Gitea server ${url.origin} is not an https URL without userinfo (MIP-FORGE-1: the server's TLS key is pinned)`);
  const pin = Buffer.from(spki);
  const port = Number(url.port || 443);
  return ({ method, path, headers, body }) => new Promise((ok, fail) => {
    const sock = tls.connect({ host: url.hostname, port, ...(isIP(url.hostname) ? {} : { servername: url.hostname }), rejectUnauthorized: false });
    const timer = setTimeout(() => { sock.destroy(); fail(new GiteaError(`no answer from ${url.origin} within ${timeoutMs} ms`)); }, timeoutMs);
    sock.once('error', (e) => { clearTimeout(timer); fail(new GiteaError(`${url.origin}: ${e.code ?? e.message}`)); });
    sock.once('secureConnect', () => {
      let peer = null;
      try { peer = Buffer.from(new X509Certificate(sock.getPeerCertificate(false).raw).publicKey.export({ type: 'spki', format: 'der' })); } catch { peer = null; }
      if (!peer || Buffer.compare(peer, pin) !== 0) {
        clearTimeout(timer);
        sock.destroy();
        fail(new GiteaError(`the TLS key of ${url.origin} is not the pinned key (sha256 ${createHash('sha256').update(peer ?? Buffer.alloc(0)).digest('hex')}): nothing was sent`));
        return;
      }
      // the TLS socket is verified by the pin above; the request goes over it as plain HTTP framing
      const req = http.request({ host: url.hostname, port, method, path, headers: { ...headers, connection: 'close' }, createConnection: () => sock }, (res) => {
        const chunks = [];
        res.on('data', (d) => chunks.push(d));
        res.on('end', () => { clearTimeout(timer); sock.end(); ok({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }); });
        res.on('error', (e) => { clearTimeout(timer); fail(new GiteaError(e.message)); });
      });
      req.on('error', (e) => { clearTimeout(timer); fail(new GiteaError(e.message)); });
      req.end(body);
    });
  });
}

const enc = encodeURIComponent;

export class GiteaClient {
  /**
   * @param o { base (the server's URL, https), token (the bot user's token), transport (default: pinnedTransport over the pin), spki
   *   (the pinned TLS key's DER SPKI), owner, repo }
   */
  constructor(o) {
    this.base = new URL(o.base);
    this.owner = o.owner;
    this.repo = o.repo;
    this.token = o.token;
    this.transport = o.transport ?? pinnedTransport({ base: o.base, spki: o.spki });
    this.prefix = `${this.base.pathname.replace(/\/+$/, '')}/api/v1`;
  }

  get repoPath() { return `/repos/${enc(this.owner)}/${enc(this.repo)}`; }

  /** One call: { status, body (JSON or null), headers } or { status: null, error }. The token goes only to the pinned server. */
  async call(method, path, { query = null, body = undefined } = {}) {
    const q = query ? `?${new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])).toString()}` : '';
    const text = body === undefined ? undefined : JSON.stringify(body);
    const headers = { accept: 'application/json', authorization: `token ${this.token}`, ...(text === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) }) };
    let r;
    try { r = await this.transport({ method, path: `${this.prefix}${path}${q}`, headers, body: text }); } catch (e) { return { status: null, error: e.message }; }
    let json = null;
    try { json = r.text ? JSON.parse(r.text) : null; } catch { json = null; }
    return { status: r.status, body: json, headers: r.headers ?? {} };
  }

  async #get(path, what, query) {
    const r = await this.call('GET', path, { query });
    if (r.status !== 200) throw new GiteaError(`${what}: GET ${path}: ${httpOf(r)}`, { status: r.status });
    return r.body;
  }

  user() { return this.#get('/user', 'the token\'s user'); }

  repository() { return this.#get(this.repoPath, 'the repository'); }

  pull(index) { return this.#get(`${this.repoPath}/pulls/${enc(index)}`, `the pull request ${index}`); }

  protection(branch) { return this.#get(`${this.repoPath}/branch_protections/${enc(branch)}`, `the branch protection of ${branch}`); }

  /** The protection of a branch, or null when Gitea answers 404 (no protection of that name). */
  async protectionOrNull(branch) {
    try { return await this.protection(branch); } catch (e) { if (e.status === 404) return null; throw e; }
  }

  /**
   * The combined status over its pages. tool-gate-1 (review-070 combined-status-egylap): repoGetCombinedStatusByRef takes `page` and
   * `limit` (gitea.com/swagger.v1.json) and answers `statuses` and `total_count`; the pages are read until one brings no status that was
   * not there before (an empty page, or a server that gives the same page again). `truncated` names a read that ended below the largest
   * total_count, or at LIST_PAGES_MAX pages; null when it is whole. @returns { statuses, total_count, truncated }
   */
  async combinedStatus(sha) {
    const path = `${this.repoPath}/commits/${enc(sha)}/status`;
    const seen = new Map();
    let total = 0;
    let ended = false;
    for (let page = 1; page <= LIST_PAGES_MAX && !ended; page += 1) {
      const b = await this.#get(path, `the combined status of ${sha}`, { page });
      if (Number.isSafeInteger(b?.total_count)) total = Math.max(total, b.total_count);
      const fresh = (Array.isArray(b?.statuses) ? b.statuses : []).filter((s) => !seen.has(s?.id));
      for (const s of fresh) seen.set(s?.id, s);
      ended = fresh.length === 0;
    }
    const statuses = [...seen.values()];
    const truncated = !ended ? `more than ${LIST_PAGES_MAX} pages` : statuses.length < total ? `${statuses.length} of total_count ${total}` : null;
    return { statuses, total_count: total, truncated };
  }

  hooks() { return this.#list(`${this.repoPath}/hooks`, 'the webhooks'); }

  teams() { return this.#get(`${this.repoPath}/teams`, 'the teams'); }

  collaborators() { return this.#list(`${this.repoPath}/collaborators`, 'the collaborators'); }

  permission(login) { return this.#get(`${this.repoPath}/collaborators/${enc(login)}/permission`, `the permission of ${login}`); }

  keys() { return this.#list(`${this.repoPath}/keys`, 'the deploy keys'); }

  /** POST statuses/{sha}: 201 is the status written. @returns { status, body } */
  createStatus(sha, body) { return this.call('POST', `${this.repoPath}/statuses/${enc(sha)}`, { body }); }

  /** A paged list (page 1, 2, ... until an empty page); more than LIST_PAGES_MAX pages is refused. */
  async #list(path, what) {
    const out = [];
    for (let page = 1; page <= LIST_PAGES_MAX; page += 1) {
      const b = await this.#get(path, what, { page });
      if (!Array.isArray(b)) throw new GiteaError(`${what}: GET ${path} page ${page} is not a list`);
      if (b.length === 0) return out;
      out.push(...b);
    }
    throw new GiteaError(`${what}: more than ${LIST_PAGES_MAX} pages`);
  }

  /** The head OID of a branch (GET git/refs/heads/{branch}: a ReferenceList; the entry whose ref is refs/heads/{branch}). */
  async branchHead(branch) {
    const list = await this.#get(`${this.repoPath}/git/refs/heads/${branch.split('/').map(enc).join('/')}`, `the ref of ${branch}`);
    const hit = (Array.isArray(list) ? list : [list]).find((r) => r?.ref === `refs/heads/${branch}`);
    if (!hit || !oidBytes(hit.object?.sha)) throw new GiteaError(`the ref refs/heads/${branch} has no commit OID (${OID_REASON})`);
    return hit.object.sha;
  }

  /** The commit: { tree (the tree OID), parents [OID] }. */
  async commit(sha) {
    const c = await this.#get(`${this.repoPath}/git/commits/${enc(sha)}`, `the commit ${sha}`, { stat: false, verification: false, files: false });
    const tree = c?.commit?.tree?.sha;
    if (!oidBytes(tree)) throw new GiteaError(`the commit ${sha} names no tree OID (commit.tree.sha)`);
    return { tree, parents: (c.parents ?? []).map((p) => p?.sha).filter((x) => oidBytes(x)) };
  }

  /** The recursive tree listing over its pages: [{ path, mode, type, sha }]; truncated beyond the pages, or no flag, is a TreeError. */
  async treeListing(treeOid) {
    const out = [];
    for (let page = 1; page <= TREE_PAGES_MAX; page += 1) {
      const path = `${this.repoPath}/git/trees/${enc(treeOid)}`;
      const r = await this.call('GET', path, { query: { recursive: true, page } });
      if (r.status !== 200 || !Array.isArray(r.body?.tree) || typeof r.body?.truncated !== 'boolean') {
        throw new TreeError(`the tree ${treeOid} cannot be listed (GET ${path} page ${page}: ${httpOf(r)}${r.status === 200 ? ', no truncated flag' : ''})`);
      }
      out.push(...r.body.tree);
      if (!r.body.truncated) return out.filter((e) => e.type !== 'tree');
    }
    throw new TreeError(`the tree ${treeOid} is truncated beyond ${TREE_PAGES_MAX} pages: it is not read completely (fail closed)`);
  }

  /** The tree's entries for the canonical encoding (src/executor/github-hook/tree.js treeSha256), the blobs read. */
  async tree(treeOid) {
    const out = [];
    for (const e of await this.treeListing(treeOid)) {
      if (!GIT_MODES[e.mode]) throw new TreeError(`git mode not encodable in a tree: ${e.mode} (${e.path}, MIP-GIT-9)`);
      if (e.mode === '160000') {
        const oid = oidBytes(e.sha);
        if (!oid) throw new TreeError(`submodule ${e.path}: ${OID_REASON} (MIP-GIT-9)`);
        out.push({ path: e.path, mode: e.mode, oid, object: e.sha });
        continue;
      }
      const b = await this.#get(`${this.repoPath}/git/blobs/${enc(e.sha)}`, `the blob ${e.sha}`);
      if (typeof b?.content !== 'string' || (b.encoding ?? 'base64') !== 'base64') throw new TreeError(`the blob ${e.sha} (${e.path}) is not base64 content`);
      const bytes = Buffer.from(b.content, 'base64');
      out.push(e.mode === '120000' ? { path: e.path, mode: e.mode, target: bytes.toString('utf8'), object: e.sha } : { path: e.path, mode: e.mode, content: new Uint8Array(bytes), object: e.sha });
    }
    return out;
  }
}
