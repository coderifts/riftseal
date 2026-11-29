// Client of one GitHub App installation: App JWT (RS256) → installation access token (POST /app/installations/{id}/access_tokens),
// the token lease with a margin before expiry (within the margin it requests a new token, it never sends an expired token), and
// the installation calls. The token lives per the response `expires_at` (ISO 8601); GitHub issues one-hour tokens.
import { appJwt } from './jwt.js';

/** Replace the token this many seconds before expiry, so that an in-flight call does not run at the moment of expiry. */
export const TOKEN_MARGIN = 300;

export class GithubApp {
  /** @param o { name, slug, appId, installationId, privateKey, rest, now, margin } */
  constructor({ name, slug, appId, installationId, privateKey, rest, now, margin = TOKEN_MARGIN }) {
    Object.assign(this, { name, slug, appId, installationId, privateKey, rest, now, margin });
    this.lease = null;
    this.tokenRequests = 0;
  }

  /** An App call authenticated with the JWT (installation lookup, token). */
  appCall(method, path, o = {}) {
    return this.rest.call(method, path, { ...o, auth: `Bearer ${appJwt({ appId: this.appId, privateKey: this.privateKey, now: this.now() }).jwt}` });
  }

  /** The valid installation token (renewed within the margin). @returns { token, expiresAt, permissions } | null */
  async token() {
    if (this.lease && this.now() < this.lease.expiresAt - this.margin) return this.lease;
    this.tokenRequests += 1;
    const r = await this.appCall('POST', `/app/installations/${this.installationId}/access_tokens`);
    if (r.status !== 201 || typeof r.body?.token !== 'string') { this.lease = null; return null; }
    this.lease = { token: r.body.token, expiresAt: Math.floor(Date.parse(r.body.expires_at) / 1000), permissions: r.body.permissions ?? {} };
    return this.lease;
  }

  /**
   * agent-auth-3 (D6): a new installation token narrowed to the given repositories (the `repository_ids` body parameter of
   * POST /app/installations/{id}/access_tokens; documented: "The installation access token cannot be granted access to repositories
   * that the installation was not granted access to"). Not leased and not cached: each call is a fresh one-hour token, handed to the
   * caller. agent-auth-3: the response's `repositories` and `repository_selection` are returned as GitHub gave them (the caller
   * checks them; nothing is dropped here). @returns { token, expiresAt, repositories (as given, or undefined), repositorySelection } | { error }
   */
  async repositoryToken({ repositoryIds }) {
    // live-9, sweep-1: the call has the client's whole deadline (GITHUB_CALL_TIMEOUT_MS), so the agent's wait for
    // /v1/executor/pr-token can exceed it
    const r = await this.appCall('POST', `/app/installations/${this.installationId}/access_tokens`, { body: { repository_ids: repositoryIds } });
    const path = `POST /app/installations/${this.installationId}/access_tokens`;
    // live-9 (measured 2026-11-24: "answered HTTP 0"): a call without an answer names its cause, not a status
    if (r.status === 0) return { error: `${path} got no answer (${r.cause ?? r.error ?? 'no cause given'})` };
    if (r.status !== 201 || typeof r.body?.token !== 'string') return { error: `${path} answered HTTP ${r.status}${r.body?.message ? ` (${r.body.message})` : ''}` };
    return { token: r.body.token, expiresAt: Math.floor(Date.parse(r.body.expires_at) / 1000), repositories: r.body.repositories, repositorySelection: r.body.repository_selection };
  }

  /** Installation call; without a token { status: 0 } (the caller returns `unknown`, MIP-GIT-20). */
  async call(method, path, o = {}) {
    const t = await this.token();
    if (!t) return { status: 0, body: null, headers: {}, error: 'no installation token' };
    return this.rest.call(method, path, { ...o, auth: `token ${t.token}` });
  }

  /**
   * Paginated list (`per_page`, `page`) until fully exhausted; any non-200 page, or a body that is not a list, → { ok: false }.
   * audit-2 (H8): when the answer carries a Link header, its rel="next" decides whether another page follows (GitHub's documented
   * pagination); without one, a page shorter than `per_page` is the last. The pages stop at `maxPages` with { ok: false } (a list
   * too long to read is not a complete one).
   */
  async paginate(path, { query = {}, perPage = 100, key = null, maxPages = 1000 } = {}) {
    const items = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const r = await this.call('GET', path, { query: { ...query, per_page: perPage, page } });
      if (r.status !== 200) return { ok: false, status: r.status, items };
      const list = key ? r.body?.[key] : r.body;
      if (!Array.isArray(list)) return { ok: false, status: r.status, items, reason: `${path}: the answer is not a list${key ? ` (${key})` : ''}` };
      items.push(...list);
      const link = r.headers?.link;
      const last = typeof link === 'string' ? !/<[^>]+>;\s*rel="next"/.test(link) : list.length < perPage;
      if (last) return { ok: true, items, last: r.body };
    }
    return { ok: false, status: 0, items, reason: 'pagination reached the upper limit' };
  }
}
