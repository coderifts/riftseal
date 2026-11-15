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

  /** Installation call; without a token { status: 0 } (the caller returns `unknown`, MIP-GIT-20). */
  async call(method, path, o = {}) {
    const t = await this.token();
    if (!t) return { status: 0, body: null, headers: {}, error: 'no installation token' };
    return this.rest.call(method, path, { ...o, auth: `token ${t.token}` });
  }

  /** Paginated list (`per_page`, `page`) until fully exhausted; any non-200 page → { ok: false }. */
  async paginate(path, { query = {}, perPage = 100, key = null, maxPages = 1000 } = {}) {
    const items = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const r = await this.call('GET', path, { query: { ...query, per_page: perPage, page } });
      if (r.status !== 200) return { ok: false, status: r.status, items };
      const list = key ? r.body[key] : r.body;
      items.push(...list);
      if (list.length < perPage) return { ok: true, items, last: r.body };
    }
    return { ok: false, status: 0, items, reason: 'pagination reached the upper limit' };
  }
}
