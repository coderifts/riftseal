// Egy GitHub App-telepítés kliense: App-JWT (RS256) → installation access token (POST /app/installations/{id}/access_tokens),
// a token lease-e a lejárat előtti tartalékkal (a tartalékon belül új tokent kér, a lejárt tokent soha nem küldi), és az
// installációs hívások. A token a válasz `expires_at`-ja (ISO 8601) szerint él; a GitHub egy órás tokent ad.
import { appJwt } from './jwt.js';

/** A token cseréje a lejárat előtt ennyivel (s): a folyamatban lévő hívás ne a lejárat pillanatán fusson. */
export const TOKEN_MARGIN = 300;

export class GithubApp {
  /** @param o { name, slug, appId, installationId, privateKey, rest, now, margin } */
  constructor({ name, slug, appId, installationId, privateKey, rest, now, margin = TOKEN_MARGIN }) {
    Object.assign(this, { name, slug, appId, installationId, privateKey, rest, now, margin });
    this.lease = null;
    this.tokenRequests = 0;
  }

  /** A JWT-vel hitelesített App-hívás (installation-lekérés, token). */
  appCall(method, path, o = {}) {
    return this.rest.call(method, path, { ...o, auth: `Bearer ${appJwt({ appId: this.appId, privateKey: this.privateKey, now: this.now() }).jwt}` });
  }

  /** Az érvényes installation token (a tartalékon belül megújítva). @returns { token, expiresAt, permissions } | null */
  async token() {
    if (this.lease && this.now() < this.lease.expiresAt - this.margin) return this.lease;
    this.tokenRequests += 1;
    const r = await this.appCall('POST', `/app/installations/${this.installationId}/access_tokens`);
    if (r.status !== 201 || typeof r.body?.token !== 'string') { this.lease = null; return null; }
    this.lease = { token: r.body.token, expiresAt: Math.floor(Date.parse(r.body.expires_at) / 1000), permissions: r.body.permissions ?? {} };
    return this.lease;
  }

  /** Installációs hívás; token nélkül { status: 0 } (a hívó `unknown`-t ad, MIP-GIT-20). */
  async call(method, path, o = {}) {
    const t = await this.token();
    if (!t) return { status: 0, body: null, headers: {}, error: 'nincs installation token' };
    return this.rest.call(method, path, { ...o, auth: `token ${t.token}` });
  }

  /** Lapozott lista (`per_page`, `page`) a teljes kimerülésig; bármely nem-200 oldal → { ok: false }. */
  async paginate(path, { query = {}, perPage = 100, key = null, maxPages = 1000 } = {}) {
    const items = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const r = await this.call('GET', path, { query: { ...query, per_page: perPage, page } });
      if (r.status !== 200) return { ok: false, status: r.status, items };
      const list = key ? r.body[key] : r.body;
      items.push(...list);
      if (list.length < perPage) return { ok: true, items, last: r.body };
    }
    return { ok: false, status: 0, items, reason: 'a lapozás a felső korlátot elérte' };
  }
}
