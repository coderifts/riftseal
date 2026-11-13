// Minimális GitHub REST-kliens (node:https, JSON): a bázis-URL a konfigurációból (a tesztekben a helyi mock a teszt-CA alatt,
// élesben https://api.github.com), az `Authorization` fejléc a hívó dolga (App-JWT: `Bearer`, installation token: `token`).
// Hálózati vagy HTTP-hiba nem kivétel: a válasz { status, body, headers }, a hívó dönt (a hiányzó jog → `unknown`, MIP-GIT-20).
import { request } from 'node:https';

export const API_VERSION = '2022-11-28';

/** @param o { baseUrl, ca?, timeoutMs, userAgent } */
export function restClient({ baseUrl, ca = undefined, timeoutMs = 5000, userAgent = 'riftseal-issuer' }) {
  const base = new URL(baseUrl);
  function call(method, path, { auth = null, body = undefined, query = null } = {}) {
    const url = new URL(path, base);
    for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, String(v));
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': API_VERSION, 'user-agent': userAgent };
    if (auth) headers.authorization = auth;
    if (payload) Object.assign(headers, { 'content-type': 'application/json', 'content-length': payload.length });
    return new Promise((resolve) => {
      const req = request({ host: url.hostname, port: url.port || 443, path: `${url.pathname}${url.search}`, method, headers, ca, servername: url.hostname === '127.0.0.1' ? 'localhost' : url.hostname, timeout: timeoutMs }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try { parsed = text ? JSON.parse(text) : null; } catch { parsed = null; }
          resolve({ status: res.statusCode, body: parsed, headers: res.headers });
        });
      });
      req.on('timeout', () => req.destroy(new Error('időtúllépés')));
      req.on('error', (e) => resolve({ status: 0, body: null, headers: {}, error: e.message }));
      if (payload) req.write(payload);
      req.end();
    });
  }
  return { call, baseUrl: base.href };
}
