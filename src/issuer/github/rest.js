// Minimal GitHub REST client (node:https, JSON): the base URL comes from the configuration (in tests the local mock under the test
// CA, in production https://api.github.com), the `Authorization` header is the caller's job (App JWT: `Bearer`, installation token:
// `token`). A network or HTTP error is not an exception: the response is { status, body, headers }, the caller decides (a missing
// permission → `unknown`, MIP-GIT-20).
import { request } from 'node:https';

export const API_VERSION = '2022-11-28';

/**
 * The whole deadline of every GitHub call (sweep-1): from the connection to the end of the answer, one timer per call, so neither a
 * slow trickle of bytes nor a reused keep-alive socket changes it (live-9 had it only on the /v1/executor/pr-token calls; every
 * other call stood on the socket's inactivity timeout). The callers' own waits are computed from it.
 */
export const GITHUB_CALL_TIMEOUT_MS = 5000;

/**
 * sweep-1: the whole deadline on a request (node:http / node:https): after `ms` the request is destroyed with an error whose code is
 * `timeout` and whose message names the call and the deadline; the timer ends with the request. @returns the request
 */
export function wholeDeadline(req, ms, what) {
  const timer = setTimeout(() => req.destroy(Object.assign(new Error(`timeout: ${what} got no complete answer within ${ms} ms (the whole call, from the connection to the end of the answer)`), { code: 'timeout' })), ms);
  req.on('close', () => clearTimeout(timer));
  return req;
}

/**
 * @param o { baseUrl, ca?, timeoutMs, userAgent }
 * @returns { call(method, path, { auth, body, query, headers }) → { status, body, headers, error?, cause? } }: a call that got no
 *   answer is status 0 with `error` (the message) and, live-9, `cause` (the Node error code, or `timeout`, or the message)
 */
/** sweep-1: the answer of a call for a message: `HTTP <status>`, or without an answer `no answer (<the error: the deadline named>)`. */
export const httpOf = (r) => (r?.status ? `HTTP ${r.status}` : `no answer (${r?.error ?? r?.cause ?? 'no cause given'})`);

export function restClient({ baseUrl, ca = undefined, timeoutMs = GITHUB_CALL_TIMEOUT_MS, userAgent = 'riftseal-issuer' }) {
  const base = new URL(baseUrl);
  function call(method, path, { auth = null, body = undefined, query = null, headers: extra = {} } = {}) {
    const url = new URL(path, base);
    for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, String(v));
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': API_VERSION, 'user-agent': userAgent };
    // conditional request headers only (If-None-Match for the observer's ETag poll, U-190); they never override the fixed ones
    for (const [k, v] of Object.entries(extra ?? {})) if (k.toLowerCase() === 'if-none-match' && typeof v === 'string') headers['if-none-match'] = v;
    if (auth) headers.authorization = auth;
    if (payload) Object.assign(headers, { 'content-type': 'application/json', 'content-length': payload.length });
    return new Promise((resolve) => {
      const req = request({ host: url.hostname, port: url.port || 443, path: `${url.pathname}${url.search}`, method, headers, ca, servername: url.hostname === '127.0.0.1' ? 'localhost' : url.hostname }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try { parsed = text ? JSON.parse(text) : null; } catch { parsed = null; }
          resolve({ status: res.statusCode, body: parsed, headers: res.headers });
        });
      });
      // sweep-1: every call has the whole deadline (the response's body included)
      wholeDeadline(req, timeoutMs, `the GitHub call ${method} ${url.pathname}`);
      req.on('error', (e) => resolve({ status: 0, body: null, headers: {}, error: e.message, cause: e.code ?? e.message }));
      if (payload) req.write(payload);
      req.end();
    });
  }
  return { call, baseUrl: base.href };
}
