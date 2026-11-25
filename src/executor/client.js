// Client for the issuer endpoints (the executor stub and the tests): HTTPS mTLS with the test CA, CBOR request and response bodies.
import { request } from 'node:https';
import { isIP } from 'node:net';
import { encode, decode } from '../cbor.js';

export const CONTENT_TYPE = 'application/cbor';

/**
 * @param o { host, port, tls: { key?, cert?, ca }, timeoutMs, servername (installer-2: the name the certificate's SAN is checked
 *   against; default `localhost`, the deployment's own loopback clients; the agent gives the address it connects to, and an IP
 *   address is checked against the certificate's IP names) }
 * @returns { call(method, path, body?, { raw?, contentType? }) → { status, body (decoded | null), bytes } }
 */
export function issuerClient({ host = '127.0.0.1', port, tls, timeoutMs = 5000, servername = 'localhost' }) {
  // an IP address is not a TLS server name: without one, the certificate is checked against the host address itself
  const sni = isIP(servername) ? {} : { servername };
  /**
   * `timeoutMs` per call overrides the client's (the agent gives /v1/executor/prepare its limit, the PR token PR_TOKEN_TIMEOUT_MS and
   * the Permit request PERMIT_TIMEOUT_S; the self-test gives none, its calls have the client's);
   * `signal` (an AbortSignal, live-8c) ends a call that is still open (the agent's SIGINT during /v1/executor/prepare).
   */
  function call(method, path, body, { raw = null, contentType = CONTENT_TYPE, timeoutMs: limit = timeoutMs, signal = undefined } = {}) {
    const payload = raw ?? (body !== undefined ? encode(body) : null);
    return new Promise((resolve, reject) => {
      // live-pr-app-1 (l14): every outcome settles the call once and nothing throws out of an event handler: a body that is not
      // CBOR, a response error and a response cut off before its end reject (an uncaught CborError ended the approver process)
      let settled = false;
      const done = (f) => (v) => { if (!settled) { settled = true; f(v); } };
      const ok = done(resolve); const fail = done(reject);
      const req = request({
        host, port, path, method, ca: tls.ca, key: tls.key, cert: tls.cert, ...sni, timeout: limit, signal, // live-8c: an abort ends the call
        headers: payload ? { 'content-type': contentType, 'content-length': payload.length } : {},
      }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('error', (e) => fail(new Error(`${method} ${path}: the response failed (${e.code ?? e.message})`)));
        res.on('close', () => { if (!res.complete) fail(new Error(`${method} ${path}: the response was cut off before its end`)); });
        res.on('end', () => {
          const bytes = new Uint8Array(Buffer.concat(chunks));
          let decoded = null;
          if (bytes.length && res.headers['content-type'] === CONTENT_TYPE) {
            try { decoded = decode(bytes); } catch (e) { fail(new Error(`${method} ${path}: the response body is not CBOR (${e.message})`)); return; }
          }
          ok({ status: res.statusCode, body: decoded, bytes });
        });
      });
      req.on('timeout', () => req.destroy(new Error(`timeout: ${method} ${path} got no response within ${limit} ms`)));
      req.on('error', fail);
      if (payload) req.write(Buffer.from(payload));
      req.end();
    });
  }
  return { call };
}
