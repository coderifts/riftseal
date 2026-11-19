// Client for the issuer endpoints (the executor stub and the tests): HTTPS mTLS with the test CA, CBOR request and response bodies.
import { request } from 'node:https';
import { encode, decode } from '../cbor.js';

export const CONTENT_TYPE = 'application/cbor';

/**
 * @param o { host, port, tls: { key?, cert?, ca }, timeoutMs }
 * @returns { call(method, path, body?, { raw?, contentType? }) → { status, body (decoded | null), bytes } }
 */
export function issuerClient({ host = '127.0.0.1', port, tls, timeoutMs = 5000 }) {
  /** `timeoutMs` per call overrides the client's (the self-test gives the Permit request the time the issuer's GitHub fetch takes). */
  function call(method, path, body, { raw = null, contentType = CONTENT_TYPE, timeoutMs: limit = timeoutMs } = {}) {
    const payload = raw ?? (body !== undefined ? encode(body) : null);
    return new Promise((resolve, reject) => {
      const req = request({
        host, port, path, method, ca: tls.ca, key: tls.key, cert: tls.cert, servername: 'localhost', timeout: limit,
        headers: payload ? { 'content-type': contentType, 'content-length': payload.length } : {},
      }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const bytes = new Uint8Array(Buffer.concat(chunks));
          let decoded = null;
          if (bytes.length && res.headers['content-type'] === CONTENT_TYPE) decoded = decode(bytes);
          resolve({ status: res.statusCode, body: decoded, bytes });
        });
      });
      req.on('timeout', () => req.destroy(new Error(`timeout: ${method} ${path} got no response within ${limit} ms`)));
      req.on('error', reject);
      if (payload) req.write(Buffer.from(payload));
      req.end();
    });
  }
  return { call };
}
