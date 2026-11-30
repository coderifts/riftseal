// Outgoing bytes from structured fields (MIP-WIRE-4, MIP-WIRE-6, MIP-WIRE-11): the canonical request plus only the declared secret
// and time fields of the broker transform, with fixed HTTP/1.1 framing (the request line, lowercase headers in name order, query
// pairs in byte order). The framing headers (`host`, `content-type`, `content-length`, `connection`) come from the preimage, the
// `idempotency-key` from the Permit binding (MIP-MCP-3), the adapter's fixed headers (for MCP `accept`, `mcp-protocol-version`)
// from configuration; the client's raw frame (framing, header order, number and escape forms) never enters (MIP-WIRE-7).
import { compareBytes, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBody, canonicalQuery, checkPath, hostAuthority } from './canonical.js';

export class WireError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'WireError'; this.code = code; }
}

const utf8 = new TextEncoder();
const SAFE_VALUE = /^[\x20-\x7e]*$/;
const NAME = /^[a-z0-9-]+$/;

function header(name, value) {
  if (!NAME.test(name)) throw new WireError('E_HEADER_NAME', `invalid header name: ${name}`);
  // audit-4 (M14): the message names the header, never its value (a secret's value never enters an error)
  if (typeof value !== 'string' || !SAFE_VALUE.test(value)) throw new WireError('E_HEADER_VALUE', `the value of ${name} is printable ASCII (the value is not shown)`);
  return [name, value];
}

/**
 * The outgoing structure.
 * @param r the structured fields of the canonical request (the input of canonical.js `requestArray`)
 * @param transform the 2.1 broker transform (Map)
 * @param o { secret: (kind: 'query' | 'header', name) => tstr, time: () => tstr, idempotencyKey: tstr | null, fixedHeaders: [[name, value]] }
 */
export function outboundRequest(r, transform, { secret, time, idempotencyKey = null, fixedHeaders = [] } = {}) {
  const body = canonicalBody(r.body);
  const query = [
    ...canonicalQuery(r.query ?? [], transform),
    ...transform.get('secret_query_fields').map((n) => [n, secret('query', n)]),
    ...transform.get('time_query_fields').map((n) => [n, time()]),
  ];
  const headers = [
    header('host', hostAuthority(r.scheme, r.host, r.port)), header('content-length', String(body.length)), header('connection', 'close'),
    ...(r.contentType ? [header('content-type', r.contentType)] : []),
    ...(idempotencyKey ? [header('idempotency-key', idempotencyKey)] : []),
    ...fixedHeaders.map(([n, v]) => header(n, v)),
    ...transform.get('secret_header_fields').map((n) => header(n, secret('header', n))),
    ...transform.get('time_header_fields').map((n) => header(n, time())),
  ];
  const names = headers.map(([n]) => n);
  if (new Set(names).size !== names.length) throw new WireError('E_HEADER_DUP', 'duplicate header in the outgoing request');
  // audit-4 (C1, H1): the path by its grammar (no CR, LF, space, ? or #); the query only from the lists above, each pair encoded
  return { method: r.method.toUpperCase(), path: checkPath(r.path), query, headers, body };
}

const pct = (s) => encodeURIComponent(s);

/** The fixed serialization: query pairs and headers in deterministic order. */
export function serialize(o) {
  // audit-4 (C1): every request line the broker writes, the statement and readback ones too, is one line: a token method and a
  // path of the grammar; the query is the encoded pairs, never text appended to the path
  if (typeof o.method !== 'string' || !/^[A-Z]+$/.test(o.method)) throw new WireError('E_METHOD', 'the method is an upper-case token');
  checkPath(o.path);
  const q = [...o.query].sort((a, b) => compareBytes(encode(a), encode(b))).map(([n, v]) => `${pct(n)}=${pct(v)}`).join('&');
  const hs = [...o.headers].sort((a, b) => compareBytes(utf8.encode(a[0]), utf8.encode(b[0])));
  const head = `${o.method} ${o.path}${q ? `?${q}` : ''} HTTP/1.1\r\n${hs.map(([n, v]) => `${n}: ${v}\r\n`).join('')}\r\n`;
  const h = utf8.encode(head);
  const out = new Uint8Array(h.length + o.body.length);
  out.set(h, 0);
  out.set(o.body, h.length);
  return out;
}

/** The `wire_digest` (2.2 `wire-digest`): the bytes on the wire, not CBOR. */
export const wireDigest = (bytes) => digest('wire-digest', bytes);

const CRLF2 = Buffer.from('\r\n\r\n');

function splitHead(bytes) {
  const buf = Buffer.from(bytes);
  const i = buf.indexOf(CRLF2);
  if (i < 0) return null;
  const lines = buf.subarray(0, i).toString('latin1').split('\r\n');
  const headers = lines.slice(1).map((l) => { const c = l.indexOf(':'); return [l.slice(0, c).trim().toLowerCase(), l.slice(c + 1).trim()]; });
  return { start: lines[0], headers, rest: new Uint8Array(buf.subarray(i + 4)) };
}

const contentLength = (headers) => {
  const v = headers.find(([n]) => n === 'content-length')?.[1];
  return v === undefined ? null : Number(v);
};

/** A complete HTTP/1.1 request at the start of the bytes, or null if it has not fully arrived (for the mock servers' log). */
export function parseRequest(bytes) {
  const h = splitHead(bytes);
  if (!h) return null;
  const n = contentLength(h.headers) ?? 0;
  if (h.rest.length < n) return null;
  const [method, target] = h.start.split(' ');
  return { method, target, headers: h.headers, body: h.rest.subarray(0, n), length: bytes.length - h.rest.length + n };
}

/** The HTTP/1.1 response (body by content-length or until the connection closes). */
export function parseResponse(bytes) {
  const h = splitHead(bytes);
  if (!h) throw new WireError('E_RESPONSE', 'truncated response head');
  const status = Number(h.start.split(' ')[1]);
  const n = contentLength(h.headers);
  if (n !== null && h.rest.length < n) throw new WireError('E_RESPONSE', 'truncated response body');
  return { status, headers: h.headers, body: n === null ? h.rest : h.rest.subarray(0, n) };
}
