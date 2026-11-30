// The canonical request of a request binding from structured fields (MIP-WIRE-2, MIP-WIRE-6): a preimage without secret and time
// fields; for MCP `JCS({method, name, arguments})`, for other requests the deterministic CBOR array [scheme, host(:port), METHOD,
// path, query pairs in byte-lexicographic order without the broker transform (2.1) `secret_query_fields` / `time_query_fields`,
// content-type | null, the 2.2 `input` digest of the canonical body before the transform]. The canonical body is the JCS bytes for
// a JSON value (the raw client frame's number and escape forms are not kept, MIP-WIRE-7), and the byte string unchanged for bytes.
import { encode, compareBytes } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes } from '../jcs.js';

export class CanonicalError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'CanonicalError'; this.code = code; }
}

export const DEFAULT_PORT = Object.freeze({ https: 443, http: 80 });
const TOKEN = /^[A-Za-z]+$/;
/**
 * audit-4 (C1, H1): an absolute path of RFC 3986 segments: each `/` is followed by pchar only (unreserved, sub-delims, `:`, `@`, and
 * %XX), so no CR, LF, space, other control or non-ASCII character, no `?` (a query comes only from the query list) and no `#`.
 */
export const PATH = /^(?:\/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})*)+$/;

/** The path, or E_PATH (before the seal and before the send, MIP-WIRE-4). */
export function checkPath(path) {
  if (typeof path !== 'string' || !PATH.test(path)) throw new CanonicalError('E_PATH', 'the path is an absolute RFC 3986 path of pchar and / (no CR, LF, space, control character, ? or #)');
  return path;
}
const HOST = /^[a-z0-9.-]+$/;

/** The canonical body before the transform (MIP-WIRE-11): JCS for a JSON value, unchanged for bytes, empty for null. */
export function canonicalBody(body) {
  if (body === null || body === undefined) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  return canonicalBytes(body);
}

/** `host` or `host:port` in lowercase; the port only if it is not the scheme default (MIP-WIRE-2). */
export function hostAuthority(scheme, host, port) {
  const s = String(scheme).toLowerCase();
  const h = String(host).toLowerCase();
  if (!(s in DEFAULT_PORT)) throw new CanonicalError('E_SCHEME', `unknown scheme: ${scheme}`);
  if (!HOST.test(h)) throw new CanonicalError('E_HOST', `invalid host: ${host}`);
  if (port === undefined || port === null || port === DEFAULT_PORT[s]) return h;
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) throw new CanonicalError('E_PORT', `invalid port: ${port}`);
  return `${h}:${port}`;
}

const pairBytes = ([n, v]) => encode([n, v]);

/** The query pairs without the transform's secret and time fields, in lexicographic order of the pairs' encoded bytes. */
export function canonicalQuery(query, transform) {
  const drop = new Set([...(transform?.get('secret_query_fields') ?? []), ...(transform?.get('time_query_fields') ?? [])]);
  for (const p of query) {
    if (!Array.isArray(p) || p.length !== 2 || typeof p[0] !== 'string' || typeof p[1] !== 'string') throw new CanonicalError('E_QUERY', 'the query is an array of [name, value] tstr pairs');
  }
  return query.filter(([n]) => !drop.has(n)).map(([n, v]) => [n, v]).sort((a, b) => compareBytes(pairBytes(a), pairBytes(b)));
}

/**
 * The MIP-WIRE-2 array of a non-MCP request.
 * @param r { scheme, host, port?, method, path, query: [[name, value]], contentType: tstr | null, body: JSON value | Uint8Array | null }
 */
export function requestArray(r, transform) {
  if (!TOKEN.test(r.method ?? '')) throw new CanonicalError('E_METHOD', `invalid method: ${r.method}`);
  checkPath(r.path);
  const ct = r.contentType ?? null;
  if (ct !== null && typeof ct !== 'string') throw new CanonicalError('E_CONTENT_TYPE', 'the content-type is a tstr or null');
  return [
    String(r.scheme).toLowerCase(), hostAuthority(r.scheme, r.host, r.port), r.method.toUpperCase(), r.path,
    canonicalQuery(r.query ?? [], transform), ct, digest('input', canonicalBody(r.body)),
  ];
}

export const requestActionDigest = (r, transform) => digest('action-digest', encode(requestArray(r, transform)));

/** The MCP tools/call material (MIP-WIRE-2): exactly {method, name, arguments}; the JSON-RPC `jsonrpc` and `id` are not part of it. */
export function mcpMaterial({ method, name, arguments: args }) {
  if (method !== 'tools/call') throw new CanonicalError('E_MCP_METHOD', 'the MCP request binding method is tools/call');
  if (typeof name !== 'string' || !name) throw new CanonicalError('E_MCP_NAME', 'the tool name is a non-empty tstr');
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new CanonicalError('E_MCP_ARGUMENTS', 'arguments is a JSON object');
  return { method, name, arguments: args };
}

export const mcpActionDigest = (call) => digest('action-digest', canonicalBytes(mcpMaterial(call)));
