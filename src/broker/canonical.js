// A kérés-kötés kanonikus kérése strukturált mezőkből (MIP-WIRE-2, MIP-WIRE-6): a titok- és időmezők nélküli preimage, MCP-nél
// `JCS({method, name, arguments})`, más kérésnél a determinisztikus CBOR-tömb [scheme, host(:port), METHOD, path, query-párok
// bájtlexikografikus sorrendben a broker-transzformáció (2.1) `secret_query_fields` / `time_query_fields` mezői nélkül,
// content-type | null, a transzformáció előtti kanonikus törzs 2.2 `input`-digestje]. A kanonikus törzs JSON-értékre a JCS-bájt
// (a nyers kliens-keret szám- és escape-alakja nem marad meg, MIP-WIRE-7), bájtsorra a bájtsor változatlanul.
import { encode, compareBytes } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes } from '../jcs.js';

export class CanonicalError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'CanonicalError'; this.code = code; }
}

export const DEFAULT_PORT = Object.freeze({ https: 443, http: 80 });
const TOKEN = /^[A-Za-z]+$/;
const HOST = /^[a-z0-9.-]+$/;

/** A transzformáció előtti kanonikus törzs (MIP-WIRE-11): JSON-értékre JCS, bájtsorra változatlan, null-ra üres. */
export function canonicalBody(body) {
  if (body === null || body === undefined) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  return canonicalBytes(body);
}

/** `host` vagy `host:port` kisbetűvel; a port csak akkor, ha nem a scheme alapértéke (MIP-WIRE-2). */
export function hostAuthority(scheme, host, port) {
  const s = String(scheme).toLowerCase();
  const h = String(host).toLowerCase();
  if (!(s in DEFAULT_PORT)) throw new CanonicalError('E_SCHEME', `ismeretlen scheme: ${scheme}`);
  if (!HOST.test(h)) throw new CanonicalError('E_HOST', `érvénytelen host: ${host}`);
  if (port === undefined || port === null || port === DEFAULT_PORT[s]) return h;
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) throw new CanonicalError('E_PORT', `érvénytelen port: ${port}`);
  return `${h}:${port}`;
}

const pairBytes = ([n, v]) => encode([n, v]);

/** A query-párok a transzformáció titok- és időmezői nélkül, a párok kódolt bájtjainak lexikografikus sorrendjében. */
export function canonicalQuery(query, transform) {
  const drop = new Set([...(transform?.get('secret_query_fields') ?? []), ...(transform?.get('time_query_fields') ?? [])]);
  for (const p of query) {
    if (!Array.isArray(p) || p.length !== 2 || typeof p[0] !== 'string' || typeof p[1] !== 'string') throw new CanonicalError('E_QUERY', 'a query [name, value] tstr-párok tömbje');
  }
  return query.filter(([n]) => !drop.has(n)).map(([n, v]) => [n, v]).sort((a, b) => compareBytes(pairBytes(a), pairBytes(b)));
}

/**
 * A nem-MCP kérés MIP-WIRE-2 tömbje.
 * @param r { scheme, host, port?, method, path, query: [[name, value]], contentType: tstr | null, body: JSON-érték | Uint8Array | null }
 */
export function requestArray(r, transform) {
  if (!TOKEN.test(r.method ?? '')) throw new CanonicalError('E_METHOD', `érvénytelen metódus: ${r.method}`);
  if (typeof r.path !== 'string' || !r.path.startsWith('/')) throw new CanonicalError('E_PATH', 'a path /-rel kezdődő tstr');
  const ct = r.contentType ?? null;
  if (ct !== null && typeof ct !== 'string') throw new CanonicalError('E_CONTENT_TYPE', 'a content-type tstr vagy null');
  return [
    String(r.scheme).toLowerCase(), hostAuthority(r.scheme, r.host, r.port), r.method.toUpperCase(), r.path,
    canonicalQuery(r.query ?? [], transform), ct, digest('input', canonicalBody(r.body)),
  ];
}

export const requestActionDigest = (r, transform) => digest('action-digest', encode(requestArray(r, transform)));

/** Az MCP tools/call anyaga (MIP-WIRE-2): pontosan {method, name, arguments}; a JSON-RPC `jsonrpc` és `id` nem része. */
export function mcpMaterial({ method, name, arguments: args }) {
  if (method !== 'tools/call') throw new CanonicalError('E_MCP_METHOD', 'az MCP kérés-kötés metódusa tools/call');
  if (typeof name !== 'string' || !name) throw new CanonicalError('E_MCP_NAME', 'a tool neve nem üres tstr');
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new CanonicalError('E_MCP_ARGUMENTS', 'az arguments JSON-objektum');
  return { method, name, arguments: args };
}

export const mcpActionDigest = (call) => digest('action-digest', canonicalBytes(mcpMaterial(call)));
