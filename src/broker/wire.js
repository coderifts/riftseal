// A kimenő bájt strukturált mezőkből (MIP-WIRE-4, MIP-WIRE-6, MIP-WIRE-11): a kanonikus kérés plusz kizárólag a broker-transzformáció
// deklarált titok- és időmezői, rögzített HTTP/1.1-keretezéssel (a kérés-sor, a kisbetűs fejlécek névsorban, a query-párok
// bájtsorrendben). A keretezés fejlécei (`host`, `content-type`, `content-length`, `connection`) a preimage-ből, az `idempotency-key`
// a Permit kötéséből (MIP-MCP-3), az adapter rögzített fejlécei (MCP-nél `accept`, `mcp-protocol-version`) a konfigurációból
// származnak; a kliens nyers kerete (framing, fejléc-sorrend, szám- és escape-alak) sehol nem lép be (MIP-WIRE-7).
import { compareBytes, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBody, canonicalQuery, hostAuthority } from './canonical.js';

export class WireError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'WireError'; this.code = code; }
}

const utf8 = new TextEncoder();
const SAFE_VALUE = /^[\x20-\x7e]*$/;
const NAME = /^[a-z0-9-]+$/;

function header(name, value) {
  if (!NAME.test(name)) throw new WireError('E_HEADER_NAME', `érvénytelen fejlécnév: ${name}`);
  if (typeof value !== 'string' || !SAFE_VALUE.test(value)) throw new WireError('E_HEADER_VALUE', `a(z) ${name} értéke nyomtatható ASCII`);
  return [name, value];
}

/**
 * A kimenő struktúra.
 * @param r a kanonikus kérés strukturált mezői (canonical.js `requestArray` bemenete)
 * @param transform a 2.1 broker-transzformáció (Map)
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
  if (new Set(names).size !== names.length) throw new WireError('E_HEADER_DUP', 'ismétlődő fejléc a kimenő kérésben');
  return { method: r.method.toUpperCase(), path: r.path, query, headers, body };
}

const pct = (s) => encodeURIComponent(s);

/** A rögzített szerializálás: a query-párok és a fejlécek determinisztikus sorrendben. */
export function serialize(o) {
  const q = [...o.query].sort((a, b) => compareBytes(encode(a), encode(b))).map(([n, v]) => `${pct(n)}=${pct(v)}`).join('&');
  const hs = [...o.headers].sort((a, b) => compareBytes(utf8.encode(a[0]), utf8.encode(b[0])));
  const head = `${o.method} ${o.path}${q ? `?${q}` : ''} HTTP/1.1\r\n${hs.map(([n, v]) => `${n}: ${v}\r\n`).join('')}\r\n`;
  const h = utf8.encode(head);
  const out = new Uint8Array(h.length + o.body.length);
  out.set(h, 0);
  out.set(o.body, h.length);
  return out;
}

/** A `wire_digest` (2.2 `wire-digest`): a vezetéken lévő bájt, nem CBOR. */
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

/** Egy teljes HTTP/1.1 kérés a bájtsor elején, vagy null, ha még nem érkezett meg (a mock szerverek naplójához). */
export function parseRequest(bytes) {
  const h = splitHead(bytes);
  if (!h) return null;
  const n = contentLength(h.headers) ?? 0;
  if (h.rest.length < n) return null;
  const [method, target] = h.start.split(' ');
  return { method, target, headers: h.headers, body: h.rest.subarray(0, n), length: bytes.length - h.rest.length + n };
}

/** A HTTP/1.1 válasz (content-length vagy a kapcsolat zárásáig tartó törzs). */
export function parseResponse(bytes) {
  const h = splitHead(bytes);
  if (!h) throw new WireError('E_RESPONSE', 'csonka válasz-fej');
  const status = Number(h.start.split(' ')[1]);
  const n = contentLength(h.headers);
  if (n !== null && h.rest.length < n) throw new WireError('E_RESPONSE', 'csonka válasz-törzs');
  return { status, headers: h.headers, body: n === null ? h.rest : h.rest.subarray(0, n) };
}
