// Check of the recorded HTTP/1.1 request frame at the sealer (MIP-SEAL-10, MIP-SEAL-11, MIP-SEAL-31, and the strict parser
// for the JSON body, MIP-SEAL-1…9): `Content-Length` together with `Transfer-Encoding` is rejected; a control character in a
// header value is rejected (horizontal tab is part of the RFC 9110 field-value, so it is not); header names are compared
// case-insensitively, JSON keys byte-wise, and a header name collision is rejected. The frame is not the source of the
// outgoing request (MIP-WIRE-6): it is only the sealing input.
// audit M16 (render-hardening-1, 1.2at U-215): frameRequest gives the MIP-WIRE-2 fields of the frame (host and port from the Host
// header or the absolute-form target, method, path, the query pairs decoded, content-type, the body: the strict-parsed JSON value or
// the bytes), and the sealer matches their action_digest to the binding's (MIP-WIRE-3, as for an MCP frame). The other headers of
// the frame are no WIRE-2 field and never go out: the broker serializes from the binding's structured fields (MIP-WIRE-6, -7).
import { PreSealError } from './errors.js';
import { parseStrictJson } from './strict-json.js';

const CRLF = '\r\n';
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
// C0 except tab, and DEL (RFC 9110 §5.5: field-value is VCHAR / obs-text / SP / HTAB)
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f]/;

const fail = (rule, path, msg) => { throw new PreSealError(rule, path, msg); };

/**
 * @param raw Uint8Array: the HTTP/1.1 request frame before parsing (headers as latin-1, body as bytes)
 * @returns { method, target, headers: [[name, value]], body: Uint8Array, json: value | undefined }
 */
export function parseHttpFrame(raw, { maxBodyBytes } = {}) {
  const bytes = raw instanceof Uint8Array ? raw : new TextEncoder().encode(String(raw));
  const head = Buffer.from(bytes).toString('latin1');
  const end = head.indexOf(`${CRLF}${CRLF}`);
  if (end < 0) fail('RFC9112', '$.frame', 'missing empty line terminating the headers');
  const [requestLine, ...lines] = head.slice(0, end).split(CRLF);
  const m = /^([A-Z]+) (\S+) HTTP\/1\.1$/.exec(requestLine);
  if (!m || CONTROL.test(m[2])) fail('RFC9112', '$.frame.request_line', 'invalid request line (or control character in the target)');
  const headers = [];
  const seen = new Map();
  lines.forEach((line, i) => {
    const colon = line.indexOf(':');
    const name = colon > 0 ? line.slice(0, colon) : '';
    if (!TOKEN.test(name)) fail('RFC9112', `$.frame.headers[${i}]`, 'invalid header name');
    const value = line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, '');
    if (CONTROL.test(value)) fail('MIP-SEAL-11', `$.frame.headers.${name}`, 'control character in HTTP header value');
    const key = name.toLowerCase();
    if (seen.has(key)) fail('MIP-SEAL-31', `$.frame.headers.${name}`, `header name collision (case-insensitive): ${seen.get(key)} / ${name}`);
    seen.set(key, name);
    headers.push([name, value]);
  });
  if (seen.has('content-length') && seen.has('transfer-encoding')) fail('MIP-SEAL-10', '$.frame.headers', '`Content-Length` together with `Transfer-Encoding`');
  const body = bytes.slice(end + 4);
  const get = (k) => headers.find(([n]) => n.toLowerCase() === k)?.[1];
  const cl = get('content-length');
  if (cl !== undefined && (!/^\d+$/.test(cl) || Number(cl) !== body.length)) fail('RFC9112', '$.frame.headers.Content-Length', 'Content-Length is not the body length');
  const type = get('content-type') ?? '';
  const json = /^application\/(?:[\w.+-]+\+)?json\b/i.test(type) ? parseStrictJson(body, maxBodyBytes ? { maxBytes: maxBodyBytes } : undefined) : undefined;
  return { method: m[1], target: m[2], headers, body, json };
}

const decode = (s, path) => { try { return decodeURIComponent(s); } catch { return fail('MIP-WIRE-3', path, 'a query pair is not percent-decodable'); } };

/**
 * The MIP-WIRE-2 fields of a parsed frame. An origin-form target does not carry the scheme (RFC 9112 §3.2.1), so the schemes it
 * may be are both; an absolute-form target names it. @returns { schemes: ['https', 'http'] | [scheme], request: the requestArray input }
 */
export function frameRequest(h, path = '$.frame') {
  const abs = /^(https?):\/\/([^/?#]+)(\/[^#]*)?$/i.exec(h.target);
  const target = abs ? abs[3] ?? '/' : h.target;
  const authority = abs ? abs[2] : h.headers.find(([n]) => n.toLowerCase() === 'host')?.[1];
  if (!authority) fail('MIP-WIRE-3', `${path}.headers.Host`, 'the frame names no host (no Host header and no absolute-form target)');
  const hp = /^([^:]+)(?::(\d{1,5}))?$/.exec(authority);
  if (!hp) fail('MIP-WIRE-3', `${path}.headers.Host`, 'the host is not host or host:port');
  const q = target.indexOf('?');
  const query = q < 0 ? [] : target.slice(q + 1).split('&').filter((x) => x !== '').map((x) => {
    const e = x.indexOf('=');
    return e < 0 ? [decode(x, path), ''] : [decode(x.slice(0, e), path), decode(x.slice(e + 1), path)];
  });
  const contentType = h.headers.find(([n]) => n.toLowerCase() === 'content-type')?.[1] ?? null;
  const body = h.json !== undefined ? h.json : h.body.length ? new Uint8Array(h.body) : null;
  return {
    schemes: abs ? [abs[1].toLowerCase()] : ['https', 'http'],
    request: { host: hp[1], port: hp[2] === undefined ? undefined : Number(hp[2]), method: h.method, path: q < 0 ? target : target.slice(0, q), query, contentType, body },
  };
}
