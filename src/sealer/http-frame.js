// Check of the recorded HTTP/1.1 request frame at the sealer (MIP-SEAL-10, MIP-SEAL-11, MIP-SEAL-31, and the strict parser
// for the JSON body, MIP-SEAL-1…9): `Content-Length` together with `Transfer-Encoding` is rejected; a control character in a
// header value is rejected (horizontal tab is part of the RFC 9110 field-value, so it is not); header names are compared
// case-insensitively, JSON keys byte-wise, and a header name collision is rejected. The frame is not the source of the
// outgoing request (MIP-WIRE-6): it is only the sealing input.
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
