// A rögzített HTTP/1.1 kéréskeret ellenőrzése a lezárón (MIP-SEAL-10, MIP-SEAL-11, MIP-SEAL-31, és a JSON-törzsre a szigorú
// parser, MIP-SEAL-1…9): a `Content-Length` és a `Transfer-Encoding` együtt elutasítás; vezérlőkarakter a fejlécértékben
// elutasítás (a vízszintes tab az RFC 9110 field-value része, az nem); a fejlécneveket kis-nagybetű-függetlenül, a JSON-kulcsokat
// bájtra veti össze, és fejlécnév-ütközésnél elutasít. A keret nem a kimenő kérés forrása (MIP-WIRE-6): csak a lezárás bemenete.
import { PreSealError } from './errors.js';
import { parseStrictJson } from './strict-json.js';

const CRLF = '\r\n';
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
// C0 a tab kivételével, és a DEL (RFC 9110 §5.5: a field-value VCHAR / obs-text / SP / HTAB)
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f]/;

const fail = (rule, path, msg) => { throw new PreSealError(rule, path, msg); };

/**
 * @param raw Uint8Array: a parse előtti HTTP/1.1 kéréskeret (fejlécek latin-1-ként, a törzs bájtként)
 * @returns { method, target, headers: [[name, value]], body: Uint8Array, json: érték | undefined }
 */
export function parseHttpFrame(raw, { maxBodyBytes } = {}) {
  const bytes = raw instanceof Uint8Array ? raw : new TextEncoder().encode(String(raw));
  const head = Buffer.from(bytes).toString('latin1');
  const end = head.indexOf(`${CRLF}${CRLF}`);
  if (end < 0) fail('RFC9112', '$.frame', 'nincs fejléc-lezáró üres sor');
  const [requestLine, ...lines] = head.slice(0, end).split(CRLF);
  const m = /^([A-Z]+) (\S+) HTTP\/1\.1$/.exec(requestLine);
  if (!m || CONTROL.test(m[2])) fail('RFC9112', '$.frame.request_line', 'érvénytelen kérés-sor (vagy vezérlőkarakter a célban)');
  const headers = [];
  const seen = new Map();
  lines.forEach((line, i) => {
    const colon = line.indexOf(':');
    const name = colon > 0 ? line.slice(0, colon) : '';
    if (!TOKEN.test(name)) fail('RFC9112', `$.frame.headers[${i}]`, 'érvénytelen fejlécnév');
    const value = line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, '');
    if (CONTROL.test(value)) fail('MIP-SEAL-11', `$.frame.headers.${name}`, 'vezérlőkarakter a HTTP-fejlécértékben');
    const key = name.toLowerCase();
    if (seen.has(key)) fail('MIP-SEAL-31', `$.frame.headers.${name}`, `fejlécnév-ütközés (kis-nagybetű-függetlenül): ${seen.get(key)} / ${name}`);
    seen.set(key, name);
    headers.push([name, value]);
  });
  if (seen.has('content-length') && seen.has('transfer-encoding')) fail('MIP-SEAL-10', '$.frame.headers', '`Content-Length` és `Transfer-Encoding` együtt');
  const body = bytes.slice(end + 4);
  const get = (k) => headers.find(([n]) => n.toLowerCase() === k)?.[1];
  const cl = get('content-length');
  if (cl !== undefined && (!/^\d+$/.test(cl) || Number(cl) !== body.length)) fail('RFC9112', '$.frame.headers.Content-Length', 'a Content-Length nem a törzs hossza');
  const type = get('content-type') ?? '';
  const json = /^application\/(?:[\w.+-]+\+)?json\b/i.test(type) ? parseStrictJson(body, maxBodyBytes ? { maxBytes: maxBodyBytes } : undefined) : undefined;
  return { method: m[1], target: m[2], headers, body, json };
}
