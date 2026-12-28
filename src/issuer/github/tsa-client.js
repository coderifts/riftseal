// semakor-a-4 (T4b, MIP-PROTO-50, MIP-OBJ-28): the RFC 3161 client of the hosted runtime. Before a receipt is written it asks the TSA for
// a token over the receipt's signature field: a TimeStampReq (RFC 3161 §2.4.1: version 1, messageImprint SHA-256 over the CBOR of the
// signature field, a 64-bit nonce, certReq true) POSTed as application/timestamp-query to the URL of the deployment
// (RIFTSEAL_RUNTIME_TSA_URL; the policy's anchor_sources tsa element carries no URL, 2.1), at most 5 s; the answer is an
// application/timestamp-reply TimeStampResp whose status is granted (0) or grantedWithMods (1) and whose TSTInfo carries the same nonce;
// the token is then checked with the verifier's own reader (src/anchor-tsa.js verifyTsaToken) against the policy's pinned tsa key. Any
// failure is a TsaError and no token: the receipt is written without one (src/issuer/github/runtime.js).
// tsa-basic-auth: with the deployment's RIFTSEAL_RUNTIME_TSA_AUTH (`user:password`) the request carries `Authorization: Basic
// base64(user:password)` (RFC 7617), only to an https:// URL (an http:// URL with credentials is refused before any connection, and
// the runtime does not start with it); a 401 or 403 answer is E_TSA_UNAVAILABLE with its status. No message carries the credentials.
import { createHash, randomBytes } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { encode } from '../../cbor.js';
import { parse, sequence, integer, DerError, TAG } from '../../der.js';
import { parseToken, verifyTsaToken, OID } from '../../anchor-tsa.js';
import { AnchorError } from '../../verifier/anchor.js';

export const E_TSA_UNAVAILABLE = 'E_TSA_UNAVAILABLE';
export const TSA_TIMEOUT_MS = 5000;
const QUERY = 'application/timestamp-query';
const REPLY = 'application/timestamp-reply';
const MAX_REPLY = 64 * 1024;

export class TsaError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'TsaError'; this.code = code; }
}
const unavailable = (message) => new TsaError(E_TSA_UNAVAILABLE, message);

// ---- the minimal DER writer of the request (definite lengths, X.690 §8.1.3) ----
const cat = (parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));
function len(n) {
  if (n < 0x80) return Uint8Array.of(n);
  const b = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) b.unshift(x & 0xff);
  return Uint8Array.of(0x80 | b.length, ...b);
}
const tlv = (tag, content) => cat([Uint8Array.of(tag), len(content.length), content]);
const seq = (...items) => tlv(0x30, cat(items));
function int(v) {
  let x = BigInt(v);
  const b = [];
  do { b.unshift(Number(x & 0xffn)); x >>= 8n; } while (x > 0n);
  if (b[0] & 0x80) b.unshift(0);
  return tlv(0x02, Uint8Array.from(b));
}
function oid(dotted) {
  const arcs = dotted.split('.').map(BigInt);
  const out = [];
  const push = (x) => { const t = [Number(x & 0x7fn)]; for (x >>= 7n; x > 0n; x >>= 7n) t.unshift(Number(x & 0x7fn) | 0x80); out.push(...t); };
  push(arcs[0] * 40n + arcs[1]);
  for (const a of arcs.slice(2)) push(a);
  return tlv(0x06, Uint8Array.from(out));
}

/** The MIP-OBJ-28 imprint: SHA-256 over the CBOR encoding of the receipt's signature field. */
export const imprintOf = (signatureField) => new Uint8Array(createHash('sha256').update(encode(signatureField)).digest());

/** RFC 3161 §2.4.1 TimeStampReq (DER) for the imprint and the nonce (a positive bigint). */
export function timeStampReq(imprint, nonce) {
  return seq(int(1), seq(seq(oid(OID.sha256), Uint8Array.of(0x05, 0x00)), tlv(0x04, imprint)), int(nonce), Uint8Array.of(0x01, 0x01, 0xff));
}

/** The token of a TimeStampResp (RFC 3161 §2.4.2), with its status checked. @throws TsaError */
export function tokenOfReply(bytes) {
  let top;
  try { top = sequence(parse(bytes)); } catch (e) { throw unavailable(`the reply is not a TimeStampResp (${e.message})`); }
  if (top.length < 1) throw unavailable('the reply carries no PKIStatusInfo');
  let status;
  try { status = integer(sequence(top[0])[0]); } catch (e) { throw unavailable(`the reply's PKIStatusInfo is not readable (${e.message})`); }
  if (status !== 0n && status !== 1n) throw unavailable(`the TSA did not grant the token (PKIStatus ${status})`);
  if (top.length < 2) throw unavailable('the reply is granted but carries no timeStampToken');
  return new Uint8Array(top[1].bytes);
}

/** The nonce of a token's TSTInfo (RFC 3161 §2.4.2: after genTime, past the optional accuracy and ordering), or null. */
export function nonceOf(token) {
  const fields = sequence(parse(parseToken(token).eContent));
  for (const f of fields.slice(5)) {
    if (f.cls === 'universal' && f.tag === TAG.INTEGER) return integer(f);
    if (f.cls !== 'universal' || (f.tag !== TAG.SEQUENCE && f.tag !== TAG.BOOLEAN)) return null;
  }
  return null;
}

/**
 * fix-041: a URL with userinfo (RFC 3986 §3.2.1: a user name, or a user name and a password, before the host). The TSA credentials
 * belong in RIFTSEAL_RUNTIME_TSA_AUTH, sent only to an https:// URL and never printed; a URL that carries them is refused wherever it
 * is read, and printed only without them (withoutUserinfo).
 */
const USERINFO = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#]*@/;
export const hasUserinfo = (url) => typeof url === 'string' && USERINFO.test(url);
/** fix-041: the URL without its userinfo (the form every message and status line prints). */
export const withoutUserinfo = (url) => (typeof url === 'string' ? url.replace(USERINFO, '$1') : url);
/** fix-050 (review-041): what the userinfo of a URL carries, for the refusal: an empty one (`https://@host`) is said as such. */
export const userinfoText = (url) => (/^[A-Za-z][A-Za-z0-9+.-]*:\/\/@/.test(String(url)) ? 'an empty userinfo (an @ before the host with no user name or password)' : 'a user name or password');

/** tsa-basic-auth: the Authorization header value of `user:password` (RFC 7617). */
export const basicAuthorization = (auth) => `Basic ${Buffer.from(auth, 'utf8').toString('base64')}`;

/**
 * The POST of the request. fix-041: two limits, both `timeoutMs`: the socket's inactivity (no byte for that long) and a whole deadline
 * from the start of the request (a TSA that keeps sending a byte now and then cannot hold the receipt longer than that).
 */
function post(url, body, timeoutMs, { auth = null, ca = null } = {}) {
  return new Promise((resolveOuter, rejectOuter) => {
    let deadline = null;
    // fix-050 (review-041): the first settlement wins; the deadline, the request's and the reply's errors after it change nothing
    let settled = false;
    const done = (f) => (v) => { if (settled) return; settled = true; if (deadline) clearTimeout(deadline); deadline = null; f(v); };
    const resolve = done(resolveOuter); const reject = done(rejectOuter);
    // fix-041: a URL with a user name or password is refused before any connection; the message names it without them
    if (hasUserinfo(url)) { reject(unavailable(`the TSA URL ${withoutUserinfo(url)} carries ${userinfoText(url)}: the TSA credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH; nothing was sent`)); return; }
    let u;
    try { u = new URL(url); } catch { reject(unavailable(`the TSA URL ${url} is not a URL`)); return; }
    const send = u.protocol === 'https:' ? httpsRequest : u.protocol === 'http:' ? httpRequest : null;
    if (!send) { reject(unavailable(`the TSA URL ${url} is not http or https`)); return; }
    // tsa-basic-auth: the credentials only over TLS; never in cleartext (the runtime's start refuses this pair as well)
    if (auth && u.protocol !== 'https:') { reject(unavailable(`the TSA credentials are not sent to ${url}: it is not https://`)); return; }
    const headers = { 'content-type': QUERY, 'content-length': body.length, ...(auth ? { authorization: basicAuthorization(auth) } : {}) };
    const req = send(u, { method: 'POST', headers, timeout: timeoutMs, ...(ca && u.protocol === 'https:' ? { ca } : {}) }, (res) => {
      const parts = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > MAX_REPLY) req.destroy(unavailable(`the reply is larger than ${MAX_REPLY} bytes`)); else parts.push(c); });
      res.on('end', () => {
        if (res.statusCode === 401 || res.statusCode === 403) {
          reject(unavailable(`the TSA answered HTTP ${res.statusCode}: ${auth ? 'it refused the credentials of RIFTSEAL_RUNTIME_TSA_AUTH' : 'it asks for credentials, and RIFTSEAL_RUNTIME_TSA_AUTH is not set'}`));
          return;
        }
        if (res.statusCode !== 200) { reject(unavailable(`the TSA answered HTTP ${res.statusCode}`)); return; }
        const type = String(res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
        if (type !== REPLY) { reject(unavailable(`the reply is ${type || 'untyped'}, not ${REPLY}`)); return; }
        resolve(new Uint8Array(Buffer.concat(parts)));
      });
      res.on('error', (e) => reject(e instanceof TsaError ? e : unavailable(`the reply failed (${e.message})`)));
    });
    req.on('timeout', () => req.destroy(unavailable(`no reply within ${timeoutMs} ms`)));
    deadline = setTimeout(() => {
      const e = unavailable(`no complete reply within ${timeoutMs} ms of the request's start`);
      req.destroy(e);
      reject(e);
    }, timeoutMs);
    req.on('error', (e) => reject(e instanceof TsaError ? e : unavailable(`the TSA cannot be reached (${e.code ?? e.message})`)));
    req.end(body);
  });
}

/**
 * The token for a receipt signature field, checked against the policy's anchor sources.
 * @param o { url, auth (tsa-basic-auth: `user:password` or null), ca (tests only: the CA of a loopback https TSA), signatureField,
 *   anchorSources, timeoutMs, nonce (tests only) } @returns the token (DER) @throws TsaError
 */
export async function requestToken({ url, auth = null, ca = null, signatureField, anchorSources, timeoutMs = TSA_TIMEOUT_MS, nonce = BigInt(`0x${randomBytes(8).toString('hex')}`) | 1n }) {
  if (!url) throw unavailable('the policy names a tsa source, but the deployment names no TSA URL (RIFTSEAL_RUNTIME_TSA_URL)');
  const reply = await post(url, timeStampReq(imprintOf(signatureField), nonce), timeoutMs, { auth, ca });
  const token = tokenOfReply(reply);
  let got;
  try { got = nonceOf(token); } catch (e) {
    if (e instanceof DerError || e instanceof AnchorError) throw unavailable(`the token is not readable (${e.message})`);
    throw e;
  }
  if (got !== nonce) throw unavailable(`the token's nonce is not the request's (${got === null ? 'none' : got.toString(16)})`);
  try { verifyTsaToken(token, signatureField, anchorSources); } catch (e) {
    if (e instanceof AnchorError || e instanceof DerError) throw new TsaError(e.code ?? E_TSA_UNAVAILABLE, `the token does not verify against the policy's tsa source (${e.message})`);
    throw e;
  }
  return token;
}

