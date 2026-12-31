// Network shape of the issuer endpoints (MIP-WIRE-18, MIP 1.2ao 2.3): HTTPS, mTLS (`requestCert`, `rejectUnauthorized`), the
// workload identity is the client certificate's SPIFFE URI SAN (MIP-PROTO-7), request and response bodies are deterministic
// CBOR, `Content-Type: application/cbor`. A response carrying a COSE object is a {object name: bstr, mip_version} map (the P2a
// decision: every response carries `mip_version`). Malformed or non-CBOR body: HTTP 400, no body. MIP 1.2aq U-164
// (MIP-SOLO-8): in the solo profile the Permit response also carries the informative `solo` descriptor besides the signed Permit.
import { createServer } from 'node:https';
import { encode, decode } from '../cbor.js';
import { CONTENT_TYPE, MIP_VERSION } from './constants.js';
import { Rejection, BadRequest, NotFound } from './rejection.js';
import { checkBody, ANCHOR_REQUEST, APPROVAL_REQUEST } from './wire.js';
import { submissionFromWire } from '../store/soft/codec.js';

export const MAX_BODY = 1 << 20;
/**
 * issuer-sweep-1 (7): the time limits of the endpoint (ms). The whole request (REQUEST_TIMEOUT_MS) and its headers
 * (HEADERS_TIMEOUT_MS) are the server's, instead of the Node defaults (300 s, 60 s); the body read has its own limit
 * (BODY_TIMEOUT_MS): a body that has not arrived by then closes the connection with a named log line.
 */
export const REQUEST_TIMEOUT_MS = 30000;
export const HEADERS_TIMEOUT_MS = 10000;
export const BODY_TIMEOUT_MS = 10000;
/** The body limit and the log of each request, set by the request handler (createIssuerServer). */
const LIMITS = new WeakMap();
export const REJECTION_STATUS = 422;
const SNAPSHOTS = ['key-status', 'revocation', 'register'];

/** The client certificate's SPIFFE URI SAN; exactly one `spiffe://` URI, otherwise null. */
export function workloadIdOf(socket) {
  const cert = socket.getPeerCertificate?.();
  const san = cert?.subjectaltname ?? '';
  const uris = san.split(', ').filter((s) => s.startsWith('URI:spiffe://')).map((s) => s.slice(4));
  return uris.length === 1 ? uris[0] : null;
}

const wrap = (name, bytes) => encode(new Map([[name, bytes], ['mip_version', MIP_VERSION]]));

/**
 * The countersignature response (2.3): fix-083 (MIP 1.2bi, U-242): with the chain of key status snapshots from the one the receipt
 * names, so that the client's bundle has the one the countersignature names, which a later GET may not give any more. A receipt that
 * names a snapshot of an earlier start of the issuer: the chain from the countersignature's on.
 */
function countersignResponse(iss, body) {
  const bytes = iss.countersign(body);
  const named = (cose) => decode(decode(cose)[2]).get('key_status_snapshot_id');
  return encode(new Map([['countersignature', bytes], ['key_status_snapshots', iss.keyStatusFrom(named(body.get('receipt')), named(bytes))], ['mip_version', MIP_VERSION]]));
}

/** The Permit response (MIP-WIRE-18, 2.3): {permit, mip_version [, solo]}; `solo` is not part of the signed Permit and is not a verdict basis. */
function permitResponse(iss, bytes) {
  const out = new Map([['permit', bytes], ['mip_version', MIP_VERSION]]);
  const solo = iss.soloDescriptor(decode(decode(bytes)[2]).get(7));
  if (solo) out.set('solo', solo);
  return encode(out);
}

function readBody(req) {
  const { timeoutMs = BODY_TIMEOUT_MS, log = () => {} } = LIMITS.get(req) ?? {};
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    const timer = setTimeout(() => {
      log(`issuer: the body of ${req.method} ${new URL(req.url, 'https://issuer').pathname} did not arrive within ${timeoutMs} ms; the connection is closed`);
      reject(new BadRequest('the body did not arrive in time'));
      req.socket.destroy();
    }, timeoutMs);
    req.on('data', (c) => {
      n += c.length;
      if (n > MAX_BODY) { clearTimeout(timer); reject(new BadRequest('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => { clearTimeout(timer); resolve(new Uint8Array(Buffer.concat(chunks))); });
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

async function cborBody(req) {
  if ((req.headers['content-type'] ?? '').split(';')[0].trim() !== CONTENT_TYPE) throw new BadRequest('the Content-Type must be application/cbor');
  const bytes = await readBody(req);
  try { return decode(bytes); } catch { throw new BadRequest('body is not deterministic CBOR'); }
}

function anchor(iss, body) {
  const req = checkBody(body, ANCHOR_REQUEST, 'head submission');
  if (req.get('kind') === 'nonce') return encode(new Map([['nonce', iss.anchorNonce(req.get('store_id'))], ['mip_version', MIP_VERSION]]));
  if (req.get('kind') !== 'submit' || !(req.get('submission') instanceof Map)) throw new BadRequest('kind: nonce | submit');
  let sub;
  try { sub = submissionFromWire(req.get('submission')); } catch { throw new BadRequest('malformed submission'); }
  const r = iss.submitAnchor(sub);
  const out = new Map([['accepted', r.accepted], ['compromised', Boolean(r.compromised)], ['reconciling', r.reconciling ?? false], ['mip_version', MIP_VERSION]]);
  if (r.reason) out.set('reason', r.reason);
  return encode(out);
}

/** Every route of the issuer endpoint; a deployment may open fewer (createIssuerServer `routes`). `snapshots` is the GET family. */
export const ISSUER_ROUTES = Object.freeze(['/v1/permit', '/v1/approval', '/v1/activate', '/v1/countersign', '/v1/anchor', '/v1/owner', 'snapshots']);

/**
 * The approval nonce (POST /v1/approval, MIP 1.2as U-179): the issuer's single-use nonce on which the approver's authenticator
 * signs the MIP-DEF-20 record of the approval (MIP-OBJ-17); the issuer consumes it when it verifies the approvals of the request.
 */
function approvalNonce(iss, body) {
  const req = checkBody(body, APPROVAL_REQUEST, 'approval nonce');
  if (req.get('mip_version') !== MIP_VERSION) throw new Rejection('E_UNSUPPORTED_VERSION', { fieldPath: 'mip_version', hint: `the issuer speaks ${MIP_VERSION} (MIP-PROTO-34)` });
  if (req.get('kind') !== 'nonce') throw new BadRequest('approval: kind must be nonce');
  return encode(new Map([['nonce', iss.nonces.issue('approval')], ['mip_version', MIP_VERSION]]));
}

/**
 * The Permit request, with its outcome reported to `onPermit` ({ ok: true } or { ok: false, code, fieldPath, hint }); the body is
 * never passed on, and the outcome carries no jti and no task_id.
 */
async function permitRoute(iss, req, onPermit) {
  // the workload identity of the TLS client is read before any await (MIP-PROTO-7): measured live 2026-11-19, the hosted runtime's
  // GitHub prefetch took about 6 s, the client gave up at 5 s, and getPeerCertificate() of the destroyed socket returned null, so
  // the issuance saw no SPIFFE ID and answered E_MANDATE_SCOPE (workload_id) to a request it would otherwise have judged
  const workloadId = workloadIdOf(req.socket);
  try {
    const body = await cborBody(req);
    // MIP-XLT-10 with an asynchronous material source (the hosted runtime's own GitHub fetch, U-180): the material is fetched before
    // the synchronous issuance reads it through `iss.config.xlt.material`; a fetch that fails leaves no material (E_NO_TRANSLATOR)
    if (iss.config.xlt?.prefetch) await iss.config.xlt.prefetch(body);
    const out = permitResponse(iss, iss.requestPermit(body, { workloadId }));
    onPermit({ ok: true });
    return out;
  } catch (e) {
    onPermit(e instanceof Rejection ? { ok: false, code: e.code, fieldPath: e.fieldPath, hint: e.hint } : { ok: false, code: e instanceof BadRequest ? 'bad_request' : 'error' });
    throw e;
  }
}

async function route(iss, req, { routes, onPermit, executor }) {
  const url = new URL(req.url, 'https://issuer');
  const p = url.pathname;
  // agent-auth-3: the executor's surface for the enrolled agent (src/issuer/github/executor-api.js), when the deployment opens it;
  // the workload identity is read before any await (MIP-PROTO-7)
  if (req.method === 'POST' && executor?.[p]) {
    const workloadId = workloadIdOf(req.socket);
    return executor[p]({ workloadId, body: await cborBody(req) });
  }
  if (req.method === 'GET' && p.startsWith('/v1/snapshots/') && routes.includes('snapshots')) {
    const kind = p.slice('/v1/snapshots/'.length);
    if (!SNAPSHOTS.includes(kind)) throw new NotFound('unknown snapshot');
    return wrap('object', iss.snapshot(kind));
  }
  if (req.method !== 'POST') throw new NotFound('unknown endpoint');
  const handlers = {
    '/v1/permit': () => permitRoute(iss, req, onPermit),
    '/v1/approval': async () => approvalNonce(iss, await cborBody(req)),
    '/v1/activate': async () => encode(iss.activate(await cborBody(req))),
    '/v1/countersign': async () => countersignResponse(iss, await cborBody(req)),
    '/v1/anchor': async () => anchor(iss, await cborBody(req)),
    '/v1/owner': async () => encode(iss.ownerObject(await cborBody(req))),
  };
  if (!handlers[p] || !routes.includes(p)) throw new NotFound('unknown endpoint');
  return handlers[p]();
}

function send(res, status, body) {
  if (body) res.writeHead(status, { 'content-type': CONTENT_TYPE, 'content-length': body.length });
  else res.writeHead(status, { 'content-length': 0 });
  res.end(body ? Buffer.from(body) : undefined);
}

/**
 * @param tls { key, cert, ca } PEM; the client certificate is mandatory (TLS-level rejection without it, MIP-PROTO-7)
 * @param o { routes (the open routes, ISSUER_ROUTES by default), onPermit ({ ok, code? }) the outcome of each Permit request,
 *   executor (agent-auth-3: { [path]: async ({ workloadId, body }) => bytes }, the executor surface of the hosted runtime, or null),
 *   bodyTimeoutMs (the body read's limit, BODY_TIMEOUT_MS by default), log (free text: the closed slow connections) }
 */
export function createIssuerServer(iss, tls, { routes = ISSUER_ROUTES, onPermit = () => {}, executor = null, bodyTimeoutMs = BODY_TIMEOUT_MS, log = () => {} } = {}) {
  for (const r of routes) if (!ISSUER_ROUTES.includes(r)) throw new Error(`unknown issuer route: ${r}`);
  const options = { key: tls.key, cert: tls.cert, ca: tls.ca, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3', requestTimeout: REQUEST_TIMEOUT_MS, headersTimeout: HEADERS_TIMEOUT_MS };
  return createServer(options, (req, res) => {
    LIMITS.set(req, { timeoutMs: bodyTimeoutMs, log });
    route(iss, req, { routes, onPermit, executor }).then((body) => send(res, 200, body)).catch((e) => {
      if (e instanceof Rejection) return send(res, REJECTION_STATUS, encode(e.toMap()));
      // agent-auth-3: a refusal of the executor surface carries its own CBOR body (E_EXECUTOR_REFUSED)
      if (e?.name === 'ExecutorRefusal' && e.body instanceof Uint8Array) return send(res, e.status, e.body);
      return send(res, e.status ?? 500, null);
    });
  });
}
