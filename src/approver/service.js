// The approver service (riftseal-approver serve / enroll, approver-2). Two listeners, both on 127.0.0.1 and ::1:
//   - the page (https, the configured certificate, the configured port): the browser's only counterpart. It renders every request
//     itself from the binding (the owner-pinned translator over the canonical material, checked against the binding's
//     action_digest, MIP-XLT-10) and shows the summary, the details, the warnings and the display_digest; it never shows text from
//     the agent. The Host header must be the origin's host:port and a POST's Origin header the origin (no other site and no
//     rebound name drives it). The WebAuthn options come from the server: rpId from the configuration, allowCredentials the
//     mandate's approver credentials not used for this request yet, userVerification required, the challenge
//     SHA-256(nonce ‖ CBOR(content)) on a fresh issuer nonce (POST /v1/approval over the service's own mTLS client).
//   - the agent API (mTLS, the agent's client certificate from the deployment CA): POST /v1/requests puts down a binding (the sealed
//     package, the binding index, the canonical material, the number of approvals), GET /v1/requests/{id} gives the assertion
//     records once they are complete; the agent's input is the binding only, never a text to show.
// A nonce is used once, a request is handed over once, an expired request disappears. A port in use is an error (exit 2), the
// service never moves to another port. The enroll mode serves the enrollment page instead (src/approver/registration.js).
import { createServer } from 'node:https';
import { randomBytes } from 'node:crypto';
import { encode, decode } from '../cbor.js';
import { digest } from '../digest.js';
import { approverRequest, approvalRecord, ApproverError } from './approval.js';
import { verifyAssertionRecord, recordSignCount, AssertionError } from '../issuer/webauthn.js';
import { SignCountBook } from '../issuer/sign-counts.js';
import { checkClientData, sha256 } from '../webauthn/checks.js';
import { parseJsonBytes } from '../verifier/json-bytes.js';
import { APP_CSS, APP_JS, APPROVE_PAGE, CSP, ENROLL_PAGE } from './pages.js';
import { appendCredential, creationOptions, newChallenge, readCredentials, RegistrationError, verifyRegistration } from './registration.js';

export const REQUEST_TTL_S = 900;
export const MAX_BODY = 1 << 20;
/** ci-flake-2: how long the stop waits for a connection that still holds a request before it closes it. */
export const CLOSE_GRACE_MS = 5000;
const MAX_COUNT = 8;
const b64u = (b) => Buffer.from(b).toString('base64url');
const hex = (b) => Buffer.from(b).toString('hex');
const fromB64u = (s) => (typeof s === 'string' && /^[A-Za-z0-9_-]*$/.test(s) ? new Uint8Array(Buffer.from(s, 'base64url')) : null);

export class ApproverServiceError extends Error {
  constructor(code, message, status = 400) { super(`${code}: ${message}`); this.name = 'ApproverServiceError'; this.code = code; this.status = status; }
}
const refuse = (code, message, status) => { throw new ApproverServiceError(code, message, status); };

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > MAX_BODY) { reject(new ApproverServiceError('E_APPROVER_REQUEST', 'the request body is too large', 413)); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
const json = (buf) => { try { return JSON.parse(buf.toString('utf8') || '{}'); } catch { return refuse('E_APPROVER_REQUEST', 'the body is not JSON'); } };

/** The pending requests: one binding, `count` approvals from distinct approver credentials, handed over once, gone when expired. */
export class RequestBook {
  constructor({ now, ttl = REQUEST_TTL_S }) { this.now = now; this.ttl = ttl; this.items = new Map(); }

  sweep() { for (const [id, r] of this.items) if (this.now() >= r.expiresAt) this.items.delete(id); }

  add(r) {
    this.sweep();
    const id = randomBytes(12).toString('base64url');
    const item = { ...r, id, expiresAt: this.now() + this.ttl, records: [], used: new Set(), pending: null };
    this.items.set(id, item);
    return item;
  }

  get(id) {
    this.sweep();
    const r = this.items.get(id);
    if (!r) refuse('E_APPROVER_UNKNOWN', 'no such pending request (it may have expired or been handed over)', 404);
    return r;
  }

  /** The agent takes the records once; the request is then gone. */
  take(id) {
    const r = this.get(id);
    if (r.records.length < r.count) return null;
    this.items.delete(id);
    return r.records;
  }
}

/**
 * @param o { config (approverConfig), tls { key, cert } (the page; the agent API serves the same certificate), agentCa (the
 *   deployment CA, the issuer of the agents' client certificates),
 *   issuer (issuerClient of the service's own mTLS client), owner { policy, mandate } (payloads, ownerObjects), translators, now,
 *   log (free text, no secret), mode ('serve' | 'enroll'), enroll { mds, credentialsPath }, closeGraceMs (a test's shorter stop grace) }
 */
export function approverService(o) {
  const { config, now, log = () => {} } = o;
  const book = new RequestBook({ now, ttl: o.ttl ?? REQUEST_TTL_S });
  // issuer-sweep-1 (4): the last sign count per credential this service accepted (in this process), checked with the issuer's rule
  // (checkSignCount) so that a cloned or replayed key is named here at once; the issuer's own table stays the deciding one
  const signCounts = new SignCountBook();
  const host = `${config.rpId}:${config.port}`;
  const approvers = () => o.owner.mandate.get('credentials').filter((c) => c.get('role') === 'approver');
  const enrolling = new Map(); // challenge (base64url) → { label, expiresAt }

  /** The render of a binding: summary, sections, warnings and the display_digest (the nonce plays no part in the render). */
  function rendered(pkg, bindingIndex, material) {
    const a = approverRequest({ pkg, bindingIndex, material, policy: o.owner.policy, mandate: o.owner.mandate, translators: o.translators ?? [], nonce: new Uint8Array(randomBytes(16)) });
    const r = a.request.get('render');
    return { sentence: r.get('summary'), details: r.get('sections'), warnings: [...r.get('warnings'), ...r.get('unrendered').map((x) => `unrendered: ${x}`)], displayDigest: a.displayDigest };
  }

  // ---- the agent API ----
  async function agentRoute(req) {
    const m = /^\/v1\/requests(?:\/([A-Za-z0-9_-]{16}))?$/.exec(new URL(req.url, 'https://agent').pathname);
    if (!m) refuse('E_APPROVER_REQUEST', 'unknown route', 404);
    if (req.method === 'POST' && !m[1]) {
      const b = json(await readBody(req));
      const pkgBytes = /^([0-9a-f]{2})+$/.test(b.package_hex ?? '') ? new Uint8Array(Buffer.from(b.package_hex, 'hex')) : refuse('E_APPROVER_REQUEST', 'package_hex is the hex of the sealed package (deterministic CBOR)');
      let pkg;
      try { pkg = decode(pkgBytes); } catch { refuse('E_APPROVER_REQUEST', 'package_hex is not deterministic CBOR'); }
      if (!Number.isSafeInteger(b.binding_index) || b.binding_index < 0) refuse('E_APPROVER_REQUEST', 'binding_index is a non-negative integer');
      const count = b.count ?? o.owner.mandate.get('m_of_n').get('m');
      if (!Number.isSafeInteger(count) || count < 1 || count > Math.min(MAX_COUNT, approvers().length)) refuse('E_APPROVER_REQUEST', `count is 1 to the number of approver credentials (${approvers().length})`);
      if (typeof b.material?.kind !== 'string' || typeof b.material.body !== 'object') refuse('E_APPROVER_REQUEST', 'material is { kind, body } (the canonical binding material)');
      let shown;
      try { shown = rendered(pkg, b.binding_index, b.material); } catch (e) { refuse(e.code ?? 'E_APPROVER_REQUEST', `the binding cannot be rendered: ${e.message}`, 422); }
      const r = book.add({ pkg, pkgBytes, bindingIndex: b.binding_index, material: b.material, count, ...shown, packageDigest: digest('package-hash', encode(pkg)) });
      log(`approval request ${r.id}: ${count} approval(s) asked, display_digest ${hex(r.displayDigest)}`);
      return [201, { id: r.id, state: 'pending', expires_at: r.expiresAt }];
    }
    if (req.method === 'GET' && m[1]) {
      const records = book.take(m[1]);
      if (!records) return [200, { id: m[1], state: 'pending' }];
      log(`approval request ${m[1]}: ${records.length} record(s) handed over`);
      return [200, { id: m[1], state: 'ready', records_hex: records.map((x) => hex(encode(x))) }];
    }
    return refuse('E_APPROVER_REQUEST', 'unknown route', 404);
  }

  // ---- the page ----
  const view = (r) => ({ id: r.id, sentence: r.sentence, details: r.details, warnings: r.warnings, display_digest: hex(r.displayDigest), needed: r.count, done: r.records.length, expires_at: r.expiresAt });

  async function options(r) {
    const n = await o.issuer.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    if (n.status !== 200 || !(n.body?.get?.('nonce') instanceof Uint8Array)) refuse('E_APPROVER_ISSUER', `the issuer did not give an approval nonce (HTTP ${n.status})`, 502);
    const a = approverRequest({ pkg: r.pkg, bindingIndex: r.bindingIndex, material: r.material, policy: o.owner.policy, mandate: o.owner.mandate, translators: o.translators ?? [], nonce: n.body.get('nonce') });
    if (Buffer.compare(Buffer.from(a.displayDigest), Buffer.from(r.displayDigest)) !== 0) refuse('E_APPROVER_REQUEST', 'the render changed since the request was shown', 409);
    r.pending = { nonce: n.body.get('nonce'), content: a.request.get('content'), challenge: a.request.get('challenge') };
    const allow = approvers().filter((c) => !r.used.has(hex(c.get('credential_id'))));
    return {
      challenge: a.request.get('challenge'), rpId: config.rpId, timeout: 180000, userVerification: 'required',
      allowCredentials: allow.map((c) => ({ type: 'public-key', id: b64u(c.get('credential_id')), transports: ['usb', 'nfc'] })),
    };
  }

  function assertion(r, body) {
    const p = r.pending;
    if (!p) refuse('E_APPROVER_NONCE', 'no approval prompt is open for this request; ask for the options first', 409);
    r.pending = null; // the nonce is used once, whatever the outcome
    const part = (k) => fromB64u(body?.response?.[k]) ?? refuse('E_APPROVER_REQUEST', `response.${k} is base64url`);
    const credentialId = fromB64u(body?.rawId ?? body?.id) ?? refuse('E_APPROVER_REQUEST', 'rawId is base64url');
    let rec;
    try {
      rec = approvalRecord({ nonce: p.nonce, content: p.content, iat: Math.floor(now()), assertion: { authenticatorData: part('authenticatorData'), clientDataJSON: part('clientDataJSON'), signature: part('signature'), credentialId }, origin: config.origin, rpId: config.rpId, profile: config.profile });
      verifyAssertionRecord(rec, { mandate: o.owner.mandate, role: 'approver', nonces: null, signCounts, rpIdHash: sha256(new TextEncoder().encode(config.rpId)), forbidBackupEligible: config.profile === 'solo', origin: config.origin });
    } catch (e) {
      if (e instanceof ApproverError || e instanceof AssertionError) refuse(e.code, e.message.replace(/^E_[A-Z_]+: /, ''), 422);
      throw e;
    }
    const id = hex(credentialId);
    if (r.used.has(id)) refuse('E_APPROVER_DUPLICATE', 'this security key already approved this request; another approver key is needed', 409);
    r.used.add(id);
    recordSignCount(rec, signCounts);
    r.records.push(rec);
    log(`approval request ${r.id}: approval ${r.records.length} of ${r.count} recorded`);
    return { message: r.records.length >= r.count ? 'Approved. The agent can now collect the approval.' : `Approval ${r.records.length} of ${r.count} recorded; another approver key is needed.`, done: r.records.length, needed: r.count };
  }

  async function enrollRoute(req, path) {
    if (req.method === 'POST' && path === '/api/enroll/options') {
      const b = json(await readBody(req));
      const label = typeof b.label === 'string' && /^[\x20-\x7e]{1,64}$/.test(b.label) ? b.label : 'Approver key';
      const challenge = newChallenge();
      for (const [k, v] of enrolling) if (now() >= v.expiresAt) enrolling.delete(k);
      enrolling.set(b64u(challenge), { label, expiresAt: now() + 300 });
      const exclude = readCredentials(o.enroll.credentialsPath).filter((c) => c?.role === 'approver').map((c) => new Uint8Array(Buffer.from(c.credential_id_hex, 'hex')));
      return [200, { publicKey: creationOptions({ rpId: config.rpId, challenge, userId: new Uint8Array(randomBytes(16)), label, exclude }) }];
    }
    if (req.method === 'POST' && path === '/api/enroll/verify') {
      const b = json(await readBody(req));
      // render-hardening-1 F1 (audit-5-review, MIP 1.2at U-214): the challenge is read as checkClientData reads the clientDataJSON
      // (src/verifier/json-bytes.js, strict UTF-8); bytes that reader refuses get checkClientData's own refusal (422), before the
      // enrollment is looked up, never an exception
      const cdj = fromB64u(b?.response?.clientDataJSON);
      let challenge = null;
      try { challenge = cdj === null ? null : parseJsonBytes(cdj)?.challenge; } catch {
        try { checkClientData(cdj, { type: 'webauthn.create', challenge: '' }); } catch (e) { refuse(e.code, e.detail, 422); }
      }
      const pending = enrolling.get(challenge);
      if (!pending || now() >= pending.expiresAt) refuse('E_REGISTRATION_INPUT', 'no enrollment was started with this challenge, or it expired', 409);
      enrolling.delete(challenge);
      let entry;
      try { entry = verifyRegistration({ response: b, challenge, origin: config.origin, rpId: config.rpId, profile: config.profile, mds: o.enroll.mds }); } catch (e) {
        if (e instanceof RegistrationError) refuse(e.code, e.message.replace(/^E_[A-Z_]+: /, ''), 422);
        throw e;
      }
      const n = appendCredential(o.enroll.credentialsPath, entry);
      log(`enrolled approver key ${entry.credential_id_hex.slice(0, 16)}… (AAGUID ${entry.aaguid_hex}, ${entry.attestation_type}); ${n} credential(s) in the file`);
      return [200, { message: `Enrolled. ${n} credential(s) are in the credentials file; re-sign the mandate with riftseal-provision run.`, credential_id: entry.credential_id_hex, aaguid: entry.aaguid_hex }];
    }
    return refuse('E_APPROVER_REQUEST', 'unknown route', 404);
  }

  async function pageRoute(req) {
    if (req.headers.host !== host) refuse('E_APPROVER_HOST', `the page is served for ${host} only`, 421);
    const path = new URL(req.url, `https://${host}`).pathname;
    if (req.method === 'POST' && req.headers.origin !== config.origin) refuse('E_APPROVER_ORIGIN', 'a POST must come from the approver page itself', 403);
    if (req.method === 'GET' && path === '/') return [200, o.mode === 'enroll' ? ENROLL_PAGE : APPROVE_PAGE, 'text/html; charset=utf-8'];
    if (req.method === 'GET' && path === '/app.js') return [200, APP_JS, 'text/javascript; charset=utf-8'];
    if (req.method === 'GET' && path === '/app.css') return [200, APP_CSS, 'text/css; charset=utf-8'];
    if (o.mode === 'enroll') return enrollRoute(req, path);
    if (req.method === 'GET' && path === '/api/requests') { book.sweep(); return [200, { requests: [...book.items.values()].filter((r) => r.records.length < r.count).map(view) }]; }
    const m = /^\/api\/requests\/([A-Za-z0-9_-]{16})\/(options|assertion)$/.exec(path);
    if (req.method === 'POST' && m) {
      const r = book.get(m[1]);
      if (r.records.length >= r.count) refuse('E_APPROVER_UNKNOWN', 'this request is already approved', 409);
      if (m[2] === 'options') { await readBody(req); return [200, { publicKey: await options(r) }]; }
      return [200, assertion(r, json(await readBody(req)))];
    }
    return refuse('E_APPROVER_REQUEST', 'unknown route', 404);
  }

  const respond = (route, headers) => async (req, res) => {
    let status; let body; let type = 'application/json; charset=utf-8';
    try { [status, body, type = type] = await route(req); } catch (e) {
      if (!(e instanceof ApproverServiceError)) log(`internal error: ${e.message}`);
      status = e instanceof ApproverServiceError ? e.status : 500;
      body = { error: e instanceof ApproverServiceError ? e.message : 'E_APPROVER_INTERNAL: the service failed; see its log' };
    }
    const out = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    res.writeHead(status, { 'content-type': type, 'content-length': out.length, 'cache-control': 'no-store', ...headers });
    res.end(out);
  };
  const pageHeaders = { 'content-security-policy': CSP, 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff', 'cross-origin-opener-policy': 'same-origin' };

  const servers = [];
  /** Listens on every configured host; a port in use is an error (the caller exits 2), never another port. */
  async function listen() {
    const make = (opts, handler, port) => config.hosts.map((h) => {
      const s = createServer(opts, handler);
      servers.push(s);
      return new Promise((resolve, reject) => { s.once('error', (e) => reject(Object.assign(new Error(`listen ${h} port ${port}: ${e.code ?? e.message}`), { code: e.code, syscall: 'listen' }))); s.listen(port, h, resolve); });
    });
    const waits = [...make({ key: o.tls.key, cert: o.tls.cert, minVersion: 'TLSv1.2' }, respond(pageRoute, pageHeaders), config.port)];
    if (o.mode !== 'enroll') waits.push(...make({ key: o.tls.key, cert: o.tls.cert, ca: o.agentCa, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3' }, respond(agentRoute, {}), config.agentPort));
    try { await Promise.all(waits); } catch (e) { await close(); throw e; }
    // live-pr-app-1 (l14): after the listen a server error ends the service with a log line and a non-zero exit (the caller races
    // `fatal` with its stop), never silently; a TLS client the agent API refuses (no or a wrong certificate, a broken handshake) is
    // logged and only that connection is dropped
    for (const s of servers) {
      s.on('error', (e) => { log(`server error: ${e.code ?? e.message}; the service stops`); fatalNow(e); });
      s.on('tlsClientError', (e, socket) => { log(`TLS client refused (${e.code ?? e.message}) from ${socket?.remoteAddress ?? 'unknown'}`); socket?.destroy(); });
    }
  }
  let fatalNow;
  const fatal = new Promise((r) => { fatalNow = r; });
  // ci-flake-2: the stop is bounded. server.close() waits for every connection to end; one that holds its request open (a body that
  // never ends, a peer that is gone) held it without a limit (CI run 46250596397: the test's stop of this service held 600 s). The
  // idle connections are closed at once, the open ones after CLOSE_GRACE_MS (o.closeGraceMs: a test's shorter grace, the
  // function's option only), named in the log, as the issuer's webhook check and the provisioning's callback server close theirs
  const graceMs = o.closeGraceMs ?? CLOSE_GRACE_MS;
  const closeOne = (s) => new Promise((r) => {
    if (!s.listening) { r(); return; }
    const where = `${s.address().address}:${s.address().port}`;
    const timer = setTimeout(() => {
      s.getConnections((e, n) => { log(`stop: ${e ? 'the' : n} connection(s) still open ${graceMs} ms after the stop on ${where}; closed`); s.closeAllConnections(); });
    }, graceMs);
    s.close(() => { clearTimeout(timer); r(); });
    s.closeIdleConnections();
  });
  const close = () => Promise.all(servers.map(closeOne));

  return { listen, close, book, servers, fatal };
}
