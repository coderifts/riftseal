// The broker (MIP-WIRE-4…12, MIP-MCP-1…21): every network effect goes through it (MIP-MCP-1). The Permit and the activation
// evidence are checked before secret substitution (MIP-MCP-13); the outgoing request is serialized from structured fields, from
// the canonical request and the declared transform (MIP-WIRE-6, MIP-WIRE-11); the sending layer's outgoing bytes are compared
// with the recomputed ones and go out only on a match (MIP-WIRE-5); on a mismatch nothing is sent, the jti is consumed, and the
// outcome is REJECTED or RECONCILING per MIP-WIRE-8 (non-dispatch.js). One outgoing frame, no resend, no redirect following (MIP-MCP-2, MIP-MCP-9).
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { ACTIVATION_EVIDENCE_TYP } from '../executor/receipt.js';
import { sameBytes } from '../verifier/keys.js';
import { DEFAULT_PORT, checkPath, hostAuthority, mcpActionDigest, requestActionDigest } from './canonical.js';
import { outboundRequest, serialize, wireDigest } from './wire.js';
import { idempotencyKey } from './idempotency.js';
import { sendOnce } from './transport.js';
import { nonDispatchDecision, openStatement } from './non-dispatch.js';
import { classify, checkReadParams, inferenceDecision, EgressLog } from './egress.js';
import { seal18Issues } from '../issuer/policy-tables.js';
import { checkProbeToken } from './probe.js';
import { HandleVault } from './handles.js';
import { createHash } from 'node:crypto';

export class BrokerError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'BrokerError'; this.code = code; }
}

export const MCP_PROTOCOL_VERSION = '2026-07-28';
/** audit-4 (M14): the sent log keeps the last SENT_LOG_MAX entries, each without a secret value. */
export const SENT_LOG_MAX = 256;
/** audit-4 (M14): a secret is named in a log by the first eight hex digits of its SHA-256, never by its value. */
export const secretFingerprint = (value) => createHash('sha256').update(value).digest('hex').slice(0, 8);
export const HELD_HEADER = 'coderifts-held';
const hex = (b) => Buffer.from(b).toString('hex');
const utf8 = new TextEncoder();

/**
 * audit-8 (3, M18b): the port of the requested authority, the one the `host` header and the binding name (MIP-WIRE-2): the request's
 * port, the scheme default without one.
 */
export const requestedPort = (request) => request.port ?? DEFAULT_PORT[String(request.scheme).toLowerCase()];

/** The HTTP response of a held request (MIP-MCP-6): 202, `CodeRifts-Held` header, a body without content (MIP-MCP-7). */
export const heldHttpResponse = (id, reason) => ({
  status: 202, headers: [[HELD_HEADER, id]], json: { held: true, id, effect_after: 'stage_commit', body_available: false }, held: true, reason,
});

/** The structured fields of the canonical request; for MCP the JSON-RPC tools/call body (the JSON-RPC `id` is the binding's idempotency key). */
function structuredRequest(request, idemKey) {
  if (request.kind !== 'mcp') return request;
  const { call } = request;
  return {
    scheme: request.scheme, host: request.host, port: request.port, method: 'POST', path: request.path, query: [], contentType: 'application/json',
    body: { jsonrpc: '2.0', id: idemKey, method: 'tools/call', params: { name: call.name, arguments: call.arguments } },
  };
}

export class Broker {
  // audit-4 (M14): the outgoing bytes of a prepared dispatch (they carry the substituted secrets) stay inside the broker, keyed by the
  // prepare result, which itself carries no secret: its digests, the header names and the secrets' fingerprints
  #frames = new WeakMap();

  /**
   * @param o { aud, issuerKey, executorKeys: [{ kid, key }], policy (Map), transforms (TransformRegistry), vault: { value(secretRef, kind, name) },
   *   targets: { host: { ips, port, kind: 'atomic' | 'provider' | 'nonatomic', idempotency, trustedServer, statementPath, readbackPath, region,
   *   secretResponseHeaders, bait, tlsName (the name for certificate verification, defaults to the host) } }, resolve: async (host) => ip, ca, now, mode: 'live' | 'probe', instanceId, ceilingProfileDigest,
   *   suspension, outbox, ciRun, frameHook: (bytes, ctx) => bytes, inject }
   */
  constructor(o) {
    Object.assign(this, { mode: 'live', ciRun: false, frameHook: null, inject: {}, outbox: null, ...o });
    // MIP-SEAL-18: classification only from disjoint tables (the loader rejects the same way, src/issuer/issuer.js)
    const tables = this.policy ? seal18Issues(this.policy) : [];
    if (tables.length) throw new BrokerError('E_POLICY_TABLES', `${tables.map((x) => x.detail).join('; ')} (MIP-SEAL-18)`);
    this.handles = o.handles ?? new HandleVault();
    this.egress = new EgressLog();
    this.substituted = new Set();
    this.dispatched = new Set();
    this.uncertain = new Set();
    this.framesSent = 0;
    this.sentLog = [];
  }

  /** MIP-MCP-13: the Permit signature, aud, time, jti, digest and the activation evidence (MIP-PROTO-42) with the `cnf` key. */
  authorize({ permitBytes, evidence, pkg }) {
    let permit;
    try { permit = decode(coseVerify(permitBytes, this.issuerKey, { expectedTyp: TYP.permit }).payload); } catch {
      throw new BrokerError('E_PERMIT_SIGNATURE', 'the Permit is not signed by the issuer (MIP-MCP-13)');
    }
    if (permit.get(3) !== this.aud) throw new BrokerError('E_PERMIT_AUD', 'the Permit aud is not this executor (MIP-MCP-13)');
    const t = this.now();
    if (t < permit.get(5) || t > permit.get(4)) throw new BrokerError('E_PERMIT_TIME', 'the Permit is not valid now');
    if (this.substituted.has(hex(permit.get(7)))) throw new BrokerError('E_PERMIT_REPLAY', 'a substitution has already happened for this jti (MIP-MCP-13)');
    if (!sameBytes(digest('package-hash', encode(pkg)), permit.get('package_digest'))) throw new BrokerError('E_PERMIT_DIGEST', 'the package does not match the Permit package_digest (MIP-MCP-13)');
    const binding = pkg.get('bindings')[permit.get('binding_index')];
    if (!binding) throw new BrokerError('E_PERMIT_DIGEST', 'the Permit binding index is not in the package');
    const cnf = this.executorKeys.find((k) => sameBytes(k.kid, permit.get(8)?.get(3)));
    let ev;
    try { ev = decode(coseVerify(evidence, cnf?.key, { expectedTyp: ACTIVATION_EVIDENCE_TYP }).payload); } catch {
      throw new BrokerError('E_ACTIVATION_EVIDENCE', 'the activation evidence is not signed with the Permit cnf key (MIP-MCP-13, MIP-PROTO-42)');
    }
    if (!sameBytes(ev.get(7), permit.get(7)) || ev.get(3) !== permit.get(3) || !sameBytes(ev.get('package_digest'), permit.get('package_digest'))) {
      throw new BrokerError('E_ACTIVATION_EVIDENCE', 'the activation evidence is for another Permit (MIP-PROTO-42)');
    }
    return { permit, binding, bindingIndex: permit.get('binding_index'), packageDigest: permit.get('package_digest') };
  }

  async #resolveTarget(host) {
    const target = this.targets[host];
    if (!target) throw new BrokerError('E_HOST_NOT_ALLOWED', `${host} is not on the allowlist; no name resolution (MIP-MCP-9)`);
    const ip = await this.resolve(host);
    if (!target.ips.includes(ip)) throw new BrokerError('E_IP_NOT_ALLOWED', `the resolved address (${ip}) is not the validated one (MIP-MCP-9)`);
    return { target, ip };
  }

  #checkCi(auth, transform, ciOidcToken) {
    const usesSecret = transform.get('secret_header_fields').length + transform.get('secret_query_fields').length > 0;
    if (!this.ciRun || !usesSecret) return;
    const bound = auth.permit.get('target_scope').get('ci_oidc_digest');
    if (!ciOidcToken || !(bound instanceof Uint8Array) || !sameBytes(digest('input', utf8.encode(ciOidcToken)), bound)) {
      throw new BrokerError('E_CI_OIDC', 'a CI run with a secret requires the CI OIDC token bound in the Permit (MIP-MCP-18)');
    }
  }

  /**
   * Prepares the dispatch (secret substitution only after the MIP-MCP-13 check). @returns { expected, actual, mismatch, … }
   * @param o { permitBytes, evidence, pkg, request, clientFrame, probeToken, ciOidcToken }
   */
  async prepare(o) {
    if (this.mode === 'live' && this.suspension?.suspended) throw new BrokerError('E_SUSPENDED', `live writes suspended: ${this.suspension.reason} (MIP-MCP-17)`);
    checkProbeToken(this, o.probeToken);
    const auth = this.authorize(o);
    const { target, ip } = await this.#resolveTarget(o.request.host);
    // audit-8 (3, M18b): a frame goes only to the port its authority names. On another target port the preparation stops here, with
    // the mismatch `port`: no secret is substituted, no frame is built, and the send sends nothing, not even the statement GET
    // (the statement would come from another port than the one named); the outcome is the MIP-WIRE-8 decision without a statement
    const port = requestedPort(o.request);
    if (port !== target.port) {
      const prep = { auth, target, ip, key: idempotencyKey(auth.packageDigest, auth.bindingIndex), mismatch: 'port', request: o.request, requestedPort: port, wireDigest: null, actionDigest: null, sent: null };
      this.#frames.set(prep, { expected: null, actual: null });
      return prep;
    }
    const transform = this.transforms.resolve(auth.permit.get('broker_transform'), o.request.host);
    this.#checkCi(auth, transform, o.ciOidcToken);
    if (target.kind === 'nonatomic' && (!this.outbox || !target.readbackPath)) {
      throw new BrokerError('E_NO_OUTBOX', 'a non-atomic HTTP target requires a durable outbox and a provider readback (MIP-MCP-16)');
    }
    const key = idempotencyKey(auth.packageDigest, auth.bindingIndex);
    if (this.uncertain.has(key)) throw new BrokerError('E_RECONCILE_FIRST', 'after a lost response, reconcile before retrying (MIP-MCP-5)');
    const req = structuredRequest(o.request, key);
    const actionDigest = o.request.kind === 'mcp' ? mcpActionDigest(o.request.call) : requestActionDigest(req, transform);
    const secretRef = auth.permit.get('secret_ref');
    const time = String(this.now());
    const fixedHeaders = o.request.kind === 'mcp' ? [['accept', 'application/json, text/event-stream'], ['mcp-protocol-version', MCP_PROTOCOL_VERSION]] : [];
    const secrets = [];
    const out = outboundRequest(req, transform, {
      secret: (kind, name) => { const v = this.vault.value(secretRef, kind, name); secrets.push({ kind, name, sha256_8: secretFingerprint(String(v)) }); return v; },
      time: () => time, idempotencyKey: target.idempotency ? key : null, fixedHeaders,
    });
    this.substituted.add(hex(auth.permit.get(7)));
    const expected = serialize(out);
    // the outgoing bytes of the sending layer (HTTP client, SDK); by default the structured serialization itself
    const actual = this.frameHook ? this.frameHook(expected, { clientFrame: o.clientFrame, request: req, out }) : expected;
    const mismatch = !sameBytes(actionDigest, auth.binding.get('action_digest')) ? 'action_digest' : (!sameBytes(actual, expected) ? 'wire_bytes' : null);
    const prep = {
      auth, target, ip, transform, key, mismatch, request: o.request, wireDigest: wireDigest(expected), actionDigest,
      // audit-8 (3): the port the frame goes to (the target's, equal to the requested one)
      sent: { method: out.method, path: out.path, port: target.port, headers: out.headers.map(([n]) => n), secrets: secrets.map((s) => ({ [s.kind]: s.name, sha256_8: s.sha256_8 })) },
    };
    this.#frames.set(prep, { expected, actual });
    return prep;
  }

  /** The store for binding uniqueness and the WIRE-8 decision (the consumption point's store). */
  async #nonDispatch(prep, ledger) {
    let statement = null;
    if (prep.mismatch !== 'port' && prep.target.statementPath && (prep.target.kind === 'atomic' || prep.target.idempotency)) {
      const query = [['package_digest', hex(prep.auth.packageDigest)], ['binding_index', String(prep.auth.bindingIndex)]];
      const bytes = serialize({ method: 'GET', path: prep.target.statementPath, query, headers: [['host', prep.request.host], ['connection', 'close'], ['content-length', '0']], body: new Uint8Array(0) });
      const r = await sendOnce({ ip: prep.ip, port: prep.target.port, servername: prep.target.tlsName ?? prep.request.host, ca: this.ca, bytes });
      if (!r.lost && r.response.status === 200) statement = r.response.body;
    }
    const d = nonDispatchDecision({
      policy: this.policy, target: prep.target, statement, packageDigest: prep.auth.packageDigest, bindingIndex: prep.auth.bindingIndex,
      firstAttemptedAt: ledger.firstAttemptedAt(prep.auth.packageDigest, prep.auth.bindingIndex), packageCommitted: ledger.packageCommitted(prep.auth.packageDigest),
      priorDispatched: this.dispatched.has(prep.key),
    });
    if (d.state === 'REJECTED') return { rejected: true, reason: 'wire_mismatch', outcome: 'APPROVED_REQUEST', evidence: d.evidence, sent: false, mismatch: prep.mismatch };
    return { reconciling: true, reason: 'wire_mismatch', outcome: 'UNCERTAIN', why: d.why, sent: false, mismatch: prep.mismatch };
  }

  /** The effect after the consumption point's ATTEMPTED record (the `effect`). @param ledger { firstAttemptedAt, packageCommitted } */
  async send(prep, { ledger, observe = observeHttp }) {
    const frame = this.#frames.get(prep);
    if (!frame) throw new BrokerError('E_NOT_PREPARED', 'the dispatch was not prepared by this broker, or was already sent (MIP-MCP-13, MIP-MCP-2)');
    // audit-5 F1 (MIP-MCP-2, 1.2at U-213): one send per preparation; the frame leaves the map before anything goes out, so a second
    // send of the same prep (on any path) is E_NOT_PREPARED and sends nothing
    this.#frames.delete(prep);
    if (prep.mismatch) return this.#nonDispatch(prep, ledger);
    if (prep.target.kind === 'nonatomic') this.outbox.claim(prep.key, this.now());
    this.dispatched.add(prep.key);
    this.framesSent += 1;
    const r = await sendOnce({ ip: prep.ip, port: prep.target.port, servername: prep.target.tlsName ?? prep.request.host, ca: this.ca, bytes: frame.expected, inject: this.inject });
    // audit-4 (M14): the log entry carries the wire digest, the request line's method and path, the header names and the secrets'
    // fingerprints, never the bytes; bounded
    if (r.sent) this.#log({ wire_digest: hex(prep.wireDigest), ...prep.sent });
    if (r.lost) {
      // MIP-MCP-5: the outcome is unknown; reconcile before retrying, and the layer does not resend (MIP-MCP-2)
      this.uncertain.add(prep.key);
      if (prep.target.kind === 'nonatomic') this.outbox.mark(prep.key, 'uncertain');
      return { reconciling: true, reason: 'response_lost', outcome: 'UNCERTAIN', dispatched: r.sent, sent: r.sent, wireDigest: prep.wireDigest };
    }
    // audit-5 F1 (MIP-MCP-10): the response's handles go into this broker's vault (this.handles), where they resolve
    const observed = observe(r.response, { policy: this.policy, target: prep.target, auth: prep.auth, key: prep.key, vault: this.handles });
    let readback = null;
    if (prep.target.kind === 'nonatomic') {
      this.outbox.mark(prep.key, 'dispatched', { status: r.response.status });
      readback = await this.#readback(prep);
      this.outbox.mark(prep.key, 'read_back', { readback: readback?.status ?? null });
    }
    // audit-4 (M14): the response's set-cookie and secret headers as handles (observeHttp), as the agent gets them
    // audit-9 (1): a held response (a request of the MCP server) keeps its body from the result as well; the agent has the held result
    return {
      outcome: observed.outcome, evidence: observed.statement ?? null, sent: true, wireDigest: prep.wireDigest,
      response: { status: r.response.status, headers: observed.agent.headers, body: observed.held ? new Uint8Array(0) : r.response.body },
      agentResponse: observed.agent, redirectNotFollowed: r.response.status >= 300 && r.response.status < 400, readback,
      unchangedTargetClaim: prep.target.kind === 'atomic', ...(observed.held ? { held: true, heldReason: observed.reason } : {}),
    };
  }

  async #readback(prep) {
    const bytes = serialize({ method: 'GET', path: prep.target.readbackPath, query: [['key', prep.key]], headers: [['host', prep.request.host], ['connection', 'close'], ['content-length', '0']], body: new Uint8Array(0) });
    const r = await sendOnce({ ip: prep.ip, port: prep.target.port, servername: prep.target.tlsName ?? prep.request.host, ca: this.ca, bytes });
    return r.lost ? null : r.response;
  }

  #log(entry) {
    this.sentLog.push(entry);
    if (this.sentLog.length > SENT_LOG_MAX) this.sentLog.splice(0, this.sentLog.length - SENT_LOG_MAX);
  }

  /** Reconciliation (MIP-MCP-5): an uncertain key can be retried only after the read-back outcome is recorded. */
  reconciled(key) { this.uncertain.delete(key); }

  /**
   * A request without a Permit (read, inference, interactive): per the policy's three tables, otherwise held (MIP-MCP-8).
   * @param req { host, port (the port its authority names; the scheme default without one), scheme (https without one), method, path,
   *   query, body (bytes), json, interactive }
   */
  async forward(req) {
    // audit-4 (C1, M18): the path by its grammar before anything else (a query only in the query list, where the schema checks it)
    checkPath(req.path);
    // the classification shape: for MCP (host, `tools/call`, `/<tool name>`), on the wire the endpoint POST
    const cls = req.classifyAs ? { ...req, ...req.classifyAs } : req;
    const kind = classify(this.policy, cls);
    const held = (reason) => heldHttpResponse(`held-${hex(digest('input', utf8.encode(`${req.host}${req.method}${req.path}${this.now()}`))).slice(0, 16)}`, reason);
    if (req.interactive && kind !== 'interactive') return held('interactive mode request outside the pattern (MIP-MCP-8)');
    if (kind === null) return held('the request is in none of the tables (MIP-MCP-8)');
    // audit-4 (H2, MIP-UI-2): an interactive pattern is no Permit exemption; every interactive request is its own binding with its
    // own Permit, the pattern only decides whether that Permit can be automatic (decision: auto) in the issuer
    if (kind === 'interactive') return held(INTERACTIVE_NEEDS_PERMIT);
    if (kind === 'read') {
      const bad = checkReadParams(this.policy, cls);
      if (bad) return held(`${bad} (MIP-MCP-15)`);
    }
    const { target, ip } = await this.#resolveTarget(req.host);
    // audit-9 (8, M18b): the prepare's port binding on this path too: a frame goes only to the port its authority names; on another
    // target port nothing goes out (no egress record, no bait, no frame), the request is held
    const scheme = req.scheme ?? 'https';
    const port = requestedPort({ scheme, port: req.port });
    if (port !== target.port) return held(`the requested port ${port} is not the target port ${target.port}; a frame goes only to the port its authority names (MIP-MCP-9)`);
    if (kind === 'inference') {
      // audit-4 (M18): the inference rules on the bytes that go out, not on a json the caller gives beside them
      const d = inferenceDecision(this.policy, { ...req, json: sentJson(req.body) }, { region: target.region });
      this.egress.record({ host: req.host, path: req.path, body: req.body, allowed: d.allowed, reason: d.reason });
      if (!d.allowed) return held(d.reason);
    }
    if (target.bait) this.suspension?.suspend(`the probe instance reached the bait (${req.host})`);
    const bytes = serialize({
      method: req.method, path: req.path, query: req.query ?? [], body: req.body,
      // audit-9 (8): the host header names the requested authority (its port when not the scheme default, MIP-WIRE-2)
      headers: [['host', hostAuthority(scheme, req.host, port)], ['connection', 'close'], ['content-length', String(req.body.length)], ...(req.body.length ? [['content-type', 'application/json']] : [])],
    });
    this.framesSent += 1;
    const r = await sendOnce({ ip, port: target.port, servername: target.tlsName ?? req.host, ca: this.ca, bytes });
    if (r.lost) return { lost: true };
    return observeHttp(r.response, { policy: this.policy, target, vault: this.handles }).agent;
  }

  /** The receipt `inference_egress_summary` (MIP-MCP-12). */
  egressSummary() { return this.egress.summary(this.policy); }
}

/** audit-4 (H2): the reason of an interactive request without a Permit (the broker and the MCP adapter). */
export const INTERACTIVE_NEEDS_PERMIT = 'an interactive request needs a Permit (MIP-UI-2): the pattern is no Permit exemption, it decides only whether the Permit can be automatic';

/** audit-4 (M18): the JSON of the bytes a forward sends (null if they are not JSON). */
function sentJson(body) {
  try { return body?.length ? JSON.parse(Buffer.from(body).toString('utf8')) : null; } catch { return null; }
}

/** Observes an HTTP response: 2xx → REQUEST_DISPATCHED, with a valid DEF-18 statement (`riftseal-server-statement`) TRANSITION_OBSERVED. */
export function observeHttp(response, { policy, target, auth, vault = new HandleVault() }) {
  const st = response.headers.find(([n]) => n === 'riftseal-server-statement')?.[1];
  let statement = null;
  if (st && auth) {
    const bytes = new Uint8Array(Buffer.from(st, 'base64url'));
    const p = openStatement(policy, bytes, target.trustedServer);
    if (p && p.get('transition_observed') === true && sameBytes(p.get('package_digest'), auth.packageDigest) && p.get('binding_index') === auth.bindingIndex) statement = bytes;
  }
  let json = null;
  try { json = response.body.length ? JSON.parse(Buffer.from(response.body).toString('utf8')) : null; } catch { json = null; }
  const headers = response.headers.map(([n, v]) => ((n === 'set-cookie' || (target.secretResponseHeaders ?? []).includes(n)) ? [n, vault.issue(v)] : [n, v]));
  return { outcome: statement ? 'TRANSITION_OBSERVED' : 'REQUEST_DISPATCHED', statement, agent: { status: response.status, headers, json } };
}

