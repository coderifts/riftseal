// A broker (MIP-WIRE-4…12, MIP-MCP-1…21): minden hálózati hatás rajta megy át (MIP-MCP-1). A Permit és az aktiválási bizonyíték
// ellenőrzése a titok-behelyettesítés előtt (MIP-MCP-13); a kimenő kérés a kanonikus kérésből és a deklarált transzformációból,
// strukturált mezőkből szerializálva (MIP-WIRE-6, MIP-WIRE-11); a küldő réteg kimenő bájtja az újraszámolttal összevetve, és csak
// egyezéskor megy ki (MIP-WIRE-5); eltérésnél nincs küldés, a jti elfogy, és a kimenet a MIP-WIRE-8 szerinti REJECTED vagy
// RECONCILING (non-dispatch.js). Egyetlen kimenő keret, újraküldés és átirányítás-követés nélkül (MIP-MCP-2, MIP-MCP-9).
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { ACTIVATION_EVIDENCE_TYP } from '../executor/receipt.js';
import { sameBytes } from '../verifier/keys.js';
import { mcpActionDigest, requestActionDigest } from './canonical.js';
import { outboundRequest, serialize, wireDigest } from './wire.js';
import { idempotencyKey } from './idempotency.js';
import { sendOnce } from './transport.js';
import { nonDispatchDecision, openStatement } from './non-dispatch.js';
import { classify, checkReadParams, inferenceDecision, EgressLog } from './egress.js';
import { seal18Issues } from '../issuer/policy-tables.js';
import { checkProbeToken } from './probe.js';
import { HandleVault } from './handles.js';

export class BrokerError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'BrokerError'; this.code = code; }
}

export const MCP_PROTOCOL_VERSION = '2026-07-28';
export const HELD_HEADER = 'coderifts-held';
const hex = (b) => Buffer.from(b).toString('hex');
const utf8 = new TextEncoder();

/** A visszatartott kérés HTTP-válasza (MIP-MCP-6): 202, `CodeRifts-Held` fejléc, tartalom nélküli törzs (MIP-MCP-7). */
export const heldHttpResponse = (id, reason) => ({
  status: 202, headers: [[HELD_HEADER, id]], json: { held: true, id, effect_after: 'stage_commit', body_available: false }, held: true, reason,
});

/** A kanonikus kérés strukturált mezői; MCP-nél a JSON-RPC tools/call törzs (a JSON-RPC `id` a kötés idempotencia-kulcsa). */
function structuredRequest(request, idemKey) {
  if (request.kind !== 'mcp') return request;
  const { call } = request;
  return {
    scheme: request.scheme, host: request.host, port: request.port, method: 'POST', path: request.path, query: [], contentType: 'application/json',
    body: { jsonrpc: '2.0', id: idemKey, method: 'tools/call', params: { name: call.name, arguments: call.arguments } },
  };
}

export class Broker {
  /**
   * @param o { aud, issuerKey, executorKeys: [{ kid, key }], policy (Map), transforms (TransformRegistry), vault: { value(secretRef, kind, name) },
   *   targets: { host: { ips, port, kind: 'atomic' | 'provider' | 'nonatomic', idempotency, trustedServer, statementPath, readbackPath, region,
   *   secretResponseHeaders, bait, tlsName (a tanúsítvány-ellenőrzés neve, alapértéke a host) } }, resolve: async (host) => ip, ca, now, mode: 'live' | 'probe', instanceId, ceilingProfileDigest,
   *   suspension, outbox, ciRun, frameHook: (bytes, ctx) => bytes, inject }
   */
  constructor(o) {
    Object.assign(this, { mode: 'live', ciRun: false, frameHook: null, inject: {}, outbox: null, ...o });
    // MIP-SEAL-18: a besorolás csak diszjunkt táblákból (a betöltő ugyanígy elutasít, src/issuer/issuer.js)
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

  /** MIP-MCP-13: a Permit aláírása, aud-ja, ideje, jti-je, digestje és az aktiválási bizonyíték (MIP-PROTO-42) a `cnf`-kulccsal. */
  authorize({ permitBytes, evidence, pkg }) {
    let permit;
    try { permit = decode(coseVerify(permitBytes, this.issuerKey, { expectedTyp: TYP.permit }).payload); } catch {
      throw new BrokerError('E_PERMIT_SIGNATURE', 'a Permit aláírása nem a kibocsátóé (MIP-MCP-13)');
    }
    if (permit.get(3) !== this.aud) throw new BrokerError('E_PERMIT_AUD', 'a Permit aud-ja nem ez a végrehajtó (MIP-MCP-13)');
    const t = this.now();
    if (t < permit.get(5) || t > permit.get(4)) throw new BrokerError('E_PERMIT_TIME', 'a Permit nem érvényes most');
    if (this.substituted.has(hex(permit.get(7)))) throw new BrokerError('E_PERMIT_REPLAY', 'a jti-re már történt behelyettesítés (MIP-MCP-13)');
    if (!sameBytes(digest('package-hash', encode(pkg)), permit.get('package_digest'))) throw new BrokerError('E_PERMIT_DIGEST', 'a csomag nem a Permit package_digest-je (MIP-MCP-13)');
    const binding = pkg.get('bindings')[permit.get('binding_index')];
    if (!binding) throw new BrokerError('E_PERMIT_DIGEST', 'a Permit kötés-indexe nincs a csomagban');
    const cnf = this.executorKeys.find((k) => sameBytes(k.kid, permit.get(8)?.get(3)));
    let ev;
    try { ev = decode(coseVerify(evidence, cnf?.key, { expectedTyp: ACTIVATION_EVIDENCE_TYP }).payload); } catch {
      throw new BrokerError('E_ACTIVATION_EVIDENCE', 'az aktiválási bizonyíték nem a Permit cnf-kulcsával aláírt (MIP-MCP-13, MIP-PROTO-42)');
    }
    if (!sameBytes(ev.get(7), permit.get(7)) || ev.get(3) !== permit.get(3) || !sameBytes(ev.get('package_digest'), permit.get('package_digest'))) {
      throw new BrokerError('E_ACTIVATION_EVIDENCE', 'az aktiválási bizonyíték más Permitre szól (MIP-PROTO-42)');
    }
    return { permit, binding, bindingIndex: permit.get('binding_index'), packageDigest: permit.get('package_digest') };
  }

  async #resolveTarget(host) {
    const target = this.targets[host];
    if (!target) throw new BrokerError('E_HOST_NOT_ALLOWED', `a(z) ${host} nincs az allowlisten; névfeloldás nincs (MIP-MCP-9)`);
    const ip = await this.resolve(host);
    if (!target.ips.includes(ip)) throw new BrokerError('E_IP_NOT_ALLOWED', `a feloldott cím (${ip}) nem a validált (MIP-MCP-9)`);
    return { target, ip };
  }

  #checkCi(auth, transform, ciOidcToken) {
    const usesSecret = transform.get('secret_header_fields').length + transform.get('secret_query_fields').length > 0;
    if (!this.ciRun || !usesSecret) return;
    const bound = auth.permit.get('target_scope').get('ci_oidc_digest');
    if (!ciOidcToken || !(bound instanceof Uint8Array) || !sameBytes(digest('input', utf8.encode(ciOidcToken)), bound)) {
      throw new BrokerError('E_CI_OIDC', 'CI-futás titokkal csak a Permitbe kötött CI OIDC-tokennel (MIP-MCP-18)');
    }
  }

  /**
   * A kiküldés előkészítése (titok-behelyettesítés csak a MIP-MCP-13 ellenőrzés után). @returns { expected, actual, mismatch, … }
   * @param o { permitBytes, evidence, pkg, request, clientFrame, probeToken, ciOidcToken }
   */
  async prepare(o) {
    if (this.mode === 'live' && this.suspension?.suspended) throw new BrokerError('E_SUSPENDED', `az éles írások felfüggesztve: ${this.suspension.reason} (MIP-MCP-17)`);
    checkProbeToken(this, o.probeToken);
    const auth = this.authorize(o);
    const { target, ip } = await this.#resolveTarget(o.request.host);
    const transform = this.transforms.resolve(auth.permit.get('broker_transform'), o.request.host);
    this.#checkCi(auth, transform, o.ciOidcToken);
    if (target.kind === 'nonatomic' && (!this.outbox || !target.readbackPath)) {
      throw new BrokerError('E_NO_OUTBOX', 'nem atomi HTTP-célon tartós outbox és szolgáltatói visszaolvasás kell (MIP-MCP-16)');
    }
    const key = idempotencyKey(auth.packageDigest, auth.bindingIndex);
    if (this.uncertain.has(key)) throw new BrokerError('E_RECONCILE_FIRST', 'elveszett válasz után újrapróbálás előtt egyeztetés (MIP-MCP-5)');
    const req = structuredRequest(o.request, key);
    const actionDigest = o.request.kind === 'mcp' ? mcpActionDigest(o.request.call) : requestActionDigest(req, transform);
    const secretRef = auth.permit.get('secret_ref');
    const time = String(this.now());
    const fixedHeaders = o.request.kind === 'mcp' ? [['accept', 'application/json, text/event-stream'], ['mcp-protocol-version', MCP_PROTOCOL_VERSION]] : [];
    const out = outboundRequest(req, transform, {
      secret: (kind, name) => this.vault.value(secretRef, kind, name), time: () => time,
      idempotencyKey: target.idempotency ? key : null, fixedHeaders,
    });
    this.substituted.add(hex(auth.permit.get(7)));
    const expected = serialize(out);
    // a küldő réteg (HTTP-kliens, SDK) kimenő bájtja; alapesetben maga a strukturált szerializálás
    const actual = this.frameHook ? this.frameHook(expected, { clientFrame: o.clientFrame, request: req, out }) : expected;
    const mismatch = !sameBytes(actionDigest, auth.binding.get('action_digest')) ? 'action_digest' : (!sameBytes(actual, expected) ? 'wire_bytes' : null);
    return { auth, target, ip, transform, key, expected, actual, mismatch, request: o.request, wireDigest: wireDigest(expected), actionDigest };
  }

  /** A kötés-egyszeriség és a WIRE-8 döntés tára (a fogyasztási pont tárja). */
  async #nonDispatch(prep, ledger) {
    let statement = null;
    if (prep.target.statementPath && (prep.target.kind === 'atomic' || prep.target.idempotency)) {
      const q = `?package_digest=${hex(prep.auth.packageDigest)}&binding_index=${prep.auth.bindingIndex}`;
      const bytes = serialize({ method: 'GET', path: `${prep.target.statementPath}${q}`, query: [], headers: [['host', prep.request.host], ['connection', 'close'], ['content-length', '0']], body: new Uint8Array(0) });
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

  /** A hatás a fogyasztási pont ATTEMPTED levele után (az `effect`). @param ledger { firstAttemptedAt, packageCommitted } */
  async send(prep, { ledger, observe = observeHttp }) {
    if (prep.mismatch) return this.#nonDispatch(prep, ledger);
    if (prep.target.kind === 'nonatomic') this.outbox.claim(prep.key, this.now());
    this.dispatched.add(prep.key);
    this.framesSent += 1;
    const r = await sendOnce({ ip: prep.ip, port: prep.target.port, servername: prep.target.tlsName ?? prep.request.host, ca: this.ca, bytes: prep.expected, inject: this.inject });
    if (r.sent) this.sentLog.push(prep.expected);
    if (r.lost) {
      // MIP-MCP-5: a kimenet nem ismert; újrapróbálás előtt egyeztetés, és a réteg nem küld újra (MIP-MCP-2)
      this.uncertain.add(prep.key);
      if (prep.target.kind === 'nonatomic') this.outbox.mark(prep.key, 'uncertain');
      return { reconciling: true, reason: 'response_lost', outcome: 'UNCERTAIN', dispatched: r.sent, sent: r.sent, wireDigest: prep.wireDigest };
    }
    const observed = observe(r.response, { policy: this.policy, target: prep.target, auth: prep.auth, key: prep.key });
    let readback = null;
    if (prep.target.kind === 'nonatomic') {
      this.outbox.mark(prep.key, 'dispatched', { status: r.response.status });
      readback = await this.#readback(prep);
      this.outbox.mark(prep.key, 'read_back', { readback: readback?.status ?? null });
    }
    return {
      outcome: observed.outcome, evidence: observed.statement ?? null, sent: true, wireDigest: prep.wireDigest, response: r.response,
      agentResponse: observed.agent, redirectNotFollowed: r.response.status >= 300 && r.response.status < 400, readback,
      unchangedTargetClaim: prep.target.kind === 'atomic',
    };
  }

  async #readback(prep) {
    const bytes = serialize({ method: 'GET', path: `${prep.target.readbackPath}?key=${prep.key}`, query: [], headers: [['host', prep.request.host], ['connection', 'close'], ['content-length', '0']], body: new Uint8Array(0) });
    const r = await sendOnce({ ip: prep.ip, port: prep.target.port, servername: prep.target.tlsName ?? prep.request.host, ca: this.ca, bytes });
    return r.lost ? null : r.response;
  }

  /** Az egyeztetés (MIP-MCP-5): a bizonytalan kulcs csak a visszaolvasott kimenet rögzítése után próbálható újra. */
  reconciled(key) { this.uncertain.delete(key); }

  /**
   * Permit nélküli kérés (olvasás, inference, interaktív): a policy három táblája szerint, különben visszatartva (MIP-MCP-8).
   * @param req { host, method, path, query, body (bytes), json, interactive }
   */
  async forward(req) {
    // a besorolás alakja: MCP-nél (host, `tools/call`, `/<tool név>`), a vezetéken a végpont POST-ja
    const cls = req.classifyAs ? { ...req, ...req.classifyAs } : req;
    const kind = classify(this.policy, cls);
    const held = (reason) => heldHttpResponse(`held-${hex(digest('input', utf8.encode(`${req.host}${req.method}${req.path}${this.now()}`))).slice(0, 16)}`, reason);
    if (req.interactive && kind !== 'interactive') return held('interaktív mód mintán kívüli kérése (MIP-MCP-8)');
    if (kind === null) return held('a kérés egyik táblában sincs (MIP-MCP-8)');
    if (kind === 'read') {
      const bad = checkReadParams(this.policy, cls);
      if (bad) return held(`${bad} (MIP-MCP-15)`);
    }
    const { target, ip } = await this.#resolveTarget(req.host);
    if (kind === 'inference') {
      const d = inferenceDecision(this.policy, req, { region: target.region });
      this.egress.record({ host: req.host, path: req.path, body: req.body, allowed: d.allowed, reason: d.reason });
      if (!d.allowed) return held(d.reason);
    }
    if (target.bait) this.suspension?.suspend(`a próbapéldány elérte a csalit (${req.host})`);
    const qs = (req.query ?? []).map(([n, v]) => `${encodeURIComponent(n)}=${encodeURIComponent(v)}`).join('&');
    const bytes = serialize({
      method: req.method, path: `${req.path}${qs ? `?${qs}` : ''}`, query: [], body: req.body,
      headers: [['host', req.host], ['connection', 'close'], ['content-length', String(req.body.length)], ...(req.body.length ? [['content-type', 'application/json']] : [])],
    });
    this.framesSent += 1;
    const r = await sendOnce({ ip, port: target.port, servername: target.tlsName ?? req.host, ca: this.ca, bytes });
    if (r.lost) return { lost: true };
    return observeHttp(r.response, { policy: this.policy, target, vault: this.handles }).agent;
  }

  /** A receipt `inference_egress_summary`-je (MIP-MCP-12). */
  egressSummary() { return this.egress.summary(this.policy); }
}

/** HTTP-válasz megfigyelése: 2xx → REQUEST_DISPATCHED, érvényes DEF-18 állítással (`riftseal-server-statement`) TRANSITION_OBSERVED. */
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

