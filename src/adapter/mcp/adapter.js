// The MCP adapter (MIP-MCP-1…21): the executor's tools/call request, as a request binding (MIP-WIRE-2), goes through the broker
// to the streamable HTTP MCP server. With a Permit: the surface pin (tools/list), the broker's MIP-MCP-13 check and preparation,
// then the consumption point (activation, ATTEMPTED, the broker's dispatch as the effect, COMMITTED / REJECTED / RECONCILING).
// Without a Permit: according to the policy's three tables (MIP-MCP-4, MIP-MCP-8), otherwise held (MIP-MCP-6).
import { randomBytes } from 'node:crypto';
import { targetScopeHash } from '../../issuer/activation.js';
import { activationEvidence } from '../../executor/receipt.js';
import { classify, checkReadParams } from '../../broker/egress.js';
import { INTERACTIVE_NEEDS_PERMIT } from '../../broker/broker.js';
import { parseToolsCall } from './frame.js';
import { checkSurface } from './surface.js';
import { observeMcp, heldMcpResult, heldId } from './outcome.js';

export class McpAdapter {
  /** @param o { broker, cp, executorKey, now, endpoint: { scheme, host, port, path } } */
  constructor(o) { Object.assign(this, o); }

  /**
   * @param o { rawFrame (bytes), permit: { bytes, payload } | null, pkg, tools (tools/list), probeToken, ciOidcToken, interactive }
   * @returns { id, held?, response?, result?, prep? }
   */
  async callTool(o) {
    const frame = parseToolsCall(o.rawFrame);
    if (!o.permit) return this.#unpermitted(frame, o);
    if (o.tools) {
      const s = checkSurface(o.pkg.get('tool_schema_digest'), o.tools);
      if (!s.pinned) return { id: frame.id, held: true, reason: 'the tools/list surface differs from the package pin', response: heldMcpResult(frame.id, heldId()) };
    }
    const p = o.permit.payload;
    const tsh = targetScopeHash(this.cp.targetScope);
    const evidence = activationEvidence({
      jti: p.get(7), aud: p.get(3), iat: this.now(), packageDigest: p.get('package_digest'), consumptionPointId: this.cp.id, targetScopeHash: tsh,
      nonce: new Uint8Array(randomBytes(16)),
    }, this.executorKey);
    const prep = await this.broker.prepare({
      permitBytes: o.permit.bytes, evidence, pkg: o.pkg, request: { kind: 'mcp', ...this.endpoint, call: frame.call },
      clientFrame: o.rawFrame, probeToken: o.probeToken, ciOidcToken: o.ciOidcToken,
    });
    const result = await this.cp.consume({
      permitBytes: o.permit.bytes, permit: p, evidence, targetScopeHash: tsh, targetKind: prep.target.kind === 'nonatomic' ? 'provider' : prep.target.kind,
      effect: () => this.broker.send(prep, { ledger: this.cp.store, observe: observeMcp }),
    });
    return { id: frame.id, result, prep, evidence };
  }

  async #unpermitted(frame, o) {
    const req = { host: this.endpoint.host, method: 'tools/call', route: `/${frame.call.name}`, path: this.endpoint.path, interactive: o.interactive ?? null };
    const kind = classify(this.broker.policy, req);
    const held = (reason) => ({ id: frame.id, held: true, reason, response: heldMcpResult(frame.id, heldId()) });
    if (o.interactive && kind !== 'interactive') return held('interactive mode request outside the pattern (MIP-MCP-8)');
    if (kind === null) return held('the tool call is in none of the tables; an annotation is not a classification (MIP-MCP-4, MIP-MCP-8)');
    // audit-4 (H2, MIP-UI-2): an interactive pattern needs a Permit (interactive or autonomous mode); the pattern decides only auto
    if (kind === 'interactive') return held(INTERACTIVE_NEEDS_PERMIT);
    if (kind === 'read') {
      const query = Object.entries(frame.call.arguments).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]);
      const bad = checkReadParams(this.broker.policy, { ...req, query });
      if (bad) return held(`${bad} (MIP-MCP-15)`);
    }
    const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: frame.id, method: 'tools/call', params: { name: frame.call.name, arguments: frame.call.arguments } }));
    // audit-9 (8): the endpoint's scheme and port go with the request (the broker binds the frame to that port)
    const r = await this.broker.forward({
      ...req, scheme: this.endpoint.scheme, port: this.endpoint.port, method: 'POST', route: undefined, path: this.endpoint.path, body: new Uint8Array(body), query: [],
      classifyAs: { method: 'tools/call', route: req.route, query: [] },
    });
    return { id: frame.id, held: false, response: r };
  }
}
