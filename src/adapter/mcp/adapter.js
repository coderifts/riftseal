// Az MCP-adapter (MIP-MCP-1…21): a végrehajtó tools/call kérése kérés-kötésként (MIP-WIRE-2) a brokeren át a streamable HTTP
// MCP-szerverre. Permittel: a felület-pin (tools/list), a broker MIP-MCP-13 ellenőrzése és előkészítése, majd a fogyasztási pont
// (aktiválás, ATTEMPTED, a broker kiküldése mint hatás, COMMITTED / REJECTED / RECONCILING). Permit nélkül: a policy három
// táblája szerint (MIP-MCP-4, MIP-MCP-8), különben visszatartva (MIP-MCP-6).
import { randomBytes } from 'node:crypto';
import { targetScopeHash } from '../../issuer/activation.js';
import { activationEvidence } from '../../executor/receipt.js';
import { classify, checkReadParams } from '../../broker/egress.js';
import { parseToolsCall } from './frame.js';
import { checkSurface } from './surface.js';
import { observeMcp, heldMcpResult } from './outcome.js';

const heldId = () => `held-${Buffer.from(randomBytes(8)).toString('hex')}`;

export class McpAdapter {
  /** @param o { broker, cp, executorKey, now, endpoint: { scheme, host, port, path } } */
  constructor(o) { Object.assign(this, o); }

  /**
   * @param o { rawFrame (bájt), permit: { bytes, payload } | null, pkg, tools (tools/list), probeToken, ciOidcToken, interactive }
   * @returns { id, held?, response?, result?, prep? }
   */
  async callTool(o) {
    const frame = parseToolsCall(o.rawFrame);
    if (!o.permit) return this.#unpermitted(frame, o);
    if (o.tools) {
      const s = checkSurface(o.pkg.get('tool_schema_digest'), o.tools);
      if (!s.pinned) return { id: frame.id, held: true, reason: 'a tools/list felület eltér a csomag pinjétől', response: heldMcpResult(frame.id, heldId()) };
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
    if (o.interactive && kind !== 'interactive') return held('interaktív mód mintán kívüli kérése (MIP-MCP-8)');
    if (kind === null) return held('a tool-hívás egyik táblában sincs; az annotáció nem besorolás (MIP-MCP-4, MIP-MCP-8)');
    if (kind === 'read') {
      const query = Object.entries(frame.call.arguments).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]);
      const bad = checkReadParams(this.broker.policy, { ...req, query });
      if (bad) return held(`${bad} (MIP-MCP-15)`);
    }
    const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: frame.id, method: 'tools/call', params: { name: frame.call.name, arguments: frame.call.arguments } }));
    const r = await this.broker.forward({
      ...req, method: 'POST', route: undefined, path: this.endpoint.path, body: new Uint8Array(body), query: [], classifyAs: { method: 'tools/call', route: req.route, query: [] },
    });
    return { id: frame.id, held: false, response: r };
  }
}
