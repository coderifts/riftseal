// World for the P5a MCP tests: the broker world with a second logical host (mcp.riftseal.test) running the mock streamable HTTP
// MCP server (the same logging mock under the test CA), the Permit issued with a target_scope for the MCP target, and the adapter.
import { brokerWorld, transformMap, HOST } from './broker-world.js';
import { mcpHandler } from './mock-server.js';
import { consumptionPoint, approvals, issue, M, scopeMandate } from '../p2a/world.js';
import { sealPackage, mcpBinding } from '../../src/executor/package.js';
import { surfaceDigest } from '../../src/adapter/mcp/surface.js';
import { McpAdapter } from '../../src/adapter/mcp/adapter.js';

export const MCP_HOST = 'mcp.riftseal.test';
export const MCP_PATH = '/mcp';
export const MCP_SCOPE = M([['provider', 'mcp'], ['host', MCP_HOST], ['route_template', '/mcp#tools/call/{name}']]);

export const TOOLS = Object.freeze([
  { name: 'create_issue', description: 'Create an issue', inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] }, annotations: { readOnlyHint: false } },
  { name: 'search_issues', description: 'Search', inputSchema: { type: 'object', properties: { q: { type: 'string' } } }, annotations: { readOnlyHint: true } },
  { name: 'get_issue', description: 'Read', inputSchema: { type: 'object', properties: { number: { type: 'string' } } }, annotations: { readOnlyHint: true } },
]);

export const frame = (name, args, id = 7) => new TextEncoder().encode(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }));

/**
 * @param o { mcp: mcpHandler options, policy, kind, broker, world, targets, routes }
 */
export async function mcpWorld(o = {}) {
  const executed = [];
  const handler = mcpHandler({ path: MCP_PATH, tools: TOOLS, executed, call: (params) => ({ content: [{ type: 'text', text: `ok:${params.name}` }], isError: false }), ...(o.mcp ?? {}) });
  const bw = await brokerWorld({
    ...o,
    world: { ...(o.world ?? {}), policy: o.policy, mandate: scopeMandate({ hosts: ['api.github.com', MCP_HOST] }, o.world?.mandate) },
    transform: transformMap({ hosts: [HOST, MCP_HOST] }),
    routes: (req, x) => (req.target === MCP_PATH ? handler(req, x) : o.routes?.(req, x)),
    targets: (x) => ({
      [MCP_HOST]: { ips: ['127.0.0.1'], port: x.mock.port, kind: o.kind ?? 'provider', idempotency: true, trustedServer: 'def18-test', statementPath: '/.well-known/riftseal/statement', tlsName: 'localhost', ...(o.mcpTarget ?? {}) },
      ...(o.targets?.(x) ?? {}),
    }),
  });
  bw.mcpExecuted = executed;
  bw.cp = consumptionPoint(bw.w, bw.w.store, () => bw.w.lease, { targetScope: MCP_SCOPE });
  bw.adapter = new McpAdapter({ broker: bw.broker, cp: bw.cp, executorKey: bw.w.K.executor.privateKey, now: bw.w.now, endpoint: { scheme: 'https', host: MCP_HOST, port: bw.mock.port, path: MCP_PATH } });
  bw.mcpFrames = () => bw.mock.log.filter((e) => e.req.target === MCP_PATH).length;
  return bw;
}

/** The MCP package: tools/call bindings and the tools/list surface pin (`tool_schema_digest`). */
export function sealMcp(w, calls, { tools = TOOLS, expiresAt, domain = `mcp:${MCP_HOST}` } = {}) {
  return sealPackage({
    bindings: calls.map((c) => mcpBinding({ call: { method: 'tools/call', ...c }, domain })), policyDigest: w.iss.policy.digest,
    mandateDigest: w.iss.mandate.digest, workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1', expiresAt: expiresAt ?? w.now() + 3600,
    commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], toolSchemaDigest: surfaceDigest(tools),
  });
}

export const issueMcp = (w, sealed, o = {}) => issue(w, sealed, { targetScope: MCP_SCOPE, approvals: approvals(w, sealed.digest), ...o });
