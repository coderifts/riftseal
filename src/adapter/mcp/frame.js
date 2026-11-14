// Az MCP tools/call keret (MCP-specifikáció 2026-07-28: JSON-RPC 2.0, `method: tools/call`, a `params` mezői `name` és
// `arguments`): a végrehajtó a parse előtti nyers keretet rögzíti, és a parse + JCS-újrakanonizálás adja az `action_digest`
// preimage-ét (MIP-WIRE-3); a kimenő kérés ebből a strukturált alakból készül, nem a nyers keretből (MIP-WIRE-6, MIP-WIRE-7).
import { canonicalBytes } from '../../jcs.js';
import { mcpMaterial, mcpActionDigest } from '../../broker/canonical.js';

export class McpFrameError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'McpFrameError'; this.code = code; }
}

/** @returns { raw, id, call: { method, name, arguments }, preimage (JCS-bájt), actionDigest } */
export function parseToolsCall(raw) {
  let msg;
  try { msg = JSON.parse(Buffer.from(raw).toString('utf8')); } catch { throw new McpFrameError('E_MCP_JSON', 'a keret nem JSON'); }
  if (!msg || msg.jsonrpc !== '2.0' || msg.method !== 'tools/call' || !msg.params || typeof msg.params !== 'object') {
    throw new McpFrameError('E_MCP_FRAME', 'a keret nem JSON-RPC 2.0 tools/call');
  }
  if (!['string', 'number'].includes(typeof msg.id)) throw new McpFrameError('E_MCP_FRAME', 'a JSON-RPC id string vagy szám');
  const extra = Object.keys(msg.params).filter((k) => !['name', 'arguments', '_meta'].includes(k));
  if (extra.length) throw new McpFrameError('E_MCP_FRAME', `ismeretlen params-mező: ${extra.join(', ')}`);
  const call = mcpMaterial({ method: msg.method, name: msg.params.name, arguments: msg.params.arguments ?? {} });
  return { raw, id: msg.id, call, preimage: canonicalBytes(call), actionDigest: mcpActionDigest(call) };
}
