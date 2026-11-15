// The MCP tools/call frame (MCP specification 2026-07-28: JSON-RPC 2.0, `method: tools/call`, `params` fields `name` and
// `arguments`): the executor records the raw frame before parsing, and parse + JCS re-canonicalization gives the `action_digest`
// preimage (MIP-WIRE-3); the outgoing request is built from this structured form, not from the raw frame (MIP-WIRE-6, MIP-WIRE-7).
import { canonicalBytes } from '../../jcs.js';
import { mcpMaterial, mcpActionDigest } from '../../broker/canonical.js';

export class McpFrameError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'McpFrameError'; this.code = code; }
}

/** @returns { raw, id, call: { method, name, arguments }, preimage (JCS bytes), actionDigest } */
export function parseToolsCall(raw) {
  let msg;
  try { msg = JSON.parse(Buffer.from(raw).toString('utf8')); } catch { throw new McpFrameError('E_MCP_JSON', 'the frame is not JSON'); }
  if (!msg || msg.jsonrpc !== '2.0' || msg.method !== 'tools/call' || !msg.params || typeof msg.params !== 'object') {
    throw new McpFrameError('E_MCP_FRAME', 'the frame is not a JSON-RPC 2.0 tools/call');
  }
  if (!['string', 'number'].includes(typeof msg.id)) throw new McpFrameError('E_MCP_FRAME', 'the JSON-RPC id is a string or a number');
  const extra = Object.keys(msg.params).filter((k) => !['name', 'arguments', '_meta'].includes(k));
  if (extra.length) throw new McpFrameError('E_MCP_FRAME', `unknown params field: ${extra.join(', ')}`);
  const call = mcpMaterial({ method: msg.method, name: msg.params.name, arguments: msg.params.arguments ?? {} });
  return { raw, id: msg.id, call, preimage: canonicalBytes(call), actionDigest: mcpActionDigest(call) };
}
