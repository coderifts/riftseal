// tool-gate-1 (MIP 1.2be, MIP-TOOL-4, MIP-TOOL-6): tool.json, the unsigned file beside a tool gate receipt (the pattern of hook.json,
// U-225): the call's data the 2.1 receipt has no field for. It names the server by its command line, the tool and the client as each names
// itself, and the response by its digest; it holds no argument value, no text of the response and no environment name or value but the
// session id (U-239). fix-080: a response without a digest has the reason beside the null, response_digest_reason; it is there only then.
export const TOOL_FILE = 'tool.json';
export const TOOL_FORMAT = 'riftseal-tool/1';
export const TOOL_OUTCOMES = Object.freeze(['ok', 'error', 'unobserved', 'cancelled']);
export const TOOL_FIELDS = Object.freeze(['format', 'server_command_digest', 'server_argv', 'server_cwd', 'server_identity_hash', 'tool_name',
  'client_info', 'era', 'session_id', 'tool_use_id', 'request_id', 'outcome', 'response_digest', 'is_error', 'same_machine', 'key_class']);

/** Why a response has no digest (MIP-TOOL-4). */
export const NO_RESPONSE_DIGEST = 'the response has no JCS form (RFC 8785), so it has no digest';

/** The tool.json object of a record: server_argv is the JSON text of [command, ...args]. */
export function toolRecord(rec, { sameMachine, keyClass }) {
  if (!TOOL_OUTCOMES.includes(rec.outcome)) throw new Error(`tool.json outcome is one of ${TOOL_OUTCOMES.join(', ')}`);
  const s = rec.material.body.server;
  return {
    format: TOOL_FORMAT, server_command_digest: rec.server_command_digest, server_argv: JSON.stringify([s.command, ...s.args]), server_cwd: s.cwd,
    server_identity_hash: rec.server_identity_hash, tool_name: rec.tool_name, client_info: rec.client_info, era: rec.era, session_id: rec.session_id,
    tool_use_id: rec.tool_use_id, request_id: rec.request_id, outcome: rec.outcome, response_digest: rec.response_digest ?? null,
    ...(rec.response_digest_reason ? { response_digest_reason: rec.response_digest_reason } : {}),
    is_error: rec.is_error ?? null, same_machine: sameMachine === true, key_class: keyClass,
  };
}
