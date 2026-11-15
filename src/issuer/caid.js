// The CAID projection (MIP-OBJ-30, MIP-OBJ-31, MIP-OBJ-32) per CAID-MAPPING-PROFILE-v1: `/name → tool` and
// `/arguments → args` with the copy rule, `method` in `omitted_source_fields` with a reason, `action_type` and `target` from
// the governing profile. The `target` cannot be derived from routing metadata, and the projection does not change its own
// `action_digest` (the 2.2 `action-digest` computed over the MIP-WIRE-2 JCS bytes of the MCP request).
import { canonicalBytes } from '../jcs.js';
import { digest } from '../digest.js';

export const MAPPING_PROFILE = 'CAID-MAPPING-PROFILE-v1';
const ROUTING_SOURCES = Object.freeze(['routing_metadata', 'host', 'url', '_meta']);

export class CaidError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'CaidError';
    this.code = code;
  }
}

export const actionDigest = (frame) => digest('action-digest', canonicalBytes(frame));

/**
 * @param frame the JSON value of the MCP tools/call request ({ jsonrpc, method, params: { name, arguments } })
 * @param profile { actionType, target, targetSource: 'governing_profile' | 'routing_metadata' | … }
 * @param project the projection function (by default the profile's copy rule; a test may pass a faulty one)
 */
export function caidProjection(frame, profile, project = defaultProject) {
  if (ROUTING_SOURCES.includes(profile.targetSource)) throw new CaidError('E_TARGET_ROUTING', 'the target cannot be derived from routing metadata; the governing profile provides it (MIP-OBJ-31)');
  if (profile.targetSource !== 'governing_profile') throw new CaidError('E_TARGET_SOURCE', 'the target source must be the governing profile');
  const before = actionDigest(frame);
  const projection = project(frame, profile);
  const after = actionDigest(frame);
  if (Buffer.compare(Buffer.from(before), Buffer.from(after)) !== 0) throw new CaidError('E_ACTION_DIGEST_CHANGED', 'building the projection changed its own action_digest (MIP-OBJ-32)');
  return { projection, actionDigest: after };
}

function defaultProject(frame, profile) {
  return {
    mapping_profile: MAPPING_PROFILE,
    tool: frame.params.name,
    args: structuredClone(frame.params.arguments),
    action_type: profile.actionType,
    target: profile.target,
    omitted_source_fields: [{ path: '/method', reason: 'the JSON-RPC method (tools/call) carries no action semantics in the projection' }],
  };
}
