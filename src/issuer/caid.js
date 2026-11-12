// A CAID-vetület (MIP-OBJ-30, MIP-OBJ-31, MIP-OBJ-32) a CAID-MAPPING-PROFILE-v1 szerint: `/name → tool` és
// `/arguments → args` copy-szabállyal, a `method` az `omitted_source_fields`-ben indokkal, az `action_type` és a `target`
// a kormányzó profilból. A `target` nem származtatható útválasztási metaadatból, és a vetület a saját `action_digest`-et
// nem változtatja meg (az MCP-kérés MIP-WIRE-2 JCS-bájtján számolt 2.2 `action-digest`).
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
 * @param frame az MCP tools/call kérés JSON-értéke ({ jsonrpc, method, params: { name, arguments } })
 * @param profile { actionType, target, targetSource: 'governing_profile' | 'routing_metadata' | … }
 * @param project a vetítő függvény (alapból a profil copy-szabálya; a teszt hibás vetítőt adhat)
 */
export function caidProjection(frame, profile, project = defaultProject) {
  if (ROUTING_SOURCES.includes(profile.targetSource)) throw new CaidError('E_TARGET_ROUTING', 'a target nem származtatható útválasztási metaadatból; a kormányzó profil adja (MIP-OBJ-31)');
  if (profile.targetSource !== 'governing_profile') throw new CaidError('E_TARGET_SOURCE', 'a target forrása a kormányzó profil');
  const before = actionDigest(frame);
  const projection = project(frame, profile);
  const after = actionDigest(frame);
  if (Buffer.compare(Buffer.from(before), Buffer.from(after)) !== 0) throw new CaidError('E_ACTION_DIGEST_CHANGED', 'a vetület képzése megváltoztatta a saját action_digest-et (MIP-OBJ-32)');
  return { projection, actionDigest: after };
}

function defaultProject(frame, profile) {
  return {
    mapping_profile: MAPPING_PROFILE,
    tool: frame.params.name,
    args: structuredClone(frame.params.arguments),
    action_type: profile.actionType,
    target: profile.target,
    omitted_source_fields: [{ path: '/method', reason: 'a JSON-RPC metódus (tools/call) a vetületben nem hordoz cselekvés-szemantikát' }],
  };
}
