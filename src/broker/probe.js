// A megkerülési próba (MIP-MCP-17, MIP-MCP-21): külön, az élessel azonos plafon-profilú példány, példányhoz kötött, a saját
// típusát hordozó próba-token; az éles példány próba-tokent nem fogad el, és a csali elérése az éles írásokat felfüggeszti.
export const PROBE_TOKEN_TYPE = 'riftseal-probe-token/v1';

export class ProbeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ProbeError'; this.code = code; }
}

const hex = (b) => Buffer.from(b).toString('hex');

export const probeToken = ({ instanceId, ceilingProfileDigest }) => ({ type: PROBE_TOKEN_TYPE, instance_id: instanceId, ceiling_profile_digest: hex(ceilingProfileDigest) });

/** Az éles és a próbapéldány közös felfüggesztés-kapcsolója. */
export class Suspension {
  constructor() { this.suspended = false; this.reason = null; }
  suspend(reason) { this.suspended = true; this.reason = reason; }
}

/** A próbapéldány az élessel azonos plafon-profillal indul, különben elutasítva. */
export function checkProbeInstance(live, probe) {
  if (hex(live.ceilingProfileDigest) !== hex(probe.ceilingProfileDigest)) throw new ProbeError('E_PROBE_CEILING', 'a próbapéldány plafon-profil-hashe eltér az élesétől (MIP-MCP-17)');
}

/** @param broker { mode: 'live' | 'probe', instanceId, ceilingProfileDigest } */
export function checkProbeToken(broker, token) {
  if (broker.mode === 'live') {
    if (token) throw new ProbeError('E_PROBE_TOKEN_LIVE', 'az éles végrehajtó próba-tokent nem fogad el (MIP-MCP-21)');
    return;
  }
  if (!token || token.type !== PROBE_TOKEN_TYPE) throw new ProbeError('E_PROBE_TOKEN', 'a próbapéldány csak a saját típusú próba-tokennel fut (MIP-MCP-21)');
  if (token.instance_id !== broker.instanceId) throw new ProbeError('E_PROBE_TOKEN', 'a próba-token más példányhoz kötött (MIP-MCP-17)');
  if (token.ceiling_profile_digest !== hex(broker.ceilingProfileDigest)) throw new ProbeError('E_PROBE_TOKEN', 'a próba-token más plafon-profilhoz kötött (MIP-MCP-17)');
}
