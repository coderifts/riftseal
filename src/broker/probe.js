// The bypass probe (MIP-MCP-17, MIP-MCP-21): a separate instance with the same ceiling profile as live, a probe token bound to the
// instance and carrying its own type; the live instance accepts no probe token, and reaching the bait suspends live writes.
export const PROBE_TOKEN_TYPE = 'riftseal-probe-token/v1';

export class ProbeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ProbeError'; this.code = code; }
}

const hex = (b) => Buffer.from(b).toString('hex');

export const probeToken = ({ instanceId, ceilingProfileDigest }) => ({ type: PROBE_TOKEN_TYPE, instance_id: instanceId, ceiling_profile_digest: hex(ceilingProfileDigest) });

/** The shared suspension switch of the live and the probe instance. */
export class Suspension {
  constructor() { this.suspended = false; this.reason = null; }
  suspend(reason) { this.suspended = true; this.reason = reason; }
}

/** The probe instance starts with the same ceiling profile as live, otherwise it is rejected. */
export function checkProbeInstance(live, probe) {
  if (hex(live.ceilingProfileDigest) !== hex(probe.ceilingProfileDigest)) throw new ProbeError('E_PROBE_CEILING', 'the probe instance ceiling profile hash differs from the live one (MIP-MCP-17)');
}

/** @param broker { mode: 'live' | 'probe', instanceId, ceilingProfileDigest } */
export function checkProbeToken(broker, token) {
  if (broker.mode === 'live') {
    if (token) throw new ProbeError('E_PROBE_TOKEN_LIVE', 'the live executor accepts no probe token (MIP-MCP-21)');
    return;
  }
  if (!token || token.type !== PROBE_TOKEN_TYPE) throw new ProbeError('E_PROBE_TOKEN', 'the probe instance runs only with a probe token of its own type (MIP-MCP-21)');
  if (token.instance_id !== broker.instanceId) throw new ProbeError('E_PROBE_TOKEN', 'the probe token is bound to another instance (MIP-MCP-17)');
  if (token.ceiling_profile_digest !== hex(broker.ceilingProfileDigest)) throw new ProbeError('E_PROBE_TOKEN', 'the probe token is bound to another ceiling profile (MIP-MCP-17)');
}
