// The executor side of interactive mode (MIP-UI-2, MIP-UI-4, MIP-UI-5, MIP-UI-6, MIP-UI-7): every interactive request is a separate
// binding, Permit and receipt; a comment goes out only with a mandate naming it (the pattern on the mandate `auto_permit_allowlist`),
// and the receipt `outcome` is the observed value; payment only with `native_stage`, two packages and two Permits with a stage
// boundary between them (the second package can be sealed only after the first is COMMITTED); the synchronous-wait held keeps the
// request until the decision and returns no fabricated content.
import { checkHeldResult } from '../adapter/mcp/outcome.js';

export class InteractiveError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'InteractiveError'; this.code = code; }
}

/** MIP-UI-4: the comment pattern by name in the mandate. */
export function commentAllowed(mandate, interactive) {
  if (interactive?.kind !== 'comment') return true;
  return (mandate.get('scope').get('auto_permit_allowlist') ?? []).includes(interactive.pattern);
}

/** MIP-UI-4, MIP-OBJ-39: the receipt outcome is the observed value; a fixed outcome (independent of observation) is an error. */
export function receiptOutcome(observed, written) {
  if (written !== observed) throw new InteractiveError('E_FIXED_OUTCOME', `the receipt outcome (${written}) is not the observed one (${observed}) (MIP-OBJ-39)`);
  return written;
}

/**
 * MIP-UI-5: the payment stages. @param o { nativeStage: bool } @returns { stages: ['authorize', 'capture'], next(stageIndex, firstState) }
 */
export function paymentPlan({ nativeStage }) {
  if (!nativeStage) throw new InteractiveError('E_UNSUPPORTED', 'payment without native_stage is not supported (MIP-UI-5)');
  return {
    stages: ['authorize', 'capture'],
    /** the second package can be sealed only after the first is COMMITTED (stage boundary) */
    canSealSecond: (firstState) => firstState === 'COMMITTED',
  };
}

/**
 * MIP-UI-6/7: synchronous-wait held. The request stays open until the decision; after it comes the real result or the held shape,
 * without fabricated content. @param decide () => Promise<{ approved: bool, result? }>
 */
export async function syncHeld(rpcId, heldId, decide) {
  const d = await decide();
  if (d.approved) return { jsonrpc: '2.0', id: rpcId, result: d.result };
  const held = { jsonrpc: '2.0', id: rpcId, result: { held: true, id: heldId, effect_after: 'stage_commit', body_available: false, ...(d.fabricate ?? {}) } };
  checkHeldResult(held);
  return held;
}
