// Az interaktív mód végrehajtói oldala (MIP-UI-2, MIP-UI-4, MIP-UI-5, MIP-UI-6, MIP-UI-7): minden interaktív kérés külön kötés,
// Permit és receipt; a komment csak név szerinti mandátummal megy ki (a minta a mandátum `auto_permit_allowlist`-jén), és a
// receipt `outcome`-ja a megfigyelt érték; fizetés csak `native_stage`-dzsel, két csomaggal és két Permittel, köztük szakaszhatárral
// (a második csomag csak az első COMMITTED-je után zárható); a szinkron-várakozó held a döntésig tartja a kérést, és kitalált
// tartalmat nem ad.
import { checkHeldResult } from '../adapter/mcp/outcome.js';

export class InteractiveError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'InteractiveError'; this.code = code; }
}

/** MIP-UI-4: a komment-minta név szerint a mandátumban. */
export function commentAllowed(mandate, interactive) {
  if (interactive?.kind !== 'comment') return true;
  return (mandate.get('scope').get('auto_permit_allowlist') ?? []).includes(interactive.pattern);
}

/** MIP-UI-4, MIP-OBJ-39: a receipt outcome-ja a megfigyelt érték; a rögzített (megfigyeléstől független) outcome hiba. */
export function receiptOutcome(observed, written) {
  if (written !== observed) throw new InteractiveError('E_FIXED_OUTCOME', `a receipt outcome-ja (${written}) nem a megfigyelt (${observed}) (MIP-OBJ-39)`);
  return written;
}

/**
 * MIP-UI-5: a fizetés szakaszai. @param o { nativeStage: bool } @returns { stages: ['authorize', 'capture'], next(stageIndex, firstState) }
 */
export function paymentPlan({ nativeStage }) {
  if (!nativeStage) throw new InteractiveError('E_UNSUPPORTED', 'fizetés native_stage nélkül nem támogatott (MIP-UI-5)');
  return {
    stages: ['authorize', 'capture'],
    /** a második csomag csak az első COMMITTED-je után zárható (szakaszhatár) */
    canSealSecond: (firstState) => firstState === 'COMMITTED',
  };
}

/**
 * MIP-UI-6/7: szinkron-várakozó held. A döntésig a kérés nyitva marad; a döntés után a valódi eredmény vagy a held-alak jön, kitalált
 * tartalom nélkül. @param decide () => Promise<{ approved: bool, result? }>
 */
export async function syncHeld(rpcId, heldId, decide) {
  const d = await decide();
  if (d.approved) return { jsonrpc: '2.0', id: rpcId, result: d.result };
  const held = { jsonrpc: '2.0', id: rpcId, result: { held: true, id: heldId, effect_after: 'stage_commit', body_available: false, ...(d.fabricate ?? {}) } };
  checkHeldResult(held);
  return held;
}
