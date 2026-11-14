// A MIP 1.2ao állapotátmenetei egyetlen adattáblában: a csomag állapotgépe (MIP-OBJ-33), az új Permit szabályai ugyanarra a
// csomagra (MIP-PROTO-13) és a fogyasztási rekord állapotai (MIP-OBJ-26, MIP-OBJ-34). Minden sor megengedett vagy tiltott; a
// tiltott sor a kibocsátó (MIP-PROTO-8) vagy a tár meglévő elutasító kódját nevezi. Új kód nincs: a tábla azt a viselkedést írja
// le, amelyet a test/state-machine.test.js a kibocsátón és a táron végighajt.

/** @typedef {{ id: string, machine: 'package' | 'binding' | 'record', from: string, event: string, to: string | null, allowed: boolean, code: string | null, rules: string[] }} Transition */

/** @type {ReadonlyArray<Transition>} */
export const TRANSITIONS = Object.freeze([
  // package (MIP-OBJ-33)
  { id: 'P1', machine: 'package', from: 'SEALED', event: 'approvals satisfied, veto window over, lease head', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-5', 'MIP-PROTO-33'] },
  { id: 'P2', machine: 'package', from: 'ISSUED', event: 'activation of the Permit', to: 'PREPARED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-42'] },
  { id: 'P3', machine: 'package', from: 'PREPARED', event: 'COMMITTED leaf anchored', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'P4', machine: 'package', from: 'COMMITTED', event: 'new Permit on the committed binding', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'P5', machine: 'package', from: 'SEALED', event: 'veto assertion', to: 'VETOED', allowed: true, code: null, rules: ['MIP-OBJ-20', 'MIP-PROTO-5'] },
  { id: 'P6', machine: 'package', from: 'VETOED', event: 'Permit request', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-OBJ-33', 'MIP-PROTO-5'] },
  { id: 'P7', machine: 'package', from: 'SEALED', event: 'first Permit request whose expires_at leaves less than veto_window + lease_queue_max + margin', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-PROTO-1', 'MIP-PROTO-8'] },
  { id: 'P10', machine: 'package', from: 'SEALED', event: 'Permit request after the package deadline minus the leeway', to: 'EXPIRED', allowed: false, code: 'E_EXPIRED', rules: ['MIP-OBJ-33', 'MIP-PROTO-4'] },
  { id: 'P8', machine: 'package', from: 'PREPARED', event: 'proven wire_mismatch (MIP-WIRE-8 evidence), new Permit before not_after + anchor_grace', to: 'SEALED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-WIRE-8'] },
  { id: 'P9', machine: 'package', from: 'PREPARED', event: 'rollback for another reason (cas_conflict, manual), new Permit before not_after + anchor_grace', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  // binding (MIP-PROTO-13)
  { id: 'B1', machine: 'binding', from: 'REJECTED (other reason, no evidence)', event: 'new Permit before not_after + anchor_grace', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B2', machine: 'binding', from: 'REJECTED (other reason, no evidence)', event: 'new Permit after not_after + anchor_grace', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B3', machine: 'binding', from: 'RECONCILING', event: 'new Permit, also after not_after + anchor_grace, without human resolution', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'B4', machine: 'binding', from: 'held by jti1', event: 'jti2 attempt on the held binding', to: 'REJECTED store_conflict', allowed: false, code: 'store_conflict', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B5', machine: 'binding', from: 'REJECTED store_conflict (jti2)', event: 'anchoring', to: 'jti2 revoked', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'B6', machine: 'binding', from: 'COMMITTED (registry), store lost, Permit expired', event: 'new Permit from an empty successor store', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-PROTO-13', 'MIP-PROTO-43'] },
  // consume record (MIP-OBJ-26, MIP-OBJ-34)
  { id: 'R1', machine: 'record', from: 'ATTEMPTED', event: 'effect observed', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-11'] },
  { id: 'R2', machine: 'record', from: 'ATTEMPTED', event: 'target check failed', to: 'REJECTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-OBJ-26'] },
  { id: 'R3', machine: 'record', from: 'ATTEMPTED', event: 'outcome unknown', to: 'RECONCILING', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-12'] },
  { id: 'R4', machine: 'record', from: 'COMMITTED', event: 'reject', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R5', machine: 'record', from: 'REJECTED', event: 'commit', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R6', machine: 'record', from: 'RECONCILING', event: 'resolution without a human', to: null, allowed: false, code: 'E_HUMAN_REQUIRED', rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R7', machine: 'record', from: 'RECONCILING', event: 'human resolution', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R8', machine: 'record', from: 'any state of the jti', event: 'second ATTEMPTED of the same jti', to: null, allowed: false, code: 'E_REPLAY', rules: ['MIP-OBJ-26', 'MIP-PROTO-11'] },
]);

/** Az egyetlen visszafelé csomag-átmenet (MIP-OBJ-33): PREPARED → SEALED, kizárólag bizonyított wire_mismatch-re. */
export const BACKWARD = Object.freeze(TRANSITIONS.filter((t) => t.machine === 'package' && t.allowed && t.from === 'PREPARED' && t.to === 'SEALED'));
