// The MIP 1.2ao state transitions in a single data table: the package state machine (MIP-OBJ-33), the rules for a new Permit on
// the same package (MIP-PROTO-13) and the consume record states (MIP-OBJ-26, MIP-OBJ-34). Each row is allowed or forbidden; a
// forbidden row names an existing rejection code of the issuer (MIP-PROTO-8) or of the store. No new code: the table describes the
// behaviour that test/state-machine.test.js drives through the issuer and the store. The MIP 1.2ap MIP-OBJ-45 transition table is
// generated from this file (spec/mip/generator/statetable.py); test/state-machine.test.js also compares it to the MIP table (identity).

/** @typedef {{ id: string, machine: 'package' | 'binding' | 'record', from: string, event: string, to: string | null, allowed: boolean, code: string | null, rules: string[] }} Transition */

/** @type {ReadonlyArray<Transition>} */
export const TRANSITIONS = Object.freeze([
  // package (MIP-OBJ-33)
  { id: 'P1', machine: 'package', from: 'SEALED', event: 'the approvals are complete, the veto window has expired, the lease is at the head of the queue', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-5', 'MIP-PROTO-33'] },
  { id: 'P2', machine: 'package', from: 'ISSUED', event: 'activation of the Permit', to: 'PREPARED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-42'] },
  { id: 'P3', machine: 'package', from: 'PREPARED', event: 'the COMMITTED leaf is anchored', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'P4', machine: 'package', from: 'COMMITTED', event: 'new Permit for the committed binding', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'P5', machine: 'package', from: 'SEALED', event: 'veto assertion', to: 'VETOED', allowed: true, code: null, rules: ['MIP-OBJ-20', 'MIP-PROTO-5'] },
  { id: 'P6', machine: 'package', from: 'VETOED', event: 'Permit request', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-OBJ-33', 'MIP-PROTO-5'] },
  { id: 'P7', machine: 'package', from: 'SEALED', event: 'the first Permit request, if the `expires_at` leaves less time than `veto_window + lease_queue_max + margin`', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-PROTO-1', 'MIP-PROTO-8'] },
  { id: 'P10', machine: 'package', from: 'SEALED', event: 'Permit request after the package deadline − leeway', to: 'EXPIRED', allowed: false, code: 'E_EXPIRED', rules: ['MIP-OBJ-33', 'MIP-PROTO-4'] },
  { id: 'P8', machine: 'package', from: 'PREPARED', event: 'proven `wire_mismatch` (MIP-WIRE-8 evidence), new Permit before `not_after + anchor_grace`', to: 'SEALED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-WIRE-8'] },
  { id: 'P9', machine: 'package', from: 'PREPARED', event: 'rollback for another reason (`cas_conflict`, manual), new Permit before `not_after + anchor_grace`', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  // binding (MIP-PROTO-13)
  { id: 'B1', machine: 'binding', from: 'REJECTED (other reason, without evidence)', event: 'new Permit before `not_after + anchor_grace`', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B2', machine: 'binding', from: 'REJECTED (other reason, without evidence)', event: 'new Permit after `not_after + anchor_grace`', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B3', machine: 'binding', from: 'RECONCILING', event: 'new Permit without human resolution, even after `not_after + anchor_grace`', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'B4', machine: 'binding', from: 'held by jti1', event: 'the attempt of jti2 on the held binding', to: 'REJECTED store_conflict', allowed: false, code: 'store_conflict', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B5', machine: 'binding', from: 'REJECTED store_conflict (jti2)', event: 'anchoring', to: 'jti2 revoked', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'B6', machine: 'binding', from: 'COMMITTED (on record), the store is lost, the Permit has expired', event: 'new Permit from an empty successor store', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-PROTO-13', 'MIP-PROTO-43'] },
  // consume record (MIP-OBJ-26, MIP-OBJ-34)
  { id: 'R1', machine: 'record', from: 'ATTEMPTED', event: 'the effect is observed', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-11'] },
  { id: 'R2', machine: 'record', from: 'ATTEMPTED', event: 'the target check failed', to: 'REJECTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-OBJ-26'] },
  { id: 'R3', machine: 'record', from: 'ATTEMPTED', event: 'the result is unknown', to: 'RECONCILING', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-12'] },
  { id: 'R4', machine: 'record', from: 'COMMITTED', event: 'rejection', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R5', machine: 'record', from: 'REJECTED', event: 'commit', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R6', machine: 'record', from: 'RECONCILING', event: 'resolution without a human', to: null, allowed: false, code: 'E_HUMAN_REQUIRED', rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R7', machine: 'record', from: 'RECONCILING', event: 'human resolution', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R8', machine: 'record', from: 'any state of the jti', event: 'a second ATTEMPTED of the same jti', to: null, allowed: false, code: 'E_REPLAY', rules: ['MIP-OBJ-26', 'MIP-PROTO-11'] },
]);

/** The only backward package transition (MIP-OBJ-33): PREPARED → SEALED, only on a proven wire_mismatch. */
export const BACKWARD = Object.freeze(TRANSITIONS.filter((t) => t.machine === 'package' && t.allowed && t.from === 'PREPARED' && t.to === 'SEALED'));
