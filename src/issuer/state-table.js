// The MIP 1.2ao state transitions in a single data table: the package state machine (MIP-OBJ-33), the rules for a new Permit on
// the same package (MIP-PROTO-13) and the consume record states (MIP-OBJ-26, MIP-OBJ-34). Each row is allowed or forbidden; a
// forbidden row names an existing rejection code of the issuer (MIP-PROTO-8) or of the store. No new code: the table describes the
// behaviour that test/state-machine.test.js drives through the issuer and the store. The MIP 1.2ap MIP-OBJ-45 transition table is
// generated from this file (spec/mip/generator/statetable.py); test/state-machine.test.js also compares it to the MIP table (identity).

/** @typedef {{ id: string, machine: 'package' | 'binding' | 'record', from: string, event: string, to: string | null, allowed: boolean, code: string | null, rules: string[] }} Transition */

/** @type {ReadonlyArray<Transition>} */
export const TRANSITIONS = Object.freeze([
  // package (MIP-OBJ-33)
  { id: 'P1', machine: 'package', from: 'SEALED', event: 'a jóváhagyások teljesek, a vétóablak lejárt, a lease a sor élén', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-5', 'MIP-PROTO-33'] },
  { id: 'P2', machine: 'package', from: 'ISSUED', event: 'a Permit aktiválása', to: 'PREPARED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-42'] },
  { id: 'P3', machine: 'package', from: 'PREPARED', event: 'a COMMITTED levél horgonyozva', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'P4', machine: 'package', from: 'COMMITTED', event: 'új Permit a véglegesített kötésre', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'P5', machine: 'package', from: 'SEALED', event: 'vétó-assertion', to: 'VETOED', allowed: true, code: null, rules: ['MIP-OBJ-20', 'MIP-PROTO-5'] },
  { id: 'P6', machine: 'package', from: 'VETOED', event: 'Permit-kérés', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-OBJ-33', 'MIP-PROTO-5'] },
  { id: 'P7', machine: 'package', from: 'SEALED', event: 'az első Permit-kérés, ha az `expires_at` kevesebb időt hagy, mint `veto_window + lease_queue_max + margin`', to: null, allowed: false, code: 'E_PRECONDITION_FAILED', rules: ['MIP-PROTO-1', 'MIP-PROTO-8'] },
  { id: 'P10', machine: 'package', from: 'SEALED', event: 'Permit-kérés a csomag határideje − leeway után', to: 'EXPIRED', allowed: false, code: 'E_EXPIRED', rules: ['MIP-OBJ-33', 'MIP-PROTO-4'] },
  { id: 'P8', machine: 'package', from: 'PREPARED', event: 'bizonyított `wire_mismatch` (MIP-WIRE-8 bizonyíték), új Permit a `not_after + anchor_grace` előtt', to: 'SEALED', allowed: true, code: null, rules: ['MIP-OBJ-33', 'MIP-PROTO-13', 'MIP-WIRE-8'] },
  { id: 'P9', machine: 'package', from: 'PREPARED', event: 'visszagörgetés más okból (`cas_conflict`, kézi), új Permit a `not_after + anchor_grace` előtt', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  // binding (MIP-PROTO-13)
  { id: 'B1', machine: 'binding', from: 'REJECTED (más ok, bizonyíték nélkül)', event: 'új Permit a `not_after + anchor_grace` előtt', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B2', machine: 'binding', from: 'REJECTED (más ok, bizonyíték nélkül)', event: 'új Permit a `not_after + anchor_grace` után', to: 'ISSUED', allowed: true, code: null, rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B3', machine: 'binding', from: 'RECONCILING', event: 'új Permit emberi feloldás nélkül, a `not_after + anchor_grace` után is', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-OBJ-33', 'MIP-PROTO-13'] },
  { id: 'B4', machine: 'binding', from: 'a jti1 tartja', event: 'a jti2 kísérlete a tartott kötésre', to: 'REJECTED store_conflict', allowed: false, code: 'store_conflict', rules: ['MIP-OBJ-26', 'MIP-PROTO-13'] },
  { id: 'B5', machine: 'binding', from: 'REJECTED store_conflict (jti2)', event: 'horgonyzás', to: 'jti2 revoked', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-PROTO-44'] },
  { id: 'B6', machine: 'binding', from: 'COMMITTED (nyilvántartás), a tár elveszett, a Permit lejárt', event: 'új Permit üres utód-tárból', to: null, allowed: false, code: 'E_BINDING_HELD', rules: ['MIP-PROTO-13', 'MIP-PROTO-43'] },
  // consume record (MIP-OBJ-26, MIP-OBJ-34)
  { id: 'R1', machine: 'record', from: 'ATTEMPTED', event: 'a hatás megfigyelve', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-11'] },
  { id: 'R2', machine: 'record', from: 'ATTEMPTED', event: 'a célellenőrzés bukott', to: 'REJECTED', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-OBJ-26'] },
  { id: 'R3', machine: 'record', from: 'ATTEMPTED', event: 'a kimenet ismeretlen', to: 'RECONCILING', allowed: true, code: null, rules: ['MIP-OBJ-34', 'MIP-PROTO-12'] },
  { id: 'R4', machine: 'record', from: 'COMMITTED', event: 'elutasítás', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R5', machine: 'record', from: 'REJECTED', event: 'véglegesítés', to: null, allowed: false, code: 'E_STATE', rules: ['MIP-OBJ-26'] },
  { id: 'R6', machine: 'record', from: 'RECONCILING', event: 'feloldás ember nélkül', to: null, allowed: false, code: 'E_HUMAN_REQUIRED', rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R7', machine: 'record', from: 'RECONCILING', event: 'emberi feloldás', to: 'COMMITTED', allowed: true, code: null, rules: ['MIP-PROTO-13', 'MIP-GIT-3'] },
  { id: 'R8', machine: 'record', from: 'a jti bármely állapota', event: 'ugyanazon jti második ATTEMPTED-je', to: null, allowed: false, code: 'E_REPLAY', rules: ['MIP-OBJ-26', 'MIP-PROTO-11'] },
]);

/** The only backward package transition (MIP-OBJ-33): PREPARED → SEALED, only on a proven wire_mismatch. */
export const BACKWARD = Object.freeze(TRANSITIONS.filter((t) => t.machine === 'package' && t.allowed && t.from === 'PREPARED' && t.to === 'SEALED'));
