// Reads the deterministic CBOR form of the SealRequest (MIP 1.2ap U-85, 2.1 "SealRequest" table, MIP-SEAL-17) into the input of
// the sealer's preSeal. The eight fields are mandatory (the 2.1 row); an unknown or missing field, and a forbidden
// `requested_decision` / `id_assignment` / `kind` value is a structured error (E_SEAL_REJECTED, `rule: MIP-SEAL-17`). `package`
// holds the EffectPackage fields of the sealPackage input: `bindings`, `policy_digest`, `mandate_digest`, `workload_id`,
// `executor_id`, `expires_at`, `commitments` ([{`path`, `value`}]), and optionally `tool_schema_digest`, `translators`.
import { decode } from '../cbor.js';
import { PreSealError } from './errors.js';

export const SEAL_REQUEST_FIELDS = Object.freeze(['package', 'reads', 'target', 'steps', 'diff', 'frames', 'predicates', 'requested_decision']);
const PACKAGE_REQUIRED = ['bindings', 'policy_digest', 'mandate_digest', 'workload_id', 'executor_id', 'expires_at', 'commitments'];
const PACKAGE_OPTIONAL = ['tool_schema_digest', 'translators'];

const fail = (path, msg) => { throw new PreSealError('MIP-SEAL-17', path, msg); };
const obj = (m) => (m instanceof Map ? Object.fromEntries(m) : m);

function exact(m, keys, optional, path) {
  if (!(m instanceof Map)) fail(path, 'not a map');
  for (const k of m.keys()) if (!keys.includes(k) && !optional.includes(k)) fail(`${path}.${String(k)}`, 'field outside the 2.1 SealRequest row');
  for (const k of keys) if (!m.has(k)) fail(`${path}.${k}`, 'missing field');
}

/** @returns the preSeal request ({ package: sealPackage input, reads, target, steps, diff, frames, predicates, requestedDecision }) */
export function sealRequestFromCbor(bytes) {
  const m = bytes instanceof Map ? bytes : decode(bytes);
  exact(m, SEAL_REQUEST_FIELDS, [], '$');
  const p = m.get('package');
  exact(p, PACKAGE_REQUIRED, PACKAGE_OPTIONAL, '$.package');
  if (!['auto', 'approve'].includes(m.get('requested_decision'))) fail('$.requested_decision', 'requested_decision ∈ {auto, approve}');
  for (const [i, s] of m.get('steps').entries()) {
    if (s.has('id_assignment') && !['server', 'client'].includes(s.get('id_assignment'))) fail(`$.steps[${i}].id_assignment`, 'id_assignment ∈ {server, client}');
  }
  // semakor-1 (U-218, MIP-WIRE-3): `frames` is an array of frame maps; a request binding without a frame is refused by preSeal, first
  if (!Array.isArray(m.get('frames')) || !m.get('frames').every((f) => f instanceof Map)) fail('$.frames', 'an array of frames ({kind, raw, binding_index})');
  for (const [i, f] of m.get('frames').entries()) {
    if (!['mcp', 'http'].includes(f.get('kind'))) fail(`$.frames[${i}].kind`, 'kind ∈ {mcp, http}');
  }
  return {
    package: {
      bindings: p.get('bindings'), policyDigest: p.get('policy_digest'), mandateDigest: p.get('mandate_digest'), workloadId: p.get('workload_id'),
      executorId: p.get('executor_id'), expiresAt: p.get('expires_at'), commitments: p.get('commitments').map((c) => ({ path: c.get('path'), value: c.get('value') })),
      ...(p.has('tool_schema_digest') ? { toolSchemaDigest: p.get('tool_schema_digest') } : {}), ...(p.has('translators') ? { translators: p.get('translators') } : {}),
    },
    reads: m.get('reads').map(obj), target: obj(m.get('target')),
    steps: m.get('steps').map((s) => ({ ...obj(s) })),
    diff: { files: (m.get('diff').get('files') ?? []).map((f) => ({ ...obj(f), ...(f.has('symlink_target') ? { symlinkTarget: f.get('symlink_target') } : {}) })) },
    frames: m.get('frames').map((f) => ({ kind: f.get('kind'), raw: f.get('raw'), bindingIndex: f.get('binding_index') })),
    predicates: m.get('predicates'), requestedDecision: m.get('requested_decision'),
  };
}
