// Context rules of the pre-seal checker: classification (MIP-OBJ-35: every read source and the target carries a label from
// the policy's closed `classification_labels` list; MIP-SEAL-15/16: a read source with higher classification → STEP_UP, no
// automatic Permit), the placeholder and handle pattern (MIP-SEAL-19: mandatory stage boundary), and `id_assignment: server`
// (MIP-SEAL-20: the creating call is a separate package; a dependent package with an unresolved placeholder is not SEALED, the
// caller supplies the resolution from the previous receipt or the outbox). Label order is list order (lowest to highest);
// the MIP does not fix this (1.2ap).
import { HANDLE_PREFIX } from '../broker/handles.js';
import { PreSealError } from './errors.js';

const policyGet = (policy, k) => (policy instanceof Map ? policy.get(k) : policy?.[k]);

/** @returns { sinkViolations: [read source id] } */
export function checkClassification({ reads = [], target }, policy) {
  const labels = policyGet(policy, 'classification_labels') ?? [];
  const rank = (c, path) => {
    if (typeof c !== 'string') throw new PreSealError('MIP-OBJ-35', path, 'missing `classification` label');
    const r = labels.indexOf(c);
    if (r < 0) throw new PreSealError('MIP-OBJ-35', path, `label outside the policy's closed list: ${JSON.stringify(c)}`);
    return r;
  };
  const t = rank(target?.classification, '$.target.classification');
  const ranks = reads.map((r, i) => rank(r.classification, `$.reads[${i}].classification`));
  return { sinkViolations: reads.filter((_, i) => ranks[i] > t).map((r) => r.id) };
}

const PLACEHOLDER = new RegExp(`${HANDLE_PREFIX}[A-Za-z0-9_-]+|\\{\\{[^{}]+\\}\\}|\\$\\{[^{}]+\\}`, 'g');

/** Placeholder and handle patterns found in strings (keys included). */
export function placeholdersIn(value, out = new Set()) {
  if (typeof value === 'string') { for (const m of value.match(PLACEHOLDER) ?? []) out.add(m); return out; }
  if (Array.isArray(value)) { value.forEach((v) => placeholdersIn(v, out)); return out; }
  if (value && typeof value === 'object' && !(value instanceof Uint8Array)) {
    for (const [k, v] of value instanceof Map ? value : Object.entries(value)) { placeholdersIn(k, out); placeholdersIn(v, out); }
  }
  return out;
}

/** MIP-SEAL-20: `steps[i]` = { creates?, id_assignment?, uses? } per binding. */
export function checkServerIds(steps = []) {
  const created = new Map();
  steps.forEach((s, i) => { if (s?.id_assignment === 'server' && s.creates) created.set(s.creates, i); });
  steps.forEach((s, i) => {
    for (const u of s?.uses ?? []) {
      if (created.has(u)) {
        throw new PreSealError('MIP-SEAL-20', `$.steps[${i}].uses`, `the call that creates the server-side id of ${JSON.stringify(u)} (steps[${created.get(u)}]) is in the same package: a separate package with a stage boundary is required`);
      }
    }
  });
}

/**
 * MIP-SEAL-19 / MIP-SEAL-20: a placeholder in the content of a dependent step (one with `uses`) is not SEALED; the error
 * message says whether a resolution exists (`resolved`: placeholder → server-side id, from the previous receipt or the outbox).
 */
export function checkDependentPlaceholders(steps = [], contentByBinding = [], resolved = new Map()) {
  steps.forEach((s, i) => {
    if (!s?.uses?.length) return;
    for (const p of placeholdersIn(contentByBinding[i] ?? [])) {
      const hint = resolved.has(p) ? `resolution available (${JSON.stringify(resolved.get(p))}): seal with the server-side id` : 'unresolved: no previous receipt or outbox entry';
      throw new PreSealError('MIP-SEAL-20', `$.steps[${i}]`, `the dependent package carries a placeholder handle instead of the server-side id (${p}); ${hint}`);
    }
  });
}
