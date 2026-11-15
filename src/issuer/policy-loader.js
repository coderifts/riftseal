// The policy loader: the four MIP-SEAL-30 syntactic prohibitions on the cedar-wasm `policyToJson` JSON AST (not on the text), and
// the two timing invariants (MIP-PROTO-1, MIP-PROTO-2, MIP-PROTO-3).
import { loadCedar } from './cedar.js';

/** MIP-SEAL-30 (a): the closed list of `context` attributes introduced as time fields in the policy. */
export const TIME_FIELDS = Object.freeze(['time', 'now', 'timestamp', 'current_time', 'request_time']);
/** The entity types of the issuer Cedar request (the request entity list, MIP-SEAL-30 (b)). */
export const REQUEST_ENTITY_TYPES = Object.freeze(['Workload', 'Action', 'Target']);

export class PolicyLoadError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'PolicyLoadError';
    this.code = code;
  }
}

function walk(node, visit) {
  if (Array.isArray(node)) { node.forEach((n) => walk(n, visit)); return; }
  if (!node || typeof node !== 'object') return;
  visit(node);
  for (const v of Object.values(node)) walk(v, visit);
}

function scopeEntities(c) {
  if (!c || typeof c !== 'object') return [];
  if (c.slot) throw new PolicyLoadError('E_SEAL30_EXTERNAL_ENTITY', `template slot (${c.slot}) in the scope (MIP-SEAL-30 (b))`);
  const out = [];
  if (c.entity) out.push(c.entity);
  if (Array.isArray(c.entities)) out.push(...c.entities);
  return out;
}

function checkPolicyJson(json, types) {
  const literals = [];
  for (const part of ['principal', 'action', 'resource']) literals.push(...scopeEntities(json[part]));
  walk(json.conditions, (n) => {
    const dot = n['.'];
    if (dot && dot.left?.Var === 'context' && TIME_FIELDS.includes(dot.attr)) {
      throw new PolicyLoadError('E_SEAL30_NONDETERMINISTIC', `runtime-dependent time field: context.${dot.attr} (MIP-SEAL-30 (a))`);
    }
    const has = n.has;
    if (has && has.left?.Var === 'context' && TIME_FIELDS.includes(has.attr)) {
      throw new PolicyLoadError('E_SEAL30_NONDETERMINISTIC', `runtime-dependent time field: context has ${has.attr} (MIP-SEAL-30 (a))`);
    }
    if (n.Slot) throw new PolicyLoadError('E_SEAL30_EXTERNAL_ENTITY', `template slot in the condition (${n.Slot}, MIP-SEAL-30 (b))`);
    if (n.__entity) literals.push(n.__entity);
  });
  for (const e of literals) {
    if (!types.includes(e.type)) throw new PolicyLoadError('E_SEAL30_EXTERNAL_ENTITY', `entity reference outside the request entity list: ${e.type}::"${e.id}" (MIP-SEAL-30 (b))`);
  }
}

const scopeKey = (j) => JSON.stringify([j.principal, j.action, j.resource]);

/**
 * Loads the policy set. Input: the policy `cedar_policy` text, or a cedar-wasm PolicySet object
 * ({ staticPolicies, templates, templateLinks }). Output: the JSON AST of the static policies; PolicyLoadError on error.
 */
export function loadPolicySet(input, { requestEntityTypes = REQUEST_ENTITY_TYPES } = {}) {
  const cedar = loadCedar();
  let text = input;
  if (typeof input !== 'string') {
    const hasRefs = (input.templates && Object.keys(input.templates).length) || (input.templateLinks && input.templateLinks.length);
    if (hasRefs) throw new PolicyLoadError('E_SEAL30_REFERENCE', 'policy-set level reference (template, template-link; MIP-SEAL-30 (c))');
    text = input.staticPolicies ?? '';
    if (typeof text !== 'string') throw new PolicyLoadError('E_CEDAR_PARSE', 'staticPolicies must be Cedar text');
  }
  const parts = cedar.policySetTextToParts(text);
  if (parts.type !== 'success') throw new PolicyLoadError('E_CEDAR_PARSE', parts.errors.map((e) => e.message).join('; '));
  if (parts.policy_templates.length) throw new PolicyLoadError('E_SEAL30_EXTERNAL_ENTITY', 'template slot (?principal, ?resource) in the policy set (MIP-SEAL-30 (b))');
  const asts = parts.policies.map((p) => {
    const r = cedar.policyToJson(p);
    if (r.type !== 'success') throw new PolicyLoadError('E_CEDAR_PARSE', r.errors.map((e) => e.message).join('; '));
    checkPolicyJson(r.json, requestEntityTypes);
    return r.json;
  });
  const forbids = new Set(asts.filter((j) => j.effect === 'forbid').map(scopeKey));
  for (const j of asts) {
    if (j.effect === 'permit' && forbids.has(scopeKey(j))) throw new PolicyLoadError('E_SEAL30_PERMIT_OVERRIDE', 'permit for the same scope as a forbid (MIP-SEAL-30 (d))');
  }
  return { text, asts };
}

/**
 * MIP-PROTO-1 and MIP-PROTO-2: `veto_window + lease_queue_max + margin < package_deadline − decision_at` and
 * `lease_queue_max + margin < not_after − issued_at`; a conflicting configuration is rejected (MIP-PROTO-3).
 * @param t { vetoWindow, leaseQueueMax, margin, packageDeadline (from decision_at), permitTtl }
 */
export function checkTiming(t) {
  for (const k of ['vetoWindow', 'leaseQueueMax', 'margin', 'packageDeadline', 'permitTtl']) {
    if (!Number.isSafeInteger(t[k]) || t[k] < 0) throw new PolicyLoadError('E_TIMING', `${k} must be a non-negative integer number of seconds`);
  }
  if (!(t.vetoWindow + t.leaseQueueMax + t.margin < t.packageDeadline)) throw new PolicyLoadError('E_TIMING', 'veto_window + lease_queue_max + margin < package_deadline − decision_at does not hold (MIP-PROTO-1)');
  if (!(t.leaseQueueMax + t.margin < t.permitTtl)) throw new PolicyLoadError('E_TIMING', 'lease_queue_max + margin < not_after − issued_at does not hold (MIP-PROTO-2)');
  return true;
}

/** The Cedar decision for the request (on the loaded text); both forbid and no match give deny. */
export function evaluate(policyText, { principal, action, resource, context = {} }) {
  const r = loadCedar().isAuthorized({
    principal, action, resource, context, policies: { staticPolicies: policyText }, entities: [],
  });
  if (r.type !== 'success') return 'deny';
  return r.response.decision === 'allow' ? 'allow' : 'deny';
}
