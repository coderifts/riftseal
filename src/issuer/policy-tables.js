// Disjointness of the policy's three classification tables (MIP-SEAL-18): across the `read_operations`, `inference_allowlist` and
// interactive pattern (`interactive_patterns`) tables the same (host, route template) cannot appear in two tables, and a model
// provider host (the hosts of the `inference_allowlist` entries and of the policy `model_provider_hosts` list) may appear only in
// `inference_allowlist`. On violation loading the policy is rejected (src/issuer/issuer.js), and the broker does not accept such a
// policy either (src/broker/broker.js). The host and route template of an interactive pattern are the element's `host` /
// `route_template` fields (the 2.1 element description, MIP 1.2aq U-142).

/** The (host, route template) key of a row; also for the old array form of `read_operations` ([host, method, template]). */
function rowOf(x) {
  if (x instanceof Map) return { host: x.get('host'), route: x.get('route_template') };
  if (Array.isArray(x)) return { host: x[0], route: x[2] };
  return { host: undefined, route: undefined };
}

const keyOf = (r) => `${String(r.host).toLowerCase()} ${r.route}`;
const rows = (policy, field) => (policy.get(field) ?? []).map(rowOf).filter((r) => typeof r.host === 'string');

/** @returns [{ rule, cls, detail }] (empty: the tables are disjoint) */
export function seal18Issues(policy) {
  const read = rows(policy, 'read_operations');
  const inference = rows(policy, 'inference_allowlist');
  const interactive = rows(policy, 'interactive_patterns');
  const out = [];
  const overlap = (a, b, cls, la, lb) => {
    const keys = new Set(a.filter((r) => typeof r.route === 'string').map(keyOf));
    for (const r of b) {
      if (typeof r.route === 'string' && keys.has(keyOf(r))) out.push({ rule: 'MIP-SEAL-18', cls, detail: `(${r.host}, ${r.route}) is in both the ${la} and the ${lb} table` });
    }
  };
  overlap(read, inference, 'read_inference', 'read_operations', 'inference_allowlist');
  overlap(read, interactive, 'read_interactive', 'read_operations', 'interactive_patterns');
  overlap(inference, interactive, 'inference_interactive', 'inference_allowlist', 'interactive_patterns');
  // MIP 1.2aq U-159: the model provider hosts are `inference_allowlist` and the policy's optional `model_provider_hosts` list
  const providers = new Set([...inference.map((r) => String(r.host).toLowerCase()), ...(policy.get('model_provider_hosts') ?? []).map((h) => String(h).toLowerCase())]);
  for (const [list, field, cls] of [[interactive, 'interactive_patterns', 'provider_host_interactive'], [read, 'read_operations', 'provider_host_read']]) {
    for (const r of list) {
      if (providers.has(String(r.host).toLowerCase())) out.push({ rule: 'MIP-SEAL-18', cls, detail: `the model provider host (${r.host}) is in the ${field} table` });
    }
  }
  return out;
}
