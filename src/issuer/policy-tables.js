// A policy három besorolási táblájának diszjunkciója (MIP-SEAL-18): a `read_operations`, az `inference_allowlist` és az interaktív
// minták (`interactive_patterns`) táblájában ugyanaz a (host, útvonal-sablon) nem állhat két táblában, és a modell-szolgáltató
// hosztja (az `inference_allowlist` bejegyzéseinek és a policy `model_provider_hosts` listájának hosztja) csak az
// `inference_allowlist`-ben állhat. A sértésnél a policy betöltése elutasítva (src/issuer/issuer.js), és a broker sem fogad el ilyen
// policyt (src/broker/broker.js). Az interaktív minta hosztja és útvonal-sablonja az elem `host` / `route_template` mezője (a 2.1
// elem-leírása, MIP 1.2aq U-142).

/** A sor (host, útvonal-sablon) kulcsa; a `read_operations` régi tömb-alakja ([host, metódus, sablon]) is. */
function rowOf(x) {
  if (x instanceof Map) return { host: x.get('host'), route: x.get('route_template') };
  if (Array.isArray(x)) return { host: x[0], route: x[2] };
  return { host: undefined, route: undefined };
}

const keyOf = (r) => `${String(r.host).toLowerCase()} ${r.route}`;
const rows = (policy, field) => (policy.get(field) ?? []).map(rowOf).filter((r) => typeof r.host === 'string');

/** @returns [{ rule, cls, detail }] (üres: a táblák diszjunktak) */
export function seal18Issues(policy) {
  const read = rows(policy, 'read_operations');
  const inference = rows(policy, 'inference_allowlist');
  const interactive = rows(policy, 'interactive_patterns');
  const out = [];
  const overlap = (a, b, cls, la, lb) => {
    const keys = new Set(a.filter((r) => typeof r.route === 'string').map(keyOf));
    for (const r of b) {
      if (typeof r.route === 'string' && keys.has(keyOf(r))) out.push({ rule: 'MIP-SEAL-18', cls, detail: `(${r.host}, ${r.route}) a ${la} és a ${lb} táblában is` });
    }
  };
  overlap(read, inference, 'read_inference', 'read_operations', 'inference_allowlist');
  overlap(read, interactive, 'read_interactive', 'read_operations', 'interactive_patterns');
  overlap(inference, interactive, 'inference_interactive', 'inference_allowlist', 'interactive_patterns');
  // MIP 1.2aq U-159: a modell-szolgáltató hosztjai az `inference_allowlist` és a policy opcionális `model_provider_hosts` listája
  const providers = new Set([...inference.map((r) => String(r.host).toLowerCase()), ...(policy.get('model_provider_hosts') ?? []).map((h) => String(h).toLowerCase())]);
  for (const [list, field, cls] of [[interactive, 'interactive_patterns', 'provider_host_interactive'], [read, 'read_operations', 'provider_host_read']]) {
    for (const r of list) {
      if (providers.has(String(r.host).toLowerCase())) out.push({ rule: 'MIP-SEAL-18', cls, detail: `a modell-szolgáltató hosztja (${r.host}) a ${field} táblában` });
    }
  }
  return out;
}
