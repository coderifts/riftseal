// Check of the adapter's store configuration (MIP-PROTO-9, MIP-PROTO-10, MIP-PROTO-16, MIP-PROTO-19): exactly one writable
// consume store per adapter, the software store only in named observe mode, and no canary list or canary marker in the
// running configuration of the consumption point.

export class ConfigError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'ConfigError';
    this.code = code;
  }
}

const FORBIDDEN_CANARY_KEYS = ['canary', 'canary_list', 'canary_hashes', 'canary_marker', 'blocklist', 'hmac_key'];

function scanCanary(value, path) {
  if (value instanceof Map) value = Object.fromEntries(value);
  if (!value || typeof value !== 'object') return;
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_CANARY_KEYS.includes(k)) throw new ConfigError('E_CANARY_CONFIG', `the consumption point configuration contains a canary list or canary marker (${path}${k}, MIP-PROTO-16)`);
    scanCanary(v, `${path}${k}.`);
  }
}

/**
 * @param cfg { adapter, stores: [{ id, invariant, writable, backend: 'soft' | 'tpm', mode }], consumptionPoint?: {...} }
 */
export function validateAdapterConfig(cfg) {
  const writable = cfg.stores.filter((s) => s.writable);
  const byInvariant = new Map();
  for (const s of writable) byInvariant.set(s.invariant, [...(byInvariant.get(s.invariant) ?? []), s.id]);
  for (const [inv, ids] of byInvariant) {
    if (ids.length > 1) throw new ConfigError('E_TWO_WRITABLE_STORES', `two writable stores for the same invariant (${inv}: ${ids.join(', ')}; MIP-PROTO-10)`);
  }
  if (writable.length !== 1) throw new ConfigError('E_STORE_COUNT', 'exactly one writable consume store per adapter (MIP-PROTO-9)');
  for (const s of cfg.stores) {
    if (s.backend === 'soft' && s.mode !== 'observe') throw new ConfigError('E_SOFT_STORE_MODE', 'a software store only in named observe mode (MIP-PROTO-19)');
  }
  scanCanary(cfg.consumptionPoint ?? {}, '');
  return true;
}
