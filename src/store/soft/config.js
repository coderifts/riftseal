// Az adapter tár-konfigurációjának ellenőrzése (MIP-PROTO-9, MIP-PROTO-10, MIP-PROTO-16, MIP-PROTO-19): adapterenként
// pontosan egy írható consume store, a szoftveres tár csak nevesített megfigyelő módban, és a fogyasztási pont futó
// konfigurációjában kanári-lista vagy -jelölés nem állhat.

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
    if (FORBIDDEN_CANARY_KEYS.includes(k)) throw new ConfigError('E_CANARY_CONFIG', `a fogyasztási pont konfigurációjában kanári-lista vagy -jelölés áll (${path}${k}, MIP-PROTO-16)`);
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
    if (ids.length > 1) throw new ConfigError('E_TWO_WRITABLE_STORES', `két írható tár ugyanarra az invariánsra (${inv}: ${ids.join(', ')}; MIP-PROTO-10)`);
  }
  if (writable.length !== 1) throw new ConfigError('E_STORE_COUNT', 'adapterenként pontosan egy írható consume store (MIP-PROTO-9)');
  for (const s of cfg.stores) {
    if (s.backend === 'soft' && s.mode !== 'observe') throw new ConfigError('E_SOFT_STORE_MODE', 'szoftveres tár csak nevesített megfigyelő módban (MIP-PROTO-19)');
  }
  scanCanary(cfg.consumptionPoint ?? {}, '');
  return true;
}
