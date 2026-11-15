// Az adapter-útlevél ellenőrzője (MIP 1.2aq U-162, MIP-SEAL-28): az útlevél (2.1, nem aláírt) minden mezője egy létező
// CONF-tesztre hivatkozik (E_PASSPORT_UNTESTED), és nincs benne ellentmondás: ugyanaz a mező kétszer eltérő értékkel, vagy a
// mezőlista `precondition` / `deterministic` bejegyzése a fej értékével ellentétes (E_PASSPORT_CONTRADICTION). A lezáró
// adapter-regisztere (AdapterRegistry) hívja; a `knownTests` a regiszter által ismert CONF-azonosítók halmaza.
import { SealError } from './errors.js';
import { KNOWN_CONF_IDS } from './known-conf-ids.js';

const CONF_ID = /^MIP-CONF-\d+$/;
const HEADER_FIELDS = ['precondition', 'deterministic'];

const get = (m, k) => (m instanceof Map ? m.get(k) : m?.[k]);

/**
 * @param passport Map | object (adapter_id, consume_store, precondition, deterministic, fields[{name, value, test}])
 * @param o { knownTests: Set<string> }
 * @returns {{ adapterId: string, fields: number }}
 */
export function checkPassport(passport, { knownTests }) {
  const fields = get(passport, 'fields');
  if (!Array.isArray(fields)) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: az útlevél `fields` listája hiányzik');
  const seen = new Map();
  fields.forEach((f, i) => {
    const name = get(f, 'name'); const value = get(f, 'value'); const testId = get(f, 'test');
    if (typeof testId !== 'string' || !CONF_ID.test(testId) || !knownTests.has(testId)) {
      throw new SealError('E_PASSPORT_UNTESTED', `MIP-SEAL-28: a(z) ${String(name)} mező tesztje hiányzik vagy ismeretlen ($.fields[${i}].test)`);
    }
    if (seen.has(name) && seen.get(name) !== value) {
      throw new SealError('E_PASSPORT_CONTRADICTION', `MIP-SEAL-28: a(z) ${String(name)} mező kétszer, eltérő értékkel ($.fields[${i}])`);
    }
    seen.set(name, value);
  });
  for (const h of HEADER_FIELDS) {
    if (seen.has(h) && seen.get(h) !== String(get(passport, h))) {
      throw new SealError('E_PASSPORT_CONTRADICTION', `MIP-SEAL-28: a mezőlista ${h} értéke a fejével ellentétes`);
    }
  }
  return { adapterId: get(passport, 'adapter_id'), fields: fields.length };
}

const field = (name, value, test) => new Map([['name', name], ['value', value], ['test', test]]);
const passport = (o, fields) => new Map([...Object.entries(o), ['fields', fields]]);

/**
 * A két beépített adapter útlevele (MIP-SEAL-28, MIP-OBJ-14, MIP-PROTO-9, MIP-DB-9): minden mező a referencia-implementáció egy
 * mért CONF-tesztjére hivatkozik. A `consume_store` az adapter egyetlen consume store-ja: a fogyasztási pont tára.
 */
export const BUILTIN_PASSPORTS = Object.freeze({
  mcp: passport({ adapter_id: 'mcp', consume_store: 'consumption-point', precondition: 'atomic_on_write', deterministic: false }, [
    field('precondition', 'atomic_on_write', 'MIP-CONF-101'),
    field('consume_store', 'consumption-point', 'MIP-CONF-155'),
    field('retry', 'none', 'MIP-CONF-230'),
    field('idempotency_key', 'hex(SHA-256(prefix ‖ package_digest ‖ binding_index))', 'MIP-CONF-231'),
  ]),
  db: passport({ adapter_id: 'db', consume_store: 'consumption-point', precondition: 'atomic_on_write', deterministic: true }, [
    field('precondition', 'atomic_on_write', 'MIP-CONF-101'),
    field('consume_store', 'consumption-point', 'MIP-CONF-155'),
    field('deterministic', 'true', 'MIP-CONF-258'),
    field('transaction', 'required', 'MIP-CONF-851'),
    field('tls_pin', 'policy.db_servers', 'MIP-CONF-856'),
  ]),
});

export const KNOWN_PASSPORT_TESTS = new Set(KNOWN_CONF_IDS);

/**
 * A lezáró adapter-regisztere (MIP-SEAL-28): csak ellenőrzött útlevelű adapter regisztrálható; a kötés-építők (az MCP-kötés és a
 * `prepareSqlBinding`) a kötés előtt a regisztrált adapter útlevelét kérik. Útlevél nélküli vagy bukó útlevelű adapter
 * E_PASSPORT_UNTESTED / E_PASSPORT_CONTRADICTION.
 */
export class AdapterRegistry {
  #passports = new Map();

  constructor({ knownTests = KNOWN_PASSPORT_TESTS } = {}) { this.knownTests = knownTests; }

  register(p) {
    if (!(p instanceof Map) && (p === null || typeof p !== 'object')) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: útlevél nélküli adapter nem regisztrálható');
    const { adapterId } = checkPassport(p, { knownTests: this.knownTests });
    if (typeof adapterId !== 'string' || !adapterId) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: az útlevél `adapter_id`-je hiányzik');
    this.#passports.set(adapterId, p);
    return this;
  }

  /** A kötés-építő hívja: a regisztrált adapter útlevele, különben E_PASSPORT_UNTESTED. */
  require(adapterId) {
    const p = this.#passports.get(adapterId);
    if (!p) throw new SealError('E_PASSPORT_UNTESTED', `MIP-SEAL-28: a(z) ${adapterId} adapternek nincs regisztrált útlevele`);
    return p;
  }
}

/** Az alapértelmezett regiszter a két beépített adapterrel (a modul betöltésekor ellenőrizve). */
export const DEFAULT_ADAPTERS = new AdapterRegistry().register(BUILTIN_PASSPORTS.mcp).register(BUILTIN_PASSPORTS.db);
