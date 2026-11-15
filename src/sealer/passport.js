// Adapter passport checker (MIP 1.2aq U-162, MIP-SEAL-28): every field of the passport (2.1, unsigned) refers to an existing
// CONF test (E_PASSPORT_UNTESTED), and it has no contradiction: the same field twice with different values, or a
// `precondition` / `deterministic` entry of the field list that contradicts the header value (E_PASSPORT_CONTRADICTION).
// Called by the sealer's adapter register (AdapterRegistry); `knownTests` is the set of CONF ids known to the register.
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
  if (!Array.isArray(fields)) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: the passport `fields` list is missing');
  const seen = new Map();
  fields.forEach((f, i) => {
    const name = get(f, 'name'); const value = get(f, 'value'); const testId = get(f, 'test');
    if (typeof testId !== 'string' || !CONF_ID.test(testId) || !knownTests.has(testId)) {
      throw new SealError('E_PASSPORT_UNTESTED', `MIP-SEAL-28: the test of field ${String(name)} is missing or unknown ($.fields[${i}].test)`);
    }
    if (seen.has(name) && seen.get(name) !== value) {
      throw new SealError('E_PASSPORT_CONTRADICTION', `MIP-SEAL-28: field ${String(name)} appears twice with different values ($.fields[${i}])`);
    }
    seen.set(name, value);
  });
  for (const h of HEADER_FIELDS) {
    if (seen.has(h) && seen.get(h) !== String(get(passport, h))) {
      throw new SealError('E_PASSPORT_CONTRADICTION', `MIP-SEAL-28: the ${h} value of the field list contradicts the header`);
    }
  }
  return { adapterId: get(passport, 'adapter_id'), fields: fields.length };
}

const field = (name, value, test) => new Map([['name', name], ['value', value], ['test', test]]);
const passport = (o, fields) => new Map([...Object.entries(o), ['fields', fields]]);

/**
 * Passports of the two built-in adapters (MIP-SEAL-28, MIP-OBJ-14, MIP-PROTO-9, MIP-DB-9): every field refers to a measured
 * CONF test of the reference implementation. `consume_store` is the adapter's only consume store: the consumption point's store.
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
 * The sealer's adapter register (MIP-SEAL-28): only an adapter with a checked passport can be registered; the binding builders
 * (the MCP binding and `prepareSqlBinding`) request the registered adapter's passport before binding. An adapter without a
 * passport or with a failing passport gets E_PASSPORT_UNTESTED / E_PASSPORT_CONTRADICTION.
 */
export class AdapterRegistry {
  #passports = new Map();

  constructor({ knownTests = KNOWN_PASSPORT_TESTS } = {}) { this.knownTests = knownTests; }

  register(p) {
    if (!(p instanceof Map) && (p === null || typeof p !== 'object')) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: an adapter without a passport cannot be registered');
    const { adapterId } = checkPassport(p, { knownTests: this.knownTests });
    if (typeof adapterId !== 'string' || !adapterId) throw new SealError('E_PASSPORT_UNTESTED', 'MIP-SEAL-28: the passport `adapter_id` is missing');
    this.#passports.set(adapterId, p);
    return this;
  }

  /** Called by the binding builder: the registered adapter's passport, otherwise E_PASSPORT_UNTESTED. */
  require(adapterId) {
    const p = this.#passports.get(adapterId);
    if (!p) throw new SealError('E_PASSPORT_UNTESTED', `MIP-SEAL-28: adapter ${adapterId} has no registered passport`);
    return p;
  }
}

/** The default register with the two built-in adapters (checked when the module loads). */
export const DEFAULT_ADAPTERS = new AdapterRegistry().register(BUILTIN_PASSPORTS.mcp).register(BUILTIN_PASSPORTS.db);
