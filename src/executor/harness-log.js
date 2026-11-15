// A végrehajtó-oldali harness-napló (MIP-PROTO-40): a csomag-törzzsel azonos, titkosított, törölhető tárban, ugyanazzal a
// törlési szabállyal él, és személyes adat a törlési szabályon kívül nem maradhat benne. A tár-leíró telepítési adat:
// { id, encrypted, deletionRule: { id, retention_seconds } }. A napló elemei csak digestet és rövid azonosítót hordoznak (a kérés-
// és válasz-törzs, a titok és a szabad szöveg nem kerül bele); a MIP ezt nem írja elő, a szigorítás e implementációé (1.2aq).
const RULE = 'MIP-PROTO-40';
const FIELDS = Object.freeze(['at', 'kind', 'package_digest', 'jti', 'step', 'tool', 'request_digest', 'response_digest']);
const KINDS = Object.freeze(['tool_call', 'model_call', 'step']);
const TOKEN = /^[a-z0-9_.:-]{1,64}$/i;
const EMAIL = /[^\s@"]+@[^\s@"]+\.[a-z]{2,}/i;
const PHONE = /\+?\d[\d ()-]{7,}\d/;

export class HarnessLogError extends Error {
  constructor(code, message) { super(`${code}: ${message} (${RULE})`); this.name = 'HarnessLogError'; this.code = code; }
}

const hex = (b) => Buffer.from(b).toString('hex');
const isDigest = (v) => v instanceof Uint8Array && v.length === 32;

/** A napló tárának feltételei a csomag-törzs tárához mérve. @returns [{ code, detail }] */
export function harnessStoreIssues(logStore, bodyStore) {
  const out = [];
  if (logStore.id !== bodyStore.id) out.push({ code: 'E_HARNESS_STORE', detail: `a napló tára (${logStore.id}) nem a csomag-törzsé (${bodyStore.id})` });
  if (logStore.encrypted !== true) out.push({ code: 'E_HARNESS_UNENCRYPTED', detail: 'a napló tára titkosítatlan' });
  const a = logStore.deletionRule ?? {};
  const b = bodyStore.deletionRule ?? {};
  if (a.id !== b.id || a.retention_seconds !== b.retention_seconds) out.push({ code: 'E_HARNESS_DELETION_RULE', detail: `a napló törlési szabálya (${a.id}, ${a.retention_seconds} s) nem a csomag-törzsé (${b.id}, ${b.retention_seconds} s)` });
  return out;
}

/** Személyes adat egy értékben (e-mail, telefonszám); a napló sémáján kívüli szöveg is ide számít. */
export function personalData(value) {
  if (typeof value === 'string') return EMAIL.test(value) || PHONE.test(value);
  if (value instanceof Uint8Array) return false;
  if (Array.isArray(value)) return value.some(personalData);
  if (value instanceof Map) return [...value.values()].some(personalData);
  if (value && typeof value === 'object') return Object.values(value).some(personalData);
  return false;
}

/**
 * Bármely (akár más harness által írt) napló-rekordhalmaz ellenőrzése: a csomag-törzs törlési szabályán kívüli rekord (más vagy
 * hiányzó `deletion_rule`) személyes adattal hiba. @returns [{ code, index, detail }]
 */
export function harnessRecordIssues(records, bodyStore) {
  const out = [];
  records.forEach((r, index) => {
    if (r.deletion_rule !== bodyStore.deletionRule.id && personalData(r)) out.push({ code: 'E_HARNESS_PERSONAL_DATA', index, detail: `személyes adat a törlési szabályon (${bodyStore.deletionRule.id}) kívül` });
  });
  return out;
}

export class HarnessLog {
  /** @param o { store, bodyStore }: a tár-feltételek sértésénél a napló nem nyitható meg */
  constructor({ store, bodyStore }) {
    const issues = harnessStoreIssues(store, bodyStore);
    if (issues.length) throw new HarnessLogError(issues[0].code, issues.map((x) => x.detail).join('; '));
    this.store = store;
    this.bodyStore = bodyStore;
    this.records = [];
  }

  /** Egy elem: csak a séma mezői, digest a törzsek helyén, rövid azonosítók; minden elem a csomag-törzs törlési szabálya alatt. */
  append(entry) {
    const keys = Object.keys(entry);
    const extra = keys.filter((k) => !FIELDS.includes(k));
    if (extra.length) throw new HarnessLogError('E_HARNESS_FIELD', `a napló sémáján kívüli mező: ${extra.join(', ')}`);
    if (!KINDS.includes(entry.kind) || !Number.isSafeInteger(entry.at) || !isDigest(entry.package_digest)) throw new HarnessLogError('E_HARNESS_FIELD', 'kind, at, package_digest kötelező');
    for (const k of ['request_digest', 'response_digest']) if (k in entry && !isDigest(entry[k])) throw new HarnessLogError('E_HARNESS_FIELD', `${k}: 32 bájtos digest, nem törzs`);
    for (const k of ['step', 'tool']) if (k in entry && !(typeof entry[k] === 'string' && TOKEN.test(entry[k]))) throw new HarnessLogError('E_HARNESS_FIELD', `${k}: rövid azonosító, nem szabad szöveg`);
    if ('jti' in entry && !(entry.jti instanceof Uint8Array && entry.jti.length === 16)) throw new HarnessLogError('E_HARNESS_FIELD', 'jti: 16 bájt');
    this.records.push({ ...entry, deletion_rule: this.store.deletionRule.id });
  }

  /** A csomag törlése a csomag-törzzsel együtt (azonos törlési szabály): a csomag minden napló-eleme törlődik. */
  erase(packageDigest) {
    this.records = this.records.filter((r) => hex(r.package_digest) !== hex(packageDigest));
  }

  issues() { return harnessRecordIssues(this.records, this.bodyStore); }
}
