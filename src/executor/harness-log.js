// The executor-side harness log (MIP-PROTO-40): lives in the same encrypted, erasable store as the package body, under the same
// deletion rule, and no personal data may remain in it outside the deletion rule. The store descriptor is deployment data:
// { id, encrypted, deletionRule: { id, retention_seconds } }. Log entries carry only digests and short identifiers (request and
// response bodies, secrets and free text are excluded); the MIP does not require this, the restriction is this implementation's (1.2aq).
const RULE = 'MIP-PROTO-40';
export const HARNESS_FIELDS = Object.freeze(['at', 'kind', 'package_digest', 'jti', 'step', 'tool', 'request_digest', 'response_digest']);
const FIELDS = HARNESS_FIELDS;
const KINDS = Object.freeze(['tool_call', 'model_call', 'step']);
export const HARNESS_TOKEN = /^[a-z0-9_.:-]{1,64}$/i;
const TOKEN = HARNESS_TOKEN;
const EMAIL = /[^\s@"]+@[^\s@"]+\.[a-z]{2,}/i;
const PHONE = /\+?\d[\d ()-]{7,}\d/;

export class HarnessLogError extends Error {
  constructor(code, message) { super(`${code}: ${message} (${RULE})`); this.name = 'HarnessLogError'; this.code = code; }
}

const hex = (b) => Buffer.from(b).toString('hex');
const isDigest = (v) => v instanceof Uint8Array && v.length === 32;

/** The conditions on the log store, relative to the package body store. @returns [{ code, detail }] */
export function harnessStoreIssues(logStore, bodyStore) {
  const out = [];
  if (logStore.id !== bodyStore.id) out.push({ code: 'E_HARNESS_STORE', detail: `the log store (${logStore.id}) is not the package body store (${bodyStore.id})` });
  if (logStore.encrypted !== true) out.push({ code: 'E_HARNESS_UNENCRYPTED', detail: 'the log store is unencrypted' });
  const a = logStore.deletionRule ?? {};
  const b = bodyStore.deletionRule ?? {};
  if (a.id !== b.id || a.retention_seconds !== b.retention_seconds) out.push({ code: 'E_HARNESS_DELETION_RULE', detail: `the log deletion rule (${a.id}, ${a.retention_seconds} s) is not the package body's (${b.id}, ${b.retention_seconds} s)` });
  return out;
}

/** Personal data in a value (email, phone number); text outside the log schema counts too. */
export function personalData(value) {
  if (typeof value === 'string') return EMAIL.test(value) || PHONE.test(value);
  if (value instanceof Uint8Array) return false;
  if (Array.isArray(value)) return value.some(personalData);
  if (value instanceof Map) return [...value.values()].some(personalData);
  if (value && typeof value === 'object') return Object.values(value).some(personalData);
  return false;
}

/**
 * Checks any set of log records (even one written by another harness): a record outside the package body deletion rule (other or
 * missing `deletion_rule`) with personal data is an error. @returns [{ code, index, detail }]
 */
export function harnessRecordIssues(records, bodyStore) {
  const out = [];
  records.forEach((r, index) => {
    if (r.deletion_rule !== bodyStore.deletionRule.id && personalData(r)) out.push({ code: 'E_HARNESS_PERSONAL_DATA', index, detail: `personal data outside the deletion rule (${bodyStore.deletionRule.id})` });
  });
  return out;
}

export class HarnessLog {
  /** @param o { store, bodyStore }: if the store conditions are violated, the log cannot be opened */
  constructor({ store, bodyStore }) {
    const issues = harnessStoreIssues(store, bodyStore);
    if (issues.length) throw new HarnessLogError(issues[0].code, issues.map((x) => x.detail).join('; '));
    this.store = store;
    this.bodyStore = bodyStore;
    this.records = [];
  }

  /** One entry: only schema fields, digests in place of bodies, short identifiers; every entry is under the package body deletion rule. */
  append(entry) {
    const keys = Object.keys(entry);
    const extra = keys.filter((k) => !FIELDS.includes(k));
    if (extra.length) throw new HarnessLogError('E_HARNESS_FIELD', `field outside the log schema: ${extra.join(', ')}`);
    if (!KINDS.includes(entry.kind) || !Number.isSafeInteger(entry.at) || !isDigest(entry.package_digest)) throw new HarnessLogError('E_HARNESS_FIELD', 'kind, at, package_digest are required');
    for (const k of ['request_digest', 'response_digest']) if (k in entry && !isDigest(entry[k])) throw new HarnessLogError('E_HARNESS_FIELD', `${k}: a 32-byte digest, not a body`);
    for (const k of ['step', 'tool']) if (k in entry && !(typeof entry[k] === 'string' && TOKEN.test(entry[k]))) throw new HarnessLogError('E_HARNESS_FIELD', `${k}: a short identifier, not free text`);
    if ('jti' in entry && !(entry.jti instanceof Uint8Array && entry.jti.length === 16)) throw new HarnessLogError('E_HARNESS_FIELD', 'jti: 16 bytes');
    this.records.push({ ...entry, deletion_rule: this.store.deletionRule.id });
  }

  /** Erasing the package together with the package body (same deletion rule): every log entry of the package is deleted. */
  erase(packageDigest) {
    this.records = this.records.filter((r) => hex(r.package_digest) !== hex(packageDigest));
  }

  issues() { return harnessRecordIssues(this.records, this.bodyStore); }
}
