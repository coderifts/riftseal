// The DB adapter (MIP-DB): sealing the approved SQL on the probe source (the material of path (b′): statements, the row diff, the
// declared sequences, the session fingerprint, the lock or version of the base state) and execution on the live server at the
// consumption point (MIP-PROTO-11: ATTEMPTED, then the effect, then COMMITTED or REJECTED). Without the (b′) conditions the path is
// (c), the receipt `proves: request` (MIP-DB-2); without a transaction there is no write (MIP 1.2aq U-128). Without a given transport
// the connection uses pinned TLS (src/db/transport.js), the pin comes from the `db_servers` entry of the issuer policy (MIP-DB-15,
// U-135); there is no write to a server without a pin. Without a DEF-18 statement `proves` is at most `request` (MIP-DB-12).
import { X509Certificate } from 'node:crypto';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { targetScopeHash } from '../issuer/activation.js';
import { PreSealError } from '../sealer/errors.js';
import { DEFAULT_ADAPTERS } from '../sealer/passport.js';
import { PgClient, PgClientError, PgError } from './pg-client.js';
import { tlsPinnedTransport } from './transport.js';
import { analyzeStatement } from './sql-lex.js';
import { functionFindings, roleFindings, sessionFingerprint, tableFindings } from './catalog.js';
import { columnsOf, rowDiff, sameDiff, sequenceState, snapshot, touchedTables, writeCounters } from './diff.js';
import { kindActionDigest } from '../xlt/material.js';

const M = (e) => new Map(e);
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const quote = (id) => `"${id.replace(/"/g, '""')}"`;
const qualified = (t) => { const i = t.indexOf('.'); return i < 0 ? `public.${quote(t)}` : `${quote(t.slice(0, i))}.${quote(t.slice(i + 1))}`; };
const ISOLATION = { serializable: 'SERIALIZABLE', 'repeatable read': 'REPEATABLE READ', 'read committed': 'READ COMMITTED' };
// audit-9 (2, MIP-DB-11): after the statements the deferred constraint triggers fire now, inside the measured transaction, so their
// writes are in the counters and in the read-back before the decision, not only at the COMMIT
const IMMEDIATE = 'set constraints all immediate';
// audit-9 (4b): the SQLSTATEs of a COMMIT that the serialization of concurrent transactions refused (serialization_failure,
// deadlock_detected): the target precondition did not hold at the COMMIT, `cas_conflict` (1.2at U-221)
const COMMIT_CONFLICT = Object.freeze(['40001', '40P01']);
const unplannedOf = (touched, tables) => touched.filter((x) => !tables.includes(x));

/**
 * The `dsn_hash` of a DB target (MIP-OBJ-40, MIP 1.2aq U-123): the 2.2 `dsn` digest over the UTF-8 bytes of the form
 * `postgresql://<lowercase host>:<port>/<database>`; credentials are not part of it.
 */
export function dsnHash({ host, port, database }) {
  return digest('dsn', new TextEncoder().encode(`postgresql://${String(host).toLowerCase()}:${port}/${database}`));
}

/** The `target_scope` of a DB target (MIP-OBJ-40): {`dsn_hash`, `tables`}, the tables sorted byte-lexicographically, without duplicates. */
export function dbTargetScope(target, tables) {
  return M([['dsn_hash', dsnHash(target)], ['tables', [...new Set(tables)].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))]]);
}

/**
 * The catalog findings of a plan (MIP-DB-7, -8, -10): the pg_proc of the functions its statements call, and the plan's tables
 * (trigger with tgdeferrable, RLS and pg_policy, adbin defaults by funcid volatility, pg_sequence, indisunique). audit-9-f1 (1): the
 * same check runs before the BEGIN (in `findings`) and inside the live transaction after its LOCK TABLE.
 */
async function catalogFindings(client, { statements, tables, sequences = [] }) {
  const calls = statements.flatMap((s) => analyzeStatement(s.sql, { declaredSequences: sequences }).calls);
  return [
    ...(await functionFindings(client, calls)).map((x) => ({ ...x, path: '$.statements' })),
    ...(await tableFindings(client, tables, { declaredSequences: sequences })).map((x) => ({ ...x, path: '$.tables' })),
  ];
}

/** All static and catalog findings for the approved statements and tables (MIP-DB-6, -7, -8, -10). */
export async function findings(client, plan) {
  const sequences = plan.sequences ?? [];
  const lexical = plan.statements.flatMap((s, i) => analyzeStatement(s.sql, { declaredSequences: sequences }).issues.map((x) => ({ ...x, path: `$.statements[${i}]` })));
  return [
    ...lexical,
    ...await catalogFindings(client, plan),
    ...(await roleFindings(client)).map((x) => ({ ...x, path: '$.session' })),
  ];
}

async function runStatements(client, statements) {
  for (const s of statements) await client.query(s.sql, s.params ?? []);
}

/** The base state (MIP-DB-1): `version` (version column, CAS) or `lock` (row lock) inside the transaction; `none`: not locked. */
async function lockBase(client, base) {
  if (!base || base.kind === 'none') return { ok: true };
  const keys = Object.entries(base.key);
  const where = keys.map(([k], i) => `${quote(k)}::text = $${i + 1}`).join(' and ');
  const col = base.kind === 'version' ? `${quote(base.column)}::text` : '1';
  const r = await client.query(`select ${col} as v from ${qualified(base.table)} where ${where} for update`, keys.map(([, v]) => v));
  if (base.kind === 'lock') return { ok: r.rows.length > 0, fresh: null };
  const fresh = r.rows[0]?.[0] ?? null;
  return { ok: fresh === String(base.expected), fresh };
}

const plain = (o) => (o instanceof Map ? Object.fromEntries([...o].map(([k, v]) => [k, plain(v)])) : Array.isArray(o) ? o.map(plain) : o);
const toMap = (o) => (Array.isArray(o) ? o.map(toMap) : o && typeof o === 'object' && !(o instanceof Uint8Array) ? M(Object.entries(o).map(([k, v]) => [k, toMap(v)])) : o);

/**
 * Sealing on the probe source (the "clone", MIP-DB-13): the findings, excluding generated columns from the intent, measuring
 * sequence consumption (`nextval` is not undone by ROLLBACK, so it is measured before BEGIN and after ROLLBACK), and the row diff.
 * @param plan { statements: [{ sql, params }], tables, sequences, intent: [{ table, values }], base, isolation, transactional, domain }
 * @param o.adapters the adapter register of the sealer (MIP-SEAL-28; defaults to the built-in passports)
 * @returns { material (Map), binding (Map), diff }
 */
export async function prepareSqlBinding(probe, plan, { adapters = DEFAULT_ADAPTERS } = {}) {
  adapters.require('db'); // MIP 1.2aq U-162 (MIP-SEAL-28): only an adapter with a verified passport gets a binding
  // MIP 1.2aq U-128 (MIP-DB-2): no write outside a transaction, neither (b′) nor (c); the package is not SEALED
  if (plan.transactional === false) throw new PreSealError('MIP-DB-2', '$.transactional', 'environment outside a transaction: no write (E_DB_NO_TRANSACTION)');
  const issues = await findings(probe, plan);
  if (issues.length) throw new PreSealError(issues[0].rule, issues[0].path, `${issues[0].cls}: ${issues[0].detail}`);
  for (const [i, it] of (plan.intent ?? []).entries()) {
    const generated = (await columnsOf(probe, it.table)).filter((c) => c.generated).map((c) => c.name);
    const hit = Object.keys(it.values).find((c) => generated.includes(c));
    if (hit) throw new PreSealError('MIP-DB-13', `$.intent[${i}].values.${hit}`, `the value of the generated column (${it.table}.${hit}) does not go into the package`);
  }
  const seqBefore = await sequenceState(probe);
  await probe.simple(`begin isolation level ${ISOLATION[plan.isolation ?? 'serializable']}`);
  let diff;
  let touched;
  try {
    await lockBase(probe, plan.base);
    const counters = await writeCounters(probe);
    const before = await snapshot(probe, plan.tables);
    await runStatements(probe, plan.statements);
    await probe.simple(IMMEDIATE);
    touched = await touchedTables(probe, counters);
    diff = rowDiff(before, await snapshot(probe, plan.tables));
  } finally {
    await probe.simple('rollback');
  }
  // audit-9 (3, MIP-DB-11, MIP-OBJ-40): every table the probe transaction writes (a cascade, a deferred trigger) is a table of the plan;
  // a written table outside it would be missing from the read-back and from the approved diff, so the package is not SEALED
  const unplanned = unplannedOf(touched, plan.tables);
  if (unplanned.length) throw new PreSealError('MIP-DB-11', '$.tables', `the transaction writes tables outside the plan: ${unplanned.join(', ')} (the affected tables include the cascades)`);
  const seqAfter = await sequenceState(probe);
  const consumed = Object.keys(seqAfter).filter((s) => seqAfter[s] !== seqBefore[s]).sort();
  const undeclared = consumed.filter((s) => !(plan.sequences ?? []).includes(s));
  if (undeclared.length) throw new PreSealError('MIP-DB-10', '$.sequences', `undeclared sequence consumption: ${undeclared.join(', ')}`);
  const session = await sessionFingerprint(probe);
  const material = sqlMaterial(plan, { role: session.role, settings: session.settings }, diff);
  return { material, binding: sqlBinding(material, plan.domain), diff };
}

/** The SQL binding material (the approved plan that goes into the package); `session` is the probe source fingerprint, `diff` is measured on the probe. */
export function sqlMaterial(plan, session, diff) {
  return toMap({
    kind: 'sql', statements: plan.statements.map((s) => ({ sql: s.sql, params: (s.params ?? []).map((p) => (p === null ? null : String(p))) })),
    tables: [...plan.tables].sort(), sequences: [...(plan.sequences ?? [])].sort(), intent: plan.intent ?? [], diff: JSON.stringify(diff),
    session, base: plan.base ?? { kind: 'none' }, isolation: plan.isolation ?? 'serializable', transactional: plan.transactional ?? true,
  });
}

/**
 * The `action_digest` of the SQL binding over the array [kind, CBOR(material)] with the 2.2 `action-digest` prefix (MIP-WIRE-2).
 * audit M17 (1.2at U-215): the translator's function (src/xlt/material.js kindActionDigest), the material as the array's item; the
 * adapter wrapped the material's encoding in a byte string, so its digest was not the one the translator matches (E_MATERIAL_MISMATCH).
 */
export const sqlActionDigest = (material) => kindActionDigest('sql', material);

export function sqlBinding(material, domain) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'], ['precondition', 'atomic_on_write'],
    ['predicates', M([])], ['action_digest', sqlActionDigest(material)], ['wire_digest', null],
  ]);
}

export class DbAdapter {
  /**
   * @param o { target: { host, port, database, user, password }, policy (the payload of the issuer-signed policy: the source of the
   *   `db_servers` pin, MIP-DB-15), pin (the deployment mirror {`dsn_hash`, `spki_sha256`, `ca_pem`?} or null), caPem (the deployment CA),
   *   transport ((host, port) → Promise<Duplex>; without it pinned TLS), cp (ConsumptionPoint with the DB `target_scope`),
   *   executorKeys: [{ kid, key }], faults }
   */
  constructor(o) {
    Object.assign(this, { faults: {}, ...o });
    this.log = [];
  }

  /** MIP-DB-14: the activation proof verified with the Permit `cnf` key, before consumption. */
  #evidenceOk(permit, evidence) {
    const kid = permit.get(8)?.get(3);
    const entry = this.executorKeys.find((k) => same(k.kid, kid));
    if (!entry) return false;
    try {
      const p = decode(coseVerify(evidence, entry.key, { expectedTyp: TYP['activation-evidence'] }).payload);
      return same(p.get(7), permit.get(7));
    } catch { return false; }
  }

  /**
   * MIP-DB-15 (MIP 1.2aq U-135): without a given transport the path is pinned TLS, the pin source is the `db_servers` entry of the
   * issuer policy for the target `dsn_hash` ({`dsn_hash`, `spki_sha256`, `ca_digest`?}); the deployment `pin` mirrors at most the same,
   * and `ca_digest` is the 2.2 `input` digest of the DER of the deployment CA (`caPem`). @returns { issue } or { pin } (the transport pin)
   */
  #pinned() {
    if (this.transport) return { pin: null };
    const dh = dsnHash(this.target);
    const entry = (this.policy?.get('db_servers') ?? []).find((e) => same(e.get('dsn_hash'), dh));
    if (!entry) return { issue: 'E_DB_UNPINNED' };
    const spki = entry.get('spki_sha256');
    const caPem = this.caPem ?? this.pin?.ca_pem ?? null;
    if (this.pin && (!same(this.pin.dsn_hash, dh) || !same(this.pin.spki_sha256, spki))) return { issue: 'E_DB_PIN_MISMATCH' };
    const caDigest = entry.get('ca_digest');
    if (caDigest !== undefined) {
      let der = null;
      try { der = caPem ? new Uint8Array(new X509Certificate(caPem).raw) : null; } catch { der = null; }
      if (!der || !same(digest('input', der), caDigest)) return { issue: 'E_DB_PIN_MISMATCH' };
    }
    return { pin: { ca_pem: caPem, spki_sha256: spki } };
  }

  /**
   * MIP-DB-12: the `proves: resource_transition` ceiling only with a verified transport identity (pinned TLS, MIP-DB-15) AND a
   * MIP-DEF-18 signed server statement; PostgreSQL gives no such statement, so on a DB target the ceiling is `request` (MIP 1.2aq U-137).
   */
  #ceiling() {
    const transportVerified = !this.transport && Boolean(this.#pinned().pin);
    const trustedStatement = false;
    return { transportVerified, trustedStatement, provesCeiling: transportVerified && trustedStatement ? 'resource_transition' : 'request' };
  }

  /** The reasons for switching to (c) (MIP-DB-1, -2, -3, -5): session mismatch, pooler, environment outside a transaction, unlocked base, isolation. */
  static #cReasons(material, live, pids) {
    const out = [];
    const probe = material.get('session');
    if (probe.get('role') !== live.role) out.push('role');
    for (const [k, v] of probe.get('settings')) if (live.settings[k] !== v) out.push(`setting:${k}`);
    if (new Set(pids).size !== 1) out.push('pooler');
    const base = material.get('base').get('kind');
    if (base === 'none') out.push('unlocked_base');
    if (material.get('isolation') !== 'serializable' && base !== 'lock') out.push('isolation');
    return out;
  }

  /**
   * @param o { permit (payload), permitBytes, evidence, pkg (the sealed package), material }
   * @returns { consumed, written, path, cReasons, issues, result, diff, reason }
   */
  async execute({ permit, permitBytes, evidence, pkg, material }) {
    if (!this.#evidenceOk(permit, evidence)) return { consumed: false, written: false, reason: 'E_EVIDENCE_CNF' };
    // MIP 1.2aq U-128 (MIP-DB-2): outside a transaction neither (b′) nor (c): no write
    if (!material.get('transactional')) return { consumed: false, written: false, reason: 'E_DB_NO_TRANSACTION' };
    const pinned = this.#pinned();
    if (pinned.issue) return { consumed: false, written: false, reason: pinned.issue };
    const binding = pkg.get('bindings')[permit.get('binding_index')];
    if (!same(digest('package-hash', encode(pkg)), permit.get('package_digest')) || !binding || !same(binding.get('action_digest'), sqlActionDigest(material))) {
      return { consumed: false, written: false, reason: 'E_DB_MATERIAL' };
    }
    let client;
    try {
      client = await PgClient.connect({ ...this.target, transport: this.transport ?? tlsPinnedTransport(pinned.pin) });
    } catch (e) {
      // fail-closed: the transport was not established (the pinned TLS skeleton rejects), no write and no consumption
      if (e instanceof PgClientError && e.code === 'E_DB_TRANSPORT') return { consumed: false, written: false, reason: 'E_DB_TRANSPORT' };
      throw e;
    }
    try {
      const plan = { statements: plain(material.get('statements')), tables: material.get('tables'), sequences: material.get('sequences') };
      const issues = await findings(client, plan);
      if (issues.length) return { consumed: false, written: false, path: null, issues, reason: 'E_DB_B_PRIME_REJECTED' };
      const live = await sessionFingerprint(client);
      const pids = [client.backendPid, live.pid, Number((await client.query('select pg_catalog.pg_backend_pid()::text')).rows[0][0])];
      const cReasons = DbAdapter.#cReasons(material, live, pids);
      const path = cReasons.length ? 'c' : 'b_prime';
      let diff = null;
      const result = await this.cp.consume({
        permitBytes, permit, evidence, targetScopeHash: targetScopeHash(this.cp.targetScope), targetKind: 'db',
        effect: async () => {
          const r = await this.#transaction(client, material, plan, path, permit.get('target_scope').get('tables'));
          diff = r.diff ?? null;
          return r;
        },
      });
      return { consumed: result.activated === true, written: result.state === 'COMMITTED' || result.state === 'RECONCILING', path, cReasons, result, diff, ...this.#ceiling() };
    } finally {
      await client.close();
    }
  }

  async #transaction(client, material, plan, path, scopeTables) {
    await this.faults.at?.('db:before-begin'); // tests only: a point between the catalog check and the BEGIN (audit-9 (5))
    await client.simple(`begin isolation level ${ISOLATION[material.get('isolation')]}`);
    try {
      // audit-9 (5, MIP-DB-7): the first statement takes ROW EXCLUSIVE on the plan's tables (a CREATE TRIGGER on them waits for this
      // transaction); audit-9-f1 (1): then the whole catalog check of the plan runs again inside it (functions of the statements' calls,
      // the tables' triggers, RLS, policies, defaults, sequences and unique indexes), so a change made after the check before BEGIN
      // is found here
      if (plan.tables.length) await client.simple(`lock table ${plan.tables.map(qualified).join(', ')} in row exclusive mode`);
      const catalog = await catalogFindings(client, plan);
      if (catalog.length) {
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', issues: catalog, outcome: 'APPROVED_REQUEST' };
      }
      const base = await lockBase(client, plain(material.get('base')));
      if (!base.ok) {
        await client.simple('rollback');
        return { rejected: true, reason: 'cas_conflict', freshBase: base.fresh, retry: 'human', outcome: 'APPROVED_REQUEST' };
      }
      const counters = await writeCounters(client);
      const before = await snapshot(client, plan.tables);
      try {
        await runStatements(client, plan.statements);
        await client.simple(IMMEDIATE);
      } catch (e) {
        if (!(e instanceof PgError)) throw e;
        // the approved statement fails live (not on the probe): the effect is not the approved one, rollback (MIP-DB-4)
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', sqlstate: e.code, outcome: 'APPROVED_REQUEST' };
      }
      const touched = await touchedTables(client, counters);
      const diff = rowDiff(before, await snapshot(client, plan.tables));
      const outside = touched.filter((x) => !scopeTables.includes(x));
      // audit-9 (3): a written table outside the plan's tables is not in the read-back, so the diff would be compared without it
      const unplanned = unplannedOf(touched, plan.tables);
      if (outside.length || unplanned.length) {
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', outside, unplanned, diff, outcome: 'APPROVED_REQUEST' };
      }
      if (path === 'b_prime' && !sameDiff(diff, JSON.parse(material.get('diff')))) {
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', diff, outcome: 'APPROVED_REQUEST' };
      }
      try {
        await client.simple('commit', { dropResponse: this.faults.dropCommitResponse === true });
      } catch (e) {
        // MIP-CONF-367: the COMMIT was sent, the reply was lost; the outcome is uncertain (MIP-PROTO-12)
        if (e instanceof PgClientError && e.code === 'E_PG_RESPONSE_LOST') return { reconciling: true, dispatched: true, reason: 'commit_response_lost', diff };
        if (!(e instanceof PgError)) throw e;
        // audit-9 (4b, U-221): the server refused the COMMIT, so nothing was committed: REJECTED (R2), `cas_conflict` for a
        // serialization or deadlock refusal, `diff_mismatch` for any other SQLSTATE; a transaction still open is rolled back
        if (client.txStatus !== 'I' && !client.closed) await client.simple('rollback');
        const conflict = COMMIT_CONFLICT.includes(e.code);
        return { rejected: true, reason: conflict ? 'cas_conflict' : 'diff_mismatch', sqlstate: e.code, at: 'commit', diff, outcome: 'APPROVED_REQUEST', ...(conflict ? { freshBase: null, retry: 'human' } : {}) };
      }
      return { outcome: 'REQUEST_DISPATCHED', path, diff, touched };
    } catch (e) {
      if (client.txStatus !== 'I' && !client.closed) await client.simple('rollback').catch(() => {});
      throw e;
    }
  }
}
