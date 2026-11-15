// A DB-adapter (MIP-DB): a jóváhagyott SQL lezárása a próba-forráson (a (b′) út anyaga: utasítások, a sor-diff, a deklarált
// szekvenciák, a session ujjlenyomata, az alapállapot zárolása vagy verziója) és a végrehajtás az éles szerveren a fogyasztási
// ponton (MIP-PROTO-11: ATTEMPTED, utána a hatás, majd COMMITTED vagy REJECTED). A (b′) feltételeinek hiányában az út (c), a
// receipt `proves: request` (MIP-DB-2). A kapcsolatot a `transport` adja (src/db/transport.js); megadott transport nélkül a
// pinelt TLS váza áll, amely most elutasít, így pin nélküli és pinelt szerverre sincs írás (MIP-DB-12, MIP-DB-15). A szállítási
// identitás ellenőrzése nélkül a `proves` legfeljebb `request` (MIP-DB-12).
import { createHash } from 'node:crypto';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { targetScopeHash } from '../issuer/activation.js';
import { PreSealError } from '../sealer/errors.js';
import { PgClient, PgClientError, PgError } from './pg-client.js';
import { tlsPinnedTransport } from './transport.js';
import { analyzeStatement } from './sql-lex.js';
import { functionFindings, roleFindings, sessionFingerprint, tableFindings } from './catalog.js';
import { columnsOf, rowDiff, sameDiff, sequenceState, snapshot, touchedTables, writeCounters } from './diff.js';

const M = (e) => new Map(e);
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const quote = (id) => `"${id.replace(/"/g, '""')}"`;
const qualified = (t) => { const i = t.indexOf('.'); return i < 0 ? `public.${quote(t)}` : `${quote(t.slice(0, i))}.${quote(t.slice(i + 1))}`; };
const ISOLATION = { serializable: 'SERIALIZABLE', 'repeatable read': 'REPEATABLE READ', 'read committed': 'READ COMMITTED' };

/**
 * A DB-cél `dsn_hash`-e: SHA-256 a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjain. A MIP-OBJ-40 a mezőt
 * nevezi, a képletét nem (1.2aq-javaslat); a hitelesítő adat nem része.
 */
export function dsnHash({ host, port, database }) {
  return new Uint8Array(createHash('sha256').update(`postgresql://${String(host).toLowerCase()}:${port}/${database}`, 'utf8').digest());
}

/** A DB-cél `target_scope`-ja (MIP-OBJ-40): {`dsn_hash`, `tables`}, a táblák bájtlexikografikusan rendezve, ismétlődés nélkül. */
export function dbTargetScope(target, tables) {
  return M([['dsn_hash', dsnHash(target)], ['tables', [...new Set(tables)].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))]]);
}

/** Az összes statikus és katalógus-lelet a jóváhagyott utasításokra és táblákra (MIP-DB-6, -7, -8, -10). */
export async function findings(client, { statements, tables, sequences = [] }) {
  const out = [];
  const calls = [];
  statements.forEach((s, i) => {
    const a = analyzeStatement(s.sql, { declaredSequences: sequences });
    out.push(...a.issues.map((x) => ({ ...x, path: `$.statements[${i}]` })));
    calls.push(...a.calls);
  });
  out.push(...(await functionFindings(client, calls)).map((x) => ({ ...x, path: '$.statements' })));
  out.push(...(await tableFindings(client, tables, { declaredSequences: sequences })).map((x) => ({ ...x, path: '$.tables' })));
  out.push(...(await roleFindings(client)).map((x) => ({ ...x, path: '$.session' })));
  return out;
}

async function runStatements(client, statements) {
  for (const s of statements) await client.query(s.sql, s.params ?? []);
}

/** Az alapállapot (MIP-DB-1): `version` (verzió-oszlop, CAS) vagy `lock` (sor-zár) a tranzakción belül; `none`: nem zárolt. */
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
 * A lezárás a próba-forráson (a „klón”, MIP-DB-13): a leletek, a generált oszlopok kizárása a szándékból, a szekvencia-fogyasztás
 * mérése (a `nextval` a ROLLBACK-kal sem vész el, ezért a BEGIN előtt és a ROLLBACK után mérve), és a sor-diff.
 * @param plan { statements: [{ sql, params }], tables, sequences, intent: [{ table, values }], base, isolation, transactional, domain }
 * @returns { material (Map), binding (Map), diff }
 */
export async function prepareSqlBinding(probe, plan) {
  const issues = await findings(probe, plan);
  if (issues.length) throw new PreSealError(issues[0].rule, issues[0].path, `${issues[0].cls}: ${issues[0].detail}`);
  for (const [i, it] of (plan.intent ?? []).entries()) {
    const generated = (await columnsOf(probe, it.table)).filter((c) => c.generated).map((c) => c.name);
    const hit = Object.keys(it.values).find((c) => generated.includes(c));
    if (hit) throw new PreSealError('MIP-DB-13', `$.intent[${i}].values.${hit}`, `a generált oszlop (${it.table}.${hit}) értéke nem kerül a csomagba`);
  }
  const seqBefore = await sequenceState(probe);
  await probe.simple(`begin isolation level ${ISOLATION[plan.isolation ?? 'serializable']}`);
  let diff;
  try {
    await lockBase(probe, plan.base);
    const before = await snapshot(probe, plan.tables);
    await runStatements(probe, plan.statements);
    diff = rowDiff(before, await snapshot(probe, plan.tables));
  } finally {
    await probe.simple('rollback');
  }
  const seqAfter = await sequenceState(probe);
  const consumed = Object.keys(seqAfter).filter((s) => seqAfter[s] !== seqBefore[s]).sort();
  const undeclared = consumed.filter((s) => !(plan.sequences ?? []).includes(s));
  if (undeclared.length) throw new PreSealError('MIP-DB-10', '$.sequences', `nem deklarált szekvencia-fogyasztás: ${undeclared.join(', ')}`);
  const session = await sessionFingerprint(probe);
  const material = sqlMaterial(plan, { role: session.role, settings: session.settings }, diff);
  return { material, binding: sqlBinding(material, plan.domain), diff };
}

/** Az SQL-kötés anyaga (a csomagba kerülő, jóváhagyott terv); a `session` a próba-forrás ujjlenyomata, a `diff` a próbán mért. */
export function sqlMaterial(plan, session, diff) {
  return toMap({
    kind: 'sql', statements: plan.statements.map((s) => ({ sql: s.sql, params: (s.params ?? []).map((p) => (p === null ? null : String(p))) })),
    tables: [...plan.tables].sort(), sequences: [...(plan.sequences ?? [])].sort(), intent: plan.intent ?? [], diff: JSON.stringify(diff),
    session, base: plan.base ?? { kind: 'none' }, isolation: plan.isolation ?? 'serializable', transactional: plan.transactional ?? true,
  });
}

/** Az SQL-kötés `action_digest`-je a [fajta, CBOR(anyag)] tömbön a 2.2 `action-digest` prefixével (MIP-WIRE-2). */
export const sqlActionDigest = (material) => digest('action-digest', encode(['sql', encode(material)]));

export function sqlBinding(material, domain) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'], ['precondition', 'atomic_on_write'],
    ['predicates', M([])], ['action_digest', sqlActionDigest(material)], ['wire_digest', null],
  ]);
}

export class DbAdapter {
  /**
   * @param o { target: { host, port, database, user, password }, pin (a kibocsátó policy-jának szerver-pinje vagy null),
   *   transport ((host, port) → Promise<Duplex>; nélküle a tlsPinnedTransport(pin)), cp (ConsumptionPoint a DB `target_scope`-pal),
   *   executorKeys: [{ kid, key }], faults }
   */
  constructor(o) {
    Object.assign(this, { faults: {}, ...o });
    this.log = [];
  }

  /** MIP-DB-14: az aktiválási bizonyíték a Permit `cnf` kulcsával ellenőrizve, a fogyasztás előtt. */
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
   * MIP-DB-12, MIP-DB-15: megadott transport nélkül a pinelt TLS az út; pin nélküli szerverre ekkor nincs írás, és a pin csak a saját
   * DSN-jére szól (a `dsn_hash` egyezése a kapcsolódás előtt).
   */
  #transportIssue() {
    if (this.transport) return null;
    if (!this.pin) return 'E_DB_UNPINNED';
    return same(this.pin.dsn_hash, dsnHash(this.target)) ? null : 'E_DB_TRANSPORT';
  }

  /**
   * MIP-DB-12: a `proves: resource_transition` plafonja csak ellenőrzött szállítási identitás (a pinelt TLS, MIP-DB-15) ÉS a
   * MIP-DEF-18 aláírt szerver-állítás mellett; a PostgreSQL ilyet nem ad, ezért a DB-célon a plafon `request` (1.2aq: honnan jöhet).
   */
  #ceiling() {
    const transportVerified = !this.transport && Boolean(this.pin);
    const trustedStatement = false;
    return { transportVerified, trustedStatement, provesCeiling: transportVerified && trustedStatement ? 'resource_transition' : 'request' };
  }

  /** A (c)-re váltás okai (MIP-DB-1, -2, -3, -5): session-eltérés, pooler, tranzakción kívüli környezet, nem zárolt alap, izoláció. */
  static #cReasons(material, live, pids) {
    const out = [];
    const probe = material.get('session');
    if (probe.get('role') !== live.role) out.push('role');
    for (const [k, v] of probe.get('settings')) if (live.settings[k] !== v) out.push(`setting:${k}`);
    if (new Set(pids).size !== 1) out.push('pooler');
    if (!material.get('transactional')) out.push('no_transaction');
    const base = material.get('base').get('kind');
    if (base === 'none') out.push('unlocked_base');
    if (material.get('isolation') !== 'serializable' && base !== 'lock') out.push('isolation');
    return out;
  }

  /**
   * @param o { permit (payload), permitBytes, evidence, pkg (a lezárt csomag), material }
   * @returns { consumed, written, path, cReasons, issues, result, diff, reason }
   */
  async execute({ permit, permitBytes, evidence, pkg, material }) {
    if (!this.#evidenceOk(permit, evidence)) return { consumed: false, written: false, reason: 'E_EVIDENCE_CNF' };
    const t = this.#transportIssue();
    if (t) return { consumed: false, written: false, reason: t };
    const binding = pkg.get('bindings')[permit.get('binding_index')];
    if (!same(digest('package-hash', encode(pkg)), permit.get('package_digest')) || !binding || !same(binding.get('action_digest'), sqlActionDigest(material))) {
      return { consumed: false, written: false, reason: 'E_DB_MATERIAL' };
    }
    let client;
    try {
      client = await PgClient.connect({ ...this.target, transport: this.transport ?? tlsPinnedTransport(this.pin) });
    } catch (e) {
      // fail-closed: a szállítás nem jött létre (a pinelt TLS váza elutasít), írás és fogyasztás nincs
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
    if (!material.get('transactional')) {
      await runStatements(client, plan.statements);
      return { outcome: 'REQUEST_DISPATCHED', path };
    }
    await client.simple(`begin isolation level ${ISOLATION[material.get('isolation')]}`);
    try {
      const base = await lockBase(client, plain(material.get('base')));
      if (!base.ok) {
        await client.simple('rollback');
        return { rejected: true, reason: 'cas_conflict', freshBase: base.fresh, retry: 'human', outcome: 'APPROVED_REQUEST' };
      }
      const counters = await writeCounters(client);
      const before = await snapshot(client, plan.tables);
      try { await runStatements(client, plan.statements); } catch (e) {
        if (!(e instanceof PgError)) throw e;
        // a jóváhagyott utasítás élesben hibára fut (a próbán nem): a hatás nem a jóváhagyott, rollback (MIP-DB-4)
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', sqlstate: e.code, outcome: 'APPROVED_REQUEST' };
      }
      const touched = await touchedTables(client, counters);
      const diff = rowDiff(before, await snapshot(client, plan.tables));
      const outside = touched.filter((x) => !scopeTables.includes(x));
      if (outside.length) {
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', outside, diff, outcome: 'APPROVED_REQUEST' };
      }
      if (path === 'b_prime' && !sameDiff(diff, JSON.parse(material.get('diff')))) {
        await client.simple('rollback');
        return { rejected: true, reason: 'diff_mismatch', diff, outcome: 'APPROVED_REQUEST' };
      }
      try {
        await client.simple('commit', { dropResponse: this.faults.dropCommitResponse === true });
      } catch (e) {
        // MIP-CONF-367: a COMMIT elment, a válasz elveszett; a kimenet bizonytalan (MIP-PROTO-12)
        if (e instanceof PgClientError && e.code === 'E_PG_RESPONSE_LOST') return { reconciling: true, dispatched: true, reason: 'commit_response_lost', diff };
        throw e;
      }
      return { outcome: 'REQUEST_DISPATCHED', path, diff, touched };
    } catch (e) {
      if (client.txStatus !== 'I' && !client.closed) await client.simple('rollback').catch(() => {});
      throw e;
    }
  }
}
