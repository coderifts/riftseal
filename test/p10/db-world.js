// The world of the P10 DB tests: on real PostgreSQL a live (`rs_<tag>_live`) and a probe database (`rs_<tag>_probe`, the
// "clone"), the executor role (`rs_exec_<tag>`: not superuser, without EXECUTE rights, with `statement_timeout`), a schema per test in both
// databases, and the P2a world (issuer, software store, consumption point with the DB `target_scope`). The package is sealed
// on the probe (prepareSqlBinding), the Permit comes from the issuer, consumption goes through the DbAdapter.
import { randomBytes } from 'node:crypto';
import { connect as netConnect } from 'node:net';
import { PgClient } from '../../src/db/pg-client.js';
import { DbAdapter, dbTargetScope, prepareSqlBinding, sqlMaterial, sqlBinding } from '../../src/db/adapter.js';
import { sessionFingerprint } from '../../src/db/catalog.js';
import { sealPackage } from '../../src/executor/package.js';
import { activationEvidence } from '../../src/executor/receipt.js';
import { targetScopeHash } from '../../src/issuer/activation.js';
import { makeWorld, consumptionPoint, issue, SPIFFE, M } from '../p2a/world.js';
import { startPg } from './pg-server.js';

const EXEC_PASSWORD = randomBytes(12).toString('hex');

/**
 * Test only: unencrypted TCP transport to the local test server (src/db holds only the pinned TLS frame, MIP-DB-15). The
 * transport identity is not verified, so the receipt `proves` is at most `request` (MIP-DB-12).
 * @returns Promise<Duplex> the open socket before startup
 */
export function plainTransportForTests(host, port, { connectTimeoutMs = 10000 } = {}) {
  return new Promise((ok, fail) => {
    const s = netConnect({ host, port });
    const t = setTimeout(() => { s.destroy(); fail(new Error(`timeout: ${host}:${port}`)); }, connectTimeoutMs);
    s.once('connect', () => { clearTimeout(t); ok(s); });
    s.once('error', (e) => { clearTimeout(t); fail(e); });
  });
}
let SEQ = 0;

/**
 * The server, the two databases and the two executor roles (the second: MIP-CONF-255, a different role on probe and live); once in
 * the file `before`. The names are unique per file via `tag`: in CI the test files use the same server in parallel.
 */
export async function setupServer(tag, { pg: started = null } = {}) {
  // P10b: the TLS server (test/p10/pg-tls.js) started in advance, with its own pinned transport; otherwise the plaintext server
  const pg = started ?? await startPg();
  const transport = pg.transport ?? plainTransportForTests;
  const admin = await PgClient.connect({ ...pg.admin, transport });
  const role = `rs_exec_${tag}`;
  const role2 = `rs_exec2_${tag}`;
  const liveDb = `rs_${tag}_live`;
  const probeDb = `rs_${tag}_probe`;
  for (const name of [role, role2]) {
    const exists = (await admin.query('select count(*)::text from pg_catalog.pg_roles where rolname = $1', [name])).rows[0][0] !== '0';
    await admin.simple(`${exists ? 'alter' : 'create'} role ${name} login password '${EXEC_PASSWORD}'`);
    await admin.simple(`alter role ${name} set statement_timeout = '5s'`);
  }
  for (const db of [liveDb, probeDb]) {
    await admin.simple(`drop database if exists ${db} with (force)`);
    await admin.simple(`create database ${db}`);
  }
  await admin.close();
  const conn = (database, user = 'postgres', password = pg.admin.password) => ({ ...pg.admin, database, user, password, transport });
  return {
    pg, conn, role, role2, liveDb, probeDb,
    exec: (database = liveDb) => conn(database, role, EXEC_PASSWORD), exec2: (database = liveDb) => conn(database, role2, EXEC_PASSWORD),
    adminOn: (database) => PgClient.connect(conn(database)),
  };
}

/**
 * A per-test schema in both databases with the same schema and data; `setup` receives the schema name.
 * @returns { schema, t: (name) => 'schema.name', live, probe (admin clients), close }
 */
export async function schemaWorld(srv, setup, { extensions = [], grants = true } = {}) {
  SEQ += 1;
  const schema = `s${SEQ}_${randomBytes(3).toString('hex')}`;
  const clients = {};
  for (const [k, db] of [['live', srv.liveDb], ['probe', srv.probeDb]]) {
    const c = await srv.adminOn(db);
    for (const e of extensions) await c.simple(`create extension if not exists "${e}" schema public`);
    await c.simple(`create schema ${schema}; grant usage on schema ${schema} to ${srv.role}, ${srv.role2}; set search_path = ${schema}`);
    await c.simple(setup(schema));
    if (grants) {
      await c.simple(`grant select, insert, update, delete on all tables in schema ${schema} to ${srv.role}, ${srv.role2}; grant usage, select on all sequences in schema ${schema} to ${srv.role}, ${srv.role2}`);
      await c.simple(`revoke execute on all routines in schema ${schema} from public; revoke execute on all routines in schema public from public`);
    }
    await c.simple('reset search_path');
    clients[k] = c;
  }
  return {
    schema, t: (name) => `${schema}.${name}`, ...clients,
    close: async () => { await clients.live.close(); await clients.probe.close(); },
  };
}

/**
 * The full path: sealing on the probe, Permit, adapter. @param plan the prepareSqlBinding plan (without `domain`)
 * @param o.servers the `db_servers` entries of the issuer policy ({ dsn_hash, spki_sha256, ca_digest? }; MIP 1.2aq U-135: the pin
 *   source is the policy); defaults to a mirror of the deployment `adapter.pin`, if any
 * @returns { w, sealed, permit, material, scope, cp, adapter, evidence, run }
 */
export async function dbFlow(srv, plan, { probeTarget, liveTarget, scopeTables, adapter: adapterOpts = {}, world = {}, crafted = false, servers } = {}) {
  const live = liveTarget ?? srv.exec(srv.liveDb);
  const probe = await PgClient.connect(probeTarget ?? srv.exec(crafted ? srv.liveDb : srv.probeDb));
  let prepared;
  try {
    if (crafted) {
      // test only: material assembled without the sealing findings (to measure the adapter own check)
      const fp = await sessionFingerprint(probe);
      const material = sqlMaterial(plan, { role: fp.role, settings: fp.settings }, {});
      prepared = { material, binding: sqlBinding(material, 'db:rs_live'), diff: {} };
    } else prepared = await prepareSqlBinding(probe, { ...plan, domain: 'db:rs_live' });
  } finally { await probe.close(); }
  const entries = servers ?? (adapterOpts.pin ? [adapterOpts.pin] : []);
  const withServers = (p) => {
    const base = (world.policy ?? ((x) => x))(p);
    if (!entries.length) return base;
    return new Map([...base, ['db_servers', entries.map((e) => M([['dsn_hash', e.dsn_hash], ['spki_sha256', e.spki_sha256], ...(e.ca_digest ? [['ca_digest', e.ca_digest]] : [])]))]]);
  };
  const w = makeWorld({ ...world, policy: withServers });
  const scope = dbTargetScope(srv.exec(srv.liveDb), scopeTables ?? plan.tables);
  const sealed = sealPackage({
    bindings: [prepared.binding], policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, workloadId: SPIFFE, executorId: 'exec-test-1',
    expiresAt: w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }],
  });
  const permit = issue(w, sealed, { targetScope: scope });
  if (permit.rejection) throw permit.rejection;
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: 'cp-db-1', targetScope: scope });
  cp.trace = true;
  const adapter = new DbAdapter({
    target: live, pin: null, transport: plainTransportForTests, policy: w.iss.policy.payload, cp, executorKeys: [{ kid: w.K.executor.kid, key: w.K.executor.publicKey }], ...adapterOpts,
  });
  const evidenceBy = (key) => activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: w.now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: cp.id, targetScopeHash: targetScopeHash(scope), nonce: new Uint8Array(randomBytes(16)),
  }, key);
  const evidence = evidenceBy(w.K.executor.privateKey);
  const run = (o = {}) => adapter.execute({ permit: permit.payload, permitBytes: permit.bytes, evidence: o.evidence ?? evidence, pkg: sealed.pkg, material: o.material ?? prepared.material });
  return { w, sealed, permit, material: prepared.material, diff: prepared.diff, scope, cp, adapter, evidence, evidenceBy, run };
}

/** The table rows via a SELECT (state check in the tests). */
export async function rowsOf(client, sql) {
  return (await client.simple(sql))[0].rows;
}

/**
 * The consumption receipt (observe mode) and the verifier judgement: the DB target receipt with the existing verifier (MIP-VER-16; without
 * a trusted server statement `proves` is at most `request`). No new bundle is added to the conformance set.
 */
export async function verifyDbReceipt(f, outcome = 'REQUEST_DISPATCHED') {
  const { writeReceipt, assembleBundle } = await import('../../src/executor/stub.js');
  const { signObject } = await import('../../src/fixtures/bundle-build.js');
  const { verifyBundle } = await import('../../src/verifier/index.js');
  const { DISPLAY, M } = await import('../p2a/world.js');
  const { w, permit } = f;
  const kss = w.iss.latestKeyStatus();
  const rc = writeReceipt({ permit, outcome, now: w.now, displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: 250, executorKey: w.K.executor.privateKey, decision: 'approve' });
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', 1], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const { signReceipt } = await import('../../src/executor/receipt.js');
  const bundleOf = (receiptBytes) => assembleBundle({ receipt: receiptBytes, permit: permit.bytes, mandateBytes: w.mandateBytes, policyBytes: w.policyBytes, register: w.iss.keyRegisterObject(), revocation: w.iss.revocationSnapshot(), keyStatus: [kss], countersignature: undefined, owner: w.K.owner, issuer: w.K.issuer, mandateHistory: [hist], asOf: { value: w.now(), source: 'nts' } });
  // P10b: judging a modified (re-signed) variant of the receipt core, e.g. a receipt claiming resource_transition
  const verifyPayload = (payload) => verifyBundle(bundleOf(signReceipt(payload, w.K.executor.privateKey)));
  return { rc, v: verifyBundle(bundleOf(rc.bytes)), verifyPayload };
}
