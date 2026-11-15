// Covers: MIP-CONF-260, MIP-CONF-519, MIP-CONF-552.
// P10b: the pinned TLS transport of the DB adapter (MIP-DB-15) against real PostgreSQL 16 containers started with `ssl=on` and a
// pg_hba that rejects plaintext (hostnossl … reject): SSLRequest, verify-full chain and host name against the deployment CA, and
// the SPKI SHA-256 pin. A second server with another key under the same host name (DNS pointing elsewhere), a server with another
// CA, and a TLS-terminating MITM that rewrites DataRow messages are rejected before startup. Without a signed DEF-18 server statement
// the ceiling stays `proves: request` (MIP-DB-12). The certificates are generated in memory; without Docker the tests are skipped.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { TLS_SKIP, testCa, serverCert, startTlsPg } from './p10/pg-tls.js';
import { startPg } from './p10/pg-server.js';
import { tlsMitm } from './p10/tls-mitm.js';
import { setupServer, schemaWorld, dbFlow, rowsOf, verifyDbReceipt, plainTransportForTests } from './p10/db-world.js';
import { tlsPinnedTransport } from '../src/db/transport.js';
import { dsnHash } from '../src/db/adapter.js';
import { PgClient, PgClientError, PgError } from '../src/db/pg-client.js';
import { PROVES } from '../src/verifier/constants.js';

const T = { skip: TLS_SKIP };
let ca = null;
let A = null; // a pinelt szerver
let B = null; // ugyanaz a CA és hosztnév, más kulcs
let C = null; // más CA
let P = null; // TLS nélküli szerver (SSLRequest → N)
let srv = null;
const certs = {};

before(async () => {
  if (TLS_SKIP) return;
  ca = testCa('ca');
  const other = testCa('other-ca');
  certs.a = serverCert(ca, { serial: 2 });
  certs.b = serverCert(ca, { serial: 3 });
  certs.c = serverCert(other, { serial: 4 });
  certs.mitm = serverCert(ca, { serial: 5 });
  [A, B, C, P] = await Promise.all([startTlsPg({ ca, cert: certs.a }), startTlsPg({ ca, cert: certs.b }), startTlsPg({ ca: other, cert: certs.c }), startPg()]);
  srv = await setupServer('tls', { pg: A });
});
after(async () => { await Promise.all([A, B, C, P].filter(Boolean).map((s) => s.stop())); });

const accounts = (s) => `create table ${s}.accounts (id int primary key, balance int not null, version int not null);
  insert into ${s}.accounts values (1, 100, 1);`;
const debit = (sw) => ({
  statements: [{ sql: `update ${sw.t('accounts')} set balance = balance - $1, version = version + 1 where id = $2`, params: ['10', '1'] }],
  tables: [sw.t('accounts')], base: { kind: 'version', table: sw.t('accounts'), key: { id: '1' }, column: 'version', expected: 1 },
});
const pinFor = (target, cert = certs.a, caPem = ca.pem) => ({ dsn_hash: dsnHash(target), ca_pem: caPem, spki_sha256: cert.spki });
const requestOnly = (v) => PROVES.indexOf(v.output.proves) <= PROVES.indexOf('request');

async function withSchema(fn) {
  const sw = await schemaWorld(srv, accounts);
  try { return await fn(sw); } finally { await sw.close(); }
}

/** Az adapter elutasít a startup előtt: nincs fogyasztás, aktiválás, tárrekord, és az A szerveren nincs írás. */
async function rejectedBeforeStartup(f, sw) {
  const r = await f.run();
  assert.deepEqual([r.consumed, r.written, r.reason], [false, false, 'E_DB_TRANSPORT'], JSON.stringify(r));
  assert.deepEqual([f.cp.steps, f.w.store.recordOf(f.permit.payload.get(7))], [[], null]);
  assert.deepEqual(await rowsOf(sw.live, `select balance, version from ${sw.t('accounts')}`), [['100', '1']]);
}

test('P10b (MIP-DB-15): a kliens TLS-en megy (SSLRequest, TLS 1.2+, pg_stat_ssl), a szerver a plaintextet elutasítja (28000), a TLS-t nem támogató szerver `N` válasza E_DB_TRANSPORT', T, async () => {
  const c = await PgClient.connect(A.admin);
  try {
    assert.ok(['TLSv1.2', 'TLSv1.3'].includes(c.socket.getProtocol()), c.socket.getProtocol());
    assert.equal(c.socket.authorized, true);
    assert.deepEqual((await c.simple('select ssl::text from pg_stat_ssl where pid = pg_backend_pid()'))[0].rows, [['true']]);
  } finally { await c.close(); }
  await assert.rejects(PgClient.connect({ ...A.admin, transport: plainTransportForTests }), (e) => e instanceof PgError && e.code === '28000');
  // a gyári (ssl=off) PostgreSQL az SSLRequest-re `N`-t ad: a pinelt transport nem esik vissza plaintextre
  await assert.rejects(tlsPinnedTransport(pinFor(P.admin))('127.0.0.1', P.admin.port), (e) => e instanceof PgClientError && e.code === 'E_DB_TRANSPORT' && /SSLRequest → N/.test(e.message));
  await assert.rejects(tlsPinnedTransport({ ca_pem: ca.pem })('localhost', A.port), (e) => e.code === 'E_DB_TRANSPORT' && /SPKI/.test(e.message), 'SPKI-pin nélkül nincs kapcsolat');
});

test('MIP-CONF-552: verify-full szállítási identitás megvan, de a szerver nem a MIP-DEF-18 szerint megbízható (nincs aláírt állítás); `proves: request`, nem `proves: resource_transition`', T, () => withSchema(async (sw) => {
  const f = await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(srv.exec()) } });
  const r = await f.run();
  assert.deepEqual([r.result.state, r.transportVerified, r.trustedStatement, r.provesCeiling], ['COMMITTED', true, false, 'request']);
  assert.deepEqual(await rowsOf(sw.live, `select balance from ${sw.t('accounts')}`), [['90']]);
  const { v, rc, verifyPayload } = await verifyDbReceipt(f);
  assert.equal(v.exitCode, 0, JSON.stringify(v.output));
  assert.ok(requestOnly(v), v.output.proves);
  // ugyanez a receipt resource_transition-t állítva: a verifier aláírt szerver-állítás nélkül elutasítja
  const forged = new Map(rc.payload);
  forged.set('proves', 'resource_transition');
  forged.set('outcome', 'TRANSITION_OBSERVED');
  forged.set('claims', rc.payload.get('claims').map((c) => (c === 'REQUEST_DISPATCHED' ? 'TRANSITION_OBSERVED' : c)));
  const fv = verifyPayload(forged);
  assert.equal(fv.exitCode, 2, JSON.stringify(fv.output));
  assert.equal(fv.output.receipt_verdict, 'MALFORMED');
}));

test('MIP-CONF-519: a DB-hoszt DNS-e más szerverre mutat (a tanúsítvány vagy a kulcs nem a policy-ban rögzített); nincs írás', T, () => withSchema(async (sw) => {
  // ugyanaz a hosztnév és DSN, de B válaszol: a lánc és a hosztnév érvényes (azonos CA), a kulcs nem a pinelt
  const viaB = { ...srv.exec(), port: B.port };
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { liveTarget: viaB, adapter: { transport: null, pin: pinFor(viaB) } }), sw);
  await assert.rejects(tlsPinnedTransport(pinFor(viaB))('localhost', B.port), (e) => e.code === 'E_DB_TRANSPORT' && /SPKI/.test(e.message));
  // C más CA-tól: a lánc-ellenőrzés bukik
  const viaC = { ...srv.exec(), port: C.port };
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { liveTarget: viaC, adapter: { transport: null, pin: pinFor(viaC) } }), sw);
  await assert.rejects(tlsPinnedTransport(pinFor(viaC))('localhost', C.port), (e) => e.code === 'E_DB_TRANSPORT' && /TLS:/.test(e.message));
  // a pin más DSN-é: kapcsolódás sincs
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(viaB) } }), sw);
  // kontroll: a valódi szerver a saját pinjével elfogad
  assert.equal((await (await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(srv.exec()) } })).run()).result.state, 'COMMITTED');
}));

test('MIP-CONF-260: hamis RETURNING pinelt (MIP-DB-15), de aláírt állítás nélküli DB-szerveren; a receipt `proves: request`, nem `proves: resource_transition`, és az `outcome` a végrehajtó megfigyelése', T, () => withSchema(async (sw) => {
  const mitm = await tlsMitm({ cert: certs.mitm, upstream: { port: A.port, pin: A.pin }, rewrite: (vals) => vals.map((v) => (v === '100' ? '999' : v)) });
  try {
    // a MITM a DataRow-t tényleg átírja: a MITM kulcsára pinelt kliens a hamis egyenleget olvassa
    const fooled = await PgClient.connect({ ...srv.exec(), port: mitm.port, transport: tlsPinnedTransport({ ca_pem: ca.pem, spki_sha256: certs.mitm.spki }) });
    try { assert.deepEqual(await rowsOf(fooled, `select balance from ${sw.t('accounts')}`), [['999']]); } finally { await fooled.close(); }
    assert.ok(mitm.stats.rewrittenRows > 0);
    const before = { ...mitm.stats };
    // a valódi szerverre pinelt adapter a MITM-et a kézfogáskor elutasítja, mielőtt bármit olvasna
    const viaMitm = { ...srv.exec(), port: mitm.port };
    await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { liveTarget: viaMitm, adapter: { transport: null, pin: pinFor(viaMitm) } }), sw);
    assert.deepEqual([mitm.stats.toClientBytes, mitm.stats.rewrittenRows], [before.toClientBytes, before.rewrittenRows], 'a kézfogás után egy bájt sem ment a kliensnek');
    assert.ok(mitm.stats.connections > before.connections);
  } finally { await mitm.close(); }
  // a pinelt, valódi szerver aláírt állítás nélkül: a plafon request, az outcome a végrehajtó megfigyelése
  const f = await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(srv.exec()) } });
  const r = await f.run();
  assert.deepEqual([r.result.state, r.result.outcome, r.provesCeiling], ['COMMITTED', 'REQUEST_DISPATCHED', 'request']);
  const { v, rc } = await verifyDbReceipt(f, r.result.outcome);
  assert.equal(v.exitCode, 0, JSON.stringify(v.output));
  assert.ok(requestOnly(v));
  assert.equal(rc.payload.get('outcome'), 'REQUEST_DISPATCHED');
}));
