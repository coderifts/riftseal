// Covers: MIP-CONF-260, MIP-CONF-519, MIP-CONF-552, MIP-CONF-852, MIP-CONF-856.
// P10b: the pinned TLS transport of the DB adapter (MIP-DB-15) against real PostgreSQL 16 containers started with `ssl=on` and a
// pg_hba that rejects plaintext (hostnossl … reject): SSLRequest, verify-full chain and host name against the deployment CA, and
// the SPKI SHA-256 pin. A second server with another key under the same host name (DNS pointing elsewhere), a server with another
// CA, and a TLS-terminating MITM that rewrites DataRow messages are rejected before startup. Without a signed DEF-18 server statement
// the ceiling stays `proves: request` (MIP-DB-12). MIP 1.2aq: the pin source is the issuer policy's `db_servers` entry and a
// deployment pin that disagrees with it is rejected (U-135); an SSLRequest answer longer than one byte is rejected (U-138, no
// container needed). The certificates are generated in memory; without Docker the container tests are skipped.
import { test, before, after } from 'node:test';
import { createServer } from 'node:net';
import { X509Certificate } from 'node:crypto';
import assert from 'node:assert/strict';
import { TLS_SKIP, testCa, serverCert, startTlsPg } from './p10/pg-tls.js';
import { startPg } from './p10/pg-server.js';
import { tlsMitm } from './p10/tls-mitm.js';
import { setupServer, schemaWorld, dbFlow, rowsOf, verifyDbReceipt, plainTransportForTests } from './p10/db-world.js';
import { tlsPinnedTransport } from '../src/db/transport.js';
import { dsnHash } from '../src/db/adapter.js';
import { digest } from '../src/digest.js';
import { PgClient, PgClientError, PgError } from '../src/db/pg-client.js';
import { PROVES } from '../src/verifier/constants.js';

const T = { skip: TLS_SKIP };
let ca = null;
let otherCa = null;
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
  otherCa = other;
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
async function rejectedBeforeStartup(f, sw, reason = 'E_DB_TRANSPORT') {
  const r = await f.run();
  assert.deepEqual([r.consumed, r.written, r.reason], [false, false, reason], JSON.stringify(r));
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
  // a pin más DSN-é (a policy-ban sincs a cél bejegyzése): kapcsolódás sincs (MIP 1.2aq U-135)
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(viaB) } }), sw, 'E_DB_UNPINNED');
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

const caDigest = (pem) => digest('input', new Uint8Array(new X509Certificate(pem).raw));
const entryFor = (target, cert = certs.a, caPem = null) => ({ dsn_hash: dsnHash(target), spki_sha256: cert.spki, ...(caPem ? { ca_digest: caDigest(caPem) } : {}) });

test('MIP-CONF-856: A végrehajtó telepítési pinje eltér a policy `db_servers` bejegyzésétől (más SPKI vagy CA); nincs kapcsolat, nincs írás (E_DB_PIN_MISMATCH)', T, () => withSchema(async (sw) => {
  const target = srv.exec();
  // más SPKI: a policy A kulcsát rögzíti, a telepítési pin B-ét
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(target, certs.b) }, servers: [entryFor(target)] }), sw, 'E_DB_PIN_MISMATCH');
  // más CA: a policy `ca_digest`-je a másik CA-é, a telepítési CA a sajátja
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(target) }, servers: [entryFor(target, certs.a, otherCa.pem)] }), sw, 'E_DB_PIN_MISMATCH');
  // a policy-bejegyzés nélküli telepítési pin nem pin (a forrás a policy)
  await rejectedBeforeStartup(await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(target) }, servers: [] }), sw, 'E_DB_UNPINNED');
  // kontroll: egyező SPKI és `ca_digest` mellett, és telepítési pin nélkül (csak a policy és a telepítési CA) is COMMITTED
  assert.equal((await (await dbFlow(srv, debit(sw), { adapter: { transport: null, pin: pinFor(target) }, servers: [entryFor(target, certs.a, ca.pem)] })).run()).result.state, 'COMMITTED');
  await sw.live.simple(`update ${sw.t('accounts')} set balance = 100, version = 1 where id = 1`);
  assert.equal((await (await dbFlow(srv, debit(sw), { adapter: { transport: null, caPem: ca.pem }, servers: [entryFor(target, certs.a, ca.pem)] })).run()).result.state, 'COMMITTED');
}));

test('MIP-CONF-852: Az SSLRequest-re a szerver több bájtot ad (`S` és utána adat); nincs kapcsolat, a startup nem megy (E_DB_TRANSPORT)', async () => {
  const received = [];
  const server = createServer((sock) => {
    sock.on('data', (d) => { received.push(d); if (received.length === 1) sock.write(Buffer.concat([Buffer.from('S'), Buffer.from([0x16, 0x03, 0x03, 0x00, 0x00])])); });
    sock.on('error', () => {});
  });
  await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  try {
    const pin = { ca_pem: testCa('multibyte').pem, spki_sha256: new Uint8Array(32).fill(7) };
    await assert.rejects(tlsPinnedTransport(pin)('127.0.0.1', server.address().port), (e) => e instanceof PgClientError && e.code === 'E_DB_TRANSPORT' && /nem egy bájt/.test(e.message));
    await new Promise((ok) => { setTimeout(ok, 50); });
    // a szerver csak a 8 bájtos SSLRequest-et kapta: se ClientHello, se startup
    const all = Buffer.concat(received);
    assert.deepEqual([all.length, all.readInt32BE(4)], [8, 80877103]);
  } finally { await new Promise((ok) => { server.close(ok); }); }
});
