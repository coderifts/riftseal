// Covers: MIP-CONF-1117…MIP-CONF-1126 (fix-084, MIP 1.2bi, U-243): what the review of fix-083 (review-084) named, at the key status
// snapshots both verifiers read and at the issuer's countersignature. The names of the inputs are those of the review's table.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { writeReceipt } from '../src/executor/stub.js';
import { assertionRecord, keyRegisterPayload, revocationPayload, T0 } from '../src/fixtures/build.js';
import { buildBundle, DEFAULT_KSS, kstate, signObject } from '../src/fixtures/bundle-build.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { createIssuerServer, ISSUER_ROUTES } from '../src/issuer/server.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { approvals, DISPLAY, issue, M, makeWorld, seal, SPIFFE } from './p2a/world.js';

const at = (p) => new URL(`../${p}`, import.meta.url).pathname;
const hex = (b) => Buffer.from(b).toString('hex');
const text = (p) => readFileSync(at(p), 'utf8');
const doc = (p) => text(p).replace(/\s+/g, ' ');

const PYTHON = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => {
  try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return true; } catch { return false; }
});

/** The fixture bundle of `o`, read by the two verifiers' command lines, which agree byte for byte. */
function read(t, o) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-fix084-'));
  try {
    for (const [name, v] of Object.entries(buildBundle(loadKeys(), o).files)) writeFileSync(join(dir, name), v instanceof Uint8Array ? v : JSON.stringify(v));
    const args = ['--bundle', dir, '--pin', join(dir, 'pin.json')];
    const js = spawnSync(process.execPath, [at('bin/riftseal-verify.js'), ...args], { encoding: 'utf8' });
    if (PYTHON) {
      const py = spawnSync(PYTHON, ['-m', 'riftseal_verifier.cli', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: at('python') } });
      assert.deepEqual([py.status, py.stdout, py.stderr], [js.status, js.stdout, js.stderr], 'the Python verifier');
    } else t.diagnostic('no Python with the cryptography module here: the Python verifier is not measured');
    const r = verifyBundle(loadBundleDir(dir));
    assert.deepEqual([js.status, js.stdout], [r.exitCode, r.json]);
    return {
      exit: r.exitCode, codes: r.detail.reasons.map((x) => x.code), messages: r.detail.reasons.map((x) => x.message),
      executor: r.output.signers.executor, issuer: r.output.signers.issuer, evaluation: r.output.key_status_evaluation, proves: r.output.proves,
    };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const states = (o = {}) => (k) => ['issuer', 'issuer2', 'executor'].map((n) => kstate(k[n], ...(o[n] ?? ['active'])));
const REVOKED = ['revoked', null, T0 + 30];
const RETIRED = ['retired', T0 - 100, null];
const snap = (id, previous, dt, o, signer) => ({ id, previous, iat: T0 + dt, states: states(o), ...(signer ? { signer } : {}) });
const registerRetires = (time) => (r, { keys } = {}) => new Map([...r, ['keys', r.get('keys').map((k) => (hex(k.get('kid')) === hex((keys ?? loadKeys()).executor.kid) ? new Map([...k, ['retired_at', time]]) : k))]]);
const NTS = { anchor: null, asOf: { value: T0 + 200, source: 'nts' } };
const SELF = { asOf: { value: T0 + 200, source: 'self_asserted' } };
const BY_2 = { permitSigner: 'issuer2', countersig: { signer: 'issuer2' } };
const D = DEFAULT_KSS;
const [k1, k2] = D;
const TRANSITION = {
  serverStatements: [{}],
  receipt: (r) => new Map([...r, ['outcome', 'TRANSITION_OBSERVED'], ['proves', 'resource_transition'], ['claims', r.get('claims').map((c) => (c === 'REQUEST_DISPATCHED' ? 'TRANSITION_OBSERVED' : c))]]),
};
const STALE = ['E_SNAPSHOT_STALE', 'E_COUNTERSIGN_SIGNER'];
const NO_STATUS = { exit: 1, codes: ['E_SNAPSHOT_BEHIND', 'E_COUNTERSIGN_SIGNER'], executor: 'UNKNOWN_KEY_STATUS', issuer: 'UNKNOWN_KEY_STATUS' };
/** The fields of `want` in what the verifiers read, for each [name, input, want]; every case runs, so a failure names them all. */
function table(t, rows) {
  const got = {}; const wanted = {};
  for (const [name, input, want] of rows) {
    const r = read(t, input);
    got[name] = Object.fromEntries(Object.keys(want).map((k) => [k, r[k]]));
    wanted[name] = want;
  }
  assert.deepEqual(got, wanted);
}

test('MIP-CONF-1117 a snapshot signed by a key that another snapshot gives as revoked (fix-084, U-243): it is not used and says nothing, so the revoked key does not make itself active, by a later unconnected chain or in the chain itself; without it the reading is the same (MIP-VER-19)', (t) => {
  const c1 = [snap('p-2', 'p-1', -2000, { issuer: REVOKED }, 'issuer2')];
  const c2 = [snap('kss-2', 'kss-1', -60, { issuer: REVOKED }, 'issuer2')];
  const g1 = [snap('kss-2', 'kss-1', -60, { executor: REVOKED, issuer: REVOKED }, 'issuer2')];
  const stale = { exit: 1, codes: STALE };
  const issuerRevoked = { exit: 1, codes: ['E_COUNTERSIGN_SIGNER'], executor: 'SIGNATURE_VALID', issuer: 'REVOKED_KEY' };
  const executorRevoked = { exit: 1, codes: [], executor: 'REVOKED_KEY', issuer: 'SIGNATURE_VALID' };
  const third = snap('kss-3', 'kss-2', 50, {}, 'issuer');
  // release-084-prep (U-244): the register and the revocation snapshot are the other key's here, so that only the snapshots are measured
  const post = (files, { keys }) => {
    files['key-register.cbor'] = signObject(keys.issuer2, 'key-register', keyRegisterPayload(keys));
    files['revocation-snapshot.cbor'] = signObject(keys.issuer2, 'revocation-snapshot', revocationPayload());
  };
  table(t, [
    ['C1', { ...NTS, ...BY_2, kss: { own: c1, presented: D } }, stale],
    ['C1x', { ...NTS, ...BY_2, kss: { own: c1, presented: [] } }, stale],
    ['C2', { ...NTS, kss: { own: c2, presented: [k1, third] } }, issuerRevoked],
    ['C2x', { ...NTS, kss: { own: c2, presented: [k1] } }, issuerRevoked],
    ['G1', { ...NTS, ...BY_2, kss: { own: g1, presented: [k1, third] } }, executorRevoked],
    ['G1x', { ...NTS, ...BY_2, kss: { own: g1, presented: [k1] } }, executorRevoked],
    // a compromised key alone gives its own statement on itself: it takes nothing out, and the verdict is the revocation
    ['a statement on its own signer', { ...NTS, kss: { presented: [k1, snap('kss-2', 'kss-1', -60, { issuer: REVOKED })] } }, issuerRevoked],
  ].map(([name, input, want]) => [name, { ...input, post }, want]));
});

test('MIP-CONF-1118 a snapshot that is left out held a revocation or an earlier retirement that no snapshot in use gives (fix-084, U-243): a revoked, a retired or a not yet reported key that gives the other issuer key as revoked does not take the pinned revocation of the executor out: no key status is known, whatever the as_of (MIP-VER-19)', (t) => {
  const modes = [['nts', NTS], ['anchored', {}], ['self_asserted', SELF]];
  const both = [k1, snap('kss-3', 'kss-2', 50, { issuer2: REVOKED }, 'issuer')];
  const apart = [...D, snap('z-1', null, 100, { issuer2: REVOKED }, 'issuer')];
  const pinned = (o) => [snap('q-3', 'q-2', -30, o, 'issuer2')];
  table(t, modes.flatMap(([name, mode]) => [
    [`${name}, its signer is revoked`, { ...mode, ...BY_2, kss: { own: [snap('kss-2', 'kss-1', -60, { executor: REVOKED, issuer: REVOKED }, 'issuer2')], presented: both } }, NO_STATUS],
    [`${name}, its signer is retired`, { ...mode, kss: { own: pinned({ executor: REVOKED, issuer: RETIRED }), presented: apart } }, NO_STATUS],
    [`${name}, its signer is not reported`, { ...mode, kss: { own: pinned({ executor: REVOKED }), presented: apart } }, NO_STATUS],
    [`${name}, a pinned retirement`, { ...mode, kss: { own: pinned({ executor: RETIRED }), presented: apart } }, NO_STATUS],
    [`${name}, nothing is lost`, { ...mode, kss: { own: pinned({}), presented: apart } }, { exit: 0, codes: [] }],
  ]));
});

test('MIP-CONF-1119 two pinned snapshots with one identifier and other bytes (fix-084, U-243): E_SNAPSHOT_BEHIND and exit 1 in both orders, with an nts and an anchored as_of; the same bytes twice are one (MIP-VER-19)', (t) => {
  const other = snap('kss-2', 'kss-1', -61, { executor: REVOKED });
  const first = snap('kss-1', null, -4000, { executor: REVOKED });
  table(t, [
    ['A1', { ...NTS, kss: { own: [other, k2], presented: D } }, NO_STATUS],
    ['A2', { ...NTS, kss: { own: [k2, other], presented: D } }, NO_STATUS],
    ['A3', { kss: { own: [first, k1], presented: D } }, NO_STATUS],
    ['A3 in the other order', { kss: { own: [k1, first], presented: D } }, NO_STATUS],
    ['the same bytes', { kss: { own: [...D, ...D], presented: [...D, ...D] } }, { exit: 0, codes: [] }],
  ]);
});

test('MIP-CONF-1120 two presented snapshots with one identifier and other bytes (fix-084, U-243): the reading is E_SNAPSHOT_BEHIND and exit 1 in both orders of the files (MIP-VER-19)', (t) => {
  const other = snap('kss-2', 'kss-1', -61, { executor: REVOKED });
  table(t, [['8', [k1, k2, other]], ['8r', [k1, other, k2]]].flatMap(([name, presented]) => [
    [name, { ...NTS, kss: { presented } }, NO_STATUS], [`${name} anchored`, { kss: { presented } }, NO_STATUS]]));
});

test('MIP-CONF-1121 a retirement outside the chain used (fix-084, U-243): the earliest retired_at of the snapshots counts as inside it, so a receipt signed after it is KEY_RETIRED_AFTER_SIGNING (MIP-VER-4, MIP-VER-19)', (t) => {
  const retired = { exit: 1, codes: [], executor: 'KEY_RETIRED_AFTER_SIGNING', evaluation: 'evaluated' };
  const later = ['retired', T0 + 5000, null];
  table(t, [
    ['B1', { ...NTS, kss: { own: [snap('p-2', 'p-1', -90, { executor: RETIRED })], presented: D } }, retired],
    ['F2', { ...TRANSITION, kss: { own: [snap('r-1', null, 100, { executor: RETIRED })], presented: D } }, retired],
    ['F3', { ...TRANSITION, kss: { own: [snap('kss-3', 'kss-2', 100, { executor: RETIRED })], presented: D } }, retired],
    ['F4', { ...NTS, kss: { own: [snap('r-9', 'r-8', -90, { executor: RETIRED })], presented: D } }, retired],
    ['the earliest of two', { ...NTS, kss: { own: [snap('r-9', 'r-8', -90, { executor: RETIRED }), snap('q-9', 'q-8', -80, { executor: later })], presented: D } }, retired],
    ['the earliest of two, the other order', { ...NTS, kss: { own: [snap('q-9', 'q-8', -90, { executor: later }), snap('r-9', 'r-8', -80, { executor: RETIRED })], presented: D } }, retired],
    ['an earlier element of the chain used', { ...NTS, kss: { presented: [snap('kss-1', null, -3600, { executor: RETIRED }), k2] } }, retired],
    // a retired key without a time, whose time the register has, does not come before an earlier retirement
    ['no time beside the register\'s later one', { ...NTS, register: registerRetires(T0 + 5000), kss: { own: [snap('q-9', 'q-8', -90, { executor: RETIRED })], presented: [...D, snap('r-9', 'r-8', -80, { executor: ['retired', null, null] })] } }, retired],
    ['retired after the receipt', { kss: { own: [snap('r-1', null, 100, { executor: later })], presented: D } }, { exit: 0, executor: 'RETIRED_KEY_VALID_AT_ISSUE' }],
  ]);
});

test('MIP-CONF-1122 a revocation counts whatever the as_of (fix-084, U-243): with a self_asserted as_of and beside E_ASOF_ANCHOR the receipt is REVOKED_KEY and the evaluation stays not_evaluated; a later element of the chain does not lift it (MIP-VER-3, MIP-VER-19)', (t) => {
  const own = [snap('p-2', 'p-1', 50, { executor: REVOKED })];
  const revoked = { exit: 1, executor: 'REVOKED_KEY', evaluation: 'not_evaluated' };
  const lifted = { own: [snap('kss-2', 'kss-1', -60, { executor: REVOKED })], presented: [k1, snap('kss-3', 'kss-2', 50)] };
  table(t, [
    ['D1', { ...SELF, kss: { own, presented: D } }, { ...revoked, codes: [] }],
    ['D1 presented', { ...SELF, kss: { presented: [...D, ...own] } }, { ...revoked, codes: [] }],
    ['D2', { asOf: { value: T0 + 201, source: 'anchored' }, kss: { own, presented: D } }, { ...revoked, codes: ['E_ASOF_ANCHOR'] }],
    ['no revocation', { ...SELF, kss: { presented: D } }, { exit: 0, codes: [], executor: 'SIGNATURE_VALID', evaluation: 'not_evaluated' }],
    ['C3', { kss: lifted }, { exit: 1, codes: [], executor: 'REVOKED_KEY', evaluation: 'evaluated' }],
    ['C3 self_asserted', { ...SELF, kss: lifted }, { ...revoked, codes: [] }],
  ]);
});

test('MIP-CONF-1123 an anchored receipt beside a pinned snapshot of a later start of the issuer (fix-084, U-243): the chain that has the named snapshot is evaluated, so the receipt keeps its proves; a revocation of the other chain counts (MIP-VER-19)', (t) => {
  const good = { exit: 0, codes: [], evaluation: 'evaluated' };
  table(t, [
    ['F1', { ...TRANSITION, kss: { own: [snap('r-1', null, 100)], presented: D } }, { ...good, proves: 'resource_transition' }],
    ['2a', { kss: { own: [snap('p-2', 'p-1', 50)], presented: D } }, { ...good, proves: 'request' }],
    ['2c', { kss: { own: [snap('p-2', 'p-1', -60)], presented: D } }, { ...good, proves: 'request' }],
    ['a revocation of the later start', { ...TRANSITION, kss: { own: [snap('r-1', null, 100, { executor: REVOKED })], presented: D } }, { exit: 1, codes: [], executor: 'REVOKED_KEY' }],
    ['5, the named one is missing', { kss: { presented: [k1] } }, { exit: 0, codes: ['E_SNAPSHOT_BEHIND'], evaluation: 'not_evaluated' }],
  ]);
});

test('MIP-CONF-1124 a circle of previous links (fix-084, U-243): E_SNAPSHOT_BEHIND "the chain is a cycle" and exit 1, in both orders of the files, also of an element that names itself; branches of one depth are ordered by the signed time (MIP-VER-19)', (t) => {
  const circle = [{ ...k1, previous: 'kss-2' }, k2];
  const itself = [k1, { ...k2, previous: 'kss-2' }];
  for (const [name, mode, presented] of [['4', {}, circle], ['4s', {}, itself], ['4n', NTS, circle]]) {
    for (const files of [presented, [...presented].reverse()]) {
      const r = read(t, { ...mode, kss: { presented: files } });
      assert.deepEqual([r.exit, r.codes, r.executor, r.messages.some((m) => m.includes('the chain is a cycle'))], [1, NO_STATUS.codes, NO_STATUS.executor, true], name);
    }
  }
  const old = snap('b-2', 'kss-1', -3000);
  table(t, [['the old one first', [k1, old, k2]], ['the old one last', [k1, k2, old]]].map(([name, presented]) => [name, { ...NTS, kss: { presented } }, { exit: 0, codes: [] }]));
});

test('MIP-CONF-1125 a snapshot dated after the as_of (fix-084, U-243): with an nts as_of one more than the leeway of 30 s later is not fresh: E_SNAPSHOT_STALE and exit 1; one 30 s later is (MIP-VER-19)', (t) => {
  const later = (s) => ({ ...NTS, kss: { own: [snap('p-2', 'p-1', 50)], presented: [...D, snap('f-2', 'f-1', 200 + s)] } });
  table(t, [
    ['E1', later(315360000), { exit: 1, codes: STALE, executor: 'UNKNOWN_KEY_STATUS' }],
    ['31 s', later(31), { exit: 1, codes: STALE }],
    ['30 s', later(30), { exit: 0, codes: [] }],
  ]);
});

test('MIP-CONF-1126 a permit_ref that gives no usable TTL (fix-084, U-243): integers above 2^53, a missing field or an end before the issuance leave the issuer\'s own TTL as the bound', () => {
  const { iss } = makeWorld();
  for (const [from, to] of [[1, 2n ** 60n], [2n ** 60n, 1], [2, 1], [1, undefined], [undefined, 1]]) assert.equal(iss.permitTtlOf(new Map([['issued_at', from], ['not_after', to]])), Infinity);
  assert.equal(iss.permitTtlOf(undefined), Infinity);
  assert.equal(iss.permitTtlOf(new Map([['issued_at', 1], ['not_after', 61]])), 60);
});

/** The mandate with a second owner credential (the two assertions of a break-glass request) and one approver. */
function twoOwners(m) {
  const second = loadKeys().approver2.webauthn.credential_id_hex;
  return new Map([...m, ['credentials', m.get('credentials').map((c) => (hex(c.get('credential_id')) === second ? new Map([...c, ['role', 'owner']]) : c))], ['m_of_n', M([['m', 1], ['n', 1]])]]);
}
const named = (cose) => decode(decode(cose)[2]);

test('MIP-CONF-1126 the countersignature of a receipt whose Permit the issuer does not hold (fix-084, U-243): the TTL is that of the receipt\'s permit_ref, at most the issuer\'s own: 61 s after a snapshot the receipt of a 60 s Permit names a new one (MIP-PROTO-21)', () => {
  const run = (duration, held, age) => {
    const w = makeWorld({ policy: (p) => new Map([...p, ['classification_table', M([])]]), mandate: twoOwners });
    const s = seal(w);
    const assertions = ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(w.K[c], ['break_glass', s.digest, 'incident'], { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() }));
    const p = issue(w, s, duration ? { bindingIndex: 0, approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', duration], ['assertions', assertions]]) } : { approvals: approvals(w, s.digest, { creds: ['approver1'] }) });
    const id = named(w.iss.latestKeyStatus()).get('snapshot_id');
    const receipt = writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: id, store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: 250, executorKey: w.K.executor.privateKey, decision: 'approve' }).bytes;
    if (!held) w.iss.permits = new Map();
    w.clock.t += age;
    return named(w.iss.countersign(M([['mip_version', 'riftseal-mip/1.0'], ['receipt', receipt]]))).get('key_status_snapshot_id') === id;
  };
  const kept = { 'held 60 s': run(60, true, 61), 'not held 60 s': run(60, false, 61), 'not held 60 s, 30 s old': run(60, false, 30), 'not held 300 s': run(null, false, 61), 'not held 300 s, 151 s old': run(null, false, 151) };
  assert.deepEqual(kept, { 'held 60 s': false, 'not held 60 s': false, 'not held 60 s, 30 s old': true, 'not held 300 s': true, 'not held 300 s, 151 s old': false });
});

test('fix-084 key-register-state-is-lost-at-a-restart: the documentation says that no command of this release closes an issuer key, and the src has no caller of the register\'s closing', () => {
  assert.match(doc('docs/operations.md'), /This release has no command that closes an issuer key/);
  assert.match(doc('SECURITY.md'), /no command that closes an issuer key/);
  const files = readdirSync(at('src'), { recursive: true }).filter((f) => f.endsWith('.js'));
  assert.deepEqual(files.filter((f) => /keyRegister\.apply\(/.test(text(`src/${f}`))), []);
});

test('fix-084 countersign-route-is-opened-by-no-runner: the four serve commands do not open POST /v1/countersign, and the documentation says where it is', () => {
  assert.equal(typeof createIssuerServer, 'function');
  assert.ok(ISSUER_ROUTES.includes('/v1/countersign'));
  for (const f of ['src/hook/runner.js', 'src/tool/runner.js', 'src/forge/gitea/runner.js']) assert.match(text(f), /createIssuerServer\([^;]*\{ routes: \['\/v1\/approval'\], log \}\);/, f);
  assert.match(text('src/issuer/github/runtime.js'), /OPEN_ROUTES = Object\.freeze\(\['\/v1\/permit', '\/v1\/approval', 'snapshots'\]\)/);
  assert.match(doc('docs/operations.md'), /None of the four `serve` commands opens `POST \/v1\/countersign`/);
});

test('fix-084 operations-doc-renews-one-second-early: a new snapshot is made when the last one is older than half of the TTL', () => {
  const { iss, clock } = makeWorld();
  const first = iss.latestKeyStatus();
  clock.t += 150;
  assert.equal(iss.latestKeyStatus(), first, 'at the half');
  clock.t += 1;
  assert.notEqual(iss.latestKeyStatus(), first, 'after the half');
  assert.match(doc('docs/operations.md'), /when the last one is older than half of the TTL/);
});
