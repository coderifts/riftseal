// Covers: MIP-CONF-1104…MIP-CONF-1107, MIP-CONF-1109, MIP-CONF-1110, MIP-CONF-1112…MIP-CONF-1116 (fix-083, MIP 1.2bi, U-242): what the
// review of 0.8.3 (review-083) named, at the tool, the hook and the Gitea gate, the issuer and the verifier. The hosted runtime's are
// MIP-CONF-1104 and MIP-CONF-1111 (test/github-runtime-3.test.js) and MIP-CONF-1108 (test/deploy-gate.test.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { writeReceipt } from '../src/executor/stub.js';
import { assertionRecord, T0 } from '../src/fixtures/build.js';
import { buildBundle, DEFAULT_KSS, kstate } from '../src/fixtures/bundle-build.js';
import { TransitionObserver } from '../src/executor/github-hook/observer.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { giteaDomain } from '../src/forge/gitea/service.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { client, startServer } from './p2a/net.js';
import { approvals, DISPLAY, issue, M, makeWorld, seal, SPIFFE } from './p2a/world.js';
import { giteaWorld } from './p3/gitea-world.js';
import { fullDisk } from './p9/full-disk.js';
import { hookWorld, postInput, preInput, send } from './p9/hook-world.js';
import { toolCall, toolWorld } from './p9/tool-world.js';

const ROOT = new URL('../', import.meta.url);
const at = (p) => new URL(p, ROOT).pathname;
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const kinds = (g) => g.alerts.map((a) => a.kind);
const DOMAIN = (head, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, head);
const FILES = { 'README.md': 'hello\n', 'src/a.js': 'export const a = 1;\n' };
const bundleAt = (path) => loadBundleFile(new Uint8Array(readFileSync(join(path, BUNDLE_FILE_NAME))));
const resultOf = (bundle) => { const v = verifyBundle(bundle); return [v.exitCode, v.detail.reasons.map((r) => r.code)]; };
const permitOf = (rec) => decode(decode(raw(rec.permit))[2]);
const payloadOf = (iss, bytes) => decode(coseVerify(bytes, iss.signer.publicKey).payload);
const idOf = (iss, bytes) => payloadOf(iss, bytes).get('snapshot_id');
async function onGitea(o, fn) { const gw = giteaWorld(o); try { await fn(gw); } finally { await gw.close(); } }

test('MIP-CONF-1105 a refused call whose Permit is consumed (fix-083): the gate stops after the refusal is on the disk; the restart\'s tick ends the store\'s record REJECTED, also when the store could not write it before the stop (MIP-TOOL-5)', async () => {
  for (const storeFails of [false, true]) {
    const tw = toolWorld();
    const disk = fullDisk(tw.file);
    try {
      const { store } = tw.gate;
      const { assertWritten } = store;
      // the forwarding mark fails once, so the call is refused after its consumption
      store.assertWritten = (key) => { if (store.get(key).state === 'forwarding') throw new Error('EIO'); return assertWritten.call(store, key); };
      const { reject } = tw.cp.store;
      if (storeFails) tw.cp.store.reject = () => { throw new Error('EIO'); };
      // the write that carries the refusal is the last one before the stop
      let refused = false;
      disk.when = (records) => { if (refused) return true; refused = records.some((r) => r.state === 'refused'); return false; };
      await tw.client().call(toolCall(1, 'lost'));
      assert.ok(refused, 'the refusal is on the disk');
      disk.on = false;
      disk.when = null;
      tw.cp.store.reject = reject;
      tw.restart();
      await tw.gate.tick();
      const [rec] = tw.records();
      assert.deepEqual([rec.state, tw.stateOf(rec)], ['refused', 'REJECTED'], `the store after the refusal, storeFails ${storeFails}`);
    } finally { disk.close(); await tw.close(); }
  }
});

test('MIP-CONF-1104 a transition the hosted check saw itself while observations.json cannot be written (fix-083): the receipt is attempted and its one alert goes out (MIP-GIT-3)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-fix083-'));
  try {
    const file = join(dir, 'observations.json');
    mkdirSync(file); // no write of it succeeds
    const alerts = [];
    const jti = 'ab'.repeat(16);
    const o = new TransitionObserver({
      app: { call: async () => ({ status: 500 }) }, scope: { owner: 'o', repo: 'r', ref: 'refs/heads/main' }, now: () => T0, file,
      cp: { store: { records: [], lastStateOf: () => 'COMMITTED' }, lease: () => ({}) },
      alert: (kind, detail) => alerts.push([kind, detail.jti]), writeReceipt: async () => { throw new Error('ENOSPC'); },
    });
    await o.committed({ jti, head: 'c'.repeat(40), base: 'd'.repeat(40), permitBytes: new Uint8Array([1]), startedAt: T0, checkRunId: 1 });
    await o.poll();
    assert.deepEqual([o.pending.get(jti).receipt_attempts, alerts], [1, [['merge_receipt_failed', jti]]]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}
/** The fixture bundle of `o` as one directory; the two verifiers' command lines agree on it. @returns [exit, codes, evaluation] */
function bothRead(t, o) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-fix083-'));
  try {
    const { files } = buildBundle(loadKeys(), o);
    for (const [name, v] of Object.entries(files)) writeFileSync(join(dir, name), v instanceof Uint8Array ? v : JSON.stringify(v));
    const args = ['--bundle', dir, '--pin', join(dir, 'pin.json')];
    const js = spawnSync(process.execPath, [at('bin/riftseal-verify.js'), ...args], { encoding: 'utf8' });
    const python = capablePython();
    if (python) {
      const py = spawnSync(python, ['-m', 'riftseal_verifier.cli', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: at('python') } });
      assert.deepEqual([py.status, py.stdout, py.stderr], [js.status, js.stdout, js.stderr], 'the Python verifier');
    } else t.diagnostic('no Python with the cryptography module here: the Python verifier is not measured');
    const read = verifyBundle(loadBundleDir(dir));
    assert.deepEqual([js.status, js.stdout], [read.exitCode, read.json]);
    return [...resultOf(loadBundleDir(dir)), read.output.key_status_evaluation];
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('MIP-CONF-1106 the pinned chain of key status snapshots and the bundle\'s (fix-083, U-242): with a snapshot missing between them the later one by its signed time is used, so a receipt is read with exit 0 beside a longer, earlier pinned chain, and a longer, earlier presented chain does not replace a pinned one; two snapshots with one id and other bytes are E_SNAPSHOT_BEHIND and no known key status (MIP-VER-19)', async (t) => {
  // the hook gate's own receipt, nts: the pin has the first two snapshots of the run, the bundle begins with the fourth
  const hw = hookWorld();
  try {
    const own = [];
    for (let i = 0; i < 3; i += 1) { own.push(hw.iss.latestKeyStatus()); hw.clock.t += i === 2 ? 361 : 181; }
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    await send(hw, 'PostToolUse', postInput(pre));
    const bundle = bundleAt(hw.service.record('sess-1', pre.tool_use_id).receipt_path);
    const pinned = (list) => ({ ...bundle, pin: { ...bundle.pin, key_status_snapshots: list.map(hex) } });
    assert.deepEqual(resultOf(pinned([])), [0, []]);
    assert.deepEqual(resultOf(pinned(own.slice(0, 2))), [0, []], 'a pinned chain of two, one snapshot missing before the bundle\'s');
  } finally { await hw.close(); }
  // anchored, the fixture bundle: the countersignature names kss-9
  const later = { id: 'kss-9', previous: 'kss-8', iat: T0 + 190 };
  const revoked = (keys) => [kstate(keys.issuer), kstate(keys.issuer2), kstate(keys.executor, 'revoked', null, T0 + 30)];
  assert.deepEqual(bothRead(t, { countersig: { snapshotId: 'kss-9' }, kss: { presented: [later], own: DEFAULT_KSS } }), [0, [], 'evaluated']);
  // the pin's one snapshot is later than the longer chain that is presented: the presented one does not hide the revocation
  const nts = { anchor: null, asOf: { value: T0 + 200, source: 'nts' } };
  assert.equal(bothRead(t, { ...nts, kss: { presented: DEFAULT_KSS, own: [{ ...later, states: revoked }] } })[0], 1);
  // anchored: a revocation the pin holds counts beside a later presented snapshot with no element in common (fix-084, U-243: which does
  // not end the evaluation), and also when no chain leads to the snapshot the countersignature names (it is not presented)
  const pinnedRevocation = [{ id: 'kss-3', previous: 'kss-2', iat: T0 + 100, states: revoked }];
  for (const [presented, evaluated] of [[[...DEFAULT_KSS, { id: 'kss-7', previous: 'kss-6', iat: T0 + 190 }], true], [[], false]]) {
    const [exit, codes, evaluation] = bothRead(t, { kss: { own: pinnedRevocation, presented } });
    assert.deepEqual([exit, codes.includes('E_SNAPSHOT_BEHIND'), evaluation], [1, !evaluated, evaluated ? 'evaluated' : 'not_evaluated'], `a pinned revocation, ${presented.length} presented`);
  }
  // the presented one with no element in common says it
  assert.equal(bothRead(t, { kss: { own: [], presented: [...DEFAULT_KSS, { id: 'kss-7', previous: 'kss-6', iat: T0 + 190, states: revoked }] } })[0], 1);
  // one id, two snapshots
  for (const mode of [{}, nts]) {
    const other = { ...DEFAULT_KSS[1], iat: DEFAULT_KSS[1].iat - 1 };
    const [exit, codes, evaluation] = bothRead(t, { ...mode, kss: { own: [DEFAULT_KSS[0], other] } });
    assert.deepEqual([exit, codes.includes('E_SNAPSHOT_BEHIND'), evaluation], [1, true, 'evaluated']);
    assert.deepEqual(bothRead(t, { ...mode, kss: { own: DEFAULT_KSS } }).slice(0, 2), [0, []], 'the same snapshots pinned');
  }
});

const receiptFor = (w, p, kss) => writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: idOf(w.iss, kss), store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: 250, executorKey: w.K.executor.privateKey, decision: 'approve' }).bytes;
const countersignBody = (receipt) => M([['mip_version', 'riftseal-mip/1.0'], ['receipt', receipt]]);

test('MIP-CONF-1107 a client of the issuer\'s API (fix-083, U-242): the answer of POST /v1/countersign carries the chain from the snapshot the receipt names to the one the countersignature names, also when the half passes before the client\'s next GET (MIP-OBJ-21, MIP-VER-19)', async () => {
  const w = makeWorld();
  const net = await startServer(w.iss);
  try {
    const c = client(net.port);
    const get = async () => (await c.call('GET', '/v1/snapshots/key-status')).body.get('object');
    const p = issue(w, seal(w));
    const first = await get();
    const receipt = receiptFor(w, p, first);
    w.clock.t += 151; // the half of 300 s passes before the countersignature
    const { status, body } = await c.call('POST', '/v1/countersign', countersignBody(receipt));
    assert.equal(status, 200);
    w.clock.t += 151; // and once more before the documented GET
    const has = [...(body.get('key_status_snapshots') ?? []), await get()].map((b) => idOf(w.iss, b));
    const named = payloadOf(w.iss, body.get('countersignature')).get('key_status_snapshot_id');
    assert.ok(has.includes(named), 'the client has the snapshot the countersignature names');
    assert.deepEqual(body.get('key_status_snapshots').map((b) => idOf(w.iss, b)), [idOf(w.iss, first), named]);
    // a receipt that names a snapshot of an earlier run: the chain from the countersignature's on
    w.iss.kssChain = [];
    const again = (await c.call('POST', '/v1/countersign', countersignBody(receipt))).body;
    assert.deepEqual(again.get('key_status_snapshots').map((b) => idOf(w.iss, b)), [payloadOf(w.iss, again.get('countersignature')).get('key_status_snapshot_id')]);
  } finally { await net.close(); }
});

test('MIP-CONF-1109 the hook gate after a restart with a store RECONCILING that was not written (fix-083): the restarted gate writes it at its tick and gives no second alert (MIP-HOOK-4)', async () => {
  const hw = hookWorld();
  try {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const { store } = hw.cp;
    const { reconcile } = store;
    store.reconcile = () => { store.reconcile = reconcile; throw new Error('EIO'); };
    hw.clock.t += 301;
    await hw.service.tick();
    const old = hw.service;
    hw.restart();
    for (let i = 0; i < 3; i += 1) await hw.service.tick();
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.notEqual(hw.service, old);
    assert.deepEqual([rec.state, store.lastStateOf(raw(rec.jti)), kinds(old), kinds(hw.service)], ['reconciling', 'RECONCILING', ['hook_unobserved'], []]);
  } finally { await hw.close(); }
});

test('MIP-CONF-1110 the identifiers of key status snapshots do not repeat at the next start of the issuer (fix-083, U-242): two starts give two identifiers for the first snapshot, and within a start each names the one before it (MIP-VER-19)', () => {
  const [a, b] = [makeWorld().iss, makeWorld().iss];
  const [first, other] = [idOf(a, a.keyStatusSnapshot()), idOf(b, b.keyStatusSnapshot())];
  assert.notEqual(first, other);
  assert.match(first, /^kss-[0-9a-f]{32}-1$/);
  const second = payloadOf(a, a.keyStatusSnapshot());
  assert.deepEqual([second.get('snapshot_id'), second.get('previous_snapshot_id')], [first.replace(/-1$/, '-2'), first]);
});

/** The mandate with a second owner credential (the two assertions of a break-glass request) and one approver. */
function twoOwners(m) {
  m.set('credentials', m.get('credentials').map((c) => (hex(c.get('credential_id')) === loadKeys().approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c)));
  m.set('m_of_n', M([['m', 1], ['n', 1]]));
  return m;
}

test('MIP-CONF-1112 a Permit shorter than the issuer\'s own TTL (fix-083, U-242): 61 s after a snapshot, with a break-glass Permit of 60 s, neither the endpoint nor the countersignature of its receipt gives that snapshot; for a Permit of 300 s both do (MIP-PROTO-21)', () => {
  const world = (duration) => {
    const w = makeWorld({ policy: (p) => new Map([...p, ['classification_table', M([])]]), mandate: twoOwners });
    const s = seal(w);
    const assertions = ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(w.K[c], ['break_glass', s.digest, 'incident'], { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() }));
    const p = issue(w, s, duration ? { bindingIndex: 0, approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', duration], ['assertions', assertions]]) } : { approvals: approvals(w, s.digest, { creds: ['approver1'] }) });
    assert.ok(p.payload, p.rejection?.message);
    assert.equal(p.payload.get(4) - p.payload.get(6), duration ?? 300);
    const old = w.iss.latestKeyStatus();
    const receipt = receiptFor(w, p, old);
    w.clock.t += 61;
    return { w, old, receipt };
  };
  for (const [duration, kept] of [[60, false], [null, true]]) {
    const e = world(duration);
    assert.equal(e.w.iss.snapshot('key-status') === e.old, kept, `the endpoint, a Permit of ${duration ?? 300} s`);
    const c = world(duration);
    const named = payloadOf(c.w.iss, c.w.iss.countersign(countersignBody(c.receipt))).get('key_status_snapshot_id');
    assert.equal(named === idOf(c.w.iss, c.old), kept, `the countersignature, a Permit of ${duration ?? 300} s`);
  }
});

/** The snapshots of a day in which one is asked for at every second. */
function snapshotsOfADay(ttl) {
  const w = makeWorld({ config: { permitTtl: ttl } });
  for (let i = 0; i < 86400; i += 1) { w.iss.latestKeyStatus(); w.clock.t += 1; }
  return w.iss.kssChain;
}

test('MIP-CONF-1113 how the chain of key status snapshots grows (fix-083): a start begins with one at its first use, none is made while none is asked for, and asked for at every second there are at most two per TTL; docs/operations.md names the measured numbers of a day (MIP-PROTO-21, U-241)', () => {
  const day = { 300: 573, 360: 478, 1860: 93, 3600: 48 };
  assert.equal(makeWorld().iss.kssChain.length, 0);
  const doc = readFileSync(at('docs/operations.md'), 'utf8').replace(/\s+/g, ' ');
  for (const [ttl, n] of Object.entries(day)) {
    const chain = snapshotsOfADay(Number(ttl));
    assert.equal(chain.length, n, `TTL ${ttl}`);
    for (let i = 2; i < chain.length; i += 1) assert.ok(chain[i].iat - chain[i - 2].iat > ttl, 'at most two in a TTL');
    assert.ok(doc.includes(`${n} at a TTL of ${ttl} s`), `docs: ${n} at ${ttl} s`);
  }
});

test('MIP-CONF-1114 the Gitea gate\'s last reading is judged at the time it was sent (fix-083): one sent before the window\'s end that finds the pull request open and is answered after it does not end the window, so a merge between the two has its receipt (MIP-FORGE-4)', async () => {
  await onGitea({ observeWindowS: 600 }, async (gw) => {
    const head = gw.mock.openPull(7, FILES);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = () => gw.gate.record(DOMAIN(head));
    const issued = permitOf(rec()).get(6);
    const { pull } = gw.gate.client;
    gw.clock.t = issued + 598;
    gw.gate.client.pull = async (n) => { const pr = structuredClone(await pull.call(gw.gate.client, n)); gw.mock.merge(7); gw.clock.t = issued + 601; return pr; };
    await gw.gate.tick();
    gw.gate.client.pull = pull;
    assert.deepEqual([rec().state, kinds(gw.gate)], ['dispatched', []], 'merged inside the window, answered open after its end');
    gw.clock.t = issued + 613;
    await gw.gate.tick();
    assert.deepEqual([rec().state, rec().ended, ...resultOf(bundleAt(rec().receipt_path))], ['receipted', 'merged', 0, []]);
  });
});

test('MIP-CONF-1115 two evaluations of one head at the same time (fix-083): the one that has its material later finds the record of the other and leaves it as it is: one Permit, one consumption, one status pending (MIP-FORGE-2, MIP-FORGE-3)', async () => {
  await onGitea({}, async (gw) => {
    const head = gw.mock.openPull(7, FILES);
    const { branchHead } = gw.client;
    let release; const wait = new Promise((r) => { release = r; });
    let n = 0;
    gw.client.branchHead = async (...a) => { n += 1; if (n === 1) await wait; return branchHead.apply(gw.client, a); };
    const late = gw.gate.evaluate(7);
    await gw.gate.evaluate(7);
    await gw.gate.settled();
    const before = gw.gate.record(DOMAIN(head));
    assert.equal(before.state, 'dispatched');
    release();
    const r = await late;
    await gw.gate.settled();
    assert.deepEqual([r.idempotent, gw.gate.record(DOMAIN(head)).jti === before.jti, gw.iss.permits.size, gw.approver.texts.length], [true, true, 1, 1]);
  });
});

const spec = () => readFileSync(at('spec/mip/riftseal-mip-v1.2bi.md'), 'utf8');
const doc = (name) => readFileSync(at(`docs/${name}`), 'utf8').replace(/\s+/g, ' ');

test('MIP-CONF-1116 the end of the Gitea gate\'s observation (fix-083): a pull request merged after the window\'s end and before the first reading after it has a receipt read with exit 0; one merged inside the window whose first reading comes after the Permit\'s end has none (MIP-FORGE-4)', async () => {
  for (const [mergedAt, readAt, state] of [[605, 610, 'receipted'], [595, 3601, 'receipt_window_passed']]) {
    await onGitea({ observeWindowS: 600 }, async (gw) => {
      const head = gw.mock.openPull(7, FILES);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      const rec = () => gw.gate.record(DOMAIN(head));
      const issued = permitOf(rec()).get(6);
      gw.clock.t = issued + mergedAt;
      gw.mock.merge(7);
      gw.clock.t = issued + readAt;
      await gw.gate.tick();
      assert.deepEqual([rec().state, rec().ended], [state, 'merged']);
      if (state === 'receipted') assert.deepEqual(resultOf(bundleAt(rec().receipt_path)), [0, []]);
    });
  }
});

test('fix-083 forge-4-keeps-the-merged-after-the-window-sentence: MIP-FORGE-4 speaks of the observation, not of a merge after the window', () => {
  const rule = spec().split('\n').find((l) => l.startsWith('| MIP-FORGE-4 | MUST | (Gitea)'));
  assert.doesNotMatch(rule, /merged after the window has no valid receipt/);
  assert.match(rule, /a pull request whose end is observed after the last reading or after the Permit's end has no valid receipt/);
});

test('fix-083 gitea-window-doc-omits-the-permit-end: docs/gitea-gate.md names the Permit\'s end beside RIFTSEAL_GITEA_OBSERVE_WINDOW_S', () => {
  assert.match(doc('gitea-gate.md'), /The Permit's end, 3600 s after its issuance, is the bound of every receipt: a pull request that ended inside the window and is first read after the Permit's end, for example because `serve` was stopped, has no receipt/);
});

test('fix-083 upgrade-note-says-stale-deployment-receipts-are-unpublished: the note names the deployment gate\'s receipt_invalid since 0.8.2 and what the releases before it did', () => {
  const text = doc('operations.md');
  assert.doesNotMatch(text, /at the deployment gate and the merge queue they are `receipt_invalid` and not published/);
  assert.match(text, /at the merge queue they are `receipt_invalid`; at the deployment gate they are `receipt_invalid` since 0\.8\.2, and until 0\.8\.1 that gate did not read the verdict and published them/);
});
