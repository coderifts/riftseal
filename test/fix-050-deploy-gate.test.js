// Covers: MIP-CONF-957…MIP-CONF-963 (fix-050, MIP 1.2ba, MIP-GIT-32, MIP-GIT-34, MIP-GIT-35, MIP-GIT-37), MIP-CONF-980 and MIP-CONF-982
// (hook-gate-1, MIP 1.2bb, review-051: a dispatched record by the store's record; the event's ref), MIP-CONF-1075 and MIP-CONF-1077 (fix-081, MIP 1.2bg), MIP-CONF-1099 (fix-082, MIP 1.2bh): the deployment gate's state
// machine (src/executor/github-hook/deploy-gate.js) against the P3 mock GitHub, with a recording consumption point: a restart with a
// consuming record before and after the consumption, overlapping ticks and a tick beside an offer (a slow callback), a Permit after
// the gate's window, the commit that is not the protected branch's head, a callback URL of another host, a run that is gone, and the
// status reports counted only once GitHub took them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fullDisk, onDisk } from './p9/full-disk.js';
import { githubWorld, SCOPE } from './p3/github-world.js';
import { encode, decode } from '../src/cbor.js';
import { signWith } from '../src/cose.js';
import { TYP } from '../src/issuer/constants.js';
import { deployBinding } from '../src/executor/package.js';
import { DeployGate, DEPLOY_STATUS_REPORTS, AWAITING_COMMENT, windowComment } from '../src/executor/github-hook/deploy-gate.js';

const ENV = 'production';
const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
const posts = (gw, runId) => gw.mock.repo.runs.get(Number(runId)).rules.get(ENV).posts;
const decided = (gw, runId) => posts(gw, runId).filter((p) => p.state !== undefined);

/**
 * A consumption point that records: its store holds ATTEMPTED / COMMITTED per jti (`records`, shared by the gates of one test as the
 * store file is); `consume` runs the effect as the real one. `crash`: 'before' the ATTEMPTED record, or 'after' it (before the effect).
 */
function recordingCp({ records = new Map(), crash = null } = {}) {
  const cp = {
    full: false, commits: 0, consumes: 0, records,
    store: {
      recordOf: (jti) => records.get(hex(jti)) ?? null,
      check: () => { if (cp.full) throw new Error('ENOSPC: the store'); }, // fix-081: the store writes its records again
      commit: (jti) => { cp.commits += 1; records.set(hex(jti), M([['state', 'COMMITTED']])); },
    },
    lease: () => ({ epoch: 1 }),
    async consume(o) {
      cp.consumes += 1;
      if (crash === 'before') throw new Error('crash before the ATTEMPTED record');
      records.set(hex(o.permit.get(7)), M([['state', 'ATTEMPTED']]));
      if (crash === 'after') throw new Error('crash after the ATTEMPTED record');
      const r = await o.effect();
      if (r.deferred) return { activated: true, state: 'ATTEMPTED' };
      cp.commits += 1;
      records.set(hex(o.permit.get(7)), M([['state', 'COMMITTED']]));
      return { activated: true, state: 'COMMITTED' };
    },
  };
  return cp;
}

/** The world, a pending-file directory and a gate factory (a new gate on the same file is a restart). */
async function world() {
  const gw = await githubWorld();
  const dir = mkdtempSync(join(tmpdir(), 'rs-fix050-'));
  const alerts = []; const lines = []; const receipts = []; const published = [];
  const gate = (o = {}) => new DeployGate({
    app: gw.gh.check, scope: SCOPE, cp: o.cp ?? recordingCp(), executorKey: gw.K.executor.privateKey, issuerPublicKey: gw.iss.signer.publicKey,
    installationId: gw.apps.check.installationId, file: join(dir, 'deploy-pending.json'), waitS: o.waitS ?? 3600, now: gw.now, apiBase: gw.mock.baseUrl,
    log: (m) => lines.push(m), alert: (kind, detail) => alerts.push({ kind, detail }),
    writeReceipt: async () => { receipts.push(1); return { path: join(dir, `r${receipts.length}`), verifier: o.verifier ?? { exitCode: 0 }, bundleBytes: new Uint8Array([1]), sidecar: null, deploy: null }; },
    publishReceipt: async ({ jti }) => { published.push(jti); return { url: `https://github.example/o/r-permits/blob/x/receipts/${jti}/bundle.cbor` }; },
  });
  return { gw, dir, alerts, lines, receipts, published, gate, close: async () => { rmSync(dir, { recursive: true, force: true }); await gw.close(); } };
}

/** A deployment run on the protected branch's head (or `sha`), handed to the gate's handle(). */
async function event(w, g, { sha = w.gw.mock.ref('refs/heads/main'), ref = 'refs/heads/main', url = null } = {}) {
  const run = w.gw.mock.deploymentRun({ environment: ENV, sha, ref });
  const payload = url ? { ...run.payload, deployment_callback_url: url(run.runId) } : run.payload;
  return { runId: String(run.runId), r: await g.handle(payload) };
}

/** A Permit of the issuer for the run's pending record (the gate checks the signature, target_scope, binding, domain and expiry). */
function permitFor(w, g, runId, { notAfter = w.gw.now() + 300 } = {}) {
  const rec = g.record(runId, ENV);
  const binding = deployBinding({ repositoryId: rec.repository_id, environment: ENV, sha: new Uint8Array(Buffer.from(rec.sha, 'hex')), treeSha256: new Uint8Array(Buffer.from(rec.tree_sha256, 'hex')), domain: `github:o/r#deploy-${runId}-${ENV}` });
  const pkg = M([['bindings', [binding]]]);
  const jti = new Uint8Array(16).fill(Number(runId) % 251);
  const payload = M([[3, w.gw.iss.config.aud], [4, notAfter], [6, w.gw.now()], [7, jti], ['binding_index', 0], ['package_digest', new Uint8Array(32).fill(7)], ['mip_version', 'riftseal-mip/1.0'],
    ['target_scope', M([['environment', ENV], ['installation_id', w.gw.apps.check.installationId], ['repository_full_name', 'o/r'], ['repository_id', rec.repository_id]])]]);
  const permitBytes = signWith({ alg: w.gw.iss.signer.alg, kid: w.gw.iss.signer.kid, typ: TYP.permit, payload: encode(payload) }, w.gw.iss.signer.signRaw);
  return { permitBytes, packagePayload: pkg, jti: hex(jti) };
}

test('MIP-CONF-957 a restart with a consuming record: before the consumption (no ATTEMPTED record) the next tick sets it pending again and sends no callback; after it (ATTEMPTED, the callback not sent) the next tick sends the approved callback once, commits once and writes the receipt', async () => {
  const w = await world();
  try {
    // before: the consumption point stops before the ATTEMPTED record (the process ends there)
    const g1 = w.gate({ cp: recordingCp({ crash: 'before' }) });
    const a = await event(w, g1);
    await g1.offer({ runId: a.runId, environment: ENV, ...permitFor(w, g1, a.runId) }).catch(() => null);
    assert.equal(g1.record(a.runId, ENV).state, 'consuming');
    const g2 = w.gate();
    await g2.tick();
    assert.equal(g2.record(a.runId, ENV).state, 'pending', 'no ATTEMPTED record: pending again');
    assert.equal(g2.record(a.runId, ENV).jti, null);
    assert.deepEqual(decided(w.gw, a.runId), [], 'no callback');
    // after: the ATTEMPTED record is in the store, the process ended before the callback
    const records = new Map();
    const g3 = w.gate({ cp: recordingCp({ records, crash: 'after' }) });
    const b = await event(w, g3);
    await g3.offer({ runId: b.runId, environment: ENV, ...permitFor(w, g3, b.runId) }).catch(() => null);
    assert.equal(g3.record(b.runId, ENV).state, 'consuming');
    const cp4 = recordingCp({ records });
    const g4 = w.gate({ cp: cp4 });
    await g4.tick();
    assert.deepEqual(decided(w.gw, b.runId).map((x) => x.state), ['approved']);
    assert.equal(cp4.commits, 1);
    assert.equal(w.receipts.length, 1);
    assert.equal(g4.record(b.runId, ENV).state, 'consumed');
    await g4.tick();
    assert.deepEqual(decided(w.gw, b.runId).map((x) => x.state), ['approved'], 'once');
    assert.equal(cp4.commits, 1);
  } finally { await w.close(); }
});

test('MIP-CONF-958 overlapping ticks and a tick beside an offer (a callback GitHub answers slowly): the approved callback is posted once, the store committed once and the receipt written once; a late answer does not write an old snapshot over the decided record', async () => {
  const w = await world();
  try {
    const cp = recordingCp();
    const g = w.gate({ cp });
    const { runId } = await event(w, g);
    // the first approved callback fails (502) so that the tick sends it again; GitHub's answers to the callback are slow (300 ms)
    const approvedPosts = [];
    w.gw.mock.faults = {
      refuse: (e, body) => {
        if (e.method !== 'POST' || !e.path.endsWith('/deployment_protection_rule') || body?.state !== 'approved') return null;
        approvedPosts.push(Date.now());
        return approvedPosts.length === 1 ? 502 : null;
      },
      delay: (e) => (e.method === 'POST' && e.path.endsWith('/deployment_protection_rule') ? 300 : 0),
    };
    const offered = g.offer({ runId, environment: ENV, ...permitFor(w, g, runId) });
    const ticks = [g.tick(), g.tick(), new Promise((r) => { setTimeout(() => r(g.tick()), 100); })];
    await Promise.all([offered, ...ticks]);
    await Promise.all([g.tick(), g.tick()]);
    await g.tick();
    assert.equal(approvedPosts.length, 2, `two approved POSTs (the 502 and the one taken), not ${approvedPosts.length}`);
    assert.deepEqual(decided(w.gw, runId).map((x) => x.state), ['approved'], 'one approved callback taken');
    assert.equal(cp.commits, 1, 'one commit');
    assert.equal(w.receipts.length, 1, 'one receipt');
    assert.equal(g.record(runId, ENV).state, 'consumed');
    assert.equal(g.record(runId, ENV).post.status, 204);
  } finally { await w.close(); }
});

test('MIP-CONF-959 a Permit offered after the gate\'s window (before the tick that ends it) is refused without a consumption; the callback is rejected "no decision within N s" with one alert', async () => {
  const w = await world();
  try {
    const cp = recordingCp();
    const g = w.gate({ cp, waitS: 60 });
    const { runId } = await event(w, g);
    const p = permitFor(w, g, runId);
    w.gw.clock.t += 61;
    const r = await g.offer({ runId, environment: ENV, ...p });
    assert.equal(r.ok, false);
    assert.match(r.refused, /window .* ended/);
    assert.equal(cp.consumes, 0, 'nothing consumed');
    assert.deepEqual(decided(w.gw, runId).map((x) => [x.state, x.comment]), [['rejected', windowComment(60)]]);
    assert.deepEqual(w.alerts.filter((a) => a.kind === 'deploy_rejected').map((a) => a.detail.cause), ['window']);
  } finally { await w.close(); }
});

test('MIP-CONF-960 a deployment of a commit that is not the head of the protected branch (read with GET at the event) is no pending record: the callback is rejected naming both commits, one deploy_rejected alert (not_branch_head), no status report', async () => {
  const w = await world();
  try {
    const g = w.gate();
    const head = w.gw.mock.ref('refs/heads/main');
    const old = w.gw.mock.addCommit({ parents: [head], files: [{ path: 'README.md', content: 'other\n' }], message: 'not on main' });
    const { runId, r } = await event(w, g, { sha: old });
    assert.equal(r.state, 'REJECTED');
    assert.equal(g.pending().length, 0);
    assert.deepEqual(posts(w.gw, runId).map((x) => x.state ?? null), ['rejected']);
    assert.match(posts(w.gw, runId)[0].comment, new RegExp(`^RiftSeal: the commit ${old} is not the head of refs/heads/main \\(${head}\\)$`));
    assert.deepEqual(w.alerts.map((a) => [a.kind, a.detail.cause]), [['deploy_rejected', 'not_branch_head']]);
    // the head itself is pending
    const ok = await event(w, g);
    assert.equal(ok.r.state, 'PENDING');
  } finally { await w.close(); }
});

test('MIP-CONF-961 a callback URL that is not the configured GitHub API (another host, port, protocol, or a userinfo) is IGNORED and the log names its host; nothing is posted', async () => {
  const w = await world();
  try {
    const g = w.gate();
    const base = new URL(w.gw.mock.baseUrl);
    for (const [name, url] of [
      ['host', (id) => `https://api.example.invalid/repos/o/r/actions/runs/${id}/deployment_protection_rule`],
      ['port', (id) => `https://${base.hostname}:1/repos/o/r/actions/runs/${id}/deployment_protection_rule`],
      ['protocol', (id) => `http://${base.host}/repos/o/r/actions/runs/${id}/deployment_protection_rule`],
      ['userinfo', (id) => `https://user:pw@${base.host}/repos/o/r/actions/runs/${id}/deployment_protection_rule`],
    ]) {
      const { runId, r } = await event(w, g, { url });
      assert.equal(r.state, 'IGNORED', name);
      assert.deepEqual(posts(w.gw, runId), [], name);
    }
    assert.ok(w.lines.some((l) => /callback URL .*api\.example\.invalid/.test(l)), w.lines.join('\n'));
    assert.equal(g.pending().length, 0);
  } finally { await w.close(); }
});

test('MIP-CONF-962 a callback GitHub does not take for a run that is gone (GET actions/runs/{id}: completed, or 404): the record is rejected and terminal with one deploy_rejected alert, the Permit stays consumed, no receipt; the tick sends nothing more', async () => {
  const w = await world();
  try {
    const cp = recordingCp();
    const g = w.gate({ cp });
    const { runId } = await event(w, g);
    w.gw.mock.faults = { refuse: (e) => (e.method === 'POST' && e.path.endsWith('/deployment_protection_rule') ? 422 : null) };
    w.gw.mock.repo.runs.get(Number(runId)).status = 'completed';
    const r = await g.offer({ runId, environment: ENV, ...permitFor(w, g, runId) });
    assert.notEqual(r.state, 'COMMITTED');
    assert.equal(g.record(runId, ENV).state, 'rejected');
    assert.equal(g.record(runId, ENV).reason, 'run_completed');
    assert.equal(cp.commits, 0, 'not committed');
    assert.equal(w.receipts.length, 0);
    assert.deepEqual(w.alerts.filter((a) => a.kind === 'deploy_rejected').map((a) => a.detail.cause), ['run_completed']);
    const before = w.gw.mock.log.length;
    await g.tick();
    assert.equal(w.gw.mock.log.slice(before).filter((e) => e.method === 'POST').length, 0, 'nothing sent again');
    // a run that does not exist any more (404)
    const second = await event(w, g);
    w.gw.mock.repo.runs.delete(Number(second.runId));
    await g.decline(second.runId, ENV);
    assert.deepEqual([g.record(second.runId, ENV).state, g.record(second.runId, ENV).reason], ['rejected', 'run_missing']);
  } finally { await w.close(); }
});

test('MIP-CONF-963 the status reports are counted only when GitHub took them (204): a report not taken is sent again by the next tick, and the two places are not used up by failures', async () => {
  const w = await world();
  try {
    const g = w.gate();
    let refuse = true;
    w.gw.mock.faults = { refuse: (e, body) => (refuse && e.method === 'POST' && e.path.endsWith('/deployment_protection_rule') && body?.state === undefined ? 502 : null) };
    const { runId } = await event(w, g);
    assert.deepEqual(posts(w.gw, runId), [], 'not taken');
    assert.equal(g.record(runId, ENV).status_reports ?? 0, 0);
    await g.tick();
    await g.tick();
    assert.equal(g.record(runId, ENV).status_reports ?? 0, 0, 'still not counted');
    refuse = false;
    await g.tick();
    assert.deepEqual(posts(w.gw, runId).map((x) => [x.state ?? null, x.comment]), [[null, AWAITING_COMMENT]]);
    assert.equal(g.record(runId, ENV).status_reports, 1);
    await g.tick();
    assert.equal(posts(w.gw, runId).length, 1, 'sent once');
    assert.ok(g.record(runId, ENV).status_reports <= DEPLOY_STATUS_REPORTS);
  } finally { await w.close(); }
});

test('MIP-CONF-980 a dispatched record (the callback taken) whose store record is still ATTEMPTED, a restart between the 204 and the commit: the next tick commits first and then writes the receipt; a dispatched record without a store record writes no receipt', async () => {
  const w = await world();
  try {
    const records = new Map();
    const cp = recordingCp({ records });
    const g = w.gate({ cp });
    const a = await event(w, g);
    const p = permitFor(w, g, a.runId);
    const dispatched = (runId, q) => ({ ...g.record(runId, ENV), state: 'dispatched', jti: q.jti, permit: hex(q.permitBytes), post: { body: DeployGate.approvedBody(ENV, q.jti), attempts: 1, sent_at: w.gw.now(), status: 204 } });
    // the gate stopped after the callback's 204 and before the consumption point's commit
    g.records = { ...g.records, [`${a.runId}:${ENV}`]: dispatched(a.runId, p) };
    records.set(p.jti, M([['state', 'ATTEMPTED']]));
    let seen = null;
    const write = g.writeReceipt;
    g.writeReceipt = async (x) => { seen = records.get(p.jti).get('state'); return write(x); };
    await g.tick();
    assert.equal(cp.commits, 1, 'committed once');
    assert.equal(seen, 'COMMITTED', 'the receipt after the commit');
    assert.equal(w.receipts.length, 1);
    assert.equal(g.record(a.runId, ENV).state, 'consumed');
    // no store record of the jti: no receipt, the record left for the operator
    const b = await event(w, g);
    const q = permitFor(w, g, b.runId);
    g.records = { ...g.records, [`${b.runId}:${ENV}`]: dispatched(b.runId, q) };
    await g.tick();
    assert.equal(w.receipts.length, 1);
    assert.equal(g.record(b.runId, ENV).state, 'dispatched');
    assert.ok(w.lines.some((l) => l.includes(`the store's record of jti ${q.jti} is missing; no receipt, left for the operator`)), w.lines.join('\n'));
  } finally { await w.close(); }
});

test('MIP-CONF-982 a deployment whose event ref is not refs/heads/<scope.branch> is rejected at the event also when its commit is the branch\'s head: no pending record, the callback rejected naming the ref, one deploy_rejected alert not_branch_ref each', async () => {
  const w = await world();
  try {
    const g = w.gate();
    for (const ref of ['refs/tags/v1', 'refs/heads/feature']) {
      const a = await event(w, g, { ref });
      assert.equal(g.record(a.runId, ENV).state, 'rejected', ref);
      assert.deepEqual(decided(w.gw, a.runId).map((x) => [x.state, x.comment]), [['rejected', `RiftSeal: the deployment's ref ${ref} is not refs/heads/main`]]);
    }
    assert.deepEqual(w.alerts.filter((x) => x.kind === 'deploy_rejected').map((x) => x.detail.cause), ['not_branch_ref', 'not_branch_ref']);
    assert.deepEqual(g.pending(), []);
  } finally { await w.close(); }
});

test('MIP-CONF-1075 a record write that fails at the deployment gate (fix-081): the 204 of the callback is the gate\'s intent, so no second callback goes out and the tick writes the record; the consuming record is durable before the consumption, else the Permit is not consumed and the deployment stays pending; an alert goes out after the write that marks it, once, also across a stop; an ATTEMPTED that the store could not write sends no callback until it is written', async () => {
  const w = await world();
  const file = join(w.dir, 'deploy-pending.json');
  const disk = fullDisk(file);
  const rejected = () => w.alerts.filter((a) => a.kind === 'deploy_rejected').length;
  try {
    // the write after the 204 fails
    const cp = recordingCp();
    const g = w.gate({ cp });
    const a = await event(w, g);
    disk.when = (records) => records.some((r) => r.state === 'dispatched');
    const p = permitFor(w, g, a.runId, { notAfter: w.gw.now() + 3600 });
    assert.equal((await g.offer({ runId: a.runId, environment: ENV, ...p })).state, 'COMMITTED');
    assert.deepEqual([g.record(a.runId, ENV).state, onDisk(file)[0].state], ['consumed', 'consuming']);
    await g.tick();
    disk.on = false;
    await g.tick();
    assert.deepEqual([onDisk(file)[0].state, decided(w.gw, a.runId).length, cp.commits, w.receipts.length], ['consumed', 1, 1, 1]);
    // the consuming record cannot be written: not consumed, still pending, the same Permit is taken later
    const b = await event(w, g);
    const q = permitFor(w, g, b.runId, { notAfter: w.gw.now() + 3600 });
    disk.on = true;
    assert.match((await g.offer({ runId: b.runId, environment: ENV, ...q })).refused, /the gate cannot write its record \(ENOSPC.*the Permit is not consumed; the deployment stays pending/);
    assert.deepEqual([cp.consumes, g.record(b.runId, ENV).state, g.record(b.runId, ENV).jti ?? null], [1, 'pending', null]);
    disk.on = false;
    assert.equal((await g.offer({ runId: b.runId, environment: ENV, ...q })).state, 'COMMITTED');
    // the store's own write of the ATTEMPTED record fails: it is in the store's memory, and nothing goes out for it until it is written
    const late = recordingCp({ crash: 'after' });
    const gl = w.gate({ cp: late });
    const l = await event(w, gl);
    await assert.rejects(gl.offer({ runId: l.runId, environment: ENV, ...permitFor(w, gl, l.runId, { notAfter: w.gw.now() + 3600 }) }));
    late.full = true;
    await gl.tick();
    assert.deepEqual([gl.record(l.runId, ENV).state, decided(w.gw, l.runId).length], ['consuming', 0]);
    late.full = false;
    await gl.tick();
    assert.deepEqual([gl.record(l.runId, ENV).state, decided(w.gw, l.runId).length], ['consumed', 1]);
    // a decline whose write fails: the callback is out once, the alert waits for the write; a stop before it leaves the restart's alert
    const c = await event(w, g);
    disk.on = true;
    assert.equal((await g.decline(c.runId, ENV)).state, 'REJECTED');
    assert.equal(rejected(), 0);
    disk.on = false;
    const g2 = w.gate({ cp });
    w.gw.clock.t += 3601;
    await g2.tick();
    assert.equal(rejected(), 1);
    await g2.tick();
    assert.equal(rejected(), 1);
  } finally { disk.close(); await w.close(); }
});

test('MIP-CONF-1077 the deployment gate reads its receipt\'s verifier (fix-081): a receipt read with exit 1 is receipt_invalid: not published, no status report of it, one deploy_receipt_invalid alert, not written again; the callback and the Permit stay (MIP-GIT-35)', async () => {
  const w = await world();
  try {
    const g = w.gate({ verifier: { exitCode: 1, output: { receipt_verdict: 'SIGNATURE_OR_PERMIT_INVALID' }, reason: { code: 'E_PERMIT_EXPIRED', message: 'the Permit expired' } } });
    const a = await event(w, g);
    const r = await g.offer({ runId: a.runId, environment: ENV, ...permitFor(w, g, a.runId) });
    assert.deepEqual([r.state, r.receiptInvalid, r.refs], ['COMMITTED', true, {}]);
    const rec = g.record(a.runId, ENV);
    assert.equal(rec.state, 'receipt_invalid');
    assert.match(rec.receipt_error, /verifier exit 1, SIGNATURE_OR_PERMIT_INVALID, E_PERMIT_EXPIRED/);
    await g.tick();
    assert.deepEqual([w.published, w.receipts.length, w.alerts.map((x) => [x.kind, x.detail.jti])], [[], 1, [['deploy_receipt_invalid', rec.jti]]]);
    assert.deepEqual([posts(w.gw, a.runId).filter((x) => x.state === undefined).length, decided(w.gw, a.runId).map((x) => x.state)], [1, ['approved']]);
  } finally { await w.close(); }
});

test('MIP-CONF-1099 a deploy-pending.json that cannot be read (fix-082): the deployment gate does not start empty, it stops by E_STORE_FILE naming the file, and the file stays (MIP-GIT-35)', async () => {
  const w = await world();
  const file = join(w.dir, 'deploy-pending.json');
  try {
    for (const text of ['garbage', '[]', 'null', '{"a":']) {
      writeFileSync(file, text);
      assert.throws(() => w.gate(), (e) => e.name === 'StoreError' && e.code === 'E_STORE_FILE' && e.message.includes(file), text);
      assert.equal(readFileSync(file, 'utf8'), text);
    }
    writeFileSync(file, '{}');
    assert.deepEqual(w.gate().pending(), []);
  } finally { await w.close(); }
});
