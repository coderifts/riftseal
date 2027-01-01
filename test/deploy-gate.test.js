// Covers: MIP-CONF-947…MIP-CONF-956 (deploy-gate-1, MIP 1.2az MIP-GIT-32…MIP-GIT-37, MIP-OBJ-40 deploy target, MIP-PROTO-46 deploy
// branch, U-223): the custom deployment protection rule as the second consumption point of the hosted runtime. In the hosted world
// (the P3 mock GitHub with the deployment protection rule, its callback and the run; the runtime from files through the command code),
// the test plays the enrolled workload: it reads the pending deployments, seals the deploy package, gets the two approvals and the
// Permit, and hands the Permit to the gate through the executor surface.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, SCOPE } from './p3/github-world.js';
import { SPIFFE } from './p2a/world.js';
import { pem } from './p3/github-mock.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf, translatorDigest } from '../src/xlt/registry.js';
import { decode } from '../src/cbor.js';
import { STORE_FILES } from '../src/store/soft/file-store.js';
import { sealPackage, deployBinding } from '../src/executor/package.js';
import { permitRequest } from '../src/executor/stub.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { contentsBytes, receiptPath, sidecarPath, deployPath, RECEIPT_REF } from '../src/executor/github-hook/receipt-ref.js';
import { AWAITING_COMMENT, DECLINED_COMMENT, DEPLOY_FILE, DEPLOY_STATUS_REPORTS, windowComment, deployWaitOf, DEPLOY_WAIT_DEFAULT_S } from '../src/executor/github-hook/deploy-gate.js';
import { SIDECAR_FILE } from '../src/executor/github-hook/sidecar.js';
import { REQUIRED_EVENTS, REQUIRED_PERMISSIONS } from '../src/issuer/github/config.js';

const DEPLOY = BUILTINS.find((t) => t.kind === 'deploy');
/** The owner policy that pins the deploy translator too (a policy signed after deploy-gate-1). */
const DEPLOY_POLICY = (p) => { PINNED_POLICY(p); p.set('translator_digests', [...p.get('translator_digests'), translatorDigest(DEPLOY)]); return p; };
const CHAIN = SCOPE.chain;
const hex = (b) => Buffer.from(b).toString('hex');
const M = (e) => new Map(e);
const ENV = 'production';

// the deploy-permit route publishes the Permit, consumes, answers the callback and writes and publishes the receipt: under the full
// suite's load more than the client's default 5 s (the agent gives /v1/executor/prepare the Permit's window as well)
const agent = (d) => issuerClient({ port: Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]), tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') }, timeoutMs: 120000 });
const route = async (d, path, entries = []) => {
  const r = await agent(d).call('POST', path, M([['mip_version', 'riftseal-mip/1.0'], ...entries]));
  return { status: r.status, body: r.body instanceof Map ? r.body : null };
};
const alertsOf = (d, kind) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === kind);
const receiptDirs = (d) => readdirSync(d.receiptDir).filter((n) => /^[0-9]{8}-[0-9a-f]{64}$/.test(n)).sort();
const runOf = (gw, runId) => gw.mock.repo.runs.get(Number(runId));
const rule = (gw, runId, env = ENV) => runOf(gw, runId).rules.get(env);

async function ready(gw) {
  const d = await deployment(gw);
  const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
  assert.equal(first.code, 2, first.err);
  reattest(gw, d);
  return d;
}

/** A deployment run on `ref` at the protected branch's head, delivered to the served runtime. @returns { runId, res } */
async function deliverDeploy(gw, { ref = 'refs/heads/main', sha = gw.mock.ref('refs/heads/main'), runId = null, env = ENV, pullRequests = [] } = {}) {
  const run = gw.mock.deploymentRun({ environment: env, sha, ref, runId, pullRequests });
  const res = await gw.mock.deliver('deployment_protection_rule', run.payload);
  return { runId: String(run.runId), res, result: JSON.parse(res.body || '{}').result ?? null };
}

/** The enrolled workload: the pending deployment, the deploy package, two approvals, the Permit request. @returns { status, body, sealed, rec } */
async function requestDeployPermit(gw, d, svc, runId, { env = ENV, approvers = ['approver1', 'approver2'], translators = [descriptorOf(DEPLOY)] } = {}) {
  const list = await route(d, '/v1/executor/deploys');
  assert.equal(list.status, 200);
  const rec = list.body.get('deploys').find((x) => x.get('run_id') === runId && x.get('environment') === env);
  assert.ok(rec, `run ${runId} is pending`);
  const iss = svc.integ.iss;
  const sealed = sealPackage({
    bindings: [deployBinding({ repositoryId: rec.get('repository_id'), environment: env, sha: new Uint8Array(Buffer.from(rec.get('sha'), 'hex')), treeSha256: new Uint8Array(Buffer.from(rec.get('tree_sha256'), 'hex')), domain: `github:o/r#deploy-${runId}-${env}` })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId: SPIFFE, executorId: 'exec-test-1', expiresAt: gw.now() + 3600,
    commitments: [{ path: ['deploy', env], value: rec.get('sha') }], translators,
  });
  // the material the issuer renders: no earlier deployment of the environment in this world, so the whole tree's size
  const entries = gw.mock.repo.trees.get(rec.get('tree_oid'));
  const material = { kind: 'deploy', body: { repository_id: rec.get('repository_id'), environment: env, ref: rec.get('ref'), sha: rec.get('sha'), message: rec.get('message'), run_id: runId, tree_sha256: rec.get('tree_sha256'), base_sha: null, changes: null, files: entries.length } };
  const client = agent(d);
  const recs = []; let shown = null;
  // the rendering the approvers see (its display_digest names it also when no approver answers)
  for (const who of approvers.length ? approvers : [null]) {
    const r = await client.call('POST', '/v1/approval', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    const a = approverRequest({ pkg: sealed.pkg, bindingIndex: 0, material, policy: iss.policy.payload, mandate: iss.mandate.payload, nonce: r.body.get('nonce') });
    shown = a.displayDigest;
    if (who) recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce: r.body.get('nonce'), iat: gw.now() }));
  }
  const ts = M([['repository_id', rec.get('repository_id')], ['installation_id', gw.apps.check.installationId], ['environment', env], ['repository_full_name', 'o/r']]);
  const req = permitRequest({ pkg: sealed.pkg, aud: iss.config.aud, executorKid: gw.K.executor.kid, targetScope: ts, approvals: recs, displayDigest: shown, taskId: `task-deploy-${runId}`, gitTreeOid: new Uint8Array(Buffer.from(rec.get('tree_oid'), 'hex')) });
  const res = await client.call('POST', '/v1/permit', req);
  return { status: res.status, body: res.body, sealed, rec };
}

const hand = (d, runId, permitBytes, pkg, env = ENV) => route(d, '/v1/executor/deploy-permit', [['run_id', runId], ['environment', env], ['permit', permitBytes], ['package', pkg]]);

async function readOnRef(gw, path) {
  const r = await gw.gh.executor.call('GET', `/repos/${CHAIN.owner}/${CHAIN.repo}/contents/${path}`, { query: { ref: RECEIPT_REF.replace(/^refs\/heads\//, '') } });
  return r.status === 200 ? contentsBytes(r.body) : null;
}

/** A served runtime with the deploy policy; `then({ gw, d, svc })` runs inside the serve. */
async function served(fn, { policy = DEPLOY_POLICY, env = {} } = {}) {
  const gw = await githubWorld({ policy });
  let d = null;
  try {
    d = await ready(gw);
    Object.assign(d.env, env);
    let failure = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { try { await fn({ gw, d, svc }); } catch (e) { failure = e; } });
    if (process.env.DEPLOY_GATE_LOG) writeFileSync(process.env.DEPLOY_GATE_LOG, run.err);
    if (failure) throw failure;
    assert.equal(run.code, 0, run.err);
    return { gw, d, run };
  } finally { d?.cleanup(); await gw.close(); }
}

test('MIP-CONF-947 the deployment gate, approved: the event makes a pending record without a Permit and one status report; the Permit for it (two approvals) is consumed with the run_id deploy-<run_id>-<environment>, the callback is approved (204), the receipt is written (observe, REQUEST_DISPATCHED, proves decision) with its bundle, sidecar and deploy.json on the receipt ref, and a second status report names the bundle; the 0.4.1 verifier reads the bundle with exit 0', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId, result } = await deliverDeploy(gw);
    assert.equal(result.state, 'PENDING');
    assert.deepEqual(rule(gw, runId).posts.map((p) => [p.state ?? null, p.comment]), [[null, AWAITING_COMMENT]]);
    assert.equal(receiptDirs(d).length, 0, 'no receipt while pending');
    const p = await requestDeployPermit(gw, d, svc, runId);
    assert.equal(p.status, 200, `Permit: ${p.body?.get?.('code')} ${p.body?.get?.('hint')}`);
    const permitBytes = p.body.get('permit');
    const permit = decode(decode(permitBytes)[2]);
    assert.equal(permit.get('decision'), 'human');
    assert.equal(permit.get('target_scope').get('environment'), ENV);
    const h = await hand(d, runId, permitBytes, p.sealed.pkg);
    assert.equal(h.status, 200, `${h.body?.get?.('hint')} ${JSON.stringify(svc.integ.iss.audit.filter((a) => a.kind === 'activation_denied').map((a) => a.detail))}`);
    assert.equal(h.body.get('state'), 'COMMITTED');
    const jti = hex(permit.get(7));
    // the callback: approved once, then the second status report with the bundle URL; at most two reports, each under 1024 characters
    const posts = rule(gw, runId).posts;
    assert.deepEqual(posts.map((x) => x.state ?? null), [null, 'approved', null]);
    assert.equal(posts.filter((x) => x.state === undefined).length, DEPLOY_STATUS_REPORTS);
    assert.ok(posts.every((x) => (x.comment ?? '').length <= 1024));
    assert.match(posts[2].comment, new RegExp(`^RiftSeal: receipt bundle https://github.com/${CHAIN.owner}/${CHAIN.repo}/blob/[0-9a-f]{40}/receipts/${jti}/bundle.cbor$`));
    assert.equal(runOf(gw, runId).status, 'in_progress');
    // the consumption: one record, COMMITTED REQUEST_DISPATCHED; the activation named the run
    assert.equal(svc.integ.iss.permits.get(jti)?.activated, true);
    const [name] = receiptDirs(d);
    const receipt = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'receipt.cose'))))[2]);
    assert.deepEqual([receipt.get('outcome'), receipt.get('enforcement'), receipt.get('new_tip_oid'), receipt.get('observed_tip_oid'), receipt.get('observed_via'), receipt.get('proves')], ['REQUEST_DISPATCHED', 'observe', null, null, null, 'decision']);
    const deploy = JSON.parse(readFileSync(join(d.receiptDir, name, DEPLOY_FILE), 'utf8'));
    assert.deepEqual([deploy.run_id, deploy.environment, deploy.sha, deploy.ref, deploy.callback_status], [runId, ENV, gw.mock.ref('refs/heads/main'), 'refs/heads/main', 204]);
    // the publications: bundle, sidecar and deploy.json beside each other on the receipt ref
    const bundleBytes = await readOnRef(gw, receiptPath(jti));
    assert.deepEqual(Buffer.from(bundleBytes), Buffer.from(readFileSync(join(d.receiptDir, name, 'bundle.cbor'))));
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(jti))), Buffer.from(readFileSync(join(d.receiptDir, name, SIDECAR_FILE))));
    assert.deepEqual(JSON.parse(Buffer.from(await readOnRef(gw, deployPath(jti))).toString('utf8')), deploy);
    // the verifier of this repository (its code unchanged by deploy-gate-1) reads the bundle: exit 0, proves decision
    const v = verifyBundle(loadBundleFile(bundleBytes));
    assert.equal(v.exitCode, 0, v.json);
    assert.equal(v.output.proves, 'decision');
  });
});

test('MIP-CONF-948 the approvers give no Permit: the workload declines, the callback is state rejected with the fixed comment, nothing is consumed and no receipt is written; one log line and one deploy_rejected alert', async () => {
  const { run } = await served(async ({ gw, d }) => {
    const { runId } = await deliverDeploy(gw);
    const r = await route(d, '/v1/executor/deploy-decline', [['run_id', runId], ['environment', ENV]]);
    assert.equal(r.status, 200);
    assert.equal(r.body.get('state'), 'REJECTED');
    assert.deepEqual(rule(gw, runId).posts.map((x) => [x.state ?? null, x.comment]), [[null, AWAITING_COMMENT], ['rejected', DECLINED_COMMENT]]);
    assert.equal(runOf(gw, runId).conclusion, 'failure');
    assert.equal(receiptDirs(d).length, 0);
    assert.deepEqual(alertsOf(d, 'deploy_rejected').map((a) => [a.detail.run_id, a.detail.cause]), [[runId, 'declined']]);
  });
  assert.match(run.err, /deploy: run \d+ \(production\) rejected: RiftSeal: no Permit \(the approvers gave none\)/);
});

test('MIP-CONF-949 the gate\'s own window: a pending record older than RIFTSEAL_RUNTIME_DEPLOY_WAIT_S is answered state rejected "no decision within N s" with one alert; the default window is 3600 s and the variable takes 1 to 86400', async () => {
  assert.equal(deployWaitOf(undefined), DEPLOY_WAIT_DEFAULT_S);
  assert.equal(DEPLOY_WAIT_DEFAULT_S, 3600);
  for (const bad of ['0', '86401', '1.5', 'x']) assert.throws(() => deployWaitOf(bad), RangeError);
  assert.equal(deployWaitOf('86400'), 86400);
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    gw.clock.t += 59;
    await svc.deploy.tick();
    assert.equal(rule(gw, runId).state, null, 'still pending inside the window');
    gw.clock.t += 2;
    await svc.deploy.tick();
    assert.deepEqual([rule(gw, runId).state, rule(gw, runId).comment], ['rejected', windowComment(60)]);
    assert.deepEqual(alertsOf(d, 'deploy_rejected').map((a) => a.detail.cause), ['window']);
    // a Permit after the window is refused by name (the record is no longer pending)
    const late = await route(d, '/v1/executor/deploys');
    assert.equal(late.body.get('deploys').length, 0);
  }, { env: { RIFTSEAL_RUNTIME_DEPLOY_WAIT_S: '60' } });
});

test('MIP-CONF-950 one run and environment, one jti: a second event for the same run_id is the record read (idempotent, no second status report); a second Permit for that pair is refused by name; a re-run with a new run_id is a new pending record that needs a new Permit', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const again = await deliverDeploy(gw, { runId: Number(runId) });
    assert.equal(again.result.state, 'PENDING');
    assert.equal(rule(gw, runId).posts.length, 1, 'no second status report');
    const p = await requestDeployPermit(gw, d, svc, runId);
    assert.equal((await hand(d, runId, p.body.get('permit'), p.sealed.pkg)).body.get('state'), 'COMMITTED');
    const third = await deliverDeploy(gw, { runId: Number(runId) });
    assert.equal(third.result.state, 'CONSUMED');
    const second = await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
    assert.equal(second.status, 403);
    assert.match(second.body.get('hint'), /is consumed \(jti [0-9a-f]{32}\): one run and environment have one Permit/);
    // a re-run: a new run_id, its own pending record and Permit
    const rerun = await deliverDeploy(gw);
    assert.notEqual(rerun.runId, runId);
    assert.equal(rerun.result.state, 'PENDING');
    const p2 = await requestDeployPermit(gw, d, svc, rerun.runId);
    assert.equal(p2.status, 200);
    assert.notEqual(hex(decode(decode(p2.body.get('permit'))[2]).get(7)), hex(decode(decode(p.body.get('permit'))[2]).get(7)));
    // the first run's Permit, offered for the re-run (the same commit and environment, so the same action_digest): its binding names
    // the other run (atomicity_domain), and it is refused by name
    const other = await hand(d, rerun.runId, p.body.get('permit'), p.sealed.pkg);
    assert.equal(other.status, 403);
    assert.match(other.body.get('hint'), /the Permit's binding names another run \(atomicity_domain github:o\/r#deploy-\d+-production, not github:o\/r#deploy-\d+-production\)/);
    assert.equal((await hand(d, rerun.runId, p2.body.get('permit'), p2.sealed.pkg)).body.get('state'), 'COMMITTED');
    assert.equal(receiptDirs(d).length, 2);
  });
});

test('MIP-CONF-951 a deployment from another branch or from a tag gets no Permit: E_MANDATE_SCOPE (MIP-PROTO-46 deploy branch), target_scope, naming the ref', async () => {
  await served(async ({ gw, d, svc }) => {
    for (const ref of ['refs/heads/feature', 'refs/tags/v1']) {
      // hook-gate-1 (review-051, MIP-CONF-982): a deployment from another ref is rejected at its event now; the issuer's deploy branch
      // is measured on a pending record of that ref kept from before (written as 0.5.1 wrote it)
      const { runId } = await deliverDeploy(gw);
      const key = `${runId}:${ENV}`;
      svc.deploy.records = { ...svc.deploy.records, [key]: { ...svc.deploy.records[key], ref } };
      const p = await requestDeployPermit(gw, d, svc, runId);
      assert.equal(p.status, 422, ref);
      assert.deepEqual([p.body.get('code'), p.body.get('field_path')], ['E_MANDATE_SCOPE', 'target_scope']);
      assert.match(p.body.get('hint'), new RegExp(`the deployment's ref ${ref} is outside the mandate scope.branch`));
    }
  });
});

test('MIP-CONF-952 a callback that fails: one deploy_callback_failed alert, the Permit stays consumed (ATTEMPTED), and the next tick sends the same bytes; then COMMITTED and the receipt, and the status reports stay two', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const p = await requestDeployPermit(gw, d, svc, runId);
    const bodies = [];
    gw.mock.faults = { ...(gw.mock.faults ?? {}), refuse: (entry) => (entry.method === 'POST' && entry.path.endsWith('/deployment_protection_rule') && bodies.length < 1 ? (bodies.push(entry), 502) : null) };
    const h = await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
    assert.equal(h.body.get('state'), 'ATTEMPTED');
    const jti = hex(decode(decode(p.body.get('permit'))[2]).get(7));
    assert.equal(svc.integ.iss.permits.get(jti)?.activated, true, 'consumed at the issuer');
    assert.deepEqual(alertsOf(d, 'deploy_callback_failed').map((a) => [a.detail.jti, a.detail.cause]), [[jti, 'HTTP 502']]);
    assert.equal(rule(gw, runId).state, null);
    const sent = svc.deploy.record(runId, ENV).post.body;
    await svc.deploy.tick();
    assert.equal(rule(gw, runId).state, 'approved');
    assert.deepEqual(rule(gw, runId).posts.find((x) => x.state === 'approved').comment, sent.comment, 'the same body');
    assert.equal(receiptDirs(d).length, 1);
    assert.equal(alertsOf(d, 'deploy_callback_failed').length, 1, 'one alert');
    // the status reports stay two (the awaiting one and the bundle's) also with the retried callback (MIP-GIT-37)
    assert.equal(rule(gw, runId).posts.filter((x) => x.state === undefined).length, DEPLOY_STATUS_REPORTS);
  });
});

test('MIP-CONF-953 the App\'s permissions and event: the check App needs actions read and deployments write and the deployment_protection_rule event; the preflight names a missing one (Actions read, Deployments write, the event)', async () => {
  assert.deepEqual([REQUIRED_PERMISSIONS.check.actions, REQUIRED_PERMISSIONS.check.deployments], ['read', 'write']);
  assert.ok(REQUIRED_EVENTS.check.includes('deployment_protection_rule'));
  const gw = await githubWorld({ policy: DEPLOY_POLICY, permissions: { check: { actions: 'none' } }, events: { check: ['merge_group', 'pull_request', 'push'] } });
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.notEqual(pf.code, 0);
    assert.match(pf.out + pf.err, /check missing actions: read/);
    assert.match(pf.out + pf.err, /Deployment protection rule/);
  } finally { d?.cleanup(); await gw.close(); }
  // fix-050 (the 1.2ba text of MIP-CONF-953): Deployments read only, not read and write, is named too
  const gw2 = await githubWorld({ policy: DEPLOY_POLICY, permissions: { check: { deployments: 'read' } } });
  let d2 = null;
  try {
    d2 = await deployment(gw2);
    const pf = await cli(gw2, d2, ['preflight']);
    assert.notEqual(pf.code, 0);
    assert.match(pf.out + pf.err, /check missing deployments: write \(has read\)/);
  } finally { d2?.cleanup(); await gw2.close(); }
});

test('MIP-CONF-954 without the owner\'s new signature the deploy translator is not pinned: the Permit request for a deploy binding is refused by name (the policy and mandate signed before deploy-gate-1 list no deploy translator)', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const p = await requestDeployPermit(gw, d, svc, runId).catch((e) => ({ error: e }));
    assert.ok(p.error || p.status === 400, 'refused');
    const text = p.error ? p.error.message : `${p.body.get('code')} ${p.body.get('hint')}`;
    assert.match(text, /translator|E_TRANSLATOR|not pinned|not admitted/i);
  }, { policy: PINNED_POLICY });
});

test('MIP-CONF-955 the pending record survives a restart: the event in one serve, the Permit and the consumption in the next; the record is read from the store directory (deploy-pending.json), the callback approved once', async () => {
  const gw = await githubWorld({ policy: DEPLOY_POLICY });
  let d = null;
  try {
    d = await ready(gw);
    let runId = null;
    const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => { ({ runId } = await deliverDeploy(gw)); });
    assert.equal(first.code, 0, first.err);
    assert.ok(readFileSync(join(d.storeDir, 'deploy-pending.json'), 'utf8').includes(`"run_id":"${runId}"`));
    let failure = null;
    const second = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      try {
        assert.equal(svc.deploy.record(runId, ENV).state, 'pending');
        const p = await requestDeployPermit(gw, d, svc, runId);
        assert.equal(p.status, 200);
        assert.equal((await hand(d, runId, p.body.get('permit'), p.sealed.pkg)).body.get('state'), 'COMMITTED');
      } catch (e) { failure = e; }
    });
    if (failure) throw failure;
    assert.equal(second.code, 0, second.err);
    assert.deepEqual(rule(gw, runId).posts.map((x) => x.state ?? null), [null, 'approved', null]);
  } finally { d?.cleanup(); await gw.close(); }
});

/** The ways the hosted store directory is lost (release-085-prep). */
const STORE_LOSSES = {
  'the whole directory deleted': (d) => rmSync(d.storeDir, { recursive: true }),
  'the whole directory moved away': (d) => renameSync(d.storeDir, `${d.storeDir}-old`),
  'its two store files gone, the issued-Permit book left': (d) => { for (const f of [STORE_FILES.counter, STORE_FILES.disk]) rmSync(join(d.storeDir, f)); },
};

for (const [loss, lose] of Object.entries(STORE_LOSSES)) {
  test(`MIP-CONF-1141 the deployment gate, its store lost after a Permit was consumed (${loss}): the next serve stops with E_REATTESTATION_REQUIRED, and after the owner's signature the event and the same Permit again, inside the Permit's TTL, approve nothing a second time`, async () => {
    const gw = await githubWorld({ policy: DEPLOY_POLICY });
    let d = null;
    try {
      d = await ready(gw);
      let given = null; let failure = null;
      const inServe = (fn) => async (svc) => { try { await fn(svc); } catch (e) { failure = e; } };
      const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], inServe(async (svc) => {
        const { runId } = await deliverDeploy(gw);
        const p = await requestDeployPermit(gw, d, svc, runId);
        assert.equal(p.status, 200);
        given = { runId, permit: p.body.get('permit'), pkg: p.sealed.pkg };
        assert.equal((await hand(d, runId, given.permit, given.pkg)).body.get('state'), 'COMMITTED');
      }));
      if (failure) throw failure;
      assert.equal(first.code, 0, first.err);
      lose(d);
      const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(stopped.code, 2, stopped.err);
      assert.match(stopped.err, /E_REATTESTATION_REQUIRED/);
      reattest(gw, d);
      const permit = decode(decode(given.permit)[2]);
      const second = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], inServe(async (svc) => {
        assert.ok(gw.now() < permit.get(4), 'inside the Permit\'s TTL');
        // the event again (a redelivery), then the Permit that was consumed
        await deliverDeploy(gw, { runId: Number(given.runId) });
        const r = await hand(d, given.runId, given.permit, given.pkg);
        assert.notEqual(r.body?.get?.('state'), 'COMMITTED');
        assert.equal(svc.integ.iss.permits.get(hex(permit.get(7)))?.activated ?? null, /book left/.test(loss) ? true : null);
      }));
      if (failure) throw failure;
      assert.equal(second.code, 0, second.err);
      assert.equal(rule(gw, given.runId).posts.filter((x) => x.state === 'approved').length, 1, 'one approval in all');
      assert.equal(receiptDirs(d).length, 1, 'one receipt in all');
    } finally { d?.cleanup(); await gw.close(); }
  });
}

test('MIP-CONF-956 the decision on a deployment is human: a deploy Permit request without approvals is E_HUMAN_PENDING naming that a deploy target takes no automatic Permit (MIP-GIT-33)', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const p = await requestDeployPermit(gw, d, svc, runId, { approvers: [] });
    assert.notEqual(p.status, 200);
    assert.equal(p.body.get('code'), 'E_HUMAN_PENDING');
    assert.match(p.body.get('hint'), /a deploy target takes no automatic Permit \(MIP-GIT-33\)/);
  });
});

test('MIP-CONF-1082 the deployment gate\'s Permit and its callback (fix-081, U-240): the TTL is 3600 s; a callback GitHub takes 1 s before the last send (60 s before the Permit\'s end) has a receipt the verifier reads with exit 0, published; 1 s after it the approved callback is not sent again: the callback is rejected, with one deploy_rejected alert (callback_window), the Permit stays consumed and no receipt is written', async () => {
  for (const at of [3539, 3541]) {
    await served(async ({ gw, d, svc }) => {
      const { runId } = await deliverDeploy(gw);
      const p = await requestDeployPermit(gw, d, svc, runId);
      const permit = decode(decode(p.body.get('permit'))[2]);
      assert.equal(permit.get(4) - permit.get(6), 3600);
      const issued = gw.clock.t;
      let down = true;
      gw.mock.faults = { ...(gw.mock.faults ?? {}), refuse: (entry) => (down && entry.method === 'POST' && entry.path.endsWith('/deployment_protection_rule') ? 502 : null) };
      assert.equal((await hand(d, runId, p.body.get('permit'), p.sealed.pkg)).body.get('state'), 'ATTEMPTED');
      down = false;
      gw.clock.t = issued + at;
      await svc.deploy.tick();
      const rec = svc.deploy.record(runId, ENV);
      assert.equal(rec.state, at < 3540 ? 'consumed' : 'rejected');
      assert.equal(rule(gw, runId).state, at < 3540 ? 'approved' : 'rejected');
      assert.deepEqual(alertsOf(d, 'deploy_rejected').map((a) => a.detail.cause), at < 3540 ? [] : ['callback_window']);
      assert.equal(receiptDirs(d).length, at < 3540 ? 1 : 0);
      if (at < 3540) {
        assert.ok(rec.published.bundle);
        assert.equal(verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d)[0], 'bundle.cbor'))))).exitCode, 0);
      } else {
        await svc.deploy.tick();
        assert.equal(rule(gw, runId).posts.filter((x) => x.state !== undefined).length, 1, 'nothing sent again');
        assert.equal(svc.integ.iss.permits.get(rec.jti)?.activated, true, 'the Permit stays consumed');
      }
    });
  }
});

test('MIP-CONF-1090 the deployment gate: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 and published (fix-082, U-241)', async () => {
  await served(async ({ gw, d, svc }) => {
    const got = [];
    for (let i = 0; i < 2; i += 1) {
      const { runId } = await deliverDeploy(gw);
      const p = await requestDeployPermit(gw, d, svc, runId);
      assert.equal(p.status, 200, p.body.get('hint'));
      const permit = decode(decode(p.body.get('permit'))[2]);
      assert.equal(permit.get(4) - permit.get(6), 3600);
      await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
      const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d).at(-1), 'bundle.cbor')))));
      got.push([svc.deploy.record(runId, ENV).state, Boolean(svc.deploy.record(runId, ENV).published?.bundle), v.exitCode, v.detail.reasons.map((x) => x.code)]);
      gw.clock.t += 3601;
    }
    assert.equal(receiptDirs(d).length, 2);
    assert.deepEqual(got, [['consumed', true, 0, []], ['consumed', true, 0, []]]);
  });
});

test('MIP-CONF-1100 a receipt the deployment gate cannot write (fix-082): one deploy_receipt_failed alert for the record, also after further ticks, and the receipt is written and published once it can be (MIP-GIT-35)', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const p = await requestDeployPermit(gw, d, svc, runId);
    const { writeReceipt } = svc.deploy;
    svc.deploy.writeReceipt = async () => { throw new Error('ENOSPC: no space left on device'); };
    await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
    await svc.deploy.tick();
    const failed = () => alertsOf(d, 'deploy_receipt_failed').map((a) => [a.detail.run_id, a.detail.message]);
    assert.deepEqual([svc.deploy.record(runId, ENV).state, failed()], ['receipt_pending', [[runId, 'the receipt was not written: ENOSPC: no space left on device']]]);
    svc.deploy.writeReceipt = writeReceipt;
    await svc.deploy.tick();
    assert.deepEqual([svc.deploy.record(runId, ENV).state, failed().length, receiptDirs(d).length], ['consumed', 1, 1]);
  });
});

test('MIP-CONF-1108 a receipt the deployment gate could not write at first (fix-083): once it is written it is read with exit 0, published on the receipt ref once, and further ticks publish nothing more (MIP-GIT-35)', async () => {
  await served(async ({ gw, d, svc }) => {
    const { runId } = await deliverDeploy(gw);
    const p = await requestDeployPermit(gw, d, svc, runId);
    const { writeReceipt, publishReceipt } = svc.deploy;
    const published = [];
    svc.deploy.publishReceipt = async (x) => { published.push(x.jti); return publishReceipt(x); };
    svc.deploy.writeReceipt = async () => { throw new Error('ENOSPC: no space left on device'); };
    await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
    await svc.deploy.tick();
    const rec = () => svc.deploy.record(runId, ENV);
    assert.deepEqual([rec().state, rec().published ?? null, published], ['receipt_pending', null, []]);
    svc.deploy.writeReceipt = writeReceipt;
    for (let i = 0; i < 3; i += 1) await svc.deploy.tick();
    const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d)[0], 'bundle.cbor')))));
    assert.deepEqual([rec().state, v.exitCode, typeof rec().published?.bundle, published], ['consumed', 0, 'string', [rec().jti]]);
  });
});

test('MIP-CONF-1101 a deployment\'s receipt at the Permit\'s end (fix-082): written late, it is read with exit 0 and published 1 s before the end and 1 s after it (the verifier\'s 30 s leeway); 31 s after it the record is receipt_invalid and nothing is published (MIP-GIT-35, U-240)', async () => {
  for (const at of [-1, 1, 31]) {
    await served(async ({ gw, d, svc }) => {
      const { runId } = await deliverDeploy(gw);
      const p = await requestDeployPermit(gw, d, svc, runId);
      const { writeReceipt } = svc.deploy;
      svc.deploy.writeReceipt = async () => { throw new Error('ENOSPC'); };
      await hand(d, runId, p.body.get('permit'), p.sealed.pkg);
      svc.deploy.writeReceipt = writeReceipt;
      gw.clock.t = decode(decode(p.body.get('permit'))[2]).get(4) + at;
      await svc.deploy.tick();
      const rec = svc.deploy.record(runId, ENV);
      const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d)[0], 'bundle.cbor')))));
      assert.deepEqual([rec.state, v.exitCode, Boolean(rec.published?.bundle)], at < 31 ? ['consumed', 0, true] : ['receipt_invalid', 1, false], `${at} s`);
    });
  }
});

test('fix-082 serve with a deploy-pending.json that cannot be read: exit 2 with E_STORE_FILE naming the file, and it starts again once the file is moved away (MIP-GIT-35, MIP-CONF-1099)', async () => {
  const gw = await githubWorld({ policy: DEPLOY_POLICY });
  let d = null;
  try {
    d = await ready(gw);
    const file = join(d.storeDir, 'deploy-pending.json');
    writeFileSync(file, 'garbage');
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run.code, 2, run.err);
    assert.match(run.err, /runtime: .*deploy-pending\.json cannot be read as the deployment gate's pending records/);
    writeFileSync(file, '{}');
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 0);
  } finally { d?.cleanup(); await gw.close(); }
});
