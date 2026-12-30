// Covers: MIP-CONF-964, MIP-CONF-965, MIP-CONF-966 (fix-050, MIP 1.2ba, MIP-GIT-32, MIP-PROTO-24, MIP-PROTO-46), MIP-CONF-981 and
// MIP-CONF-994 (hook-gate-1 and hook-gate-2, MIP 1.2bb: the statuses' pages; a policy signed by 0.5.1): the deployment gate in
// the hosted world (the P3 mock GitHub, the runtime from files through the command code): the deploy translator's base (the
// environment's deployments by created_at over at most three pages, the latest status of each by created_at; an unreadable list is a
// named refusal, not the whole tree), the consumption point's aud, and the deploy target and its ref at the issuer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld } from './p3/github-world.js';
import { SPIFFE } from './p2a/world.js';
import { pem } from './p3/github-mock.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf, translatorDigest } from '../src/xlt/registry.js';
import { decode } from '../src/cbor.js';
import { sealPackage, deployBinding } from '../src/executor/package.js';
import { permitRequest } from '../src/executor/stub.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { isDeployTarget } from '../src/issuer/permit.js';
import { digest } from '../src/digest.js';
import { encode } from '../src/cbor.js';

const DEPLOY = BUILTINS.find((t) => t.kind === 'deploy');
const DEPLOY_POLICY = (p) => { PINNED_POLICY(p); p.set('translator_digests', [...p.get('translator_digests'), translatorDigest(DEPLOY)]); return p; };
const M = (e) => new Map(e);
const ENV = 'production';
const agent = (d) => issuerClient({ port: Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]), tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') }, timeoutMs: 120000 });
const route = async (d, path, entries = []) => {
  const r = await agent(d).call('POST', path, M([['mip_version', 'riftseal-mip/1.0'], ...entries]));
  return { status: r.status, body: r.body instanceof Map ? r.body : null };
};
const plain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)])) : Array.isArray(v) ? v.map(plain) : v);

async function served(fn, { policy = DEPLOY_POLICY, before = null } = {}) {
  const gw = await githubWorld({ policy });
  let d = null;
  try {
    d = await deployment(gw);
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    await before?.(gw);
    let failure = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { try { await fn({ gw, d, svc }); } catch (e) { failure = e; } });
    if (failure) throw failure;
    assert.equal(run.code, 0, run.err);
    return run;
  } finally { d?.cleanup(); await gw.close(); }
}

async function deliver(gw) {
  const run = gw.mock.deploymentRun({ environment: ENV, sha: gw.mock.ref('refs/heads/main'), ref: 'refs/heads/main' });
  await gw.mock.deliver('deployment_protection_rule', run.payload);
  return String(run.runId);
}

/** The material the issuer reads for the run (the agent's view), and a Permit request with two approvals on it. */
async function permitOn(gw, d, svc, runId) {
  const one = await route(d, '/v1/executor/deploys', [['run_id', runId], ['environment', ENV]]);
  if (one.status !== 200) return { refused: one.body };
  const rec = one.body.get('deploys')[0];
  const material = plain(rec.get('material'));
  const iss = svc.integ.iss;
  const sealed = sealPackage({
    bindings: [deployBinding({ repositoryId: rec.get('repository_id'), environment: ENV, sha: new Uint8Array(Buffer.from(rec.get('sha'), 'hex')), treeSha256: new Uint8Array(Buffer.from(rec.get('tree_sha256'), 'hex')), domain: `github:o/r#deploy-${runId}-${ENV}` })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId: SPIFFE, executorId: 'exec-test-1', expiresAt: gw.now() + 3600,
    commitments: [{ path: ['deploy', ENV], value: rec.get('sha') }], translators: [descriptorOf(DEPLOY)],
  });
  const client = agent(d);
  const recs = []; let shown = null;
  for (const who of ['approver1', 'approver2']) {
    const n = await client.call('POST', '/v1/approval', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    const a = approverRequest({ pkg: sealed.pkg, bindingIndex: 0, material, policy: iss.policy.payload, mandate: iss.mandate.payload, nonce: n.body.get('nonce') });
    shown = a.displayDigest;
    recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce: n.body.get('nonce'), iat: gw.now() }));
  }
  const ts = M([['repository_id', rec.get('repository_id')], ['installation_id', gw.apps.check.installationId], ['environment', ENV], ['repository_full_name', 'o/r']]);
  const req = permitRequest({ pkg: sealed.pkg, aud: iss.config.aud, executorKid: gw.K.executor.kid, targetScope: ts, approvals: recs, displayDigest: shown, taskId: `task-${runId}`, gitTreeOid: new Uint8Array(Buffer.from(rec.get('tree_oid'), 'hex')) });
  const res = await client.call('POST', '/v1/permit', req);
  return { material, status: res.status, body: res.body, sealed };
}

test('MIP-CONF-964 the deploy translator\'s base: the environment\'s deployments by created_at over at most three pages of 100, each by its latest status by created_at; a deployment whose latest status is a failure is not the base; an unreadable deployments list or statuses is a refusal that names it, not the whole tree', async () => {
  let shas = null;
  await served(async ({ gw, d, svc }) => {
    const runId = await deliver(gw);
    const m = await permitOn(gw, d, svc, runId);
    assert.equal(m.status, 200, `${m.body?.get?.('code')} ${m.body?.get?.('hint')}`);
    assert.equal(m.material.body.base_sha, shas.base, 'the success on the second page, not a newer failure');
    assert.ok(Array.isArray(m.material.body.changes));
    // the list unreadable: a refusal naming it (the agent's view and the Permit request alike)
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && /\/deployments$/.test(e.path) ? 500 : null) };
    const second = await deliver(gw);
    const r = await route(d, '/v1/executor/deploys', [['run_id', second], ['environment', ENV]]);
    assert.equal(r.status, 403);
    assert.match(r.body.get('hint'), /the deployments of production cannot be read \(GET \/repos\/o\/r\/deployments page 1: HTTP 500\): the base of the difference is not known/);
    // the statuses of a deployment unreadable: the same
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && /\/deployments\/\d+\/statuses$/.test(e.path) ? 500 : null) };
    const r2 = await route(d, '/v1/executor/deploys', [['run_id', second], ['environment', ENV]]);
    assert.equal(r2.status, 403);
    assert.match(r2.body.get('hint'), /the statuses of the deployment \d+ of production cannot be read/);
  }, {
    before: (gw) => {
      // oldest first: the base (success), then 150 newer deployments whose latest status is a failure (an earlier success each)
      const head = gw.mock.ref('refs/heads/main');
      const base = gw.mock.addCommit({ parents: [head], files: [{ path: 'README.md', content: 'base\n' }], message: 'base' });
      gw.mock.addDeployment({ environment: ENV, sha: base, states: ['success'] });
      for (let i = 0; i < 150; i += 1) {
        const c = gw.mock.addCommit({ parents: [head], files: [{ path: 'README.md', content: `n${i}\n` }], message: `n${i}` });
        gw.mock.addDeployment({ environment: ENV, sha: c, states: ['success', 'failure'] });
      }
      gw.mock.statusOrder = 'oldest-first';
      shas = { base };
    },
  });
});

test('MIP-CONF-965 the deployment gate\'s consumption point carries the check App\'s aud (MIP-PROTO-24): a Permit of this issuer with another aud is denied at the consumption (E_AUDIENCE_MISMATCH in the consumption point\'s audit), nothing is posted', async () => {
  await served(async ({ gw, d, svc }) => {
    assert.equal(svc.deploy.cp.aud, `${gw.apps.check.appId}:${gw.apps.check.installationId}`);
    const runId = await deliver(gw);
    const p = await permitOn(gw, d, svc, runId);
    assert.equal(p.status, 200);
    // the same Permit re-signed by this issuer with another aud
    const iss = svc.integ.iss;
    const payload = decode(decode(p.body.get('permit'))[2]);
    payload.set(3, '1:2');
    const { signWith } = await import('../src/cose.js');
    const { TYP } = await import('../src/issuer/constants.js');
    const forged = signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.permit, payload: encode(payload) }, iss.signer.signRaw);
    const r = await svc.deploy.offer({ runId, environment: ENV, permitBytes: forged, packagePayload: p.sealed.pkg });
    assert.equal(r.ok, false);
    assert.ok(svc.deploy.cp.audit.some((a) => JSON.stringify(a).includes('E_AUDIENCE_MISMATCH')), JSON.stringify(svc.deploy.cp.audit));
    assert.equal(svc.deploy.record(runId, ENV).state, 'pending');
  });
});

test('MIP-CONF-966 the deploy target at the issuer: a target_scope is one only with repository_id, installation_id and environment and without a git ref; the ref of the pending deployment a request named is gone with its material (a second read finds none)', async () => {
  assert.equal(isDeployTarget(M([['repository_id', 1], ['installation_id', 2], ['environment', ENV]])), true);
  assert.equal(isDeployTarget(M([['repository_id', 1], ['installation_id', 2], ['environment', ENV], ['ref', 'refs/heads/main']])), false);
  assert.equal(isDeployTarget(M([['environment', ENV]])), false);
  await served(async ({ gw, d, svc }) => {
    const runId = await deliver(gw);
    const p = await permitOn(gw, d, svc, runId);
    assert.equal(p.status, 200);
    const pd = digest('package-hash', encode(p.sealed.pkg));
    assert.equal(svc.integ.iss.config.xlt.deployRef(pd, 0), null, 'the ref is taken with the material');
  });
});

test('MIP-CONF-981 the deploy translator\'s base reads a deployment\'s statuses over at most three pages of 100: the latest status by created_at, a success on the second page behind 100 failures, makes it the base', async () => {
  let shas = null;
  await served(async ({ gw, d, svc }) => {
    const runId = await deliver(gw);
    const m = await permitOn(gw, d, svc, runId);
    assert.equal(m.status, 200, `${m.body?.get?.('code')} ${m.body?.get?.('hint')}`);
    assert.equal(m.material.body.base_sha, shas.base, 'the latest status (page 2) is a success');
    assert.ok(Array.isArray(m.material.body.changes));
    const pages = gw.mock.log.filter((e) => e.method === 'GET' && /\/deployments\/\d+\/statuses$/.test(e.path)).map((e) => e.query?.page ?? null);
    assert.ok(pages.includes(2) || pages.includes('2'), JSON.stringify(pages));
  }, {
    before: (gw) => {
      const head = gw.mock.ref('refs/heads/main');
      const base = gw.mock.addCommit({ parents: [head], files: [{ path: 'README.md', content: 'base\n' }], message: 'base' });
      // oldest first: 149 failures, then the success, the newest status (on the second page of 100)
      gw.mock.addDeployment({ environment: ENV, sha: base, states: [...Array.from({ length: 149 }, () => 'failure'), 'success'] });
      gw.mock.statusOrder = 'oldest-first';
      shas = { base };
    },
  });
});

test('MIP-CONF-994 the hosted deployment gate under a policy signed by 0.5.1 (the ten translator digests, no hook/1): the deploy Permit is issued as before (the issuer renders deploy/1), nothing asks for a new signature', async () => {
  const LIST_051 = BUILTINS.filter((t) => !['hook', 'mcp'].includes(t.kind)).map(translatorDigest);
  assert.equal(LIST_051.length, 10);
  await served(async ({ gw, d, svc }) => {
    const runId = await deliver(gw);
    const m = await permitOn(gw, d, svc, runId);
    assert.equal(m.status, 200, `${m.body?.get?.('code')} ${m.body?.get?.('hint')}`);
    assert.equal(m.material.kind, 'deploy');
  }, { policy: (p) => { PINNED_POLICY(p); p.set('translator_digests', LIST_051); return p; } });
});
