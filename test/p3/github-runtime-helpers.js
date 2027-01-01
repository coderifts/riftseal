// The helpers that test/github-runtime.test.js, test/github-runtime-2.test.js and test/github-runtime-3.test.js share
// (the hosted path runtime); release-085-prep: moved from the one file when it was split.
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup } from './github-world.js';
import { issuerClient } from '../../src/executor/client.js';
import { approverRequest } from '../../src/approver/approval.js';
import { assertionRecord } from '../../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../../src/xlt/registry.js';
import { decode } from '../../src/cbor.js';
import { pem } from './github-mock.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './hosted-runtime-world.js';

/** PR → merge group through the service; the Permit comes from the runtime's issuer (svc.integ.iss). */
export const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));

/**
 * A Permit request the issuer can check (MIP-XLT-10): the package lists the git translator, the two approvers' records sign the
 * display_digest of the binding's rendering (the approver library over the owner-pinned registry), on nonces from POST /v1/approval.
 * `display` overrides the signed and requested display_digest (negative cases).
 */
export async function approvedPrep(gw, d, shim, number, { files, display = null } = {}) {
  const prep = preparePr(shim, { number, translators: [GIT], ...(files ? { files } : {}) });
  const client = agent(d, 'client-in-scope');
  const recs = []; let shown = null;
  for (const who of ['approver1', 'approver2']) {
    const r = await client.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    assert.equal(r.status, 200);
    const nonce = r.body.get('nonce');
    const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce });
    shown = a.displayDigest;
    const content = display ? ['approve', prep.sealed.digest, display] : a.request.get('content');
    recs.push(assertionRecord(gw.K[who], content, { nonce, iat: gw.now() }));
  }
  prep.req.set('approvals', recs);
  prep.req.set('display_digest', display ?? shown);
  return { prep, shown };
}

export async function prToCommit(gw, d, svc, number) {
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
  const { prep } = await approvedPrep(gw, d, shim, number);
  const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
  assert.equal(res.status, 200, `Permit from the runtime issuer: ${res.body?.get?.('code')} ${res.body?.get?.('hint')}`);
  const pr = finishPr(shim, prep, res.body.get('permit'));
  const read = JSON.parse((await deliverPr(shim, pr)).body);
  assert.equal(read.result.ok, true, 'the reading check');
  const head = mergeGroup(gw, pr);
  const merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body);
  return merged.result;
}

/** A serve run in which the queue does not merge: the activation stays ATTEMPTED. @returns { head, jti } */
export async function pendingActivation(gw, d, number) {
  gw.mock.faults = { neverMerge: true };
  let head = null; let jti = null;
  const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
    const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
    const { prep } = await approvedPrep(gw, d, shim, number);
    const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
    assert.equal(res.status, 200);
    const pr = finishPr(shim, prep, res.body.get('permit'));
    assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
    head = mergeGroup(gw, pr);
    assert.equal(JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result.state, 'ATTEMPTED');
    jti = pr.jti;
  });
  assert.equal(run.code, 0, run.err);
  gw.mock.faults = null;
  return { head, jti };
}

/** An agent-side client of the issuer endpoint with one of the test CA's client certificates (or none). */
export const agent = (d, who) => {
  const port = Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]);
  const tls = who ? { key: pem(`${who}.key.pem`), cert: pem(`${who}.cert.pem`), ca: pem('ca.cert.pem') } : { ca: pem('ca.cert.pem') };
  return issuerClient({ port, tls });
};

// hosted-sweep-1: the runtime's receipt writer (src/issuer/github/runtime.js writeReceipt) on the mock world. Each test measured its
// defect on ef752fd and stays as the guard of the fix: (5) a receipt its own verifier rejects stays in the receipt directory, unpublished;
// (7) the receipt's writer_epoch is the consume record's, not the restarted writer's; (8) a failed write leaves no temporary directory,
// and receipt_seq and the chain head come from the runtime's recorded chain, a receipt directory that does not continue it fail-closed.

/** One serve run: the ref moved to `head`, one poll; @returns { result, run } */
export async function commitRun(gw, d, head, { faults = null, before = () => {}, after = () => {} } = {}) {
  let result = null;
  const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
    before(svc);
    gw.mock.setRef('refs/heads/main', head);
    await svc.hook.observer.poll();
    result = svc.hook.observer.resultOfHead(head);
    after(svc);
  }, faults);
  assert.equal(run.code, 0, run.err);
  return { result, run };
}
export const receiptPayload = (d, name) => decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'receipt.cose'))))[2]);
export const receiptDirs = (d) => (existsSync(d.receiptDir) ? readdirSync(d.receiptDir).sort() : []);
export async function runtimeWorld(fn) {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.env.RIFTSEAL_GITHUB_OBSERVE_POLL_S = '600';
    d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '600';
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    await fn(gw, d);
  } finally {
    d?.cleanup();
    await gw.close();
  }
}

/** mip-window-1 (U-208): a deployment past its first start, the owner's re-attestation and the first serve (which writes the epochs file). */
export async function epochWorld(f) {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const file = join(d.storeDir, 'epochs.json');
    assert.equal(existsSync(file), false, 'a new deployment has no epochs file (the first start stopped for the re-attestation)');
    const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(first.code, 0, first.err);
    assert.match(first.err, /issuer state: policy epoch 1, mandate epoch 1 \(a new epochs file\); 0 issued Permit\(s\)/);
    await f(gw, d, file);
  } finally {
    d?.cleanup();
    await gw.close();
  }
}
