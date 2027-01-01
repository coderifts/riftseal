// Covers: MIP-CONF-768 (the owner signing key on the executor machine, MIP-DIV-21); the hosted path runtime from files (P4b, src/issuer/github/runtime.js) through the command code of
// bin/riftseal-github.js (src/issuer/github/cli.js) against the P3 mock world: the first start provisions the store and stops for
// the owner's re-attestation; then PR → merge group → COMMITTED with the receipt written to the receipt directory and the store on
// disk; a restart keeps the store and takes a new writer epoch; a store file put back is refused (E_STORE_ROLLBACK); a missing file
// is a configuration error; the preflight stays green. P4c: the agent requests the Permit over the issuer endpoint the runtime opens
// (mTLS, the SPIFFE URI SAN of the client certificate in the mandate scope, MIP-PROTO-7). Every key is the test key material, exported here into a temporary
// .coderifts/ directory; nothing calls the real GitHub.
// hygiene-1 (5): a store or receipt directory that is an agent working directory or reaches into one through a symlink is refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, lstatSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, writeFileSync, chmodSync, rmSync, unlinkSync, renameSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { freePort } from './free-port.js';
import { fullDisk } from './p9/full-disk.js';
import { join } from 'node:path';
import { runCli } from '../src/issuer/github/cli.js';
import { runProvisionCli } from '../src/provision/cli.js';
import { decodeState, encodeState, openFileStore, STORE_FILES } from '../src/store/soft/file-store.js';
import { Controller } from '../src/store/soft/controller.js';
import { generateKeyPairSync } from 'node:crypto';
import { SoftTpm } from '../src/store/soft/soft-tpm.js';
import { APP_NAMES, observeOf } from '../src/issuer/github/config.js';
import { RUNTIME_FILES, RUNTIME_KEYS, ISSUER_TLS_PUBLIC } from '../src/issuer/github/runtime.js';
import { ownerKeyRemovedJournal } from './p5/provisioned.js';
import { githubWorld, SCOPE, WEBHOOK_SECRET, HOOK_SPIFFE, openPr, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, addPrApp } from './p3/github-world.js';
import { MODES } from './p3/git-objects.js';
import { issuerClient } from '../src/executor/client.js';
import { runApproveCli } from '../src/approver/cli.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord, nextSignCount } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { encode, decode } from '../src/cbor.js';
import { createHash } from 'node:crypto';
import { pem } from './p3/github-mock.js';
import { reattestation, M, keys, DISPLAY, signAs } from './p2a/world.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { RP_ID, ORIGIN } from '../src/fixtures/build.js';
import { boundedAfter } from './bounded-after.js';
import { digest } from '../src/digest.js';
import { TimeError } from '../src/time/nts.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { readCheckpoints, pinHeadOf, RECEIPT_CHECKPOINTS_FILE } from '../src/issuer/github/receipt-checkpoint.js';
import { pinExtend } from '../src/provision/pin-extend.js';
import { fakeTsa } from './p3/fake-tsa.js';
import { p384TsaSigner } from '../src/fixtures/tsa-build.js';
import { createPublicKey } from 'node:crypto';

import { RUNTIME_MODULE, UID, deployment, cli, reattest, PINNED_POLICY, TSA_POLICY } from './p3/hosted-runtime-world.js';

/** PR → merge group through the service; the Permit comes from the runtime's issuer (svc.integ.iss). */
const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));

/**
 * A Permit request the issuer can check (MIP-XLT-10): the package lists the git translator, the two approvers' records sign the
 * display_digest of the binding's rendering (the approver library over the owner-pinned registry), on nonces from POST /v1/approval.
 * `display` overrides the signed and requested display_digest (negative cases).
 */
async function approvedPrep(gw, d, shim, number, { files, display = null } = {}) {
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

async function prToCommit(gw, d, svc, number) {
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

test('P4b runtime: first start provisions the store and stops for the owner re-attestation; then PR → merge group → COMMITTED, the receipt in the receipt directory, the store on disk; a restart keeps the store with a new writer epoch', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(first.code, 2);
    assert.match(first.err, /E_REATTESTATION_REQUIRED: the store was provisioned now: the owner signs a re-attestation of counter_id [0-9a-f]{64} and chain_id [0-9a-f]{64}/);
    assert.ok(existsSync(join(d.storeDir, STORE_FILES.counter)) && existsSync(join(d.storeDir, STORE_FILES.disk)), 'the provisioned store is on disk');
    reattest(gw, d);

    let before = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      before = readFileSync(join(d.storeDir, STORE_FILES.disk), 'utf8');
      const r = await prToCommit(gw, d, svc, 1);
      assert.equal(r.state, 'COMMITTED');
    });
    assert.equal(run1.code, 0, run1.err);
    const steps = run1.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.deepEqual(steps, ['issuer.listening', 'service.inventory_clean', 'service.enforcement_observe_only', 'service.listening', 'permit.issued', 'pull_request.ok', 'merge_group.attempted', 'transition.committed', 'transition.receipt_written', 'receipt.ref_published', 'transition.receipt_published', 'service.stopped']);
    assert.match(run1.err, /runtime: store hosted-store-1: loaded, 0 records, writer epoch 1, backend soft, enforcement observe/);
    // the receipt: seq 0, written with the verifier output; the store: the records of the consumption on disk
    const receipts = readdirSync(d.receiptDir);
    assert.equal(receipts.length, 1);
    assert.match(receipts[0], /^00000000-[0-9a-f]{64}$/);
    const out = JSON.parse(readFileSync(join(d.receiptDir, receipts[0], 'verifier-output.json'), 'utf8'));
    assert.equal(out.proves, 'decision', 'observe receipt from the software store');
    assert.ok(existsSync(join(d.receiptDir, receipts[0], 'receipt.cose')) && existsSync(join(d.receiptDir, receipts[0], 'permit.cose')));
    // semakor-a-3b (MIP 1.2av, MIP-VER-33): the hosted Permit is a human decision of table version 1.2av (the receipt decision is
    // approve), and the hosted pair is valid under the new rule with the same proves (the ceiling is not decision_auto)
    const permitCose = readFileSync(join(d.receiptDir, receipts[0], 'permit.cose'));
    assert.equal(decode(decode(permitCose)[0]).get('spec_version'), '1.2av');
    const hostedPermit = decode(decode(permitCose)[2]);
    assert.deepEqual([hostedPermit.get('decision'), hostedPermit.has('auto_pattern')], ['human', false]);
    const again = verifyBundle(loadBundleFile(join(d.receiptDir, receipts[0], 'bundle.cbor')));
    assert.equal(again.exitCode, 0, JSON.stringify(again.detail.reasons));
    assert.deepEqual([again.output.proves, again.output.proves_ceiling === 'decision_auto'], [out.proves, false]);
    assert.equal(again.output.proves_ceiling, out.proves_ceiling, 'the written verifier output and the verdict of the bundle file agree');
    const disk = decodeState(readFileSync(join(d.storeDir, STORE_FILES.disk), 'utf8'));
    const committed = disk.records.length;
    assert.ok(committed >= 2, `ATTEMPTED and COMMITTED records on disk (${committed})`);

    // restart: the store is loaded with its records, the writer epoch goes up, a second consumption chains the receipts
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      // mip-window-1 (U-208): the Permits issued within their window are kept across the restart (the issued-Permit book next to
      // the store); before, the issuer state was per process
      assert.equal(svc.integ.iss.permits.size, 1, 'the first run\'s Permit is kept');
      const r = await prToCommit(gw, d, svc, 2);
      assert.equal(r.state, 'COMMITTED');
    });
    assert.equal(run2.code, 0, run2.err);
    assert.match(run2.err, new RegExp(`runtime: store hosted-store-1: loaded, ${committed} records, writer epoch 2`));
    const r2 = readdirSync(d.receiptDir).sort();
    assert.equal(r2.length, 2);
    assert.match(r2[1], /^00000001-/);

    // anti-rollback: the disk file put back from before the first consumption, the counter file current → refused
    writeFileSync(join(d.storeDir, STORE_FILES.disk), before);
    const rolled = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(rolled.code, 2);
    assert.match(rolled.err, /runtime: E_STORE_ROLLBACK: the counter \(\d+\) or the head chain is not that of the last head \(\d+\): a store file was put back/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('MIP 1.2as U-190 serve restart: a pending activation (ATTEMPTED, the queue has not merged yet) is kept next to the store; after a restart the observer resumes it with the rest of the window counted from attempted_at, and the poll observes the merge: COMMITTED with the receipt', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.env.RIFTSEAL_GITHUB_OBSERVE_POLL_S = '600'; // the test polls by hand (the timer does not fire within the test)
    d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '600';
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    gw.mock.faults = { neverMerge: true }; // the queue does not merge while the first serve runs
    let head = null; let pending = null; let jti = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 61);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      head = mergeGroup(gw, pr);
      pending = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      jti = pr.jti;
      assert.equal(svc.hook.observer.pending.size, 1);
    });
    assert.equal(run1.code, 0, run1.err);
    assert.deepEqual(pending, { ok: null, state: 'ATTEMPTED' }, 'one readback is not a verdict: the activation stays ATTEMPTED');
    const saved = JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8'));
    assert.deepEqual(saved.map((e) => [e.jti, e.head]), [[jti, head]], 'the pending observation is kept next to the store');
    assert.equal(readdirSync(d.receiptDir).length, 0, 'no receipt without an observed transition');
    // the queue merges while the service is down; 300 s of the 600 s window pass
    gw.mock.faults = null;
    gw.mock.setRef('refs/heads/main', head);
    gw.clock.t += 300;
    let final = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const e = svc.hook.observer.byHead(head);
      assert.ok(e, 'resumed after the restart');
      const rec = svc.hook.cp.store.recordOf(Buffer.from(jti, 'hex'));
      assert.deepEqual([rec.get('state'), e.started_at], ['ATTEMPTED', rec.get('attempted_at')], 'the window counts from attempted_at, not from the restart');
      await svc.hook.observer.poll();
      final = svc.hook.observer.resultOfHead(head);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual([final.state, final.outcome, final.observedBy], ['COMMITTED', 'TRANSITION_OBSERVED', 'poll']);
    assert.equal(readdirSync(d.receiptDir).length, 1, 'the receipt of the observed transition');
    const steps = run2.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.deepEqual(steps.filter((x) => /^(service\.observation|transition\.)/.test(x)), ['service.observation_resumed', 'transition.committed', 'transition.receipt_written', 'transition.receipt_published']);
    assert.match(run2.err, /transition observation: 1 pending activation\(s\) resumed with the rest of the 600 s window/);
    assert.deepEqual(JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8')), [], 'nothing pending');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

/** A serve run in which the queue does not merge: the activation stays ATTEMPTED. @returns { head, jti } */
async function pendingActivation(gw, d, number) {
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

test('sweep-1 receipt retry after the disk write: a failure between the receipt directory and the publication leaves receipt_pending; the retry takes the written directory over by jti (the same Permit bytes), writes no second receipt and publishes the same receipt; a second directory for the jti is E_RECEIPT_DUPLICATE, named', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.env.RIFTSEAL_GITHUB_OBSERVE_POLL_S = '600';
    d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '600';
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const { head, jti } = await pendingActivation(gw, d, 64);
    gw.mock.setRef('refs/heads/main', head);
    let crashes = 0;
    const faults = { at: (point) => { if (point === 'receipt:after-write' && crashes++ === 0) throw new Error('the injected failure after the disk write'); } };
    const results = [];
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      await svc.hook.observer.poll(); // COMMITTED; the receipt directory is written, the failure comes before the publication
      results.push(svc.hook.observer.resultOfHead(head));
      const written = readdirSync(d.receiptDir);
      assert.equal(written.length, 1, 'the directory was written before the failure');
      // a second directory for the same jti (a copy): the retry refuses, both named
      const copy = `00000099-${written[0].slice(9)}`;
      mkdirSync(join(d.receiptDir, copy));
      for (const f of readdirSync(join(d.receiptDir, written[0]))) copyFileSync(join(d.receiptDir, written[0], f), join(d.receiptDir, copy, f));
      await svc.hook.observer.poll();
      results.push(svc.hook.observer.resultOfHead(head));
      rmSync(join(d.receiptDir, copy), { recursive: true });
      // hygiene-2 (1): the named refusal stopped the entry (receipt_stopped); after the operator's repair a restart tries it once
      // more (here the restart's load of the observer)
      assert.equal(svc.hook.observer.byHead(head)?.phase, 'receipt_stopped');
      svc.hook.observer.load();
      // sweep-1b: a stored verifier output that is not the verifier's current one (a planted exit 9): E_RECEIPT_DIR_DAMAGED, the
      // directory stays and no second receipt is written
      const outFile = join(d.receiptDir, written[0], 'verifier-output.json');
      const stored = readFileSync(outFile);
      writeFileSync(outFile, '{"exit_code":9}\n');
      await svc.hook.observer.poll();
      results.push(svc.hook.observer.resultOfHead(head));
      assert.deepEqual(readdirSync(d.receiptDir), written, 'no second receipt beside the damaged directory');
      writeFileSync(outFile, stored);
      svc.hook.observer.load(); // hygiene-2 (1): the restart after the repair
      await svc.hook.observer.poll(); // the retry: the directory taken over, only the publication repeated
      results.push(svc.hook.observer.resultOfHead(head));
    }, faults);
    assert.equal(run.code, 0, run.err);
    const [first, dup, damaged, last] = results;
    assert.equal(damaged.receiptPending, true);
    assert.match(damaged.receiptError, /^E_RECEIPT_DIR_DAMAGED: the receipt directory \S+ is damaged \(its verifier-output\.json is not the verifier's current output of its bundle\.cbor; the verifier now gives exit 0\); it stays where it is/);
    assert.deepEqual([first.state, first.receiptPending, first.receiptError], ['COMMITTED', true, 'the injected failure after the disk write']);
    const dirs = readdirSync(d.receiptDir);
    assert.equal(dirs.length, 1, 'one receipt directory for the jti');
    assert.equal(dup.receiptPending, true);
    assert.equal(dup.receiptError, `E_RECEIPT_DUPLICATE: 2 receipt directories for jti ${jti} (${dirs[0]}, 00000099-${dirs[0].slice(9)}): a jti has one receipt; keep the one its receipt ref names and move the others out of ${d.receiptDir}`);
    assert.deepEqual([last.state, last.receiptPending, last.receiptDigest], ['COMMITTED', false, dirs[0].slice(9)], 'the receipt of the directory written before the failure');
    assert.ok(last.receiptRef?.commit, 'published on the receipt ref');
    assert.match(run.err, new RegExp(`receipt ${dirs[0]}: taken over \\(written before for jti ${jti}, the same Permit bytes\\); no second receipt`));
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step).filter((x) => /^transition\.receipt/.test(x));
    // hygiene-2 (1): the first failure is transient (receipt_pending); the two named refusals stop the entry (receipt_stopped)
    assert.deepEqual(steps, ['transition.receipt_pending', 'transition.receipt_stopped', 'transition.receipt_stopped', 'transition.receipt_written', 'transition.receipt_published']);
    assert.equal(crashes, 1, 'the failure point is passed once; the takeover returns before the write');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('live-5 serve restart with an unreadable observations.json: the step service.observation_file_unreadable and the log; the store\'s ATTEMPTED record is observed through the ref, the merge gives COMMITTED with receipt_pending (the ingredients are missing), no receipt', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.env.RIFTSEAL_GITHUB_OBSERVE_POLL_S = '600';
    d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '600';
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const { head, jti } = await pendingActivation(gw, d, 62);
    writeFileSync(join(d.storeDir, 'observations.json'), 'garbage');
    gw.mock.setRef('refs/heads/main', head);
    let final = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      await svc.hook.observer.poll();
      final = svc.hook.observer.resultOfHead(head);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual([final.state, final.receiptPending], ['COMMITTED', true]);
    const steps = run2.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.deepEqual(steps.filter((x) => /^(service\.observation|transition\.)/.test(x)), ['service.observation_file_unreadable', 'service.observation_resumed', 'transition.committed', 'transition.receipt_pending']);
    assert.match(run2.err, /observations\.json is unreadable \(.+\); the pending observations come from the store's ATTEMPTED records/);
    assert.match(run2.err, new RegExp(`transition: ${jti} \\(${head}\\) COMMITTED; the receipt ingredients are missing`));
    assert.equal(readdirSync(d.receiptDir).length, 0, 'no receipt without its ingredients; the file keeps the entry visible');
    assert.deepEqual(JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8')).map((e) => [e.jti, e.phase]), [[jti, 'receipt_pending']]);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('live-5 writer epoch: a serve whose webhook or issuer listen fails (EADDRINUSE) exits 2 and does not step the writer epoch, the log says so; the next successful serve takes epoch + 1', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  const blockers = [];
  const occupy = async (listen) => {
    const [host, port] = listen.split(':');
    const b = createServer();
    await new Promise((r) => b.listen(Number(port), host, r));
    blockers.push(b);
    return b;
  };
  const epochOnDisk = () => decodeState(readFileSync(join(d.storeDir, STORE_FILES.disk), 'utf8')).epoch;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const ok1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(ok1.code, 0, ok1.err);
    const e1 = epochOnDisk();
    // the webhook port taken
    const w = await occupy(d.env.RIFTSEAL_GITHUB_WEBHOOK_LISTEN);
    const busy = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(busy.code, 2);
    assert.match(busy.err, new RegExp(`runtime: store hosted-store-1: writer epoch stays ${e1} \\(the webhook listen on 127\\.0\\.0\\.1:\\d+ failed: EADDRINUSE\\)`));
    assert.match(busy.err, /listen: EADDRINUSE .*: the service did not start/);
    assert.doesNotMatch(busy.err, /writer epoch \d+, backend/, 'no lease was taken');
    assert.equal(epochOnDisk(), e1);
    await new Promise((r) => w.close(r));
    // the issuer endpoint port taken
    const i = await occupy(d.env.RIFTSEAL_ISSUER_LISTEN);
    const busy2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(busy2.code, 2);
    assert.match(busy2.err, new RegExp(`runtime: store hosted-store-1: writer epoch stays ${e1} \\(the issuer endpoint listen on 127\\.0\\.0\\.1:\\d+ failed: EADDRINUSE\\)`));
    assert.equal(epochOnDisk(), e1);
    await new Promise((r) => i.close(r));
    blockers.length = 0;
    const ok2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(ok2.code, 0, ok2.err);
    assert.match(ok2.err, new RegExp(`writer epoch ${e1 + 1}, backend soft`));
    assert.equal(epochOnDisk(), e1 + 1);
  } finally {
    for (const b of blockers) await new Promise((r) => b.close(r));
    d?.cleanup();
    await gw.close();
  }
});

test('live-6 serve: an activation the issuer rejects on the merge group: the merge_group.denied step, the issuer\'s reason in the runtime log ("activation rejected (issuer)", no jti), the check run summary with the code and the retry only', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    let head = null; let jti = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 63);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      svc.integ.iss.revoke(pr.jti);
      head = mergeGroup(gw, pr);
      assert.equal(JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result.ok, false);
      jti = pr.jti;
    });
    assert.equal(run.code, 0, run.err);
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.ok(steps.includes('merge_group.denied'));
    assert.match(run.err, /^runtime: activation rejected \(issuer\): activation_denied retry none: revoked Permit \(MIP-OBJ-27\)$/m);
    assert.match(run.err, /^runtime: activation rejected: activation_denied \(retry: none\); the issuer's reason is in the issuer's own log, not shown to the consumer \(MIP-PROTO-17\)$/m);
    assert.equal(run.err.includes(jti), false, 'no jti in the log');
    const checkRun = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
    assert.equal(checkRun.output.summary.includes('revoked'), false, 'the issuer reason is not on the check run');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('hygiene-1 (5) runtime: the store or receipt directory that is the agent working directory itself, or reaches into it through a symlink, is a configuration error by name (real paths on both sides); serve does not start', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  const outside = mkdtempSync(join(tmpdir(), 'rs-workdir-'));
  try {
    d = await deployment(gw);
    // the receipt directory is the working directory
    mkdirSync(d.receiptDir, { recursive: true });
    let r = await cli(gw, { ...d, env: { ...d.env, RIFTSEAL_GITHUB_AGENT_WORKDIRS: d.receiptDir } }, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2, r.err);
    assert.match(r.err, new RegExp(`^configuration: runtime files: ${d.receiptDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: is the agent or executor working directory ${d.receiptDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(real paths\\)`, 'm'));
    // the store directory a symlink into the working directory (the working directory itself named through a symlink too)
    const work = join(outside, 'work');
    mkdirSync(join(work, 'store'), { recursive: true });
    rmSync(d.storeDir, { recursive: true, force: true });
    symlinkSync(join(work, 'store'), d.storeDir);
    symlinkSync(work, join(outside, 'work-link'));
    r = await cli(gw, { ...d, env: { ...d.env, RIFTSEAL_GITHUB_AGENT_WORKDIRS: join(outside, 'work-link') } }, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2, r.err);
    assert.match(r.err, new RegExp(`^configuration: runtime files: ${d.storeDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: inside the agent or executor working directory ${join(outside, 'work-link').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(real paths\\)`, 'm'));
  } finally {
    d?.cleanup();
    rmSync(outside, { recursive: true, force: true });
    await gw.close();
  }
});

test('P4b runtime: a missing or misplaced runtime file is a configuration error (fail closed); TPM is refused by name; the preflight stays green', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  addPrApp(gw); // agent-auth-3: the preflight's pr-app line fails without it
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.equal(pf.code, 0, pf.out);
    assert.equal(pf.out.trim().split('\n').filter((l) => l.startsWith('PASS ')).length, 12); // live-7: the webhook line is the eighth; agent-auth-2a: pr-app the ninth; hygiene-1: owner-key the tenth; installer-2: issuer-endpoint the eleventh; ci-hang-1: mandate-history the twelfth
    unlinkSync(join(d.dir, RUNTIME_FILES.mandateHistory));
    let r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: .*runtime\/mandate-history\.cose: missing/);
    writeFileSync(join(d.dir, RUNTIME_FILES.mandateHistory), 'x');
    chmodSync(join(d.baseDir, RUNTIME_KEYS.executor), 0o644);
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.match(r.err, /^configuration: runtime files: \.coderifts\/keys\/executor-signing\.pem: mode 0644, not 0600/);
    chmodSync(join(d.baseDir, RUNTIME_KEYS.executor), 0o600);
    for (const [k, v, re] of [
      ['RIFTSEAL_RUNTIME_STORE_BACKEND', 'tpm', /RIFTSEAL_RUNTIME_STORE_BACKEND=tpm: this runtime has no TPM store yet/],
      ['RIFTSEAL_RUNTIME_STORE_BACKEND', undefined, /RIFTSEAL_RUNTIME_STORE_BACKEND must be "soft" or "tpm"/],
      ['RIFTSEAL_RUNTIME_WORKLOAD_ID', 'spiffe://riftseal.test/not-in-the-mandate', /is not in the mandate's scope\.workloads/],
      ['RIFTSEAL_RUNTIME_PROFILE', 'shared', /RIFTSEAL_RUNTIME_PROFILE must be "team" or "solo"/],
    ]) {
      const env = { ...d.env, [k]: v };
      if (v === undefined) delete env[k];
      r = await cli(gw, { ...d, env }, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(r.code, 2, k);
      assert.match(r.err, re, k);
    }
    // a store directory with only one of its two files is refused
    mkdirSync(d.storeDir, { recursive: true });
    writeFileSync(join(d.storeDir, STORE_FILES.counter), encodeState({ hostSeed: new Uint8Array(32), counter: 1, chain: new Uint8Array(32), written: { counter: true, chain: true } }));
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.match(r.err, /runtime: E_STORE_FILES: the store directory has counter\.json without disk\.json/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('MIP-CONF-768: the owner signing key (MIP-DEF-21) on the machine of the executor is a rejected deployment (MIP-DIV-21): the owner private key in the owner pin file, or as one of the private keys of the runtime process, stops the start with a configuration error; the preflight stays green', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  addPrApp(gw); // agent-auth-3: the preflight's pr-app line fails without it
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.equal(pf.code, 0, pf.out);
    const ownerPrivate = gw.K.owner.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const ownerPublic = gw.K.owner.publicKey.export({ type: 'spki', format: 'pem' });
    const pin = join(d.dir, RUNTIME_FILES.ownerKey);
    const swap = async (path, data, mode, re) => {
      const before = readFileSync(path);
      writeFileSync(path, data); chmodSync(path, mode);
      try {
        const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        assert.equal(r.code, 2, r.err);
        assert.match(r.err, re);
        assert.equal(existsSync(d.storeDir), false, 'rejected before the store is provisioned');
      } finally { writeFileSync(path, before); chmodSync(path, mode); }
    };
    // the owner private key in the pin file (createPublicKey would accept it and derive the pin from it)
    await swap(pin, ownerPrivate, 0o644, /^configuration: owner signing key \(MIP-DIV-21\): owner-public\.pem holds a private key/);
    // the public key and the private key side by side in the pin file
    await swap(pin, `${ownerPublic}${ownerPrivate}`, 0o644, /owner-public\.pem holds a private key/);
    // the owner key (Ed25519) as the issuer signing key, as the executor signing key (rejected as the owner key before the P-256
    // check), as the issuer TLS key and as an App key
    await swap(join(d.baseDir, RUNTIME_KEYS.issuer), ownerPrivate, 0o600, /owner signing key \(MIP-DIV-21\): \.coderifts\/keys\/issuer-signing\.pem is the owner signing key/);
    await swap(join(d.baseDir, RUNTIME_KEYS.executor), ownerPrivate, 0o600, /\.coderifts\/keys\/executor-signing\.pem is the owner signing key/);
    await swap(join(d.baseDir, RUNTIME_KEYS.issuerTlsKey), ownerPrivate, 0o600, /\.coderifts\/keys\/issuer-tls\.key\.pem is the owner signing key/);
    await swap(join(d.baseDir, '.coderifts/keys/github-app-inventory.pem'), ownerPrivate, 0o600, /\.coderifts\/keys\/github-app-inventory\.pem is the owner signing key/);
    // control: with the public pin and the runtime's own keys the first start provisions the store (and stops for the re-attestation)
    const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.doesNotMatch(r.err, /owner signing key/);
    assert.match(r.err, /E_REATTESTATION_REQUIRED/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4b file store: the state codec round-trips bytes, maps and nested records; the counter file of another store is refused; the controller resumes from the persisted epoch', () => {
  const v = { a: new Uint8Array([1, 2, 255]), m: new Map([[1, 'x'], ['k', new Uint8Array([7])]]), list: [new Map([[6, 1]]), null, 3] };
  assert.deepEqual(decodeState(encodeState(v)), v);
  assert.throws(() => encodeState({ n: 1n }), /cannot be persisted/);
  const root = mkdtempSync(join(tmpdir(), 'rs-fs-'));
  try {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const open = (dir) => openFileStore({ dir: join(root, dir), storeId: 's', signingKey: privateKey, now: () => 1000 });
    assert.equal(open('a').fresh, true);
    assert.equal(open('b').fresh, true);
    assert.equal(open('a').fresh, false, 'reopened from its files');
    copyFileSync(join(root, 'b', STORE_FILES.counter), join(root, 'a', STORE_FILES.counter));
    assert.throws(() => open('a'), /E_STORE_ROLLBACK: the counter file does not belong to this store/);
    const c = new Controller({ now: () => 1000 });
    c.resume('s', 4);
    assert.throws(() => c.resume('s', 5), /E_LEASE_STATE/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

/** An agent-side client of the issuer endpoint with one of the test CA's client certificates (or none). */
const agent = (d, who) => {
  const port = Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]);
  const tls = who ? { key: pem(`${who}.key.pem`), cert: pem(`${who}.cert.pem`), ca: pem('ca.cert.pem') } : { ca: pem('ca.cert.pem') };
  return issuerClient({ port, tls });
};

test('P4c issuer endpoint: the agent requests the Permit over mTLS with a SPIFFE ID from the mandate; it is consumed PR → merge group → COMMITTED with the receipt; without a client certificate TLS rejects, a foreign or missing SPIFFE ID is E_MANDATE_SCOPE; only the Permit and snapshot routes are open', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]); // provisions the store, stops for the re-attestation
    reattest(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 7);
      // the in-scope client: its certificate's SPIFFE URI SAN is the package workload_id and is in scope.workloads
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      const merged = JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body);
      assert.equal(merged.result.state, 'COMMITTED', 'the Permit from the endpoint is consumed on the hosted path');
      // a client certificate with a SPIFFE ID outside the mandate, and one without a SPIFFE URI SAN: E_MANDATE_SCOPE (MIP-PROTO-8)
      for (const who of ['client-out-of-scope', 'client-no-san']) {
        const r = await agent(d, who).call('POST', '/v1/permit', preparePr(shim, { number: 8 }).req);
        assert.equal(r.status, 422, who);
        assert.equal(r.body.get('code'), 'E_MANDATE_SCOPE', who);
      }
      // no client certificate: the TLS handshake is refused, no HTTP response at all
      await assert.rejects(() => agent(d, null).call('POST', '/v1/permit', preparePr(shim, { number: 9 }).req));
      // only the Permit route and the read-only snapshots are open; activation stays in the process
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/activate', new Map())).status, 404);
      assert.equal((await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/register')).status, 200);
    });
    assert.equal(run.code, 0, run.err);
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(steps.map((x) => x.step), ['issuer.listening', 'service.inventory_clean', 'service.enforcement_observe_only', 'service.listening',
      'permit.issued', 'pull_request.ok', 'merge_group.attempted', 'transition.committed', 'transition.receipt_written', 'receipt.ref_published', 'transition.receipt_published', 'permit.rejected.E_MANDATE_SCOPE', 'permit.rejected.E_MANDATE_SCOPE', 'service.stopped']);
    for (const x of steps) assert.deepEqual(Object.keys(x).sort(), ['at', 'kind', 'step'], 'no body, no secret, only the harness fields');
    assert.equal(readdirSync(d.receiptDir).length, 1, 'the receipt of the consumed Permit');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4c issuer endpoint: a missing issuer TLS file, a 0644 issuer TLS key and a missing RIFTSEAL_ISSUER_LISTEN are configuration errors (exit 2); the preflight stays green', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  addPrApp(gw); // agent-auth-3: the preflight's pr-app line fails without it
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.equal(pf.code, 0, pf.out);
    unlinkSync(join(d.baseDir, ISSUER_TLS_PUBLIC.clientCa));
    let r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: .*\.coderifts\/keys\/issuer-client-ca\.pem: missing/);
    writeFileSync(join(d.baseDir, ISSUER_TLS_PUBLIC.clientCa), pem('ca.cert.pem'));
    chmodSync(join(d.baseDir, RUNTIME_KEYS.issuerTlsKey), 0o644);
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: \.coderifts\/keys\/issuer-tls\.key\.pem: mode 0644, not 0600/);
    chmodSync(join(d.baseDir, RUNTIME_KEYS.issuerTlsKey), 0o600);
    const { RIFTSEAL_ISSUER_LISTEN: _dropped, ...env } = d.env;
    r = await cli(gw, { ...d, env }, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    // installer-2: a named code, no fallback to a loopback address
    assert.match(r.err, /^configuration: E_ISSUER_LISTEN: RIFTSEAL_ISSUER_LISTEN is not in the environment: .*serve does not fall back to a loopback address$/m);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

const sha = (...p) => createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
/** A software authenticator over the fixture credential (the same signing as src/fixtures/build.js assertionRecord). */
function authenticate(cred, challenge, { origin = ORIGIN, rpId = RP_ID, backupEligible = false } = {}) {
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }));
  const flags = 0x01 | 0x04 | (backupEligible ? 0x08 : 0); // UP | UV [| BE]
  const count = Buffer.alloc(4); count.writeUInt32BE(nextSignCount(cred), 0); // approver-2: the authenticator's increasing counter
  const authenticatorData = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags]), count]);
  const signature = Buffer.from(p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([authenticatorData, sha(clientDataJSON)])))));
  const b = (x) => Buffer.from(x).toString('base64url');
  return { authenticatorData: b(authenticatorData), clientDataJSON: b(clientDataJSON), signature: b(signature), credentialId: b(Buffer.from(cred.webauthn.credential_id_hex, 'hex')) };
}

/** The approver tool (the bin's code) in a working directory: run it with files, return { code, json, err }. */
async function approve(dir, args) {
  let out = ''; let err = '';
  const code = await runApproveCli(args, { readFile: (p) => readFileSync(join(dir, p)), baseDir: dir, out: (t) => { out += t; }, err: (t) => { err += t; } });
  return { code, json: out ? JSON.parse(out) : null, err };
}

test('P4d approver: the approver tool renders the binding through the owner-pinned translator, the records it builds on the issuer nonce (POST /v1/approval) issue the Permit, which is consumed with the receipt; the display_digest is the rendered text\'s; wrong origin, wrong RP ID and BE = 1 are rejected (MIP-SOLO-9)', async () => {
  // the owner policy pins the real translator hashes (MIP-XLT-9), so the approver's registry admits the built-in git translator
  // (release-021-1 f1: PINNED_POLICY, the same policy without the tsa element)
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const work = join(d.baseDir, 'approver');
    mkdirSync(work);
    writeFileSync(join(work, 'policy.cose'), gw.policyBytes);
    writeFileSync(join(work, 'mandate.cose'), gw.mandateBytes);
    writeFileSync(join(work, 'owner.pem'), gw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
    const git = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
    let shownDigest = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const client = agent(d, 'client-in-scope');
      const nonceOf = async () => {
        const r = await client.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
        assert.equal(r.status, 200);
        return Buffer.from(r.body.get('nonce')).toString('hex');
      };
      /** Two approvers (m = 2 in the mandate): challenge through the tool, sign, record through the tool. */
      const approveAll = async (prep, sign = (cred, ch) => authenticate(cred, ch)) => {
        writeFileSync(join(work, 'pkg.cbor'), encode(prep.sealed.pkg));
        writeFileSync(join(work, 'material.json'), JSON.stringify(prep.material));
        const recs = []; let shown = null;
        for (const who of ['approver1', 'approver2']) {
          const nonce = await nonceOf();
          const c = await approve(work, ['challenge', '--package', 'pkg.cbor', '--binding', '0', '--material', 'material.json', '--policy', 'policy.cose', '--mandate', 'mandate.cose', '--owner-key', 'owner.pem', '--nonce', nonce]);
          assert.equal(c.code, 0, c.err);
          shown = c.json;
          writeFileSync(join(work, 'assertion.json'), JSON.stringify(sign(gw.K[who], c.json.challenge)));
          const r = await approve(work, ['record', '--nonce', nonce, '--content', c.json.content, '--assertion', 'assertion.json', '--origin', ORIGIN, '--rp-id', RP_ID, '--profile', 'solo', '--iat', String(gw.now())]);
          recs.push(r);
        }
        return { recs, shown };
      };
      // the approved path
      const prep = preparePr(shim, { number: 21, translators: [git] });
      const { recs, shown } = await approveAll(prep);
      assert.ok(recs.every((r) => r.code === 0), recs.map((r) => r.err).join(' '));
      assert.match(shown.text, /git: repository 424242, refs\/heads\/main/, 'the shown text is the rendering of the sealed binding');
      assert.equal(shown.translator, 'git/2');
      // path-scope-1: the git translator version 2 lists the changed paths after the two lines
      assert.match(shown.text, /^ {2}changed paths: 1\n {2}added: app\.js$/m);
      assert.notEqual(shown.display_digest, Buffer.from(DISPLAY).toString('hex'), 'not the fixture constant');
      shownDigest = shown.display_digest;
      prep.req.set('approvals', recs.map((r) => decode(new Uint8Array(Buffer.from(r.json.record, 'hex')))));
      prep.req.set('display_digest', new Uint8Array(Buffer.from(shown.display_digest, 'hex')));
      const res = await client.call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200, res.body?.get?.('hint'));
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      const merged = JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body);
      assert.equal(merged.result.state, 'COMMITTED');
      // MIP-SOLO-9 on the approver side (the tool refuses to build the record) and on the issuer side (a record built without the tool)
      for (const [label, opts, issuerCode] of [['origin', { origin: 'https://evil.example' }, 'E_ORIGIN'], ['rp id', { rpId: 'evil.example' }, 'E_RP_ID'], ['BE = 1', { backupEligible: true }, 'E_BACKUP_ELIGIBLE']]) {
        const bad = preparePr(shim, { number: 30 + recs.length, translators: [git] });
        const tool = await approveAll(bad, (cred, ch) => authenticate(cred, ch, opts));
        assert.ok(tool.recs.every((r) => r.code === 1 && /E_ASSERTION_MISMATCH/.test(r.err)), `${label}: the approver tool refuses`);
        const direct = [];
        for (const who of ['approver1', 'approver2']) {
          const nonce = new Uint8Array(Buffer.from(await nonceOf(), 'hex'));
          const content = ['approve', bad.sealed.digest, new Uint8Array(Buffer.from(tool.shown.display_digest, 'hex'))];
          const a = authenticate(gw.K[who], Buffer.from(sha(nonce, encode(content))).toString('base64url'), opts);
          const u = (x) => new Uint8Array(Buffer.from(x, 'base64url'));
          direct.push(new Map([['assertion', new Map([['authenticatorData', u(a.authenticatorData)], ['clientDataJSON', u(a.clientDataJSON)], ['signature', u(a.signature)], ['credential_id', u(a.credentialId)]])], ['nonce', nonce], ['content', content], ['iat', gw.now()]]));
        }
        bad.req.set('approvals', direct);
        bad.req.set('display_digest', new Uint8Array(Buffer.from(tool.shown.display_digest, 'hex')));
        const r = await client.call('POST', '/v1/permit', bad.req);
        assert.equal(r.status, 422, label);
        assert.equal(r.body.get('code'), 'E_HUMAN_PENDING', label);
        assert.match(r.body.get('hint'), new RegExp(issuerCode), `${label}: the issuer rejects with ${issuerCode}`);
      }
    });
    assert.equal(run.code, 0, run.err);
    // the receipt mirrors the rendered display_digest (MIP-OBJ-17, MIP-OBJ-23)
    const [dir] = readdirSync(d.receiptDir);
    const payload = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, dir, 'receipt.cose'))))[2]);
    assert.equal(Buffer.from(payload.get('display_digest')).toString('hex'), shownDigest);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4d approver tool: usage errors exit 2, an assertion over another challenge is refused before the record leaves the approver', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-approver-'));
  try {
    for (const args of [[], ['nope'], ['challenge'], ['record', '--nonce', 'zz'], ['challenge', '--package', 'missing.cbor', '--binding', '0', '--material', 'm', '--policy', 'p', '--mandate', 'm2', '--owner-key', 'k', '--nonce', '00']]) {
      const r = await approve(dir, args);
      assert.equal(r.code, 2, args.join(' '));
    }
    // an assertion over another challenge than the approval content: refused (exit 1)
    const K = keys();
    const nonce = 'ab'.repeat(16);
    const content = ['approve', new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
    writeFileSync(join(dir, 'a.json'), JSON.stringify(authenticate(K.approver1, 'not-the-challenge')));
    const r = await approve(dir, ['record', '--nonce', nonce, '--content', Buffer.from(encode(content)).toString('hex'), '--assertion', 'a.json', '--origin', ORIGIN, '--rp-id', RP_ID, '--profile', 'solo', '--iat', '1']);
    assert.equal(r.code, 1);
    assert.match(r.err, /E_ASSERTION_MISMATCH: E_CHALLENGE: the challenge is not SHA-256\(nonce ‖ the deterministic CBOR array of the content\) \(MIP-DEF-20\)/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});


test('P4e MIP-XLT-10 on the hosted path: the issuer renders from its own GitHub fetch; a display_digest it does not compute, a tree on GitHub that is not the sealed one, and a request without the tree pointer are rejected', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const client = agent(d, 'client-in-scope');
      // control: the approved request is issued (the issuer's own rendering equals the one the approvers signed)
      const ok = await approvedPrep(gw, d, shim, 41);
      assert.equal((await client.call('POST', '/v1/permit', ok.prep.req)).status, 200);
      // (1) the approvals and the request agree on a display_digest that is not the issuer's rendering: E_DIGEST_MISMATCH at display_digest
      const other = new Uint8Array(32).fill(7);
      const bad = await approvedPrep(gw, d, shim, 42, { display: other });
      const r1 = await client.call('POST', '/v1/permit', bad.prep.req);
      assert.equal(r1.status, 422);
      assert.deepEqual([r1.body.get('code'), r1.body.get('field_path')], ['E_DIGEST_MISMATCH', 'display_digest']);
      // (2) the request's display_digest is the one the approvers saw for the sealed package, but the tree the pointer names on
      // GitHub is another one: the issuer's material does not match the sealed action_digest
      const swapped = await approvedPrep(gw, d, shim, 43);
      const otherTree = gw.mock.addTree([{ path: 'README.md', content: 'riftseal\n' }, { path: 'app.js', content: 'export const x = 2;\n' }]);
      swapped.prep.req.set('git_tree_oid', new Uint8Array(Buffer.from(otherTree, 'hex')));
      const r2 = await client.call('POST', '/v1/permit', swapped.prep.req);
      assert.equal(r2.status, 422);
      assert.deepEqual([r2.body.get('code'), r2.body.get('field_path')], ['E_DIGEST_MISMATCH', 'package']);
      assert.match(r2.body.get('hint'), /E_MATERIAL_MISMATCH/);
      // (3) no tree pointer: no material from the issuer's own source, the issuance stops (the agent's material is never taken)
      const none = await approvedPrep(gw, d, shim, 44);
      none.prep.req.delete('git_tree_oid');
      const r3 = await client.call('POST', '/v1/permit', none.prep.req);
      assert.equal(r3.status, 422);
      assert.deepEqual([r3.body.get('code'), r3.body.get('field_path')], ['E_NO_TRANSLATOR', 'package']);
    });
    assert.equal(run.code, 0, run.err);
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.deepEqual(steps.filter((x) => x.startsWith('permit.')), ['permit.issued', 'permit.rejected.E_DIGEST_MISMATCH', 'permit.rejected.E_DIGEST_MISMATCH', 'permit.rejected.E_NO_TRANSLATOR']);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('live-7c serve: every issued Permit (permit.issued) runs the probe of the public webhook URL at once, through the runtime\'s onPermitIssued callback: a failing probe puts the poll into the degraded mode (webhook.unreachable right after permit.issued, 60 s); a passing one logs nothing and keeps the schedule; a rejected Permit request runs no probe', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const seen = {};
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      await svc.fallback.probing; // the probe at start (it passes: the public URL is the listen address)
      let probes = 0; let answer = { ok: true, status: 401, code: null, detail: 'reached' };
      svc.fallback.probe = async () => { probes += 1; return answer; };
      const timers = { poll: svc.fallback.timers.poll, probe: svc.fallback.timers.probe };
      // a passing probe at the issuance: counted, nothing logged, the same timers
      const { prep } = await approvedPrep(gw, d, shim, 7);
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
      await svc.fallback.probing;
      seen.passing = { probes, degraded: svc.fallback.degraded, same: svc.fallback.timers.poll === timers.poll && svc.fallback.timers.probe === timers.probe };
      // a rejected Permit request: no probe
      assert.equal((await agent(d, 'client-out-of-scope').call('POST', '/v1/permit', preparePr(shim, { number: 8 }).req)).status, 422);
      seen.rejected = probes;
      // the public URL fails now: the next issuance enters the degraded mode at once
      answer = { ok: false, status: 530, code: 'E_WEBHOOK_UNREACHABLE', detail: 'answered 530' };
      const second = await approvedPrep(gw, d, shim, 9);
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', second.prep.req)).status, 200);
      await svc.fallback.probing;
      await svc.fallback.busy;
      seen.failing = { probes, degraded: svc.fallback.degraded, intervals: [svc.fallback.intervalOf('poll'), svc.fallback.intervalOf('probe')] };
    });
    assert.equal(run.code, 0, run.err);
    assert.deepEqual(seen.passing, { probes: 1, degraded: false, same: true });
    assert.equal(seen.rejected, 1);
    assert.deepEqual(seen.failing, { probes: 2, degraded: true, intervals: [60, 60] });
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step);
    const issued = steps.lastIndexOf('permit.issued');
    assert.equal(steps.filter((s) => s === 'webhook.unreachable').length, 1);
    assert.equal(steps[issued + 1], 'webhook.unreachable', 'the degraded mode starts right after the issuance');
    assert.match(run.err, /runtime: webhook: E_WEBHOOK_UNREACHABLE: answered 530; the poll runs every 60 s until the public URL answers again \(the first one now\)/);
    assert.equal(run.err.includes('the runtime offers no permit-issued hook'), false, 'the repository runtime offers onPermitIssued');
  } finally { d?.cleanup(); await gw.close(); }
});

/** path-scope-1: a Permit request of these files on the runtime issuer: { status, code, field_path, hint, permits (the new jtis) }. */
async function pathRequest(gw, d, svc, number, files) {
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
  const { prep } = await approvedPrep(gw, d, shim, number, { files });
  const before = svc.integ.iss.permits.size;
  const r = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
  return { status: r.status, code: r.body?.get?.('code') ?? null, fieldPath: r.body?.get?.('field_path') ?? null, hint: r.body?.get?.('hint') ?? '', permits: svc.integ.iss.permits.size - before };
}

const LINK = { path: 'link', mode: MODES.symlink, target: 'README.md' };
const ROOT_FILES = [{ path: 'README.md', content: 'riftseal\n' }, LINK];

test('MIP-CONF-890 the path scope of the mandate (MIP-PROTO-48): with scope.visible_paths [app.js, docs/] the changes inside it get the Permit; an added path, a removed path, a mode change, one side of a rename and a changed symlink target outside it are E_MANDATE_SCOPE at package.bindings[0], without a Permit and a lease; an exact path is not a prefix; a truncated tree listing gives no Permit', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, visiblePaths: ['app.js', 'docs/'], rootFiles: ROOT_FILES });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const out = {};
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const at = (n, files) => pathRequest(gw, d, svc, n, files);
      out.inside = await at(61, [...ROOT_FILES, { path: 'app.js', content: 'x\n' }, { path: 'docs/a.md', content: 'a\n' }]);
      out.added = await at(62, [...ROOT_FILES, { path: 'app.js', content: 'x\n' }, { path: 'tools/x.sh', content: 'x\n' }]);
      out.removed = await at(63, [LINK, { path: 'app.js', content: 'x\n' }]);
      out.mode = await at(64, [{ path: 'README.md', content: 'riftseal\n', mode: MODES.exec }, LINK]);
      out.rename = await at(65, [LINK, { path: 'docs/README.md', content: 'riftseal\n' }]);
      out.symlink = await at(66, [{ path: 'README.md', content: 'riftseal\n' }, { ...LINK, target: 'app.js' }]);
      out.exactNotPrefix = await at(67, [...ROOT_FILES, { path: 'app.js/x', content: 'x\n' }]);
      // a parent tree too large for one recursive listing (GitHub's truncated: true): no Permit, the reason named
      gw.mock.truncatedTrees = new Set([gw.mock.repo.commits.get(gw.mock.ref('refs/heads/main')).tree]);
      out.truncated = await at(68, [...ROOT_FILES, { path: 'app.js', content: 'x\n' }]);
      gw.mock.truncatedTrees = new Set();
    });
    assert.equal(run.code, 0, run.err);
    assert.deepEqual([out.inside.status, out.inside.permits], [200, 1], out.inside.hint);
    const refused = { added: 'tools/x.sh (added)', removed: 'README.md (removed)', mode: 'README.md (mode)', rename: 'README.md (removed)', symlink: 'link (modified)', exactNotPrefix: 'app.js/x (added)' };
    for (const [k, named] of Object.entries(refused)) {
      assert.deepEqual([out[k].status, out[k].code, out[k].fieldPath, out[k].permits], [422, 'E_MANDATE_SCOPE', 'package.bindings[0]', 0], `${k}: ${out[k].hint}`);
      assert.match(out[k].hint, new RegExp(`^1 changed path outside the mandate scope\\.visible_paths \\(app\\.js, docs/\\): ${named.replace(/[.()/]/g, '\\$&')} \\(MIP-PROTO-48\\)$`), k);
    }
    assert.deepEqual([out.truncated.status, out.truncated.code, out.truncated.fieldPath, out.truncated.permits], [422, 'E_MANDATE_SCOPE', 'package.bindings[0]', 0]);
    assert.match(out.truncated.hint, /^the changed paths of the requested tree are not known to the issuer \(the issuer's read of the parent tree of [0-9a-f]{40} through the check App failed: the tree [0-9a-f]{40} cannot be listed completely \(HTTP 200, truncated\)\); without them only the whole-tree scope `\/` is issued \(MIP-PROTO-48\)$/);
    // no lease for a refused request: the leases the issuer holds are the inside request's only
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step).filter((x) => x.startsWith('permit.'));
    assert.deepEqual(steps, ['permit.issued', ...Array(7).fill('permit.rejected.E_MANDATE_SCOPE')]);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('MIP-CONF-890 the whole tree `/` admits every changed path, also outside any directory (MIP-PROTO-48)', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, visiblePaths: ['/'], rootFiles: ROOT_FILES });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    let r = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      r = await pathRequest(gw, d, svc, 71, [{ path: 'tools/x.sh', content: 'x\n', mode: MODES.exec }, { ...LINK, target: 'x' }]);
    });
    assert.equal(run.code, 0, run.err);
    assert.deepEqual([r.status, r.permits], [200, 1], r.hint);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('MIP-CONF-890 path-scope-1b: under the whole tree `/` the issuance goes on without the tree read, and a failed read (a truncated parent tree) is named in the refusal that decides without it: the missing material (E_NO_TRANSLATOR), and an earlier refusal (a wrong aud, E_AUDIENCE_MISMATCH) carries the read failure too', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, visiblePaths: ['/'] });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    const out = {};
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      gw.mock.truncatedTrees = new Set([gw.mock.repo.commits.get(gw.mock.ref('refs/heads/main')).tree]);
      out.material = await pathRequest(gw, d, svc, 81, [{ path: 'README.md', content: 'riftseal\n' }, { path: 'x.js', content: 'x\n' }]);
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 82, { files: [{ path: 'README.md', content: 'riftseal\n' }, { path: 'y.js', content: 'y\n' }] });
      prep.req.set('aud', 'not-the-aud');
      const r = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      out.aud = { code: r.body?.get?.('code'), hint: r.body?.get?.('hint') ?? '' };
      gw.mock.truncatedTrees = new Set();
    });
    assert.equal(run.code, 0, run.err);
    const read = /the issuer's read of the parent tree of [0-9a-f]{40} through the check App failed: the tree [0-9a-f]{40} cannot be listed completely \(HTTP 200, truncated\)/;
    assert.deepEqual([out.material.status, out.material.code, out.material.permits], [422, 'E_NO_TRANSLATOR', 0]);
    assert.match(out.material.hint, read);
    assert.equal(out.material.hint.match(/cannot be listed completely/g).length, 1, 'named once');
    assert.equal(out.aud.code, 'E_AUDIENCE_MISMATCH');
    assert.match(out.aud.hint, new RegExp(`^unknown aud; the issuer's tree read for the path scope failed: ${read.source}$`));
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

// hosted-sweep-1: the runtime's receipt writer (src/issuer/github/runtime.js writeReceipt) on the mock world. Each test measured its
// defect on ef752fd and stays as the guard of the fix: (5) a receipt its own verifier rejects stays in the receipt directory, unpublished;
// (7) the receipt's writer_epoch is the consume record's, not the restarted writer's; (8) a failed write leaves no temporary directory,
// and receipt_seq and the chain head come from the runtime's recorded chain, a receipt directory that does not continue it fail-closed.

/** One serve run: the ref moved to `head`, one poll; @returns { result, run } */
async function commitRun(gw, d, head, { faults = null, before = () => {}, after = () => {} } = {}) {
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
const receiptPayload = (d, name) => decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'receipt.cose'))))[2]);
const receiptDirs = (d) => (existsSync(d.receiptDir) ? readdirSync(d.receiptDir).sort() : []);
async function runtimeWorld(fn) {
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

test('hosted-sweep-1 (7) the receipt written after a restart from receipt_pending carries the consume record\'s writer_epoch; the restarted writer\'s epoch is strictly greater', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 71);
    // the second run commits; its receipt write fails (the receipt directory not writable), so the entry stays receipt_pending
    mkdirSync(d.receiptDir, { recursive: true });
    let record = null;
    const second = await commitRun(gw, d, head, {
      before: () => chmodSync(d.receiptDir, 0o500),
      after: (svc) => { chmodSync(d.receiptDir, 0o700); record = svc.hook.cp.store.recordOf(Buffer.from(jti, 'hex')); },
    });
    assert.equal(second.result.receiptPending, true, 'the receipt was not written in the run that committed');
    assert.equal(record.get('state'), 'COMMITTED');
    const recordEpoch = record.get('writer_epoch');
    // the third run writes the receipt
    const third = await commitRun(gw, d, head);
    assert.equal(third.result.receiptPending, false, third.result.receiptError);
    const leaseEpoch = Number(/writer epoch (\d+), backend/.exec(third.run.err.split('\n').filter((l) => /writer epoch \d+, backend/.test(l)).at(-1))[1]);
    assert.ok(leaseEpoch > recordEpoch, `the restarted writer's epoch ${leaseEpoch} is greater than the record's ${recordEpoch}`);
    assert.equal(receiptPayload(d, receiptDirs(d)[0]).get('writer_epoch'), recordEpoch, 'the receipt carries the record\'s writer_epoch');
  });
});

test('hosted-sweep-1 (8) a receipt write that fails after its temporary directory was made (the rename refused) leaves no *.tmp-<pid> directory; the retry writes the receipt', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head } = await pendingActivation(gw, d, 72);
    const fs = (await import('node:fs')).default;
    const { syncBuiltinESMExports } = await import('node:module');
    const rename = fs.renameSync;
    let refused = 0;
    fs.renameSync = (a, b) => { if (String(a).startsWith(`${d.receiptDir}/`) && String(a).includes('.tmp-') && refused++ === 0) throw Object.assign(new Error('injected: EIO on rename'), { code: 'EIO' }); return rename(a, b); };
    syncBuiltinESMExports();
    try {
      const first = await commitRun(gw, d, head, { after: () => {} });
      assert.equal(refused, 1, 'the rename was refused once');
      assert.equal(first.result.receiptPending, true);
      assert.deepEqual(receiptDirs(d).filter((n) => /\.tmp-\d+$/.test(n)), [], 'no temporary directory left');
    } finally { fs.renameSync = rename; syncBuiltinESMExports(); }
    const again = await commitRun(gw, d, head);
    assert.equal(again.result.receiptPending, false, again.result.receiptError);
    assert.equal(receiptDirs(d).length, 1);
  });
});

test('hosted-sweep-1 (8) receipt_seq and the chain head come from the runtime\'s recorded chain: a receipt directory whose last receipt was moved out is fail-closed (E_RECEIPT_DIR_DAMAGED), not a second receipt_seq 1', async () => {
  await runtimeWorld(async (gw, d) => {
    const a = await pendingActivation(gw, d, 73);
    assert.equal((await commitRun(gw, d, a.head)).result.receiptPending, false);
    const b = await pendingActivation(gw, d, 74);
    assert.equal((await commitRun(gw, d, b.head)).result.receiptPending, false);
    const [first, second] = receiptDirs(d);
    assert.deepEqual([first.slice(0, 8), second.slice(0, 8)], ['00000000', '00000001']);
    const moved = mkdtempSync(join(tmpdir(), 'rs-moved-receipt-'));
    try {
      renameSync(join(d.receiptDir, second), join(moved, second)); // the operator moves the last receipt out
      const c = await pendingActivation(gw, d, 75);
      const r = (await commitRun(gw, d, c.head)).result;
      assert.equal(r.receiptPending, true, 'no receipt written');
      assert.match(r.receiptError, /^E_RECEIPT_DIR_DAMAGED: the receipt directory \S+ does not continue the receipt chain this runtime recorded/);
      assert.deepEqual(receiptDirs(d), [first], 'no second receipt_seq 1');
    } finally { rmSync(moved, { recursive: true, force: true }); }
  });
});

test('hosted-sweep-1 (8) a deployment without the recorded chain (written before this round): while the file is missing, the chain comes from the receipt directory, as before (the receipt written then records the chain again); a receipt directory one step ahead of the record (a crash before the record was written) is taken as its continuation', async () => {
  await runtimeWorld(async (gw, d) => {
    const a = await pendingActivation(gw, d, 76);
    assert.equal((await commitRun(gw, d, a.head)).result.receiptPending, false);
    const chainFile = join(d.storeDir, 'receipt-chain.json');
    assert.ok(existsSync(chainFile), 'the chain is recorded with the receipt');
    const recorded = readFileSync(chainFile, 'utf8');
    unlinkSync(chainFile); // an older deployment: no recorded chain
    const b = await pendingActivation(gw, d, 77);
    assert.equal((await commitRun(gw, d, b.head)).result.receiptPending, false);
    assert.deepEqual(receiptDirs(d).map((n) => n.slice(0, 8)), ['00000000', '00000001'], 'the next receipt_seq taken from the directory');
    // the record as it was before the second receipt (the crash between the receipt directory and the record): the next receipt
    // continues the directory, whose last receipt extends the recorded head
    const ahead = readFileSync(chainFile, 'utf8');
    writeFileSync(chainFile, recorded);
    const c = await pendingActivation(gw, d, 78);
    assert.equal((await commitRun(gw, d, c.head)).result.receiptPending, false);
    assert.deepEqual(receiptDirs(d).map((n) => n.slice(0, 8)), ['00000000', '00000001', '00000002']);
    assert.notEqual(readFileSync(chainFile, 'utf8'), ahead, 'the record moved on');
    const p = receiptPayload(d, receiptDirs(d)[2]);
    assert.equal(p.get('receipt_seq'), 2);
  });
});

test('hygiene-2 (2) the receipt index next to the store: written with each receipt (directory name to jti); a deployment without it (from before hygiene-2) reads every receipt directory once, says so in the log, and writes the index from that read', async () => {
  await runtimeWorld(async (gw, d) => {
    const indexFile = join(d.storeDir, 'receipt-index.json');
    const a = await pendingActivation(gw, d, 81);
    const one = await commitRun(gw, d, a.head);
    assert.equal(one.result.receiptPending, false);
    const dirsOf = () => JSON.parse(readFileSync(indexFile, 'utf8')).dirs;
    assert.deepEqual(Object.keys(dirsOf()), receiptDirs(d));
    assert.equal(Object.values(dirsOf())[0], a.jti);
    assert.doesNotMatch(one.run.err, /receipt index /, 'the first receipt: an empty directory needs no read');
    unlinkSync(indexFile); // a deployment from before this round: no index
    const b = await pendingActivation(gw, d, 82);
    const two = await commitRun(gw, d, b.head);
    assert.equal(two.result.receiptPending, false);
    assert.match(two.run.err, new RegExp(`^runtime: receipt index ${indexFile.replace(/[/.]/g, '\\$&')}: missing \\(a deployment from before hygiene-2\\); every receipt directory's permit\\.cose was read \\(1\\), and the index is written from that read$`, 'm'));
    assert.deepEqual(Object.keys(dirsOf()).sort(), receiptDirs(d));
    assert.deepEqual(Object.values(dirsOf()).sort(), [a.jti, b.jti].sort());
    const c = await pendingActivation(gw, d, 83);
    const three = await commitRun(gw, d, c.head);
    assert.doesNotMatch(three.run.err, /receipt index /, 'with the index: no full read, no line');
    assert.equal(Object.keys(dirsOf()).length, 3);
  });
});

test('hosted-sweep-1 (14) receiptJtisOf: the jtis of the readable receipt directories and, apart, the names of the ones whose permit.cose cannot be read or decoded (one unreadable directory no longer hides the others)', async () => {
  const { receiptJtisOf } = await import('../src/issuer/github/runtime.js');
  const dir = mkdtempSync(join(tmpdir(), 'rs-receipt-jtis-'));
  try {
    const jtiA = 'aa'.repeat(16);
    const permitOf = (jti) => encode([encode(new Map([[1, -7]])), new Map(), encode(new Map([[7, Buffer.from(jti, 'hex')]])), new Uint8Array(64)]);
    const a = `00000000-${'1'.repeat(64)}`; const broken = `00000001-${'2'.repeat(64)}`; const missing = `00000002-${'3'.repeat(64)}`;
    for (const n of [a, broken, missing]) mkdirSync(join(dir, n));
    writeFileSync(join(dir, a, 'permit.cose'), permitOf(jtiA));
    writeFileSync(join(dir, broken, 'permit.cose'), 'not cbor');
    const r = receiptJtisOf(dir);
    assert.deepEqual([[...r.jtis], r.unreadable], [[jtiA], [broken, missing]]);
    assert.deepEqual(receiptJtisOf(join(dir, 'none')), { jtis: new Set(), unreadable: [] }, 'no receipt directory yet');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('hosted-sweep-1 (5) runtime: a receipt written past the Permit\'s not_after (the merge observed 400 s after the activation) is one its own verifier rejects (E_PERMIT_EXPIRED): the finished receipt directory stays on disk, nothing is published on the receipt ref, the entry stops as receipt_invalid', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 79);
    gw.clock.t += 400;
    const refBefore = gw.mock.repos.get('o/r-permits')?.refs.get('refs/heads/coderifts/receipts') ?? null;
    const { result } = await commitRun(gw, d, head);
    assert.equal(result.receiptInvalid, true);
    assert.equal(result.receiptRef ?? null, null, 'not published');
    const [name] = receiptDirs(d);
    assert.ok(name, 'the receipt directory is there');
    for (const f of ['receipt.cose', 'permit.cose', 'verifier-output.json', 'bundle.cbor']) assert.ok(existsSync(join(d.receiptDir, name, f)), `${name}/${f} stays`);
    assert.equal(JSON.parse(readFileSync(join(d.receiptDir, name, 'verifier-output.json'), 'utf8')).receipt_verdict, 'SIGNATURE_OR_PERMIT_INVALID');
    assert.deepEqual(receiptDirs(d).filter((n) => /\.tmp-\d+$/.test(n)), []);
    const entries = JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8'));
    assert.deepEqual(entries.map((e) => [e.jti, e.phase, e.verifier_exit, e.verifier_reason?.split(':')[0]]), [[jti, 'receipt_invalid', 1, 'E_PERMIT_EXPIRED']]);
    assert.equal(gw.mock.repos.get('o/r-permits')?.refs.get('refs/heads/coderifts/receipts') ?? null, refBefore, 'the receipt ref did not move');
  });
});

test('mip-window-1 (MIP 1.2at U-208) a Permit issued before a serve restart activates after it: the policy and mandate epochs come from the epochs file next to the store, not from a count of this process\'s loads', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    let pr = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 62);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
    });
    assert.equal(run1.code, 0, run1.err);
    let merged = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const head = mergeGroup(gw, pr);
      merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      merged.summary = [...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === head).map((x) => x.output?.summary);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual([merged.ok, merged.state], [true, 'COMMITTED'], `${JSON.stringify(merged)}\n${run2.err}`);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

/** mip-window-1 (U-208): a deployment past its first start, the owner's re-attestation and the first serve (which writes the epochs file). */
async function epochWorld(f) {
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
const epochsOf = (file) => JSON.parse(readFileSync(file, 'utf8'));
const policyDigestHex = (gw) => Buffer.from(gw.iss.policy.digest).toString('hex');
const mandateDigestHex = (gw) => Buffer.from(gw.iss.mandate.digest).toString('hex');

test('mip-window-1 (MIP 1.2at U-208) the epochs file: a new deployment starts at 0 and writes it at the first load (1, the digest it stepped to); a restart on the same policy and mandate keeps both epochs; a new policy digest steps the policy epoch and writes the file; the new epoch revokes a Permit of the old one', async () => {
  await epochWorld(async (gw, d, file) => {
    assert.deepEqual(epochsOf(file), { policy: [{ epoch: 1, digest: policyDigestHex(gw) }], mandate: [{ epoch: 1, digest: mandateDigestHex(gw) }] }, 'written at the first serve');
    let pr = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      assert.deepEqual([svc.integ.iss.policyEpoch, svc.integ.iss.mandateEpoch], [1, 1], 'a restart on the same policy and mandate keeps both');
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 63);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(epochsOf(file).policy.length, 1);
    const policy = decode(decode(gw.policyBytes)[2]);
    const next = new Map(policy); next.set('margin', policy.get('margin') + 1);
    const nextBytes = signAs(gw.K.owner, 'policy', next);
    writeFileSync(join(d.dir, RUNTIME_FILES.policy), nextBytes);
    let merged = null; let epochs = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      epochs = [svc.integ.iss.policyEpoch, svc.integ.iss.mandateEpoch];
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      merged = JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body).result;
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual(epochs, [2, 1]);
    const h = epochsOf(file);
    assert.deepEqual(h.policy.map((e) => e.epoch), [1, 2]);
    assert.equal(h.policy[1].digest, Buffer.from(digest('policy-digest', decode(nextBytes)[2])).toString('hex'));
    assert.deepEqual(h.mandate, [{ epoch: 1, digest: mandateDigestHex(gw) }]);
    assert.equal(merged.ok, false, 'the Permit of policy epoch 1 is refused');
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: the Permit policy or mandate epoch is not the current one/);
  });
});

test('mip-window-1 (MIP 1.2at U-208) a Permit consumed before a restart comes back from the issued-Permit book as activated (the store\'s record of its jti), so the issuer\'s single-use guard holds across the restart: a second consuming activation is refused by name', async () => {
  await epochWorld(async (gw, d) => {
    let jti = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const before = new Set(svc.integ.iss.permits.keys());
      assert.equal((await prToCommit(gw, d, svc, 65)).state, 'COMMITTED');
      [jti] = [...svc.integ.iss.permits.keys()].filter((k) => !before.has(k));
    });
    assert.equal(run1.code, 0, run1.err);
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const p = svc.integ.iss.permits.get(jti);
      assert.ok(p, 'kept across the restart');
      assert.deepEqual([p.activated, p.storeId], [true, 'hosted-store-1'], 'activated, from the store\'s record');
    });
    assert.equal(run2.code, 0, run2.err);
  });
});

test('mip-window-1 (MIP 1.2at U-208) a damaged or unreadable epochs file, and one whose epochs step back, stop serve by name (E_EPOCH_FILE); the epochs are not reset to 0 and the file is left as it was', async () => {
  await epochWorld(async (gw, d, file) => {
    const good = readFileSync(file, 'utf8');
    const cases = [
      ['{"policy": [', /E_EPOCH_FILE: .*epochs\.json is not a readable epochs file/],
      [JSON.stringify({ policy: [], mandate: epochsOf(file).mandate }), /E_EPOCH_FILE: .*the policy history is not a non-empty list/],
      [JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }, { epoch: 2, digest: policyDigestHex(gw) }, { epoch: 1, digest: 'aa'.repeat(32) }] }), /E_EPOCH_FILE: .*entry 2 steps the epoch from 2 to 1, not up by one/],
      [JSON.stringify({ ...epochsOf(file), mandate: [{ epoch: 5, digest: mandateDigestHex(gw) }] }), /E_EPOCH_FILE: .*the mandate history entry 0 steps the epoch from 0 to 5, not up by one/],
    ];
    for (const [text, re] of cases) {
      writeFileSync(file, text);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(readFileSync(file, 'utf8'), text, 'the file is left as it was');
    }
    chmodSync(file, 0o000);
    try {
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      if (process.getuid() !== 0) { assert.equal(run.code, 2, run.err); assert.match(run.err, /E_EPOCH_FILE: .*not a readable epochs file/); }
    } finally { chmodSync(file, 0o600); }
    writeFileSync(file, good);
    // mip-window-1b (Grok 5): a dangling symlink in the place of either file is not a missing file (not a new deployment)
    for (const [name, re] of [['epochs.json', /E_EPOCH_FILE: .*epochs\.json is not a readable regular file/], ['issued-permits.json', /E_EPOCH_FILE: .*issued-permits\.json is not a readable regular file/]]) {
      const at = join(d.storeDir, name);
      const keep = existsSync(at) ? readFileSync(at) : null;
      rmSync(at, { force: true });
      symlinkSync(join(d.storeDir, 'nowhere', name), at);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(lstatSync(at).isSymbolicLink(), true, 'the link is left as it was');
      unlinkSync(at);
      if (keep) writeFileSync(at, keep);
    }
    // the issued-Permit book next to it: damaged, or (audit-6, U-216) a book of the earlier unsigned form, is the same named stop
    const book = join(d.storeDir, 'issued-permits.json');
    for (const [text, re] of [['[', /E_EPOCH_FILE: .*issued-permits\.json is not a readable issued-Permit book/], [JSON.stringify({ ab: { permit: 'ab', auto: false, solo: null } }), /E_EPOCH_FILE: .*issued-permits\.json is not a signed issued-Permit book \(riftseal-issued-permits\/2; a book of the earlier, unsigned form is not taken\)/]]) {
      writeFileSync(book, text);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(readFileSync(book, 'utf8'), text, 'the book is not emptied');
    }
  });
});

test('mip-window-1 (MIP 1.2at U-208) an epochs file replaced by an older one (its policy epoch below that of an issued Permit in the issued-Permit book) stops serve by name: the epoch stepped back', async () => {
  await epochWorld(async (gw, d, file) => {
    // the policy epoch 2: the recorded digest is another one, so this start steps it; a Permit is issued at 2
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }] }));
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      assert.equal(svc.integ.iss.policyEpoch, 2);
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 64);
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
    });
    assert.equal(run1.code, 0, run1.err);
    // the older file: policy epoch 1 on this very digest, so the start keeps 1, below the Permit's 2
    const older = JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: policyDigestHex(gw) }] });
    writeFileSync(file, older);
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run2.code, 2, run2.err);
    assert.match(run2.err, /E_EPOCH_FILE: .*policy epoch 1 and mandate epoch 1, below the 2 and 1 of a Permit this issuer issued .*the epochs stepped back/);
    assert.equal(readFileSync(file, 'utf8'), older, 'not rewritten');
  });
});

test('mip-window-1b (Grok 1, U-208) the activated bit in the issued-Permit book: a Permit consumed, the store\'s two files put back to an earlier matching pair without its record, the book kept; after the restart the Permit comes back activated from the book and a second consuming activation is refused by name (second_activation)', async () => {
  await epochWorld(async (gw, d) => {
    // the earlier matching pair: the store's two files before the consumption
    const saved = Object.fromEntries(Object.values(STORE_FILES).map((f) => [f, readFileSync(join(d.storeDir, f))]));
    let pr = null; let head = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 66);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      head = mergeGroup(gw, pr);
      assert.equal(JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result.state, 'COMMITTED');
    });
    assert.equal(run1.code, 0, run1.err);
    const book = JSON.parse(readFileSync(join(d.storeDir, 'issued-permits.json'), 'utf8'));
    for (const [f, bytes] of Object.entries(saved)) writeFileSync(join(d.storeDir, f), bytes);
    let alerts = null; let activated = null; let recorded = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      recorded = svc.hook.cp.store.recordOf(Buffer.from(pr.jti, 'hex'));
      activated = svc.integ.iss.permits.get(pr.jti)?.activated;
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      await deliverMergeGroup(shim, head, pr.parent);
      alerts = svc.integ.iss.alerts.map((a) => a.kind);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(recorded, null, 'the store put back has no record of the jti');
    assert.equal(activated, true, 'activated from the book\'s bit');
    assert.ok(alerts.includes('second_activation'), `alerts: ${alerts.join(', ')}\n${run2.err}`);
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: second consuming activation request for the same jti/);
    assert.equal(book.entries[pr.jti]?.activated, true, 'the book carried the activated bit before the store was put back');
  });
});

test('mip-window-1b (Grok note 6, U-208) the book is written only after the epoch comparison: an E_EPOCH_FILE stop leaves the issued-Permit book as it was, an expired entry included', async () => {
  await epochWorld(async (gw, d, file) => {
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }] }));
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      for (const n of [67, 68]) {
        const { prep } = await approvedPrep(gw, d, shim, n);
        assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
        if (n === 67) gw.clock.t += 400; // the first Permit is past not_after + leeway before the second is issued
      }
    });
    assert.equal(run1.code, 0, run1.err);
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const bookBefore = readFileSync(bookFile, 'utf8');
    assert.equal(Object.keys(JSON.parse(bookBefore).entries).length, 2, 'the expired entry and the live one');
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: policyDigestHex(gw) }] }));
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run.code, 2, run.err);
    assert.match(run.err, /E_EPOCH_FILE: .*the epochs stepped back/);
    assert.equal(readFileSync(bookFile, 'utf8'), bookBefore, 'the book is left as it was');
  });
});

test('audit-1 H4 (MIP-OBJ-27, U-208) a revocation survives a restart: a tainted inventory refuses the activation for good and revokes the jti; after the restart the Permit comes back revoked from the issued-Permit book, a second activation is refused (revoked Permit), and the revocation snapshot names the jti', async () => {
  await epochWorld(async (gw, d) => {
    let pr = null; let head = null; let first = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 69);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      // tests only: the inventory turns tainted between the reading check and the merge group (a final activation rejection)
      svc.integ.inventory.tainted = { reason: 'audit-1 test: a ruleset mutation' };
      head = mergeGroup(gw, pr);
      first = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      assert.equal(svc.integ.iss.revokedJtis.has(pr.jti), true, 'revoked in this process');
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(first.ok, false, JSON.stringify(first));
    assert.match(run1.err, /activation rejected \(issuer\): \S+ retry none: the inventory is tainted/);
    let second = null; let snapshotJtis = null; let revoked = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      revoked = svc.integ.iss.revokedJtis.has(pr.jti);
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      second = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      snapshotJtis = decode(decode(svc.integ.iss.revocationSnapshot())[2]).get('revoked_jtis').map((j) => Buffer.from(j).toString('hex'));
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(revoked, true, 'the Permit comes back revoked from the book');
    assert.equal(second.ok, false, JSON.stringify(second));
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: revoked Permit \(MIP-OBJ-27\)/);
    assert.ok(snapshotJtis.includes(pr.jti), `the snapshot after the restart names the jti: ${snapshotJtis.join(', ')}`);
  });
});

test('audit-1 H4 (MIP-PROTO-9, MIP-OBJ-27) a revoked writer epoch survives a restart: the issuer writes it into epochs.json at once, the restarted issuer has it revoked and its revocation snapshot names it', async () => {
  await epochWorld(async (gw, d, file) => {
    let revokedEpoch = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      // the store's writer epoch of this run, revoked the way the issuer's fallback revocation does it
      revokedEpoch = svc.hook.cp.store.disk.epoch;
      svc.integ.iss.revokeWriterEpoch(svc.hook.cp.store.storeId, revokedEpoch);
    });
    assert.equal(run1.code, 0, run1.err);
    assert.deepEqual(epochsOf(file).revoked_writer_epochs, [{ store_id: 'hosted-store-1', writer_epoch: revokedEpoch }], 'written at once');
    let isRevoked = null; let listed = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      isRevoked = svc.integ.iss.isRevokedEpoch('hosted-store-1', revokedEpoch);
      listed = decode(decode(svc.integ.iss.revocationSnapshot())[2]).get('revoked_writer_epochs').map((e) => [e.get('store_id'), e.get('writer_epoch')]);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(isRevoked, true);
    assert.deepEqual(listed, [['hosted-store-1', revokedEpoch]]);
  });
});

test('mip-window-1 (MIP 1.2at U-205) measurement: the hosted receipt bundle carries no consume-leaf.cbor and the receipt no attempted_at; the store\'s attempted_at (the observation start) is inside the Permit window, so a merge observed 400 s later is measured on the receipt iat (the verifier\'s fallback without a consume leaf): E_PERMIT_EXPIRED', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head } = await pendingActivation(gw, d, 80);
    gw.clock.t += 400;
    await commitRun(gw, d, head);
    const [name] = receiptDirs(d);
    const files = decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'bundle.cbor'))));
    assert.equal(files.has('consume-leaf.cbor'), false, 'no consume leaf in the hosted bundle');
    const receipt = receiptPayload(d, name);
    assert.equal([...receipt.keys()].includes('attempted_at'), false, 'the receipt core has no attempted_at');
    const permit = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'permit.cose'))))[2]);
    const [entry] = JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8'));
    assert.ok(entry.started_at >= permit.get(5) && entry.started_at <= permit.get(4), `attempted_at ${entry.started_at} inside [${permit.get(5)}, ${permit.get(4)}]`);
    assert.ok(receipt.get(6) > permit.get(4) + 30, 'the receipt iat is after not_after + leeway');
    assert.equal(entry.verifier_reason.split(':')[0], 'E_PERMIT_EXPIRED');
  });
});

test('MIP-CONF-1081 the merge queue\'s Permit stays 300 s (fix-081, U-240, live-7b), whatever the observation window: a merge seen 329 s after the issuance has a receipt its verifier reads with exit 0, published; one seen 331 s after it is receipt_invalid, COMMITTED and not published; RIFTSEAL_GITHUB_OBSERVE_WINDOW_S keeps its default of 1800 s and has no ceiling', async () => {
  assert.equal(observeOf({}).windowS, 1800);
  assert.equal(observeOf({ RIFTSEAL_GITHUB_OBSERVE_WINDOW_S: '7200' }).windowS, 7200);
  for (const [at, number, exit] of [[329, 81, 0], [331, 82, 1]]) {
    await runtimeWorld(async (gw, d) => {
      d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '7200';
      const { head } = await pendingActivation(gw, d, number);
      gw.clock.t += at;
      const { result } = await commitRun(gw, d, head);
      const [name] = receiptDirs(d);
      const permit = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'permit.cose'))))[2]);
      const read = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, name, 'bundle.cbor')))));
      assert.deepEqual([permit.get(4) - permit.get(6), result.state, read.exitCode, result.receiptInvalid ?? false, Boolean(result.receiptRef)], [300, 'COMMITTED', exit, exit !== 0, exit === 0], result.receiptError);
    });
  }
});

test('MIP-CONF-1089 the merge queue: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 and published (fix-082, U-241)', async () => {
  await runtimeWorld(async (gw, d) => {
    const got = [];
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      for (const n of [91, 92]) {
        assert.equal((await prToCommit(gw, d, svc, n)).state, 'COMMITTED');
        const r = [...svc.hook.observer.headResults.values()].at(-1);
        const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d).at(-1), 'bundle.cbor')))));
        got.push([r.receiptInvalid ?? false, Boolean(r.receiptRef), v.exitCode, v.detail.reasons.map((x) => x.code)]);
        gw.clock.t += 301;
      }
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(receiptDirs(d).length, 2);
    assert.deepEqual(got, [[false, true, 0, []], [false, true, 0, []]]);
  });
});

test('MIP-CONF-1102 a receipt the merge queue cannot write (fix-082): one merge_receipt_failed alert for the record, also after further attempts and a restart; a receipt without its ingredients has one too (MIP-GIT-3)', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 93);
    const failed = () => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => [a.detail.jti, a.detail.head]);
    let on = true;
    const faults = { at: (point) => { if (on && point === 'receipt:in-write') throw new Error('ENOSPC'); } };
    const first = await commitRun(gw, d, head, { faults });
    assert.deepEqual([first.result.receiptPending, failed()], [true, [[jti, head]]]);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); gw.clock.t += 3600; await svc.hook.observer.poll(); }, faults);
    assert.equal(run.code, 0, run.err);
    assert.equal(failed().length, 1);
    on = false;
  });
  await runtimeWorld(async (gw, d) => {
    const { head } = await pendingActivation(gw, d, 94);
    writeFileSync(join(d.storeDir, 'observations.json'), 'garbage');
    await commitRun(gw, d, head);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); });
    assert.equal(readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').length, 1);
  });
  // a COMMITTED record resumed without its entry: no attempt is made, the start has the one alert, a second start none
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 97);
    await commitRun(gw, d, head, { faults: { at: (point) => { if (point === 'receipt:in-write') throw new Error('ENOSPC'); } } });
    rmSync(join(d.storeDir, 'observations.json'));
    rmSync(join(d.storeDir, ALERTS_FILE));
    rmSync(join(d.storeDir, 'receipt-alerts.json')); // fix-083: the alert's mark is not in the observations file any more
    for (let i = 0; i < 2; i += 1) assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); })).code, 0);
    assert.deepEqual(readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => [a.detail.jti, a.detail.message]), [[jti, 'the receipt was not written: its ingredients are missing (no entry in the observations file)']]);
  });
});

/** The merge_receipt_failed alerts of the runtime, by jti. */
const mergeAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => a.detail.jti);
/** `fn` in a serve with a pending activation of PR `number`, `disk` (the named file of the store directory) and `at` (the runtime's fault points). */
async function withDisk(number, name, at, fn, then = async () => {}) {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, number);
    const disk = fullDisk(join(d.storeDir, name));
    const poll = (svc) => svc.hook.observer.poll().catch(() => {}); // as the poll's timer: an error does not end the serve
    try {
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
        gw.mock.setRef('refs/heads/main', head);
        svc.hook.observer.faults = { at: (point) => at(point, disk) };
        await fn({ gw, d, svc, head, jti, disk, poll });
      }, { at: (point) => at(point, disk) });
      assert.equal(run.code, 0, run.err);
    } finally { disk.close(); }
    await then({ gw, d, jti });
  });
}

test('MIP-CONF-1104 the alert of a merge receipt that is not written (fix-083): it follows the store\'s COMMITTED record, so it goes out while observations.json cannot be written, from the evidence on and at the last attempt, once; it waits for the write of its own mark, and a restart gives no second one; a receipt that can be written is written and published while observations.json cannot be (MIP-GIT-3)', async () => {
  for (const [number, point] of [[101, 'observer:after-commit'], [102, 'receipt:in-write']]) {
    let broken = true;
    await withDisk(number, 'observations.json', (p, disk) => {
      if (p === point) disk.on = true;
      if (broken && p === 'receipt:in-write') throw Object.assign(new Error('E_RECEIPT_DIR_DAMAGED'), point === 'receipt:in-write' ? { code: 'E_RECEIPT_DIR_DAMAGED' } : {});
    }, async ({ gw, d, svc, jti, disk, poll }) => {
      await poll(svc);
      assert.ok(disk.failed > 0, 'observations.json was not written');
      assert.deepEqual(mergeAlerts(d), [jti], point);
      gw.clock.t += 3600;
      await poll(svc);
      disk.on = false;
      gw.clock.t += 3600;
      await poll(svc);
      assert.deepEqual(mergeAlerts(d), [jti], 'one alert');
      broken = false;
    });
  }
  // the receipt can be written: it is written and published
  await withDisk(103, 'observations.json', (p, disk) => { if (p === 'observer:after-commit') disk.on = true; }, async ({ d, svc, head, poll }) => {
    await poll(svc);
    const r = svc.hook.observer.resultOfHead(head);
    assert.deepEqual([r?.state, r?.receipt?.verifier?.exitCode, Boolean(r?.receiptRef), mergeAlerts(d)], ['COMMITTED', 0, true, []]);
  });
  // its own mark cannot be written: the alert waits for it
  await withDisk(104, 'receipt-alerts.json', (p, disk) => {
    if (p === 'observer:after-commit' && disk.failed === 0) disk.on = true;
    if (p === 'receipt:in-write') throw new Error('ENOSPC');
  }, async ({ d, svc, jti, disk, poll }) => {
    await poll(svc);
    assert.deepEqual([disk.failed > 0, mergeAlerts(d)], [true, []]);
    disk.on = false;
    await poll(svc);
    assert.deepEqual(mergeAlerts(d), [jti]);
  }, async ({ gw, d, jti }) => {
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); }, { at: (p) => { if (p === 'receipt:in-write') throw new Error('ENOSPC'); } });
    assert.equal(run.code, 0, run.err);
    assert.deepEqual(mergeAlerts(d), [jti], 'the restart');
  });
});

test('MIP-CONF-1111 the age of a hosted key status snapshot (fix-083, U-242): with a trusted clock 200 s past the process\'s, a snapshot signed 160 s earlier by the trusted clock is older than half of the 300 s TTL, so the endpoint and the next receipt take a new one, dated by the trusted clock (MIP-PROTO-21, MIP-PROTO-41)', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.clock = testClock(gw, { ahead: 200 }).clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const get = async () => { const r = await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/key-status'); assert.equal(r.status, 200); return decode(decode(r.body.get('object'))[2]); };
      assert.equal((await prToCommit(gw, d, svc, 1)).state, 'COMMITTED');
      const signed = decode(decode(svc.integ.iss.kssChain.at(-1).bytes)[2]).get(6);
      assert.equal(signed, gw.now() + 200, 'signed by the trusted clock');
      gw.clock.t += 160;
      const got = await get();
      assert.equal(got.get(6), gw.now() + 200, `the endpoint's snapshot is ${gw.now() + 200 - got.get(6)} s old by the trusted clock`);
      gw.clock.t += 160;
      assert.equal((await prToCommit(gw, d, svc, 2)).state, 'COMMITTED');
      const receipt = payloadOf(join(d.receiptDir, receiptDirs(d).at(-1), 'receipt.cose'));
      const named = svc.integ.iss.kssChain.find((k) => k.id === receipt.get('key_status_snapshot_id'));
      assert.ok(receipt.get(6) - named.iat <= 150, `the receipt names a snapshot ${receipt.get(6) - named.iat} s old`);
    });
    assert.equal(run.code, 0, run.err);
  } finally { d?.cleanup(); await gw.close(); }
});

test('MIP-CONF-1103 the merge queue\'s receipt at the Permit\'s end (fix-082): a merge seen 1 s before and 1 s after the end of the 300 s Permit has a published receipt read with exit 0 (the verifier\'s 30 s leeway; the end of it: MIP-CONF-1081); GET /v1/snapshots/key-status gives a new snapshot once the last is older than half of the TTL (MIP-GIT-3, U-240, U-241)', async () => {
  for (const [at, number] of [[299, 95], [301, 96]]) {
    await runtimeWorld(async (gw, d) => {
      const { head } = await pendingActivation(gw, d, number);
      gw.clock.t += at;
      const { result } = await commitRun(gw, d, head);
      const read = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d)[0], 'bundle.cbor')))));
      assert.deepEqual([result.state, read.exitCode, result.receiptInvalid ?? false, Boolean(result.receiptRef)], ['COMMITTED', 0, false, true], `${at} s`);
    });
  }
  await runtimeWorld(async (gw, d) => {
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {
      const get = async () => { const r = await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/key-status'); assert.equal(r.status, 200); return decode(decode(r.body.get('object'))[2]); };
      const a = await get();
      gw.clock.t += 150;
      const b = await get();
      gw.clock.t += 1;
      const c = await get();
      assert.deepEqual([b.get('snapshot_id'), c.get('previous_snapshot_id'), c.get(6) - a.get(6)], [a.get('snapshot_id'), a.get('snapshot_id'), 151]);
    });
    assert.equal(run.code, 0, run.err);
  });
});

/** audit-6 follow-up 1: `riftseal-provision book sign --runtime runtime` on the deployment (the owner's step), in this process. */
async function bookSign(gw, d, faults = null) {
  let out = ''; let err = '';
  const code = await runProvisionCli(['book', 'sign', '--runtime', 'runtime'], { baseDir: d.baseDir, env: {}, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, ask: async (q) => { throw new Error(`unexpected question: ${q}`); }, faults });
  return { code, out, err };
}

test('audit-6 follow-up 1 (U-216) book sign: an issued-Permit book of the earlier unsigned form (a revoked Permit, an activated one) is refused while a serve runs (E_LEASE_HELD) and by the serve (E_EPOCH_FILE); signed by the owner\'s step with the serve stopped, the serve starts with the revocation and the activated bit, the unsigned bytes stay as .book.v1, and a second run changes nothing', async () => {
  await epochWorld(async (gw, d) => {
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const got = {};
    const jtis = [];
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      for (const n of [71, 72]) {
        const { prep } = await approvedPrep(gw, d, shim, n);
        assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
      }
      jtis.push(...svc.integ.iss.permits.keys());
      svc.integ.iss.revoke(jtis[0], 'failure_report');
      svc.integ.iss.markActivated(jtis[1], { storeId: 'exec-store-1', writerEpoch: 1 });
      const r = await bookSign(gw, d);
      got.underServe = [r.code, (/^E_[A-Z_]+/.exec(r.err) ?? [r.err.trim()])[0]];
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(jtis.length, 2);
    // the book as a release before this one wrote it: a map of jti to entry, no format, no chain, no signature
    const doc = JSON.parse(readFileSync(bookFile, 'utf8'));
    const unsigned = `${JSON.stringify(doc.format ? Object.fromEntries(Object.entries(doc.entries).map(([k, { prev, ...e }]) => [k, e])) : doc, null, 2)}\n`;
    writeFileSync(bookFile, unsigned);
    const refused = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    got.serveUnsigned = [refused.code, /E_EPOCH_FILE: .*issued-permits\.json is not a signed issued-Permit book/.test(refused.err)];
    const signed = await bookSign(gw, d);
    got.sign = [signed.code, /signed with the issuer key \(riftseal-issued-permits\/2, 2 entries, 1 revoked, 1 activated, each entry unchanged\)/.test(signed.out), existsSync(`${bookFile}.book.v1`) && readFileSync(`${bookFile}.book.v1`, 'utf8') === unsigned];
    const signedBytes = existsSync(bookFile) ? readFileSync(bookFile, 'utf8') : null;
    const again = await bookSign(gw, d);
    got.again = [again.code, /already a signed book/.test(again.out), readFileSync(bookFile, 'utf8') === signedBytes];
    const run3 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      got.restored = [svc.integ.iss.revokedJtis.has(jtis[0]), svc.integ.iss.permits.get(jtis[1])?.activated === true, existsSync(join(d.storeDir, 'serve.pid'))];
    });
    got.restored = [...(got.restored ?? []), run3.code, existsSync(join(d.storeDir, 'serve.pid'))];
    assert.deepEqual(got, {
      underServe: [1, 'E_LEASE_HELD'], serveUnsigned: [2, true], sign: [0, true, true], again: [0, true, true],
      restored: [true, true, true, 0, false],
    }, `${run3.err}`);
  });
});

test('audit-6 follow-up 2 (U-216) book sign and the serve\'s start: book sign run while a serve starts, before the serve loads the issued-Permit book, stops (E_LEASE_HELD), the serve writes its pid file before that; a start that stops after writing it leaves no pid file, nor does the serve after its close; audit-7-f2: book sign holds the pid file for its run (at its write the file names its process, removed at its end), so no serve starts between its load and its write', async () => {
  await epochWorld(async (gw, d) => {
    const pidFile = join(d.storeDir, 'serve.pid');
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const named = (r) => (/^E_[A-Z_]+/.exec(r.err) ?? [r.err.trim() || 'exit 0'])[0];
    const got = {};
    // (1) at the serve's start, before the book is loaded (the runtime's failure point start:before-book)
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {}, { at: async (p) => {
      if (p !== 'start:before-book') return;
      const pidThen = existsSync(pidFile);
      const r = await bookSign(gw, d);
      got.early = [r.code, named(r), pidThen];
    } });
    got.serve = [run.code, existsSync(pidFile)];
    // (2) a start that stops after the pid file was written (a throw at the same point)
    let thrown = null;
    try {
      await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {}, { at: (p) => { if (p === 'start:before-book') throw new Error('test: the start stops before the book'); } });
    } catch (e) { thrown = e.message; }
    got.stopped = [thrown, existsSync(pidFile)];
    // (3) audit-7-f2: book sign holds the pid file while it signs (a serve that starts then stops: test/audit-7-f2.test.js)
    writeFileSync(bookFile, '{}\n');
    let atWrite = null;
    const r = await bookSign(gw, d, { at: (p) => { if (p === 'book-sign:before-write') atWrite = existsSync(pidFile) ? readFileSync(pidFile, 'utf8') : null; } });
    got.beforeWrite = [r.code, named(r), atWrite === `${process.pid}\n`, existsSync(pidFile), existsSync(`${bookFile}.book.v1`)];
    assert.deepEqual(got, {
      early: [1, 'E_LEASE_HELD', true], serve: [0, false], stopped: ['test: the start stops before the book', false],
      beforeWrite: [0, 'exit 0', true, false, true],
    });
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();

test('hotfix-011 runtime: without a trusted clock the hosted writer does not start: exit 2, E_NTS_CLOCK, and no store directory is opened', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.clock = null;
    const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /runtime: E_NTS_CLOCK: no trusted clock was given: the hosted writer does not start without one \(MIP-PROTO-41\)/);
    assert.equal(existsSync(d.storeDir), false, 'the clock is resolved before the store is opened');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

/** hotfix-011-b2: a trusted clock for a test: `ahead` s past the world's clock with `bound` ms; `fail(stack)` → a code makes the read throw. */
function testClock(gw, { ahead = 7, bound = 37, fail = () => null } = {}) {
  const readings = [];
  const clock = {
    read: () => {
      const code = fail(new Error().stack ?? '');
      if (code) throw new TimeError(code, 'test: the NTS sources do not answer');
      const t = { now: gw.now() + ahead, timeErrorBound: bound };
      readings.push(t);
      return t;
    },
  };
  return { clock, readings };
}
const payloadOf = (file) => decode(decode(new Uint8Array(readFileSync(file)))[2]);
const timeAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'trusted_time_unavailable');

test('hotfix-011 runtime: the receipt\'s iat and time_error_bound, the bundle\'s as_of, the Permit\'s issued_at / not_before / not_after and the countersignature time are readings of the trusted clock; a clock that cannot read stops the consumption by its code and is one alerts.jsonl line', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let failing = null;
    const tc = testClock(gw, { fail: () => failing });
    d.clock = tc.clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let refused = null; let ttl = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      ttl = svc.integ.iss.config.permitTtl;
      const r = await prToCommit(gw, d, svc, 1);
      assert.equal(r.state, 'COMMITTED');
      for (let i = 0; i < 200 && readdirSync(d.receiptDir).length === 0; i++) await new Promise((ok) => { setTimeout(ok, 10); });
      // the second PR's Permit is issued while the clock reads; the clock fails before its reading check
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 2);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      failing = 'E_NTS_UNREACHABLE';
      refused = JSON.parse((await deliverPr(shim, pr)).body).result;
      refused.summary = [...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === pr.prHead).map((x) => x.output?.summary).join('\n');
    });
    assert.equal(run.code, 0, run.err);
    const dirs = readdirSync(d.receiptDir);
    assert.equal(dirs.length, 1, 'one receipt: the second consumption was refused');
    const dir = join(d.receiptDir, dirs[0]);
    const payload = payloadOf(join(dir, 'receipt.cose'));
    const out = JSON.parse(readFileSync(join(dir, 'verifier-output.json'), 'utf8'));
    const nows = tc.readings.map((t) => t.now);
    assert.equal(payload.get('time_error_bound'), 37, 'the bound of the reading, not the fixed 120');
    assert.equal(payload.get('clock_source'), 'nts');
    assert.ok(nows.includes(payload.get(6)), 'iat is a reading of the trusted clock');
    assert.deepEqual(out.as_of, { value: payload.get(6), source: 'nts' }, 'as_of is the same reading');
    // hotfix-011-b2: the Permit's times and the countersignature time are readings of the same clock (7 s past the world's clock)
    const permit = payloadOf(join(dir, 'permit.cose'));
    assert.ok(nows.includes(permit.get(6)), `issued_at ${permit.get(6)} is a reading of the trusted clock`);
    assert.ok(permit.get(6) > gw.now(), 'issued_at is not the process time');
    assert.equal(permit.get(5), permit.get(6), 'not_before = issued_at');
    assert.equal(permit.get(4), permit.get(6) + ttl, 'not_after = issued_at + the Permit TTL');
    const cs = payloadOf(join(dir, 'countersignature.cose'));
    assert.ok(nows.includes(cs.get(6)) && cs.get(6) > gw.now(), `the countersignature time ${cs.get(6)} is a reading of the trusted clock`);
    assert.equal(refused.ok, false);
    assert.match(refused.summary, /^reading activation rejected: E_NTS_UNREACHABLE \(retry: allowed\)$/m, 'the check run names the trusted clock\'s code');
    const alerts = timeAlerts(d);
    assert.equal(alerts.length, 1, 'one alert per failure code');
    assert.equal(alerts[0].detail.code, 'E_NTS_UNREACHABLE');
    assert.ok(Number.isSafeInteger(alerts[0].at));
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('hotfix-011-b2 runtime: with the trusted clock unreadable no Permit is issued: the time error\'s own code E_NTS_UNREACHABLE (the MIP-PROTO-8 list, semakor-a-2), retryable, and exactly one alerts.jsonl line', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let failing = null;
    d.clock = testClock(gw, { fail: () => failing }).clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let first = null; let second = null; let permits = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 1);
      failing = 'E_NTS_UNREACHABLE';
      first = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      const again = await approvedPrep(gw, d, shim, 2);
      second = await agent(d, 'client-in-scope').call('POST', '/v1/permit', again.prep.req);
      permits = svc.integ.iss.permits.size;
    });
    assert.equal(run.code, 0, run.err);
    for (const res of [first, second]) {
      assert.equal(res.status, 422);
      assert.equal(res.body.get('code'), 'E_NTS_UNREACHABLE');
      assert.equal(res.body.get('hint'), "the issuer's trusted time cannot be read; MIP-PROTO-41; no Permit is issued");
      assert.equal(res.body.get('retryable'), true);
      assert.equal(res.body.get('next_action'), 'retry');
    }
    assert.equal(permits, 0, 'no Permit was issued');
    const alerts = timeAlerts(d);
    assert.equal(alerts.length, 1, 'two refused requests, one alert line (one per code)');
    assert.equal(alerts[0].detail.code, 'E_NTS_UNREACHABLE');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('hotfix-011-b2 runtime: a reading that fails at the receipt (after the consumption) writes no receipt and one alert; the observer retries, and the next reading writes it', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let receiptFails = true;
    // only the receipt's own reading fails (receiptTime in src/issuer/github/runtime.js), so the consumption goes through
    const tc = testClock(gw, { fail: (stack) => (receiptFails && stack.includes('receiptTime') ? 'E_NTS_UNREACHABLE' : null) });
    d.clock = tc.clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let before = null; let pendingAlerts = null; let after = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const r = await prToCommit(gw, d, svc, 1);
      assert.equal(r.state, 'COMMITTED', 'the consumption is not stopped by the receipt\'s reading');
      before = readdirSync(d.receiptDir).length;
      pendingAlerts = timeAlerts(d).length;
      receiptFails = false;
      await svc.hook.observer.retryReceipts();
      after = readdirSync(d.receiptDir).length;
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(before, 0, 'no receipt while the reading fails');
    assert.equal(pendingAlerts, 1, 'one alert');
    assert.equal(timeAlerts(d)[0].detail.code, 'E_NTS_UNREACHABLE');
    assert.equal(after, 1, 'the retry with a reading writes the receipt');
    assert.match(run.err, /no receipt: the trusted time is not available \(E_NTS_UNREACHABLE: test: the NTS sources do not answer; MIP-PROTO-41\)/);
    const payload = payloadOf(join(d.receiptDir, readdirSync(d.receiptDir)[0], 'receipt.cose'));
    assert.ok(tc.readings.some((t) => t.now === payload.get(6)) && payload.get('time_error_bound') === 37);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

// semakor-a-4 (T4a, MIP-PROTO-49; T4b, MIP-PROTO-50): the hosted runs of the receipt-chain checkpoints and the RFC 3161 anchoring
const receiptsOf = (d) => readdirSync(d.receiptDir).filter((n) => /^\d{8}-[0-9a-f]{64}$/.test(n)).sort();
const coseOf = (d, name, file) => decode(readFileSync(join(d.receiptDir, name, file)));
const anchorAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'anchor_unavailable');
const checkpointAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => /^checkpoint_/.test(a.kind));
const issuerPublic = (d) => createPublicKey(readFileSync(join(d.baseDir, RUNTIME_KEYS.issuer)));

async function hostedRun(fn, { env = {}, policy = PINNED_POLICY } = {}) {
  const gw = await githubWorld({ policy });
  let d = null;
  try {
    d = await deployment(gw);
    Object.assign(d.env, env);
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    await fn({ gw, d, serve: (count, from = 1) => cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      for (let i = 0; i < count; i += 1) assert.equal((await prToCommit(gw, d, svc, from + i)).state, 'COMMITTED');
    }) });
  } finally {
    d?.cleanup();
    await gw.close();
  }
}

test('MIP-CONF-910, MIP-CONF-912 hosted: after every receipt one signed checkpoint, receipt_count and chain_head equal to receipt-chain.json, issued_at the receipt\'s iat; pin-head prints the last one as the pin\'s receipt_chain_head, and pin-extend --receipt-chain-head writes it: the last bundle is at_head and proven under the new pin, the first below_head', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    const run = await serve(2);
    assert.equal(run.code, 0, run.err);
    const cps = readCheckpoints(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE), [issuerPublic(d)]);
    const names = receiptsOf(d);
    assert.deepEqual(cps.map((c) => c.receipt_count), [1, 2]);
    // release-021-1: a fresh deployment (an empty chain at the start) raises no checkpoint alert
    assert.deepEqual(checkpointAlerts(d), []);
    const chain = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual([cps[1].receipt_count, cps[1].chain_head], [chain.seq, chain.previous_core_digest]);
    names.forEach((n, i) => {
      const payload = decode(coseOf(d, n, 'receipt.cose')[2]);
      assert.equal(cps[i].issued_at, payload.get(6), 'issued_at is the receipt\'s trusted reading');
      assert.equal(cps[i].chain_head, Buffer.from(digest('receipt-core', coseOf(d, n, 'receipt.cose')[2])).toString('hex'));
    });
    // pin-head
    const ph = await cli(gw, d, ['pin-head']);
    assert.equal(ph.code, 0, ph.err);
    assert.deepEqual(JSON.parse(ph.out), pinHeadOf(cps[1]));
    // pin-extend --receipt-chain-head over the bundle's own pin (its mandate history is already the whole one)
    const last = join(d.receiptDir, names[1], 'bundle.cbor');
    writeFileSync(join(d.baseDir, 'pin-old.json'), `${JSON.stringify(loadBundleFile(last).pin, null, 2)}\n`);
    let out = '';
    pinExtend({ baseDir: d.baseDir, runtimeDir: d.dir, out: (t) => { out += t; } }, { from: 'pin-old.json', to: 'pin-new.json', receiptChainHead: true });
    assert.match(out, /receipt_chain_head receipt_seq 1 \([0-9a-f]{64}\), every other field unchanged/);
    const pin = JSON.parse(readFileSync(join(d.baseDir, 'pin-new.json'), 'utf8'));
    assert.deepEqual(pin.receipt_chain_head, pinHeadOf(cps[1]));
    const atHead = verifyBundle(loadBundleFile(last, { pin }));
    assert.equal(atHead.exitCode, 0, JSON.stringify(atHead.detail.reasons));
    assert.deepEqual(atHead.output.receipt_chain_head, { relation: 'at_head', membership: 'proven' });
    assert.deepEqual(verifyBundle(loadBundleFile(join(d.receiptDir, names[0], 'bundle.cbor'), { pin })).output.receipt_chain_head, { relation: 'below_head', membership: 'unproven' });
  });
});

test('MIP-CONF-911 hosted: a changed checkpoint record stops the start (E_RECEIPT_CHECKPOINT, exit 2, nothing consumed); a record one checkpoint behind is continued at the start, and pin-head names a record that does not match the chain; a continued record (behind, or removed over a receipt) is one checkpoint_behind or checkpoint_missing alert and the serve runs', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    const file = join(d.storeDir, RECEIPT_CHECKPOINTS_FILE);
    const good = readFileSync(file, 'utf8');
    const line = JSON.parse(good);
    writeFileSync(file, `${JSON.stringify({ ...line, issued_at: line.issued_at + 1 })}\n`);
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2);
    assert.match(stopped.err, /^runtime: E_RECEIPT_CHECKPOINT: .*receipt-checkpoints\.jsonl: line 1: the signature is not the issuer's$/m);
    // pin-head refuses the same record by name
    const ph = await cli(gw, d, ['pin-head']);
    assert.equal(ph.code, 2);
    assert.match(ph.err, /^pin-head: E_RECEIPT_CHECKPOINT: /m);
    // one behind (an empty record over one receipt is the stop after the chain record): continued, and pin-head names it until then
    writeFileSync(file, '');
    const behind = await cli(gw, d, ['pin-head']);
    assert.equal(behind.code, 2);
    assert.match(behind.err, /does not match the receipt chain/);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run.code, 0, run.err);
    assert.match(run.err, /the checkpoint of receipt 0 was missing \(a stop after the chain record\); appended from the receipt's iat/);
    assert.deepEqual(readCheckpoints(file, [issuerPublic(d)]).map((c) => c.receipt_count), [1]);
    // release-021-1: the continuation is one alert with the chain's head and receipt count
    const head = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_behind', 1, head.previous_core_digest]]);
    // the record removed over one receipt: checkpoint_missing, the serve runs and consumes, the record begins at the head
    rmSync(file);
    // the state of a deployment from 0.1.2 (receipts, no record): pin-head refuses until a start begins the record
    const none = await cli(gw, d, ['pin-head']);
    assert.equal(none.code, 2);
    assert.match(none.err, /^pin-head: E_RECEIPT_CHECKPOINT: .*does not match the receipt chain \(its last checkpoint: none; the chain: 1 receipt\(s\)/m);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.match(again.err, /no checkpoint record; it begins at the current head \(receipt 0\)/);
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_behind', 1, head.previous_core_digest], ['checkpoint_missing', 1, head.previous_core_digest]]);
    assert.deepEqual(readCheckpoints(file, [issuerPublic(d)]).map((c) => c.receipt_count), [1, 2]);
  });
});

test('MIP-CONF-913 hosted: with the policy\'s tsa source and RIFTSEAL_RUNTIME_TSA_URL the receipt carries the RFC 3161 token (270) before it is written, the countersignature is anchored with the same token, the bundle verifies (exit 0, anchor tsa); an as_of after the grace caps the unanchored receipt at decision_grace, not the anchored one', async (t) => {
  await hostedRun(async ({ gw, d, serve }) => {
    // the first receipt without a TSA URL: no token (and one anchor_unavailable alert), as before
    assert.equal((await serve(1)).code, 0);
    const tsa = await fakeTsa(gw.K, { now: gw.now });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1, 2);
      assert.equal(run.code, 0, run.err);
      assert.equal(tsa.requests.length, 1, 'one request for the one receipt');
    } finally { await tsa.close(); }
    const [plain, anchored] = receiptsOf(d);
    const receipt = coseOf(d, anchored, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    assert.equal(coseOf(d, plain, 'receipt.cose')[1].size, 0);
    const cs = coseOf(d, anchored, 'countersignature.cose');
    assert.equal(decode(cs[2]).get('countersign_time'), 'anchored');
    assert.deepEqual(Buffer.from(cs[1].get(270)), Buffer.from(receipt[1].get(270)));
    assert.equal(decode(coseOf(d, plain, 'countersignature.cose')[2]).get('countersign_time'), 'self_asserted');
    // the directory name is the SHA-256 of the final bytes (the token included), and the published bundle carries them
    assert.equal(anchored.slice(9), createHash('sha256').update(readFileSync(join(d.receiptDir, anchored, 'receipt.cose'))).digest('hex'));
    const bundle = loadBundleFile(join(d.receiptDir, anchored, 'bundle.cbor'));
    assert.deepEqual(Buffer.from(bundle.receipt), readFileSync(join(d.receiptDir, anchored, 'receipt.cose')));
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    // the proves at the receipt's own time and after the grace (the measurement of the report)
    const late = (b) => { const notAfter = decode(decode(b.permit)[2]).get(4); return verifyBundle({ ...b, asOf: { value: notAfter + 600, source: 'nts' } }); };
    const lateAnchored = late(bundle);
    const latePlain = late(loadBundleFile(join(d.receiptDir, plain, 'bundle.cbor')));
    assert.ok(!lateAnchored.detail.caps.some((c) => c.code === 'decision_grace'), JSON.stringify(lateAnchored.detail.caps));
    assert.ok(latePlain.detail.caps.some((c) => c.code === 'decision_grace'), JSON.stringify(latePlain.detail.caps));
    const own = verifyBundle(loadBundleFile(join(d.receiptDir, plain, 'bundle.cbor')));
    t.diagnostic(`measured: unanchored at its time ${own.output.proves}/${own.output.proves_ceiling} caps ${own.detail.caps.map((c) => c.code).join(',')} anchor ${own.detail.anchor_kind}; anchored ${v.output.proves}/${v.output.proves_ceiling} caps ${v.detail.caps.map((c) => c.code).join(',')}; after the grace anchored ${lateAnchored.output.proves}/${lateAnchored.output.proves_ceiling} caps ${lateAnchored.detail.caps.map((c) => c.code).join(',')}, unanchored ${latePlain.output.proves}/${latePlain.output.proves_ceiling} caps ${latePlain.detail.caps.map((c) => c.code).join(',')}`);
  }, { policy: TSA_POLICY });
});

test('MIP-CONF-1138 hosted: an anchored receipt gives one receipt.anchored step and one log line with the name of the policy\'s source and the token\'s time, without the TSA\'s URL; a receipt without a token gives neither (gate-provision-1, MIP-PROTO-50)', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    const first = await serve(1);
    assert.equal(first.code, 0, first.err);
    const text = (r) => `${r.out}\n${r.err}`;
    assert.doesNotMatch(text(first), /receipt\.anchored|receipt anchor: RFC 3161 token of/);
    const tsa = await fakeTsa(gw.K, { now: gw.now });
    let run;
    try { d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url; run = await serve(1, 2); } finally { await tsa.close(); }
    assert.equal(run.code, 0, run.err);
    assert.equal(text(run).match(/receipt\.anchored/g)?.length, 1, text(run));
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, receiptsOf(d)[1], 'bundle.cbor'))).output;
    assert.deepEqual([v.anchor.kind, v.countersign_time], ['tsa', 'anchored']);
    const line = text(run).match(/receipt anchor: RFC 3161 token of .*/g);
    assert.deepEqual(line?.map((l) => l.replace(/"\}?$/, '')), [`receipt anchor: RFC 3161 token of ${JSON.stringify(v.anchor.source)}, token time ${new Date(v.anchor.time * 1000).toISOString().replace('.000Z', 'Z')}`]);
    assert.equal(text(run).includes(tsa.url), false);
  }, { policy: TSA_POLICY });
});

test('MIP-CONF-914 hosted: an unreachable TSA, a token of another signer, a token with another nonce and a reply nested deeper than the DER reader reads give no token: the receipt without 270, a self_asserted countersignature, one anchor_unavailable alert per cause (two receipts, one line), and the consumption COMMITTED', async () => {
  const port = await freePort();
  await hostedRun(async ({ gw, d, serve }) => {
    const run = await serve(2);
    assert.equal(run.code, 0, run.err);
    for (const n of receiptsOf(d)) {
      assert.equal(coseOf(d, n, 'receipt.cose')[1].size, 0, n);
      assert.equal(decode(coseOf(d, n, 'countersignature.cose')[2]).get('countersign_time'), 'self_asserted', n);
    }
    assert.deepEqual(anchorAlerts(d).map((a) => a.detail.code), ['E_TSA_UNAVAILABLE']);
    assert.match(anchorAlerts(d)[0].detail.message, /cannot be reached/);
    // release-021-1: a reply of 33 nested SEQUENCEs (src/der.js MAX_DEPTH 32)
    let deep = Uint8Array.of(0x30, 0x00);
    for (let i = 1; i < 33; i += 1) deep = Uint8Array.of(0x30, deep.length, ...deep);
    for (const [o, code, from] of [[{ signer: 'def18' }, 'E_ANCHOR_SOURCE', 3], [{ nonce: (n) => n + 1n }, 'E_TSA_UNAVAILABLE', 4], [{ reply: deep }, 'E_TSA_UNAVAILABLE', 5]]) {
      const tsa = await fakeTsa(gw.K, { now: gw.now, ...o });
      try {
        d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
        assert.equal((await serve(1, from)).code, 0);
      } finally { await tsa.close(); }
      const last = receiptsOf(d).at(-1);
      assert.equal(coseOf(d, last, 'receipt.cose')[1].size, 0, code);
      assert.equal(anchorAlerts(d).at(-1).detail.code, code);
    }
    assert.match(anchorAlerts(d).at(-1).detail.message, /the reply is not a TimeStampResp \(nesting deeper than 32 levels\)/);
    assert.equal(anchorAlerts(d).length, 4, 'one line per cause');
  }, { env: { RIFTSEAL_RUNTIME_TSA_URL: `http://127.0.0.1:${port}/tsa` }, policy: TSA_POLICY });
});

// semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the hosted anchoring with a token of the P-384 TSA key that names its signer by
// issuerAndSerialNumber and carries its certificate (the public TSA shape)
test('MIP-CONF-923 hosted: a TSA answering with an issuerAndSerialNumber sid, its certificate in the token and an ecdsa-with-SHA512 P-384 signature: the receipt carries the token (270) before it is written, the countersignature is anchored with the same token, the bundle verifies (exit 0, anchor tsa)', async () => {
  const P384 = p384TsaSigner();
  const policy = (p) => {
    TSA_POLICY(p);
    p.set('anchor_sources', [...p.get('anchor_sources').filter((x) => x.get('kind') !== 'tsa'), new Map([['kind', 'tsa'], ['name', 'tsa-p384-test'], ['public_key', P384.coseKey]])]);
    return p;
  };
  await hostedRun(async ({ gw, d, serve }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, token: { signerKey: P384, sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] } });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1);
      assert.equal(run.code, 0, run.err);
      assert.equal(tsa.requests.length, 1);
    } finally { await tsa.close(); }
    const [name] = receiptsOf(d);
    const receipt = coseOf(d, name, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    const cs = coseOf(d, name, 'countersignature.cose');
    assert.equal(decode(cs[2]).get('countersign_time'), 'anchored');
    assert.deepEqual(Buffer.from(cs[1].get(270)), Buffer.from(receipt[1].get(270)));
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, name, 'bundle.cbor')));
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    assert.deepEqual(anchorAlerts(d), [], 'no anchor_unavailable alert');
  }, { policy });
});

// semakor-b-3b (MIP 1.2aw): the hosted anchoring with an ecdsa-with-SHA384 token of the P-384 TSA key (the fake TSA passes the builder's
// profile option on)
test('MIP-CONF-926 hosted: a TSA answering with an ecdsa-with-SHA384 P-384 token (issuerAndSerialNumber sid, its certificate): the receipt carries the token (270), the countersignature is anchored, the bundle verifies (exit 0, anchor tsa)', async () => {
  const P384 = p384TsaSigner();
  const policy = (p) => {
    TSA_POLICY(p);
    p.set('anchor_sources', [...p.get('anchor_sources').filter((x) => x.get('kind') !== 'tsa'), new Map([['kind', 'tsa'], ['name', 'tsa-p384-test'], ['public_key', P384.coseKey]])]);
    return p;
  };
  await hostedRun(async ({ gw, d, serve }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, token: { signerKey: P384, hash: 'sha384', sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] } });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1);
      assert.equal(run.code, 0, run.err);
    } finally { await tsa.close(); }
    const [name] = receiptsOf(d);
    const receipt = coseOf(d, name, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    assert.equal(decode(coseOf(d, name, 'countersignature.cose')[2]).get('countersign_time'), 'anchored');
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, name, 'bundle.cbor')));
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    assert.deepEqual(anchorAlerts(d), [], 'no anchor_unavailable alert');
  }, { policy });
});

test('fix-041 hosted: a checkpoint record continued at a start that then stops for the re-attestation (E_REATTESTATION_REQUIRED, exit 2) is still one checkpoint_missing alert; the next start, re-attested, finds the record continued and adds no second one', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    rmSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE));
    const reattestation = join(d.dir, RUNTIME_FILES.reattestation);
    renameSync(reattestation, `${reattestation}.away`);
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2);
    assert.match(stopped.err, /E_REATTESTATION_REQUIRED/);
    const head = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_missing', 1, head.previous_core_digest]]);
    renameSync(`${reattestation}.away`, reattestation);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual(checkpointAlerts(d).map((a) => a.kind), ['checkpoint_missing'], 'no second alert');
  });
});

test('fix-050 (review-041) hosted: the alert of a checkpoint record continued at a start is written before the continued line: when alerts.jsonl cannot take it the start stops (exit 2) and the record is not continued; the next start continues it with its one checkpoint_missing alert', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    rmSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE));
    const alerts = join(d.storeDir, ALERTS_FILE);
    const kept = existsSync(alerts);
    if (kept) renameSync(alerts, `${alerts}.away`);
    mkdirSync(alerts); // a directory where the file is appended: the alert line cannot be written
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2, stopped.err);
    assert.match(stopped.err, /the checkpoint_missing alert cannot be written .*: the record is not continued/);
    assert.equal(existsSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE)), false, 'not continued');
    rmSync(alerts, { recursive: true });
    if (kept) renameSync(`${alerts}.away`, alerts);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual(checkpointAlerts(d).map((a) => a.kind), ['checkpoint_missing']);
  });
});
