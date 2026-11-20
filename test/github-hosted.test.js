// P3, the hosted path against the mock (src/executor/github-hook/): webhook → Permit → reading check (pull_request, no consumption) →
// consuming check (merge_group) → the merge queue merges on the mock → receipt → the check-run output (receipt digest, verifier) →
// push webhook → reconciliation. The soft store variant is observe (MIP-GIT-17: without TPM), the TPM store variant (swtpm) is
// required_check_post; both give verifier exit 0. Also MIP-CONF-254, the issuer side of verifier CONF 539 / 210 / 250, and the
// removal of MIP-DEF-25 (the issuer's own fetch for the cas_conflict binding).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { encode, decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { signReceipt } from '../src/executor/receipt.js';
import { hostedReceiptPayload } from '../src/executor/github-hook/receipt.js';
import { rowCeiling } from '../src/verifier/receipt.js';
import { bindingBlocker } from '../src/issuer/bindings.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, deliverPush, lastResult, FILES, raw } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { anchor } from './p2a/world.js';
import { SKIP } from './p2a/tpm-world.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

/** The full single-PR path: PR (reading check), merge group (consuming check, merge), push (reconciliation). */
async function flow(gw, o = {}) {
  const pr = openPr(gw, o);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  if (o.beforeMerge) o.beforeMerge(pr, head);
  assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
  return { pr, head, r: lastResult(gw, 'merge_group') };
}

/** U-190: the consuming check run is written once at the activation (success) and never patched afterwards. */
const checkRunOnce = (gw, id) => {
  assert.equal(gw.mock.calls('PATCH', /^\/repos\/o\/r\/check-runs\/\d+$/).length, 0, 'the check run is not patched');
  const run = gw.mock.repo.checkRuns.get(id);
  assert.deepEqual([run.conclusion, run.output.title], ['success', 'RiftSeal: consuming check']);
};

test('MIP-CONF-107, MIP-CONF-517: P3 end to end (soft store, hosted path without TPM): webhook → Permit → reading check → merge queue on the mock (a separate step after the check-run response) → the observed transition → receipt → verifier exit 0; enforcement observe, proves ≤ decision; the check run is written once, not patched (U-190)', async () => {
  await withGw({ store: 'soft' }, async (gw) => {
    const { pr, head, r } = await flow(gw);
    assert.equal(lastResult(gw, 'pull_request').read, true);
    assert.equal(r.state, 'COMMITTED');
    assert.equal(r.outcome, 'TRANSITION_OBSERVED');
    assert.equal(gw.mock.ref('refs/heads/main'), head); // the merge happened on the mock
    assert.equal(r.enforce, false);
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.equal(r.receipt.payload.get('new_tip_oid'), null);
    assert.equal(r.receipt.verifier.exitCode, 0);
    assert.equal(r.receipt.verifier.output.proves_ceiling, 'decision_observe');
    assert.ok(['none', 'decision'].includes(r.receipt.verifier.output.proves));
    assert.equal(r.receipt.verifier.output.receipt_verdict, 'SIGNATURE_VALID');
    assert.match(r.receiptDigest, /^[0-9a-f]{64}$/);
    assert.equal(r.prCount, 1);
    // the readback (the first poll) saw the base: the merge came after the check-run response; the poll observed it
    assert.equal(r.observedBy, 'poll');
    checkRunOnce(gw, r.checkRunId);
    assert.equal(gw.store.lastStateOf(pr.permit.payload.get(7)), 'COMMITTED');
    // the push webhook (secondary) starts reconciliation: the merge is paired by the issuer's own fetch, with a receipt
    await deliverPush(gw, pr.parent, head);
    assert.equal(lastResult(gw, 'push').state, 'verified');
    assert.equal(gw.integ.receipted.get(head), pr.jti);
  });
});

test('P3 end to end (TPM store, swtpm): the hosted path can enforce: required_check_post, new_tip_oid = the merge result commit, issuer_verified (own fetch), RFC 3161 anchor, verifier exit 0, proves request / request_row', { skip: SKIP }, async () => {
  await withGw({ store: 'tpm' }, async (gw) => {
    const { head, r } = await flow(gw);
    assert.equal(r.state, 'COMMITTED');
    assert.equal(r.enforce, true);
    assert.equal(r.receipt.payload.get('enforcement'), 'required_check_post');
    assert.equal(Buffer.from(r.receipt.payload.get('new_tip_oid')).toString('hex'), head);
    assert.deepEqual(r.receipt.issuerVerified, { new_tip_oid: true });
    assert.ok(r.receipt.payload.get('claims').includes('ENFORCE_ACTIVE'));
    assert.equal(r.receipt.verifier.exitCode, 0);
    assert.equal(r.receipt.verifier.output.countersign, 'valid');
    assert.equal(r.receipt.verifier.output.proves, 'request');
    assert.equal(r.receipt.verifier.output.proves_ceiling, 'request_row');
    checkRunOnce(gw, r.checkRunId);
  });
});

test('MIP-CONF-814: reading check (pull_request): the activation has check: read, writes nothing to the store, the jti is not consumed; the consuming (merge_group) check then consumes', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    await deliverPr(gw, pr, 'synchronize');
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
    assert.equal(gw.iss.permits.get(pr.jti).activated, false);
    assert.deepEqual(gw.mock.repo.checkRuns.get(1).conclusion, 'success');
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent); // success of the reading check is not a merge (not a merge_group commit)
  });
});

test('MIP-CONF-816, MIP-CONF-442, MIP-CONF-453: without a Permit-Proof trailer or with the aud of another consumer: the check fails, no activation and no store write; the reason is in the MIP-OBJ-42 audit record of the consumption point (check_rejected since P3b)', async () => {
  await withGw({}, async (gw) => {
    const parent = gw.mock.ref('refs/heads/main');
    const bare = gw.mock.addCommit({ parents: [parent], files: FILES, message: 'no trailers\n' });
    gw.mock.addPull({ number: 5, head: bare, baseSha: parent });
    await deliverPr(gw, { number: 5, prHead: bare, parent });
    const head = gw.mock.addCommit({ parents: [parent, bare], files: FILES, message: 'Merge pull request #5' });
    gw.mock.addMergeGroup({ headSha: head, baseSha: parent, prs: [5] });
    await deliverMergeGroup(gw, head, parent);
    assert.equal(lastResult(gw, 'merge_group').ok, false);
    assert.equal(gw.mock.ref('refs/heads/main'), parent);
    assert.deepEqual(gw.hook.audit.map((a) => [a.reason, a.detail]), [['check_rejected', 'no Permit-Proof trailer (MIP-GIT-27)'], ['check_rejected', 'no Permit-Proof trailer (MIP-GIT-27)']]);
    const pr = openPr(gw, { number: 6 });
    gw.hook.aud = '1:2'; // the check of another installation (MIP-PROTO-24)
    await deliverPr(gw, pr);
    assert.match(gw.hook.audit.at(-1).detail, /aud is not this consumer's identifier/);
    assert.equal(gw.iss.audit.filter((a) => a.jti === pr.jti).length, 0); // no request went to the issuer
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
  });
});

test('MIP-CONF-254: a fake OID to the approver app or a fake tree to the issuer; the issuer_verified mark of the OID is a server assertion from the fetch of the issuer itself, and with an untrusted server at most proves: request', async () => {
  await withGw({}, async (gw) => {
    const { head, r } = await flow(gw);
    const sign = (p) => signReceipt(p, gw.K.executor.privateKey);
    const withTip = (tip) => new Map([...r.receipt.payload, ['new_tip_oid', tip]]);
    assert.deepEqual((await gw.integ.countersignVerified(sign(withTip(raw(head))))).issuerVerified, { new_tip_oid: true });
    assert.deepEqual((await gw.integ.countersignVerified(sign(withTip(new Uint8Array(randomBytes(20)))))).issuerVerified, { new_tip_oid: false }); // fake OID
    const p = gw.iss.permits.get(r.receipt.payload.get('permit_ref').get('jti') && Buffer.from(r.receipt.payload.get('permit_ref').get('jti')).toString('hex'));
    p.git = new Map([...p.git, ['tree_oid', new Uint8Array(20).fill(9)]]); // the check reported a fake tree to the issuer
    const forged = await gw.integ.countersignVerified(sign(withTip(raw(head))));
    assert.deepEqual([forged.issuerVerified, forged.paired], [{ new_tip_oid: false }, null]);
    // GitHub is not a MIP-DEF-18 trusted server: even with TRANSITION_OBSERVED and an atomic write the row ceiling is request
    const enforced = new Map([...r.receipt.payload, ['assurance_level', 'L1'], ['enforcement', 'required_check_post']]);
    assert.deepEqual(rowCeiling(enforced, { trustedTransition: false, anchored: true }), { value: 'request', code: 'request_row' });
    assert.equal(gw.iss.policy.payload.get('trusted_servers').some((s) => /github/i.test(s.get('name'))), false);
  });
});

test('MIP-CONF-539: enforcement: required_check_post on the commit of a merge group with several PRs is a schema error (MIP-DIV-8); the hosted check measures the PR count from the first-parent chain of the merge group, and writes observe for such a group', async () => {
  await withGw({}, async (gw) => {
    const P = gw.mock.ref('refs/heads/main');
    const pr1 = openPr(gw, { number: 1 });
    const m1 = gw.mock.addCommit({ parents: [P, pr1.prHead], files: FILES, message: 'Merge pull request #1' });
    const pr2 = openPr(gw, { number: 2, parent: m1, domain: 'github:o/r#pr2' }); // the lease of PR #1 is on its own domain (MIP-PROTO-33)
    const m2 = gw.mock.addCommit({ parents: [m1, pr2.prHead], files: FILES, message: 'Merge pull request #2' });
    gw.mock.addMergeGroup({ headSha: m2, baseSha: P, prs: [1, 2] });
    await deliverMergeGroup(gw, m2, P);
    const r = lastResult(gw, 'merge_group');
    assert.equal(r.prCount, 2);
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.equal(r.receipt.verifier.exitCode, 0);
    const o = { permit: pr2.permit.payload, outcome: 'TRANSITION_OBSERVED', iat: gw.now(), displayDigest: new Uint8Array(32), workloadId: 'w', keyStatusSnapshotId: 'k', storeId: 's', writerEpoch: 1, timeErrorBound: 1, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest: new Uint8Array(32), newTipOid: raw(m2), enforcement: 'required_check_post' };
    assert.throws(() => hostedReceiptPayload({ ...o, prCount: 2 }), (e) => e.code === 'E_MERGE_GROUP_PRS');
    assert.equal(hostedReceiptPayload({ ...o, prCount: 1 }).get('enforcement'), pr2.permit.payload.get('enforcement'));
  });
});

test('MIP-CONF-210: a new projection field with an old issuer, marked issuer_verified: rejected (MIP-VER-23), no countersignature', async () => {
  await withGw({}, async (gw) => {
    const { r } = await flow(gw);
    const newer = signReceipt(new Map([...r.receipt.payload, ['projection_version', '2']]), gw.K.executor.privateKey);
    await assert.rejects(gw.integ.countersignVerified(newer, { fields: ['new_tip_oid'] }), (e) => e.code === 'E_PROJECTION_VERSION');
  });
});

test('MIP-CONF-250: the hosted issuer marks a field outside the projection as issuer_verified: rejected', async () => {
  await withGw({}, async (gw) => {
    const { r } = await flow(gw);
    for (const f of ['outcome', 'workload_id', 'tree_sha256']) {
      await assert.rejects(gw.integ.countersignVerified(r.receipt.bytes, { fields: ['new_tip_oid', f] }), (e) => e.code === 'E_NOT_PROJECTION' && e.message.includes(f));
    }
    const ok = await gw.integ.countersignVerified(r.receipt.bytes, { fields: ['new_tip_oid'] });
    assert.equal(decode(coseVerify(ok.countersignature, gw.K.issuer.publicKey).payload).get('countersign_time'), 'self_asserted');
  });
});

test('MIP-CONF-813, MIP-CONF-711, MIP-CONF-721: the binding of a cas_conflict REJECTED is released by the fetch of the issuer itself (the target value is not reachable from the ref, the ref ≠ parent_oid, the prohibition stood without interruption); with an interrupted prohibition the binding stays held', async () => {
  for (const interrupted of [false, true]) {
    await withGw({}, async (gw) => {
      const { pr, r } = await flow(gw, {
        beforeMerge: (p) => {
          const other = gw.mock.addCommit({ parents: [p.parent], files: [{ path: 'README.md', content: 'concurrent\n' }], message: 'concurrent push' });
          gw.mock.setRef('refs/heads/main', other); // the ref moved between the check and the merge
        },
      });
      assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
      assert.equal(anchor(gw.w, gw.store).accepted, true);
      const pkg = pr.sealed.digest;
      assert.match(bindingBlocker(gw.iss, pkg, 0), /REJECTED without evidence/);
      if (interrupted) {
        const on = protectedRuleset({ checkAppId: gw.apps.check.appId });
        gw.mock.putRuleset({ ...on, enforcement: 'disabled' }, { id: 1, type: 'User' });
        gw.mock.putRuleset(on, { id: 1, type: 'User' });
      }
      const rec = gw.store.recordOf(pr.permit.payload.get(7));
      const out = await gw.integ.releaseCasConflict(pr.jti, { attemptedAt: rec.get('attempted_at') });
      if (interrupted) {
        assert.deepEqual(out, { released: false, reason: 'per the ruleset history the prohibition was interrupted: the binding is held until expiry' });
        assert.ok(bindingBlocker(gw.iss, pkg, 0));
        return;
      }
      assert.deepEqual(out, { released: true, reason: null });
      assert.equal(bindingBlocker(gw.iss, pkg, 0), null);
      gw.store.releaseBinding(pkg, 0, pr.permit.payload.get(7));
      assert.equal(gw.iss.audit.filter((a) => a.kind === 'cas_conflict_released').length, 1);
    });
  }
});

test('MIP-CONF-815: hosted target check: the merge result tree is not the tree_sha256 bound in the Permit (another file in the group): REJECTED diff_mismatch, the check fails, no merge', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const evil = [...FILES, { path: 'extra.js', content: 'evil\n' }];
    const head = mergeGroup(gw, pr, { files: evil });
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'diff_mismatch']);
    assert.match(r.detail, /the merge result tree is not the Permit-Proof tree_oid/);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
    assert.equal(encode(gw.store.recordOf(pr.permit.payload.get(7)).get('reason')).length > 0, true);
  });
});

test('MIP-CONF-817: (TPM store, swtpm) a two-PR merge group is observe even with the attesting store (MIP-GIT-17, MIP-DIV-8): required_check_post only for a single-PR group', { skip: SKIP }, async () => {
  await withGw({ store: 'tpm' }, async (gw) => {
    const P = gw.mock.ref('refs/heads/main');
    const pr1 = openPr(gw, { number: 1 });
    const m1 = gw.mock.addCommit({ parents: [P, pr1.prHead], files: FILES, message: 'Merge pull request #1' });
    const pr2 = openPr(gw, { number: 2, parent: m1, domain: 'github:o/r#pr2' });
    const m2 = gw.mock.addCommit({ parents: [m1, pr2.prHead], files: FILES, message: 'Merge pull request #2' });
    gw.mock.addMergeGroup({ headSha: m2, baseSha: P, prs: [1, 2] });
    await deliverMergeGroup(gw, m2, P);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.prCount, r.enforce], ['COMMITTED', 2, false]);
    assert.equal(gw.integ.enforceAllowed(), true); // the inventory and the branch can enforce: the PR count decides
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.equal(r.receipt.verifier.exitCode, 0);
  });
});
