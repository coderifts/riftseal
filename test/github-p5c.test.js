// Covers: MIP-CONF-214, MIP-CONF-226, MIP-CONF-321, MIP-CONF-325, MIP-CONF-395, MIP-CONF-436, MIP-CONF-488, MIP-CONF-516,
// MIP-CONF-545, MIP-CONF-571, MIP-CONF-573, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611, MIP-CONF-667, MIP-CONF-678.
// P5c 2.3: the missing cases of the hosted check and the writer inventory against the mock GitHub (test/p3/github-mock.js):
// check_rejected branches (trailer shape, trailer/Permit mismatch, foreign aud), missing App rights, inventory deviations that
// keep the target in observe, a tainted inventory between the reader and the consumer check, and an over-claiming receipt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult, hostedBundle, FILES, hex } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { trailerBlock } from '../src/executor/github-hook/trailers.js';
import { permitDigest } from '../src/executor/github-hook/permit-chain.js';
import { signReceipt } from '../src/executor/receipt.js';
import { verifyBundle } from '../src/verifier/index.js';
import { swtpmCleanup, SKIP } from './p2a/tpm-world.js';
import { boundedAfter } from './bounded-after.js';

swtpmCleanup(); // live-6: the swtpm children of this file stop in its after hook

const owner = { id: 1, type: 'User' };
const inv = (gw) => gw.integ.inventory;

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

/** The protected-branch ruleset with its rules changed by `edit` (a new owner-written version). */
async function editRuleset(gw, edit) {
  const r = protectedRuleset({ checkAppId: gw.apps.check.appId });
  gw.mock.putRuleset({ ...r, rules: edit(structuredClone(r.rules)) }, owner);
  return inv(gw).refresh();
}

const mergeQueue = (params) => (rules) => rules.map((x) => (x.type === 'merge_queue' ? { ...x, parameters: { ...x.parameters, ...params } } : x));
const withoutRule = (type) => (rules) => rules.filter((x) => x.type !== type);

/** A PR whose head commit carries the given trailer message (the Permit is issued and published as usual). */
async function prWithMessage(gw, number, message) {
  const pr = openPr(gw, { number, domain: `github:o/r#pr${number}` });
  const head = gw.mock.addCommit({ parents: [pr.parent], files: FILES, message: message(pr) });
  gw.mock.addPull({ number: number + 100, head, baseSha: pr.parent });
  await deliverPr(gw, { number: number + 100, prHead: head, parent: pr.parent });
  return { pr, head };
}

const trailers = (pr, o = {}) => trailerBlock({ jti: o.jti ?? pr.jti, packageDigest: o.packageDigest ?? hex(pr.sealed.digest), permitDigest: hex(permitDigest(pr.permit.bytes)), proof: o.proof ?? Buffer.from(pr.permit.bytes) });

test('MIP-CONF-226: inventory token without ruleset administration rights: the inventory is unknown, never zero bypass', async () => {
  await withGw({ permissions: { inventory: { administration: 'read' } } }, async (gw) => {
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /inventory App: /);
    assert.equal(inv(gw).protections, undefined, 'no bypass count is reported from a partial read');
    assert.equal(gw.integ.enforceAllowed(), false);
  });
});

test('MIP-CONF-436: the inventory token has no organization rights, the installed Apps cannot be queried: the inventory is unknown', async () => {
  await withGw({ permissions: { inventory: { organization_administration: 'none' } } }, async (gw) => {
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /HTTP 403/);
    assert.ok(gw.mock.calls('GET', /^\/orgs\/o\/installations$/).some((e) => e.status === 403));
  });
});

test('MIP-CONF-545: the ruleset of the protected branch does not forbid force push or deletion: the target is observe', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).mode, 'enforce', 'control: the default ruleset is enforce-capable');
    for (const rule of ['non_fast_forward', 'deletion']) {
      await editRuleset(gw, withoutRule(rule));
      assert.equal(inv(gw).mode, 'observe', rule);
      assert.equal(inv(gw).protections[rule], false);
    }
  });
});

test('MIP-CONF-571: the merge_queue parameters are not max_entries_to_merge = 1 and merge_method = MERGE: the target is observe', async () => {
  await withGw({}, async (gw) => {
    await editRuleset(gw, mergeQueue({ max_entries_to_merge: 3, merge_method: 'REBASE' }));
    assert.deepEqual([inv(gw).protections.merge_queue, inv(gw).mode], [false, 'observe']);
  });
});

test('MIP-CONF-590: max_entries_to_merge = 2: the target is observe', async () => {
  await withGw({}, async (gw) => {
    await editRuleset(gw, mergeQueue({ max_entries_to_merge: 2 }));
    assert.deepEqual([inv(gw).protections.merge_queue, inv(gw).mode], [false, 'observe']);
  });
});

test('MIP-CONF-591: merge_method = SQUASH: the target is observe', async () => {
  await withGw({}, async (gw) => {
    await editRuleset(gw, mergeQueue({ merge_method: 'SQUASH' }));
    assert.deepEqual([inv(gw).protections.merge_queue, inv(gw).mode], [false, 'observe']);
  });
});

test('MIP-CONF-611: max_entries_to_build = 2: the target is observe', async () => {
  await withGw({}, async (gw) => {
    await editRuleset(gw, mergeQueue({ max_entries_to_build: 2 }));
    assert.deepEqual([inv(gw).protections.merge_queue, inv(gw).mode], [false, 'observe']);
  });
});

test('MIP-CONF-321: a same-named check of another App with success: not enough (the required check is bound to the integration_id of the check App)', async () => {
  await withGw({}, async (gw) => {
    await editRuleset(gw, (rules) => rules.map((x) => (x.type === 'required_status_checks' ? { ...x, parameters: { ...x.parameters, required_status_checks: [{ context: 'riftseal', integration_id: gw.apps.inventory.appId }] } } : x)));
    assert.deepEqual([inv(gw).protections.required_check, inv(gw).mode], [false, 'observe']);
    assert.equal(gw.integ.enforceAllowed(), false);
  });
});

test('MIP-CONF-516: hosted enforce attempt without a merge queue (TPM store): no enforce, the receipt has enforcement: observe', { skip: SKIP }, async () => {
  await withGw({ store: 'tpm' }, async (gw) => {
    await editRuleset(gw, withoutRule('merge_queue'));
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.enforce, r.receipt.payload.get('enforcement')], ['COMMITTED', false, 'observe']);
    assert.equal(r.receipt.verifier.exitCode, 0);
  });
});

test('MIP-CONF-573: the protected branch has no force push or deletion ban (TPM store): the target is observe, the receipt is OBSERVE_ONLY', { skip: SKIP }, async () => {
  await withGw({ store: 'tpm' }, async (gw) => {
    await editRuleset(gw, (rules) => withoutRule('deletion')(withoutRule('non_fast_forward')(rules)));
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.ok(r.receipt.payload.get('claims').includes('OBSERVE_ONLY'));
    assert.ok(!r.receipt.payload.get('claims').includes('ENFORCE_ACTIVE'));
  });
});

test('MIP-CONF-214: the trailer jti or the tree_sha256 of the tree differs from the Permit: the hosted check rejects', async () => {
  await withGw({}, async (gw) => {
    const { pr } = await prWithMessage(gw, 1, (p) => `change\n\n${trailers(p, { jti: 'ab'.repeat(16) })}\n`);
    assert.match(gw.hook.audit.at(-1).detail, /is not the jti of the CodeRifts-Permit trailer/);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
  });
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const head = mergeGroup(gw, pr, { files: [...FILES, { path: 'other.js', content: 'x\n' }] });
    await deliverMergeGroup(gw, head, pr.parent);
    assert.deepEqual([lastResult(gw, 'merge_group').state, lastResult(gw, 'merge_group').reason], ['REJECTED', 'diff_mismatch']);
  });
});

test('MIP-CONF-325: hosted variant: the required check finds a tree_sha256 or Package trailer mismatch; failure', async () => {
  await withGw({}, async (gw) => {
    await prWithMessage(gw, 1, (p) => `change\n\n${trailers(p, { packageDigest: 'cd'.repeat(32) })}\n`);
    assert.match(gw.hook.audit.at(-1).detail, /CodeRifts-Package is not the Permit package_digest/);
    assert.equal(gw.mock.repo.checkRuns.get([...gw.mock.repo.checkRuns.keys()].at(-1)).conclusion, 'failure');
  });
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const head = mergeGroup(gw, pr, { files: [{ path: 'README.md', content: 'changed\n' }, FILES[1]] });
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.equal(r.ok, false);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
  });
});

test('MIP-CONF-488: malformed Permit-Proof trailer in the head commit (non-alphanumeric key, no empty line before the block, not base64, above 4 KiB): the required check fails', async () => {
  await withGw({}, async (gw) => {
    const cases = [
      (p) => `change\n\n${trailers(p).replace('Permit-Proof:', 'Permit_Proof:')}\n`,
      (p) => `change\n${trailers(p)}\n`,
      (p) => `change\n\n${trailers(p).replace(/Permit-Proof: .*/, 'Permit-Proof: !!not-base64!!')}\n`,
      (p) => `change\n\n${trailers(p).replace(/Permit-Proof: .*/, `Permit-Proof: ${'A'.repeat(4100)}`)}\n`,
    ];
    for (const [i, msg] of cases.entries()) {
      const { pr } = await prWithMessage(gw, i + 1, msg);
      const a = gw.hook.audit.at(-1);
      assert.equal(a.reason, 'check_rejected', `case ${i}`);
      assert.match(a.detail, /Permit-Proof/, `case ${i}`);
      assert.equal(gw.iss.audit.filter((x) => x.jti === pr.jti).length, 0, 'no activation request');
    }
  });
});

test('MIP-CONF-395: the aud is another registered consumer (the id of the self-hosted executor at the hosted App check): rejected', async () => {
  await withGw({}, async (gw) => {
    const hostedAud = gw.iss.config.aud;
    gw.iss.config.aud = 'executor:exec-test-1'; // a Permit issued for the self-hosted executor
    const pr = openPr(gw);
    gw.iss.config.aud = hostedAud;
    assert.equal(pr.permit.payload.get(3), 'executor:exec-test-1');
    await deliverPr(gw, pr);
    const a = gw.hook.audit.at(-1);
    assert.equal(a.reason, 'check_rejected');
    assert.match(a.detail, /aud is not this consumer's identifier/);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
  });
});

test('MIP-CONF-667: the reading (pull_request) check succeeds at t0, then the inventory becomes tainted; the consuming (merge_group) check reruns the full activation and rejects (activation_denied)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    assert.equal(lastResult(gw, 'pull_request').read, true);
    gw.mock.putRuleset({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), name: 'by-inventory' }, { id: gw.apps.inventory.appId, type: 'Integration' });
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent);
    const a = gw.hook.audit.at(-1);
    assert.equal(inv(gw).current(), 'tainted');
    assert.equal(a.reason, 'activation_denied');
    assert.equal(lastResult(gw, 'merge_group').ok, false);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
  });
});

test('MIP-CONF-678: hosted check with a store without TPM, the receipt carries ENFORCE_ACTIVE or a non-observe enforcement: schema error', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.equal(r.receipt.verifier.exitCode, 0, 'control: the observe receipt is accepted');
    const forged = [
      new Map([...r.receipt.payload, ['enforcement', 'required_check_post']]),
      new Map([...r.receipt.payload, ['claims', [...r.receipt.payload.get('claims').filter((c) => c !== 'OBSERVE_ONLY'), 'ENFORCE_ACTIVE']]]),
    ];
    for (const payload of forged) {
      const { bundle } = await hostedBundle(gw, pr.permit, signReceipt(payload, gw.K.executor.privateKey));
      const v = verifyBundle(bundle);
      assert.notEqual(v.exitCode, 0);
      assert.equal(v.output.receipt_verdict, 'MALFORMED');
    }
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
