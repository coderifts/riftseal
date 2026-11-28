// Covers: MIP-CONF-865 (the consumption part; the preflight part is in github-runner.test.js); agent-auth-2a (D5, MIP-GIT-23): the
// writer count outside the executor at the moment of consumption. A writer that appears between the issuance and the consumption:
// in observe (the software store) the consuming check refuses the consumption by name (E_INVENTORY_WRITERS) and nothing is
// consumed; with an attesting store (the enforce path) the consumption goes on, the receipt carries no INVENTORY_CLEAN, and the
// check run summary names the writers. Without a writer the receipt carries INVENTORY_CLEAN as before. A tainted or unknown
// inventory alone is not refused (MIP-CONF-624 stays). The claim pair (MIP-OBJ-41): an enforced receipt keeps ENFORCE_ACTIVE without
// INVENTORY_CLEAN (writers, or an unread count); the receipt-shape tests below run without swtpm, the attesting-store world tests
// need swtpm (no attesting store without a TPM exists in the world: a software head is refused for one, MIP-CONF-661) and are not
// skipped under CI (the CI job sets CI; there a missing swtpm fails them instead of skipping them).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, raw, addPrApp } from './p3/github-world.js';
import { swtpmCleanup, SKIP, SWTPM } from './p2a/tpm-world.js';
import { observeReceiptPayload } from '../src/executor/receipt.js';
import { hostedReceiptPayload } from '../src/executor/github-hook/receipt.js';
import { receiptIssues } from '../src/verifier/receipt.js';
import { digest } from '../src/digest.js';
import { boundedAfter } from './bounded-after.js';

swtpmCleanup(); // live-6: the swtpm children of this file stop in its after hook

// the attesting-store tests: skipped only outside CI without swtpm (the skip is then named in the run's output)
const TPM = { skip: SKIP && !process.env.CI ? SKIP : false };
const pairOf = (claims) => claims.filter((c) => c === 'ENFORCE_ACTIVE' || c === 'OBSERVE_ONLY');
const INTRUDER = { login: 'intruder', role_name: 'write', permissions: { admin: false, maintain: false, push: true, triage: true, pull: true } };
const runOn = (gw, sha) => [...gw.mock.repo.checkRuns.values()].filter((r) => r.head_sha === sha && r.name === 'riftseal').at(-1);

/** The PR (its reading check), then an optional writer, then the merge group's consuming check. */
async function consume(gw, { writer = false } = {}) {
  const pr = openPr(gw);
  assert.equal(JSON.parse((await deliverPr(gw, pr)).body).result.ok, true, 'the reading check passes before the writer appears');
  if (writer) gw.mock.repo.collaborators.push(INTRUDER);
  const head = mergeGroup(gw, pr);
  const res = JSON.parse((await deliverMergeGroup(gw, head, pr.parent)).body);
  return { pr, head, res, final: gw.hook.observer.resultOfHead(head) };
}

test('MIP-CONF-865 observe: a writer outside the executor that appears between the issuance and the consumption refuses the consumption by name (E_INVENTORY_WRITERS); nothing is consumed', async () => {
  const gw = await githubWorld();
  try {
    const { pr, head, res } = await consume(gw, { writer: true });
    assert.equal(res.result.ok, false);
    const run = runOn(gw, head);
    assert.equal(run.conclusion, 'failure');
    assert.equal(run.output.summary, 'E_INVENTORY_WRITERS: 1 writer(s) outside the executor at consumption (collaborator:intruder); observe consumes only with none (MIP-GIT-23)');
    assert.equal(gw.cp.store.recordOf(raw(pr.jti)), null, 'no consume record: the Permit was not activated');
    assert.deepEqual([gw.hook.audit.at(-1).reason, gw.hook.audit.at(-1).jti], ['check_rejected', pr.jti]);
  } finally { await gw.close(); }
});

test('MIP-CONF-865 enforce: with an attesting store the consumption goes on with a writer; the receipt carries ENFORCE_ACTIVE without INVENTORY_CLEAN (verifier exit 0), the check run summary names the writers', TPM, async () => {
  assert.ok(SWTPM, 'swtpm is required here under CI');
  const gw = await githubWorld({ store: 'tpm' });
  try {
    const { head, final } = await consume(gw, { writer: true });
    assert.equal(final?.state, 'COMMITTED');
    const claims = final.receipt.payload.get('claims');
    assert.equal(claims.includes('INVENTORY_CLEAN'), false, claims.join(', '));
    assert.equal(final.receipt.payload.get('enforcement'), 'required_check_post');
    assert.deepEqual(pairOf(claims), ['ENFORCE_ACTIVE'], 'exactly one of the pair (MIP-OBJ-41)');
    assert.equal(final.receipt.verifier.exitCode, 0, JSON.stringify(final.receipt.verifier.output).slice(0, 600));
    assert.equal(final.receipt.payload.get('inventory_state_at_consumption'), 'clean', 'the state is the two reads\' agreement; the count is apart');
    // the summary of the activation names them, and so does the summary the observer patches in once the transition is observed
    assert.ok(runOn(gw, head).output.summary.includes('1 writer(s) outside the executor at consumption (collaborator:intruder): the receipt carries no INVENTORY_CLEAN (MIP-GIT-23)'), runOn(gw, head).output.summary);
  } finally { await gw.close(); }
});

test('agent-auth-2a control: without a writer the receipt carries INVENTORY_CLEAN in observe and with an attesting store; schema-3: the receipt carries the measured count 0', async () => {
  for (const store of TPM.skip ? ['soft'] : ['soft', 'tpm']) {
    const gw = await githubWorld({ store });
    try {
      const { final } = await consume(gw);
      assert.equal(final?.state, 'COMMITTED', store);
      assert.ok(final.receipt.payload.get('claims').includes('INVENTORY_CLEAN'), store);
      assert.deepEqual(pairOf(final.receipt.payload.get('claims')), [store === 'tpm' ? 'ENFORCE_ACTIVE' : 'OBSERVE_ONLY'], store);
      // schema-3 (1.2as U-198): the measured count is the receipt field (0 here); before 1.2as the receipt carried no such field
      assert.equal(final.receipt.payload.get('writers_outside_executor_at_consumption'), 0, 'the measured writer count in the receipt');
      assert.equal(final.receipt.verifier.exitCode, 0, store);
    } finally { await gw.close(); }
  }
});

test('agent-auth-2a enforce (TPM store, swtpm): an unread writer count at consumption (null) keeps ENFORCE_ACTIVE without INVENTORY_CLEAN, verifier exit 0', TPM, async () => {
  assert.ok(SWTPM, 'swtpm is required here under CI');
  const gw = await githubWorld({ store: 'tpm' });
  try {
    // on the hosted path a failed read also makes the state unknown (and the receipt observe); this isolates the count: the state
    // reads clean, the count is null
    gw.integ.writersAtConsumption = () => ({ count: null, keys: [] });
    const { final } = await consume(gw);
    assert.equal(final?.state, 'COMMITTED');
    const claims = final.receipt.payload.get('claims');
    assert.equal(final.receipt.payload.get('enforcement'), 'required_check_post');
    assert.equal(claims.includes('INVENTORY_CLEAN'), false, claims.join(', '));
    assert.deepEqual(pairOf(claims), ['ENFORCE_ACTIVE']);
    assert.equal(final.receipt.verifier.exitCode, 0, JSON.stringify(final.receipt.verifier.output).slice(0, 600));
  } finally { await gw.close(); }
});

test('agent-auth-2a the receipt shape without swtpm: an enforced hosted receipt with writers (1), an unread count (null) or none (0) has exactly one of ENFORCE_ACTIVE / OBSERVE_ONLY, INVENTORY_CLEAN only with 0, and no receipt issue (MIP-OBJ-41; schema-3: a path that does not count writes null)', async () => {
  const gw = await githubWorld();
  try {
    const { pr } = await consume(gw);
    const base = {
      permit: pr.permit.payload, outcome: 'TRANSITION_OBSERVED', iat: gw.now(), displayDigest: new Uint8Array(32), workloadId: 'w', keyStatusSnapshotId: 'k',
      storeId: 'tpm-store-1', writerEpoch: 1, timeErrorBound: 120, maxTimeErrorBound: gw.iss.policy.payload.get('max_time_error_bound'), inventoryAtConsumption: 'clean',
      receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest: digest('input', new TextEncoder().encode('attest')),
      enforcement: 'required_check_post', prCount: 1, newTipOid: new Uint8Array(20).fill(0xb2), observedVia: 'push',
    };
    // the permit of the soft world says observe; the enforced shape is judged against the same permit with enforcement set
    const permit = new Map([...pr.permit.payload, ['enforcement', 'required_check_post']]);
    for (const [writers, clean] of [[1, false], [null, false], [0, true]]) {
      const r = hostedReceiptPayload({ ...base, permit, writersOutsideExecutor: writers });
      const claims = r.get('claims');
      assert.deepEqual(pairOf(claims), ['ENFORCE_ACTIVE'], String(writers));
      assert.equal(claims.includes('INVENTORY_CLEAN'), clean, String(writers));
      assert.deepEqual(receiptIssues(r, permit, { policy: gw.iss.policy.payload }).map((i) => i.code ?? i), [], String(writers));
    }
    // the observe shape: null and a positive count give no INVENTORY_CLEAN, only 0 does; schema-3 (1.2as U-198): a path that does not
    // count (undefined) writes null into the receipt field, so it gives none either (before 1.2as it did)
    for (const [writers, clean] of [[null, false], [2, false], [0, true], [undefined, false]]) {
      const claims = observeReceiptPayload({ ...base, permit: pr.permit.payload, writersOutsideExecutor: writers }).get('claims');
      assert.equal(claims.includes('INVENTORY_CLEAN'), clean, String(writers));
      assert.deepEqual(pairOf(claims), ['OBSERVE_ONLY'], String(writers));
    }
  } finally { await gw.close(); }
});

test('agent-auth-2a the hosted consumption path gives the receipt writer a number or null, never undefined: a readable inventory gives the measured count; an inventory App down at consumption writes no receipt at all (the issuer denies the activation of an unknown inventory); a null count gives no INVENTORY_CLEAN', async () => {
  for (const kind of ['readable', 'down', 'null']) {
    const gw = await githubWorld();
    try {
      const seen = [];
      const write = gw.hook.observer.writeReceipt;
      gw.hook.observer.writeReceipt = (x) => { seen.push(x.writers); return write(x); };
      const pr = openPr(gw);
      assert.equal(JSON.parse((await deliverPr(gw, pr)).body).result.ok, true);
      if (kind === 'down') gw.mock.installations.get(gw.apps.inventory.installationId).down = true;
      // the count alone unread (a refresh that fails also makes the state unknown, so this is the only way a null reaches a receipt)
      if (kind === 'null') gw.integ.writersAtConsumption = () => ({ count: null, keys: [] });
      const head = mergeGroup(gw, pr);
      await deliverMergeGroup(gw, head, pr.parent);
      const final = gw.hook.observer.resultOfHead(head);
      if (kind === 'down') {
        assert.equal(final ?? null, null, 'nothing consumed');
        assert.deepEqual(seen, [], 'no receipt written');
        assert.equal(gw.cp.store.recordOf(raw(pr.jti)), null);
        assert.match(runOn(gw, head).output.summary, /^activation rejected: activation_denied/);
        continue;
      }
      assert.equal(final?.state, 'COMMITTED', kind);
      assert.deepEqual(seen, [kind === 'readable' ? 0 : null], kind);
      const claims = final.receipt.payload.get('claims');
      assert.equal(claims.includes('INVENTORY_CLEAN'), kind === 'readable', claims.join(', '));
      assert.deepEqual(pairOf(claims), ['OBSERVE_ONLY'], kind);
      assert.equal(final.receipt.verifier.exitCode, 0, kind);
    } finally { await gw.close(); }
  }
});

test('agent-auth-2a the world integration counts the executor PR App as one of the deployment Apps: after addPrApp a merge through gw.hook has zero writers, consumed in observe with INVENTORY_CLEAN; a foreign App with the same permissions is a writer (control)', async () => {
  for (const foreign of [false, true]) {
    const gw = await githubWorld();
    try {
      const perms = { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' };
      if (foreign) gw.mock.addApp('foreign', { appId: 990201, installationId: 990211, publicKey: gw.apps.check.publicKey, slug: 'foreign-app', permissions: perms, events: [], repos: ['o/r'] });
      else addPrApp(gw);
      const { head, res, final } = await consume(gw);
      assert.equal(gw.integ.inventory.writers, foreign ? 1 : 0, gw.integ.inventory.writerList.join(', '));
      if (foreign) {
        assert.equal(res.result.ok, false);
        assert.match(runOn(gw, head).output.summary, /^E_INVENTORY_WRITERS: 1 writer\(s\) outside the executor at consumption \(app:/);
      } else {
        assert.equal(final?.state, 'COMMITTED');
        assert.equal(final.receipt.payload.get('enforcement'), 'observe');
        assert.ok(final.receipt.payload.get('claims').includes('INVENTORY_CLEAN'));
      }
    } finally { await gw.close(); }
  }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
