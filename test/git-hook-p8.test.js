// Covers: MIP-CONF-553, MIP-CONF-567, MIP-CONF-568, MIP-CONF-569, MIP-CONF-613, MIP-CONF-641, MIP-CONF-777, MIP-CONF-779,
// MIP-CONF-781, MIP-CONF-783, MIP-CONF-790.
// P8: the remaining rows of the self-hosted hook path on the P7 modules (src/git-hook/) and harness (test/p7/): the ref-line
// count rule (MIP-GIT-2), the revoked writer_epoch, the installed full mandate at the hook's consumption point (MIP-DEF-21,
// MIP-PROTO-11 (0)), CAS after the ref moved, the single-writer rule of the hook outcomes (MIP-GIT-3), and a failed ref update
// after ATTEMPTED resolved by ref read-back (MIP-GIT-4). Temporary bare repositories under os.tmpdir() only; real `git push`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { hookConformance } from '../src/git-hook/conformance.js';
import { hookWorld, preparePush, push, refOf, git, gitAsync, gitEnv, REF } from './p7/hook-world.js';
import { signAs } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');
const states = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti).map((r) => r.get('state'));
const lastAudit = (hw) => hw.service.audit.at(-1);
const FEATURE = 'refs/heads/feature';

async function withWorld(o, fn) {
  const hw = await hookWorld(o);
  try { return await fn(hw); } finally { await hw.close(); }
}

/** The whole push rejected: nonzero exit, no ref updated, and none of the given jtis consumed. */
function wholePushRejected(hw, r, jtis, parent) {
  assert.notEqual(r.code, 0, r.stderr);
  assert.equal(refOf(hw), parent, 'the protected ref is unchanged');
  assert.throws(() => git(hw, ['rev-parse', '--verify', FEATURE], { cwd: hw.work }), 'the other ref was not created either');
  for (const j of jtis) assert.deepEqual(states(hw, j), [], `${j}: no store record`);
  assert.equal(lastAudit(hw).reason, 'check_rejected');
  assert.match(lastAudit(hw).detail, /exactly one ref line/);
}

/** Counts only the issuer activation requests. */
function countActivations(hw) {
  const box = { n: 0 };
  const activate = hw.cp.activate;
  hw.cp.activate = async (m) => { box.n += 1; return activate(m); };
  return box;
}

test('MIP-CONF-553: a push with two ref lines, each covered by another Permit, the two proofs in two push options; the whole push rejected, no consumption', async () => {
  await withWorld({}, async (hw) => {
    const a = preparePush(hw);
    // MIP 1.2ap U-115: the feature ref is outside the mandate scope.branch, no Permit can be issued for it; the second Permit is also for the protected ref
    const b = preparePush(hw, { files: { 'README.md': 'feature\n' } });
    const r = await push(hw, a, { options: [`permit-proof=${a.proofB64}`, `permit-proof=${b.proofB64}`], refspec: [`${a.tip}:${REF}`, `${b.tip}:${FEATURE}`] });
    wholePushRejected(hw, r, [a.jti, b.jti], a.parent);
  });
});

test('MIP-CONF-567: two ref lines in one push with a single proof; the whole push rejected, no consumption', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    wholePushRejected(hw, await push(hw, p, { refspec: [`${p.tip}:${REF}`, `${p.tip}:${FEATURE}`] }), [p.jti], p.parent);
  });
});

test('MIP-CONF-568: several ref lines in one push, with or without `--atomic`; the whole push rejected, no consumption', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const refspec = [`${p.tip}:${REF}`, `${p.tip}:${FEATURE}`, `${p.tip}:refs/heads/third`];
    for (const extra of [['--atomic'], []]) {
      wholePushRejected(hw, await push(hw, p, { refspec, extra }), [p.jti], p.parent);
      assert.throws(() => git(hw, ['rev-parse', '--verify', 'refs/heads/third'], { cwd: hw.work }));
    }
  });
});

test('MIP-CONF-569: two ref lines, two valid proofs, the target-specific check of one ref would fail; the whole push rejected, no consumption, neither jti is consumed', async () => {
  await withWorld({}, async (hw) => {
    const good = preparePush(hw);
    const bad = preparePush(hw, { files: { 'README.md': 'feature\n' }, boundTreeSha256: new Uint8Array(32).fill(4) });
    const r = await push(hw, good, { options: [`permit-proof=${good.proofB64}`, `permit-proof=${bad.proofB64}`], refspec: [`${good.tip}:${REF}`, `${bad.tip}:${FEATURE}`] });
    wholePushRejected(hw, r, [good.jti, bad.jti], good.parent);
    // in separate pushes each Permit is still decided on its own: the good one is accepted
    assert.equal((await push(hw, good)).code, 0);
    assert.deepEqual(states(hw, good.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-613: push with 0 ref lines (the installed pre-receive with empty stdin); rejected, no consumption; the real client does not call the hook on an empty push', async () => {
  await withWorld({}, async (hw) => {
    const r = await new Promise((ok) => {
      const child = execFile(join(hw.work, 'hooks', 'pre-receive'), [], { cwd: hw.work, env: gitEnv(hw.home, { GIT_DIR: '.', GIT_PUSH_OPTION_COUNT: '0' }) }, (err, stdout, stderr) => ok({ code: err ? err.code : 0, stderr }));
      child.stdin.end('');
    });
    assert.notEqual(r.code, 0);
    assert.match(r.stderr, /0 ref lines/);
    assert.deepEqual([lastAudit(hw).reason, hw.store.disk.records.filter((x) => x.get('jti')).length], ['check_rejected', 0]);
    const before = hw.service.audit.length;
    const empty = await gitAsync(hw, ['push', '--porcelain', 'origin', `origin/main:${REF}`]);
    assert.equal(empty.code, 0);
    assert.match(empty.stdout + empty.stderr, /up to date/i);
    assert.equal(hw.service.audit.length, before, 'git does not call the hook on an empty push');
  });
});

test('MIP-CONF-641: revoked writer_epoch, valid Permit and proof, self-hosted hook; rejection without consumption, no REJECTED record in the store, the reason in the hook audit record', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    hw.iss.revokeWriterEpoch(hw.store.storeId, hw.lease().epoch);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), p.parent);
    assert.deepEqual(states(hw, p.jti), []);
    assert.equal(hw.store.disk.records.filter((x) => x.get('state') === 'REJECTED').length, 0, 'no REJECTED record in the store');
    assert.deepEqual([lastAudit(hw).reason, lastAudit(hw).jti], ['activation_denied', p.jti]);
    assert.match(hw.iss.audit.at(-1).detail, /writer_epoch/);
  });
});

test('MIP-CONF-777: the owner installs a new mandate version in full on the hook, the issuer does not advance mandate_epoch, and a Permit issued for the old mandate arrives; the hook rejects without consumption (`activation_denied`, `retry: none`), no request goes to the issuer', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const next = new Map(hw.iss.mandate.payload);
    next.set('mandate_version', next.get('mandate_version') + 1);
    const epoch = hw.iss.mandateEpoch;
    hw.service.installMandate(signAs(hw.K.owner, 'mandate', next));
    assert.equal(hw.iss.mandateEpoch, epoch, 'the issuer epoch did not advance');
    assert.notEqual(hex(hw.service.installedMandate.digest), hex(p.permit.payload.get('mandate_digest')));
    const calls = countActivations(hw);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.deepEqual(states(hw, p.jti), []);
    assert.equal(calls.n, 0, 'no issuer request');
    assert.deepEqual([hw.cp.audit.at(-1).reason, hw.cp.audit.at(-1).retry], ['activation_denied', 'none']);
    assert.equal(lastAudit(hw).reason, 'activation_denied');
    // reinstalling an older version fails (the version can only grow), and so does a mandate with a foreign signature
    assert.throws(() => hw.service.installMandate(hw.mandateBytes), (e) => e.code === 'E_MANDATE_VERSION');
    const forged = new Map(next); forged.set('mandate_version', next.get('mandate_version') + 1);
    assert.throws(() => hw.service.installMandate(signAs(hw.K.rogueOwner, 'mandate', forged)), (e) => e.code === 'E_MANDATE_SIGNATURE');
  });
});

test('MIP-CONF-779: a hook with no installed mandate, or with a configuration holding only a digest; every Permit rejected without consumption, no request goes to the issuer; after the full mandate is installed it consumes', async () => {
  await withWorld({ mandate: false }, async (hw) => {
    const calls = countActivations(hw);
    const p = preparePush(hw);
    // digest only: the consumption point has the mandate digest, the full mandate is not installed
    hw.cp.mandate = undefined;
    assert.ok(hw.cp.mandateDigest instanceof Uint8Array);
    for (let i = 0; i < 2; i += 1) {
      const r = await push(hw, p);
      assert.notEqual(r.code, 0);
      assert.match(lastAudit(hw).detail, /no full mandate is installed/);
    }
    assert.deepEqual([states(hw, p.jti), calls.n, lastAudit(hw).reason, lastAudit(hw).retry], [[], 0, 'activation_denied', 'none']);
    hw.service.installMandate(hw.mandateBytes);
    assert.equal((await push(hw, p)).code, 0);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-781: the protected branch ref moved forward after the Permit was issued, the push parent is the parent_oid; the CAS failure comes from the pre-receive check: `state: REJECTED`, `reason: cas_conflict`, E_CAS_CONFLICT with the fresh OID', async () => {
  await withWorld({}, async (hw) => {
    const parent = git(hw, ['rev-parse', 'origin/main']);
    const stale = preparePush(hw, { files: { 'README.md': 'stale\n' } });
    // after the Permit is issued the ref moves forward (another, valid push)
    const first = preparePush(hw, { parent });
    assert.equal((await push(hw, first)).code, 0);
    assert.equal(refOf(hw), first.tip);
    // non-forced push: the client stops by itself on non-fast-forward, the hook does not run, no consumption
    const nonFf = await push(hw, stale);
    assert.notEqual(nonFf.code, 0);
    assert.deepEqual(states(hw, stale.jti), []);
    // the (force) push that reaches the server: the pre-receive CAS check
    const r = await push(hw, stale, { refspec: [`+${stale.tip}:${REF}`] });
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), first.tip);
    assert.deepEqual(states(hw, stale.jti), ['REJECTED']);
    assert.equal(hw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === stale.jti)[0].get('reason'), 'cas_conflict');
    assert.match(r.stderr, new RegExp(`E_CAS_CONFLICT, fresh base OID: ${first.tip}`));
  });
});

test('MIP-CONF-783: for one jti post-receive also writes an outcome besides the target-specific pre-receive REJECTED, or post-receive writes REJECTED; conformance error (MIP-GIT-3); the hook writes neither', async () => {
  // the conformance checker flags both forbidden patterns
  assert.deepEqual(hookConformance([{ jti: 'a', hook: 'pre-receive', state: 'REJECTED', reason: 'diff_mismatch' }, { jti: 'a', hook: 'post-receive', state: 'COMMITTED' }]).map((v) => v.rule), ['MIP-GIT-3', 'MIP-GIT-3']);
  assert.match(hookConformance([{ jti: 'b', hook: 'pre-receive', state: 'ATTEMPTED' }, { jti: 'b', hook: 'post-receive', state: 'REJECTED', reason: 'cas_conflict' }])[0].detail, /post-receive wrote REJECTED/);
  assert.deepEqual(hookConformance([{ jti: 'c', hook: 'pre-receive', state: 'ATTEMPTED' }, { jti: 'c', hook: 'post-receive', state: 'COMMITTED' }]), []);
  await withWorld({}, async (hw) => {
    const rejected = preparePush(hw, { boundTreeSha256: new Uint8Array(32).fill(6) });
    assert.notEqual((await push(hw, rejected)).code, 0);
    const ok = preparePush(hw);
    assert.equal((await push(hw, ok)).code, 0);
    // fault injection: the REJECTED jti reaches post-receive as a pending outcome; post-receive does not write it
    hw.service.pending.set(rejected.jti, { ref: REF, newTip: rejected.tip, permit: rejected.permit, at: hw.now() });
    const post = await hw.service.postReceive({ stdin: `${ok.parent} ${rejected.tip} ${REF}\n`, env: { GIT_DIR: hw.work } });
    assert.deepEqual(post.results, [{ jti: rejected.jti, state: null, skipped: true }]);
    assert.deepEqual(states(hw, rejected.jti), ['REJECTED']);
    assert.deepEqual(hw.service.writes.map((w) => [w.hook, w.state]), [['pre-receive', 'REJECTED'], ['pre-receive', 'ATTEMPTED'], ['post-receive', 'COMMITTED']]);
    assert.deepEqual(hookConformance(hw.service.writes), []);
  });
});

test('MIP-CONF-790: pre-receive passes (ATTEMPTED), the ref update fails (lock); post-receive gets no line, the jti is RECONCILING (`outcome: UNCERTAIN`), the resolving mutation follows the read-back: ref not updated → REJECTED cas_conflict (E_CAS_CONFLICT, the fresh OID), ref updated → COMMITTED', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const lock = join(hw.work, 'refs', 'heads', 'main.lock');
    hw.service.faults = { afterAttempt: () => writeFileSync(lock, '') };
    const r = await push(hw, p);
    rmSync(lock, { force: true });
    hw.service.faults = null;
    assert.notEqual(r.code, 0);
    assert.match(r.stderr, /lock/i);
    assert.equal(refOf(hw), p.parent, 'the ref was not updated');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED'], 'post-receive did not run for the ref');
    assert.deepEqual(hw.service.reconcileStale(), [], 'not yet within the TTL');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    const recs = hw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === p.jti);
    assert.deepEqual([recs[1].get('state'), recs[1].get('outcome')], ['RECONCILING', 'UNCERTAIN']);
    assert.deepEqual(hw.service.resolve(p.jti, { humanResolution: true }), { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: p.parent, retry: 'human' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'REJECTED']);
  });
  // the updated-ref branch: the ref update succeeded, but the post-receive outcome is missing
  await withWorld({ hooks: ['pre-receive'] }, async (hw) => {
    const p = preparePush(hw);
    assert.equal((await push(hw, p)).code, 0);
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    assert.deepEqual(hw.service.resolve(p.jti, { humanResolution: true }), { state: 'COMMITTED' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'COMMITTED']);
    assert.deepEqual(hookConformance(hw.service.writes), []);
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
