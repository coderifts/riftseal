// Covers: MIP-CONF-106, MIP-CONF-215, MIP-CONF-216, MIP-CONF-217, MIP-CONF-218, MIP-CONF-219, MIP-CONF-513, MIP-CONF-549; the
// other rows of the hook path are in test/git-hook-2.test.js and test/git-hook-3.test.js.
// P7: the self-hosted git server hook path (MIP-GIT-1…14): pre-receive / post-receive installed into temporary bare repositories
// under os.tmpdir(), measured with real `git push`; the evidence travels in a push option, the hook consumes through the shared
// ConsumptionPoint, and the post-receive writes COMMITTED and the receipt. Never runs on the riftseal repository's own hooks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode } from '../src/cbor.js';
import { signWith } from '../src/cose.js';
import { jtiRecord, RecordError } from '../src/store/soft/record.js';
import { HOOK_CONFIG_TYP } from '../src/git-hook/mode.js';
import { preparePush, push, refOf, git, REF } from './p7/hook-world.js';
import { swtpmCleanup, SKIP as TPM_SKIP } from './p2a/tpm-world.js';
import { M } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';
import { hex, states, recordsOf, lastAudit, withWorld } from './p7/git-hook-helpers.js';

swtpmCleanup();

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

test('MIP-CONF-106: self-hosted push with a valid Permit and the proof in a push option: pre-receive accepts and consumes (ATTEMPTED), the post-receive outcome is COMMITTED, the receipt gives exit 0 with the verifier (soft store: observe)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(refOf(hw), p.tip);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
    assert.equal(recordsOf(hw, p.jti)[1].get('outcome'), 'TRANSITION_OBSERVED');
    const post = hw.service.lastPost[0];
    assert.deepEqual([post.state, post.enforcement, post.receipt.verifier.exitCode], ['COMMITTED', 'observe', 0]);
    assert.equal(post.receipt.payload.get('new_tip_oid'), null, 'in an observe receipt new_tip_oid is null');
    // schema-3b (1.2as U-198): the hook does not count writers, so the count is null and the receipt claims no INVENTORY_CLEAN;
    // the observed transition is the push it saw
    assert.equal(post.receipt.payload.get('writers_outside_executor_at_consumption'), null);
    assert.equal(post.receipt.payload.get('claims').includes('INVENTORY_CLEAN'), false, post.receipt.payload.get('claims').join(', '));
    assert.deepEqual([Buffer.from(post.receipt.payload.get('observed_tip_oid')).toString('hex'), post.receipt.payload.get('observed_via')], [p.tip, 'push']);
    assert.deepEqual(hw.service.audit, []);
    // MIP-GIT-1: the hook store is the only consume store; the same Permit does not consume a second time
    const again = await push(hw, p, { refspec: [`${p.tip}:refs/heads/other`] });
    assert.equal(again.code, 0, 'unprotected ref: the hook does not consume');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-106: with a TPM store the receipt has `enforcement: server_hook` with the new_tip_oid (issuer_verified by the read-back of the issuer itself), the verifier exits 0; after an owner switch to observe the receipt is observe (MIP-GIT-6, MIP-GIT-14)', { skip: TPM_SKIP }, async () => {
  await withWorld({ store: 'tpm' }, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.equal(r.code, 0, r.stderr);
    const post = hw.service.lastPost[0];
    assert.deepEqual([post.state, post.enforcement, post.receipt.verifier.exitCode, post.receipt.verified], ['COMMITTED', 'server_hook', 0, true], JSON.stringify(post.receipt.verifier.output));
    assert.equal(hex(post.receipt.payload.get('new_tip_oid')), p.tip);
    hw.service.setMode(signWith({ alg: hw.K.owner.doc.jwk.kty === 'EC' ? -9 : -19, kid: hw.K.owner.kid, typ: HOOK_CONFIG_TYP, payload: encode(M([[6, hw.now()], ['mode', 'observe'], ['ref', REF], ['config_version', 1]])) }, hw.K.owner.signRaw));
    git(hw, ['fetch', '--quiet', 'origin']);
    const p2 = preparePush(hw, { files: { 'README.md': 'riftseal 2\n' } });
    const r2 = await push(hw, p2);
    assert.equal(r2.code, 0, r2.stderr);
    assert.deepEqual([hw.service.lastPost[0].enforcement, hw.service.lastPost[0].receipt.verifier.exitCode], ['observe', 0]);
  });
});

test('MIP-CONF-215: the push parent is not the base OID fixed in the Permit; rejected, `state: REJECTED`, `reason: diff_mismatch`', async () => {
  await withWorld({}, async (hw) => {
    const parent = git(hw, ['rev-parse', 'origin/main']);
    const stray = git(hw, ['commit-tree', git(hw, ['rev-parse', `${parent}^{tree}`]), '-p', parent, '-m', 'stray']);
    const p = preparePush(hw, { parents: [stray] });
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), parent);
    assert.deepEqual(states(hw, p.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch');
    assert.match(r.stderr, /state: REJECTED, reason: diff_mismatch/);
  });
});

test('MIP-CONF-216: two trees with the same OID and different tree_sha256 (the hook computes from the blob bytes, not from the OID); rejected, diff_mismatch', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const victim = git(hw, ['rev-parse', `${p.tip}:src/app.js`]);
    // SHA-1 collision simulation: on the server the same blob OID gives other bytes
    hw.service.faults = { git: { blob: (oid, b) => (oid === victim ? new TextEncoder().encode('export const x = 2;\n') : b) } };
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(git(hw, ['rev-parse', `${p.tip}^{tree}`]), p.tree, 'the tree OID is the same');
    assert.deepEqual(states(hw, p.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch');
    assert.match(r.stderr, /tree_sha256/);
  });
});

test('MIP-CONF-217: the hook rejects the push of a Permit with valid signature, aud and time on the digest, tree or parent OID check; the jti is consumed (REJECTED record, and the Permit cannot be reused)', async () => {
  await withWorld({}, async (hw) => {
    const cases = {
      tree: (h) => preparePush(h, { boundTreeSha256: new Uint8Array(32).fill(7) }),
      digest: (h) => preparePush(h, { boundParent: 'f'.repeat(40) }),
      'parent OID': (h) => { const parent = git(h, ['rev-parse', 'origin/main']); return preparePush(h, { parents: [parent, git(h, ['commit-tree', git(h, ['rev-parse', `${parent}^{tree}`]), '-m', 'other root'])] }); },
    };
    for (const [name, mk] of Object.entries(cases)) {
      const p = mk(hw);
      const r = await push(hw, p);
      assert.notEqual(r.code, 0, name);
      assert.deepEqual(states(hw, p.jti), ['REJECTED'], name);
      assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch', name);
      const again = await push(hw, p);
      assert.notEqual(again.code, 0, `${name}: the jti is consumed`);
      assert.deepEqual(states(hw, p.jti), ['REJECTED'], `${name}: no second record`);
      assert.equal(lastAudit(hw).reason, 'activation_denied');
    }
    assert.equal(refOf(hw), git(hw, ['rev-parse', 'origin/main']));
  });
});

test('MIP-CONF-549: in the hook, with a valid Permit and proof, the tree fails: a single atomic `state: REJECTED` write with `attempted_at` and diff_mismatch (no ATTEMPTED), the jti cannot be reused, and a REJECTED record without `attempted_at` is a schema error', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { boundTreeSha256: new Uint8Array(32).fill(9) });
    const before = hw.store.disk.records.length;
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(hw.store.disk.records.length, before + 1, 'a single write');
    const [rec] = recordsOf(hw, p.jti);
    assert.deepEqual([rec.get('state'), rec.get('reason'), Number.isSafeInteger(rec.get('attempted_at'))], ['REJECTED', 'diff_mismatch', true]);
    assert.equal(rec.get('attempted_at'), hw.now());
    assert.notEqual((await push(hw, p)).code, 0, 'the jti cannot be reused');
    assert.equal(hw.store.disk.records.length, before + 1);
    assert.throws(() => jtiRecord({ jti: raw(p.jti), type: 'REJECTED', seq: 99, packageDigest: p.sealed.digest, bindingIndex: 0, writerEpoch: 1, attemptedAt: undefined, timeErrorBound: 120, reason: 'diff_mismatch' }), RecordError);
  });
});

test('MIP-CONF-513: same tree, the head commit has a foreign second parent besides the parent_oid; rejected, `state: REJECTED`, `reason: diff_mismatch`', async () => {
  await withWorld({}, async (hw) => {
    const parent = git(hw, ['rev-parse', 'origin/main']);
    const foreign = git(hw, ['commit-tree', git(hw, ['rev-parse', `${parent}^{tree}`]), '-m', 'foreign']);
    const p = preparePush(hw, { parents: [parent, foreign] });
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.deepEqual(states(hw, p.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch');
    assert.match(r.stderr, /parent list of the head commit is not \[parent_oid\]/);
  });
});

test('MIP-CONF-218: the post-receive outcome is missing: the jti stays ATTEMPTED, after the TTL RECONCILING (`outcome: UNCERTAIN`), and reading back the ref (with human resolution) gives COMMITTED; post-receive does not write REJECTED', async () => {
  await withWorld({ hooks: ['pre-receive'] }, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(refOf(hw), p.tip, 'the ref was updated');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED']);
    assert.deepEqual(hw.service.reconcileStale(), [], 'no closing within the TTL');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING']);
    assert.equal(recordsOf(hw, p.jti)[1].get('outcome'), 'UNCERTAIN');
    assert.throws(() => hw.service.resolve(p.jti, { humanResolution: false }), (e) => e.code === 'E_HUMAN_REQUIRED');
    assert.deepEqual(hw.service.resolve(p.jti, { humanResolution: true }), { state: 'COMMITTED' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'COMMITTED']);
  });
});

test('MIP-CONF-219: crash between the consume store write (ATTEMPTED) and the ref update: the two steps are not one transaction; the ref was not updated, and reconciliation gives REJECTED cas_conflict with the MIP-PROTO-14 response', async () => {
  await withWorld({ faults: { crashAfterAttempt: true } }, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), p.parent, 'the ref was not updated');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED'], 'ATTEMPTED in the store, with no outcome');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    const res = hw.service.resolve(p.jti, { humanResolution: true });
    assert.deepEqual(res, { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: p.parent, retry: 'human' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[2].get('reason'), 'cas_conflict');
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
