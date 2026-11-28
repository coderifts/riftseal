// Covers: MIP-CONF-106, MIP-CONF-215, MIP-CONF-216, MIP-CONF-217, MIP-CONF-218, MIP-CONF-219, MIP-CONF-221, MIP-CONF-222,
// MIP-CONF-317, MIP-CONF-370, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446,
// MIP-CONF-447, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549.
// P7: the self-hosted git server hook path (MIP-GIT-1…14): pre-receive / post-receive installed into temporary bare repositories
// under os.tmpdir(), measured with real `git push`; the evidence travels in a push option, the hook consumes through the shared
// ConsumptionPoint, and the post-receive writes COMMITTED and the receipt. Never runs on the riftseal repository's own hooks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHAIN_REF } from '../src/executor/github-hook/permit-chain.js';
import { execFile } from 'node:child_process';
import http from 'node:http';
import { join } from 'node:path';
import { encode } from '../src/cbor.js';
import { signWith, sign as coseSign, ALG } from '../src/cose.js';
import { jtiRecord, RecordError } from '../src/store/soft/record.js';
import { HOOK_CONFIG_TYP, ModeError } from '../src/git-hook/mode.js';
import { permitRepoViolations } from '../src/git-hook/install.js';
import { LEEWAY } from '../src/issuer/constants.js';
import { hookWorld, preparePush, push, refOf, git, gitAsync, gitEnv, publishLocal, REF } from './p7/hook-world.js';
import { gitHttpServer } from './p7/git-http.js';
import { swtpmCleanup, SKIP as TPM_SKIP } from './p2a/tpm-world.js';

swtpmCleanup(); // live-6: the swtpm children of this file stop in its after hook
import { githubWorld } from './p3/github-world.js';
import { M } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const states = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti).map((r) => r.get('state'));
const recordsOf = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti);
const lastAudit = (hw) => hw.service.audit.at(-1);

async function withWorld(o, fn) {
  const hw = await hookWorld(o);
  try { return await fn(hw); } finally { await hw.close(); }
}

/** HTTP GET status code (with optional Basic auth). */
function httpStatus(url, auth) {
  return new Promise((ok, fail) => {
    http.get(url, { headers: auth ? { authorization: `Basic ${Buffer.from(auth).toString('base64')}` } : {} }, (res) => { res.resume(); ok(res.statusCode); }).on('error', fail);
  });
}

/** Measures a rejected push: nonzero exit, the ref unchanged, and no store record for the jti. */
async function rejectedWithoutConsumption(hw, p, r, kind) {
  assert.notEqual(r.code, 0, `the push is rejected: ${r.stderr}`);
  assert.equal(refOf(hw), p.parent, 'the ref is unchanged');
  assert.deepEqual(states(hw, p.jti), [], 'the jti was not consumed (no store record)');
  if (kind) assert.equal(lastAudit(hw).reason, kind);
  assert.match(r.stderr, /riftseal: push rejected/);
}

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

test('P7 2.2: the current value of the ref is not the parent_oid (CAS, MIP-GIT-13): a single REJECTED cas_conflict, the response is E_CAS_CONFLICT with the fresh base OID', async () => {
  await withWorld({}, async (hw) => {
    const first = preparePush(hw);
    assert.equal((await push(hw, first)).code, 0);
    // the second Permit is still for the old base OID, the ref has moved forward meanwhile; the head commit builds on the old base (force push)
    const stale = preparePush(hw, { parent: first.parent, files: { 'README.md': 'x\n' } });
    const r = await push(hw, stale, { refspec: [`+${stale.tip}:${REF}`] });
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), first.tip);
    assert.deepEqual(states(hw, stale.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, stale.jti)[0].get('reason'), 'cas_conflict');
    assert.match(r.stderr, new RegExp(`E_CAS_CONFLICT, fresh base OID: ${first.tip}`));
  });
});

test('P7 2.2: rejection without a trailer, with a malformed trailer, with a Permit not found on the chain, on deleting the protected ref and for a refs/coderifts/* ref or a branch with the chain ref name (U-187) written to the work repo; no consumption, `check_rejected`', async () => {
  await withWorld({}, async (hw) => {
    const noTrailer = preparePush(hw, { trailers: 'Signed-off-by: x <x@x>' });
    await rejectedWithoutConsumption(hw, noTrailer, await push(hw, noTrailer), 'check_rejected');
    const badHex = preparePush(hw);
    const p2 = preparePush(hw, { trailers: `CodeRifts-Permit: ${badHex.jti.toUpperCase()}\nCodeRifts-Package: ${hex(badHex.sealed.digest)}` });
    await rejectedWithoutConsumption(hw, p2, await push(hw, p2), 'check_rejected');
    const unpublished = preparePush(hw, { publish: false });
    const r3 = await push(hw, unpublished);
    await rejectedWithoutConsumption(hw, unpublished, r3, 'check_rejected');
    assert.match(r3.stderr, /is not found on the chain/);
    const del = await gitAsync(hw, ['push', '--porcelain', 'origin', `:${REF}`]);
    assert.notEqual(del.code, 0);
    assert.match(del.stderr, /deleting the protected ref \(.*\) is forbidden/);
    const reserved = await gitAsync(hw, ['push', '--porcelain', 'origin', `HEAD:refs/coderifts/permits`]);
    assert.notEqual(reserved.code, 0);
    // U-187: the chain ref is the branch refs/heads/coderifts/permits of the Permit repo; the work repo holds no branch of that name
    const chainBranch = await gitAsync(hw, ['push', '--porcelain', 'origin', `HEAD:${CHAIN_REF}`]);
    assert.notEqual(chainBranch.code, 0);
    assert.match(chainBranch.stderr, /refs\/heads\/coderifts\/permits cannot exist in the work repo: it is the chain ref of the Permit repo/);
    assert.deepEqual(hw.service.audit.map((a) => a.reason), Array(6).fill('check_rejected'));
    // malformed chain element (two parents): the hook rejects with check_rejected, not with a generic error; the chain ref does not accept a force push
    const head = git(hw, ['rev-parse', CHAIN_REF], { cwd: hw.permits });
    const empty = git(hw, ['mktree'], { cwd: hw.permits, input: '' });
    const bad = git(hw, ['commit-tree', empty, '-p', head, '-p', head, '-m', 'bad'], { cwd: hw.permits });
    git(hw, ['update-ref', CHAIN_REF, bad, head], { cwd: hw.permits });
    const afterBad = preparePush(hw, { publish: false });
    const rb = await push(hw, afterBad);
    await rejectedWithoutConsumption(hw, afterBad, rb, 'check_rejected');
    assert.match(rb.stderr, /the Permit chain is malformed/);
    const forcePermits = await gitAsync(hw, ['push', '--porcelain', hw.permits, `+${head}:${CHAIN_REF}`]);
    assert.notEqual(forcePermits.code, 0, 'receive.denyNonFastForwards');
  });
});

test('MIP-CONF-317: a Permit with a forged signature and the jti of a legitimate Permit (published on the chain before the legitimate one); the hook rejects, the jti is not consumed, and the legitimate Permit consumes afterwards', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { publish: false });
    const forged = signWith({ alg: -9, kid: hw.K.issuer.kid, typ: 'application/vnd.riftseal.permit.v1+cwt', payload: encode(p.permit.payload) }, hw.K.issuer2.signRaw);
    publishLocal(hw, { permitBytes: forged, packagePayload: p.sealed.pkg });
    const r = await push(hw, p);
    await rejectedWithoutConsumption(hw, p, r, 'activation_denied');
    publishLocal(hw, { permitBytes: p.permit.bytes, packagePayload: p.sealed.pkg });
    const ok = await push(hw, p);
    assert.equal(ok.code, 0, ok.stderr);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-389: a Permit with a foreign `aud` and a legitimate jti (the Permit is for another consumer); the hook rejects (`activation_denied`), and the jti is not consumed', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const own = hw.service.aud;
    hw.service.aud = 'git-hook:other-server';
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.match(lastAudit(hw).detail, /aud/);
    hw.service.aud = own;
    assert.equal((await push(hw, p)).code, 0, 'on its own consumer the jti can still be consumed');
  });
});

test('MIP-CONF-390: an expired Permit with a legitimate jti (the hook variant); the hook rejects, and the jti is not consumed', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    hw.clock.t = p.permit.payload.get(4) + LEEWAY + 1;
    const r = await push(hw, p);
    await rejectedWithoutConsumption(hw, p, r, 'activation_denied');
    assert.equal(hw.iss.audit.at(-1).detail, 'expired Permit');
  });
});

test('MIP-CONF-391: a proof made with a foreign `cnf` key (proof of possession fails) with a legitimate jti; the hook rejects, and the jti is not consumed', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceKey: hw.K.approver1.privateKey });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.notEqual(hw.K.approver1.kid, hw.K.executor.kid);
  });
});

test('MIP-CONF-392: a stolen Permit copy without proof of possession, with a wrong tree: no consumption (`cnf` fails before consumption, the tree check is not reached)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceKey: hw.K.approver1.privateKey, boundTreeSha256: new Uint8Array(32).fill(3) });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.doesNotMatch(lastAudit(hw).detail, /tree_sha256/);
  });
});

test('MIP-CONF-485: valid Permit, but the proof arrives without a push option (including with `receive.advertisePushOptions = false`, without GIT_PUSH_OPTION_COUNT); the hook rejects, the jti is not consumed', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [] }), 'activation_denied');
    assert.match(lastAudit(hw).detail, /push option/);
  });
  await withWorld({ advertisePushOptions: false }, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [] }), 'activation_denied');
    // with a push option the client stops by itself: the server does not advertise the capability
    const withOption = await push(hw, p);
    assert.notEqual(withOption.code, 0);
    assert.match(withOption.stderr, /push options/i);
    assert.deepEqual(states(hw, p.jti), []);
  });
});

test('P7 2.4: push option: an unknown option and two proof options are rejected (`check_rejected`), no consumption; the MIP does not fix the key name or the unknown option (1.2ap)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [`permit-proof=${p.proofB64}`, 'ci.skip'] }), 'check_rejected');
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [`permit-proof=${p.proofB64}`, `permit-proof=${p.proofB64}`] }), 'check_rejected');
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: ['permit-proof=@@@'] }), 'check_rejected');
    assert.equal((await push(hw, p)).code, 0, 'accepted with a single permit-proof option');
  });
});

test('MIP-CONF-486: a proof made for the `parent_oid ‖ new_tip_oid` tuple of another push in a push option; rejected, the jti is not consumed', async () => {
  await withWorld({}, async (hw) => {
    const other = preparePush(hw, { files: { 'README.md': 'other\n' } });
    const p = preparePush(hw, { nonceTip: other.tip });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.match(hw.iss.audit.at(-1).detail, /parent_oid ‖ new_tip_oid/);
  });
});

test('MIP-CONF-542: the target_scope_hash of the push option proof was made for another target_scope; the hook rejects at the local match, without consumption or an issuer request', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceScope: new Map([...hw.targetScope, ['ref', 'refs/heads/release']]) });
    let calls = 0;
    const activate = hw.cp.activate;
    hw.cp.activate = async (m) => { calls += 1; return activate(m); };
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.equal(calls, 0, 'no issuer request');
    assert.equal(hw.cp.audit.at(-1).reason, 'activation_denied');
  });
});

test('MIP-CONF-512: a push with two ref lines, the Permit target_scope.ref covers only one; the whole push rejected, no consumption', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p, { refspec: [`${p.tip}:${REF}`, `${p.tip}:refs/heads/feature`] });
    await rejectedWithoutConsumption(hw, p, r, 'check_rejected');
    assert.throws(() => git(hw, ['rev-parse', '--verify', 'refs/heads/feature'], { cwd: hw.work }), 'the other ref was not updated either');
    assert.match(lastAudit(hw).detail, /exactly one ref line/);
  });
});

/** Direct call of the installed pre-receive hook with the git environment (the push certificate nonce statuses, MIP-GIT-2). */
function runHook(hw, line, env) {
  return new Promise((ok) => {
    const child = execFile(join(hw.work, 'hooks', 'pre-receive'), [], { cwd: hw.work, env: gitEnv(hw.home, { GIT_DIR: '.', GIT_PUSH_OPTION_COUNT: '0', ...env }) }, (err, stdout, stderr) => ok({ code: err ? err.code : 0, stderr }));
    child.stdin.end(`${line}\n`);
  });
}

test('MIP-CONF-487: the server requests a push certificate, and GIT_PUSH_CERT_NONCE_STATUS is UNSOLICITED, MISSING, BAD or SLOP (one case per value); rejected, no consumption', async () => {
  await withWorld({ signedPush: true, certNonceSeed: 'riftseal-test-seed' }, async (hw) => {
    const p = preparePush(hw);
    const line = `${p.parent} ${p.tip} ${REF}`;
    for (const status of ['UNSOLICITED', 'MISSING', 'BAD', 'SLOP']) {
      const r = await runHook(hw, line, { GIT_PUSH_CERT: '0'.repeat(40), GIT_PUSH_CERT_NONCE_STATUS: status });
      assert.notEqual(r.code, 0, status);
      assert.match(r.stderr, new RegExp(`nonce status is ${status}, not OK`), status);
      assert.equal(lastAudit(hw).reason, 'check_rejected');
    }
    // with OK it passes the certificate gate (the head commit is not on the server here: the next check stops)
    const okStatus = await runHook(hw, line, { GIT_PUSH_CERT: '0'.repeat(40), GIT_PUSH_CERT_NONCE_STATUS: 'OK' });
    assert.doesNotMatch(okStatus.stderr, /nonce status/);
    // a real unsigned push to a server that requests the certificate: the nonce status is missing, rejected
    const r = await push(hw, p);
    await rejectedWithoutConsumption(hw, p, r, 'check_rejected');
    assert.deepEqual(states(hw, p.jti), []);
  });
});

test('MIP-CONF-222: unsigned observe → enforce switch (raw setting or unsigned object); rejected, the mode does not change', async () => {
  await withWorld({ mode: { mode: 'observe', configVersion: 0 } }, async (hw) => {
    const payload = encode(M([[6, hw.now()], ['mode', 'enforce'], ['ref', REF], ['config_version', 1]]));
    assert.throws(() => hw.service.setMode({ mode: 'enforce' }), ModeError);
    assert.throws(() => hw.service.setMode(payload), ModeError, 'the raw CBOR payload is not a signed object');
    assert.deepEqual(hw.service.mode, { mode: 'observe', configVersion: 0 });
  });
});

test('MIP-CONF-370: observe → enforce switch signed by a non-owner (executor) key; rejected; the owner-signed switch is accepted, the replayed one is not', async () => {
  await withWorld({ mode: { mode: 'observe', configVersion: 0 } }, async (hw) => {
    const change = (v, k = hw.K.owner, mode = 'enforce') => signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: HOOK_CONFIG_TYP, payload: encode(M([[6, hw.now()], ['mode', mode], ['ref', REF], ['config_version', v]])) }, k.signRaw);
    assert.throws(() => hw.service.setMode(change(1, hw.K.executor)), /does not verify with an owner key/);
    assert.throws(() => hw.service.setMode(coseSign({ alg: ALG.ESP256, typ: HOOK_CONFIG_TYP, payload: encode(M([['mode', 'enforce'], ['ref', REF], ['config_version', 1]])) }, hw.K.executor.privateKey)), ModeError);
    assert.equal(hw.service.mode.mode, 'observe');
    const ok = change(1);
    assert.deepEqual(hw.service.setMode(ok), { mode: 'enforce', configVersion: 1 });
    assert.throws(() => hw.service.setMode(ok), /does not increase/, 'replay');
  });
});

test('MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-447: on the work repo `refs/coderifts/*` gives 0 matches (over the git protocol, also with an explicit fetch), the Permit repo and the executor mirror give 401 / 403 to the sandbox identity, the OID-based fetch of the Permit object fails on the work repo', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    assert.equal((await push(hw, p)).code, 0);
    const permitOid = git(hw, ['rev-parse', CHAIN_REF], { cwd: hw.permits });
    const srv = await gitHttpServer({ root: hw.home, repos: { 'work.git': { auth: null }, 'permits.git': { auth: 'executor:s3cret' } }, mirror: { auth: 'executor:s3cret' } });
    try {
      const sandbox = (args) => gitAsync(hw, args, { cwd: hw.home, env: { GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '/usr/bin/false' } });
      // 221: on the work repo refs/coderifts/* gives 0 matches over the git protocol
      const ls = await sandbox(['ls-remote', srv.url('work.git'), 'refs/coderifts/*']);
      assert.deepEqual([ls.code, ls.stdout.trim()], [0, '']);
      const all = await sandbox(['ls-remote', srv.url('work.git')]);
      assert.ok(all.stdout.includes('refs/heads/main') && !all.stdout.includes('refs/coderifts') && !all.stdout.includes(CHAIN_REF));
      // 221 / 393: the Permit repo gives the sandbox identity 401 without authentication, 403 with another identity
      const refsUrl = `${srv.url('permits.git')}/info/refs?service=git-upload-pack`;
      assert.equal(await httpStatus(refsUrl), 401);
      assert.equal(await httpStatus(refsUrl, 'sandbox:x'), 403);
      // 393: explicit fetch from the sandbox
      const fetchPermits = await sandbox(['-C', hw.wc, 'fetch', srv.url('permits.git'), `${CHAIN_REF}:refs/x`]);
      assert.notEqual(fetchPermits.code, 0);
      assert.match(fetchPermits.stderr, /could not read Username/);
      assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
      const fetchWork = await sandbox(['-C', hw.wc, 'fetch', srv.url('work.git'), `${CHAIN_REF}:refs/x`]);
      assert.notEqual(fetchWork.code, 0);
      assert.match(fetchWork.stderr, /couldn't find remote ref/);
      // 445: OID-based fetch of a Permit object on the work repo: the object is not in the work repo
      const byOid = await sandbox(['-C', hw.wc, 'fetch', srv.url('work.git'), permitOid]);
      assert.notEqual(byOid.code, 0);
      assert.throws(() => git(hw, ['cat-file', '-e', permitOid], { cwd: hw.work }));
      // with the executor identity the Permit repo is readable (the 401 means missing authentication, not a missing repo)
      assert.equal(await httpStatus(refsUrl, 'executor:s3cret'), 200);
      // 447: the executor mirror from the sandbox
      assert.equal(await httpStatus(srv.url('mirror')), 401);
      assert.equal(await httpStatus(srv.url('mirror'), 'sandbox:x'), 403);
      // MIP-GIT-8: on the Permit repo all three forms of the OID-based want are forbidden
      assert.deepEqual(permitRepoViolations(hw.permits), []);
    } finally { await srv.close(); }
  });
});

test('MIP-CONF-446: REST matching-refs for `refs/coderifts/` on a public work repo; empty (hosted path, mock GitHub)', async () => {
  const gw = await githubWorld({});
  try {
    const r = await gw.gh.check.call('GET', '/repos/o/r/git/matching-refs/coderifts/');
    assert.deepEqual([r.status, r.body], [200, []]);
    // U-187: the chain ref is a branch of the separate repo; the work repo has no branch of that name
    const work = await gw.gh.check.call('GET', `/repos/o/r/git/matching-refs/${CHAIN_REF.replace(/^refs\//, '')}`);
    assert.deepEqual([work.status, work.body], [200, []]);
    const chain = await gw.gh.check.call('GET', `/repos/o/r-permits/git/matching-refs/${CHAIN_REF.replace(/^refs\//, '')}`);
    assert.equal(chain.status, 200, 'the chain lives in the separate repo');
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
