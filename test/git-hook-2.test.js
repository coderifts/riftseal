// Covers: MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-485.
// Part 2 of 3 of test/git-hook.test.js (release-085-prep): Node 22 counts --test-timeout for the whole file, and under the load of
// `npm test` the one file reached it. The tests are moved unchanged, in their order; the header of the other file describes them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHAIN_REF } from '../src/executor/github-hook/permit-chain.js';
import { encode } from '../src/cbor.js';
import { signWith } from '../src/cose.js';
import { LEEWAY } from '../src/issuer/constants.js';
import { preparePush, push, refOf, git, gitAsync, publishLocal, REF } from './p7/hook-world.js';
import { boundedAfter } from './bounded-after.js';
import { hex, states, recordsOf, lastAudit, withWorld, rejectedWithoutConsumption } from './p7/git-hook-helpers.js';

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

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
