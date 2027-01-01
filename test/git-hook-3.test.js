// Covers: MIP-CONF-486, MIP-CONF-542, MIP-CONF-512, MIP-CONF-487, MIP-CONF-222, MIP-CONF-370, MIP-CONF-221,
// MIP-CONF-393, MIP-CONF-445, MIP-CONF-447, MIP-CONF-446.
// Part 3 of 3 of test/git-hook.test.js (release-085-prep): Node 22 counts --test-timeout for the whole file, and under the load of
// `npm test` the one file reached it. The tests are moved unchanged, in their order; the header of the other file describes them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHAIN_REF } from '../src/executor/github-hook/permit-chain.js';
import { execFile } from 'node:child_process';
import http from 'node:http';
import { join } from 'node:path';
import { encode } from '../src/cbor.js';
import { signWith, sign as coseSign, ALG } from '../src/cose.js';
import { HOOK_CONFIG_TYP, ModeError } from '../src/git-hook/mode.js';
import { permitRepoViolations } from '../src/git-hook/install.js';
import { preparePush, push, git, gitAsync, gitEnv, REF } from './p7/hook-world.js';
import { gitHttpServer } from './p7/git-http.js';
import { githubWorld } from './p3/github-world.js';
import { M } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';
import { states, lastAudit, withWorld, rejectedWithoutConsumption } from './p7/git-hook-helpers.js';

/** HTTP GET status code (with optional Basic auth). */
function httpStatus(url, auth) {
  return new Promise((ok, fail) => {
    http.get(url, { headers: auth ? { authorization: `Basic ${Buffer.from(auth).toString('base64')}` } : {} }, (res) => { res.resume(); ok(res.statusCode); }).on('error', fail);
  });
}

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
