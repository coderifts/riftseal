// P3b, Permit delivery on the hosted path and the failure report against the mock: the chain ref (the branch CHAIN_REF, U-187) in the
// separate repo (MIP-GIT-7, MIP-GIT-8), the check reads from the chain by Permit digest; the force push ban on the chain is part of the
// inventory; the check's own rejections before activation are `check_rejected` (the 1.2ao OBJ-42 enum extension); a signed failure
// report after a failed target check (MIP-GIT-17), which the issuer files next to the receipt records and the verifier names in the
// bundle as a non-verdict field.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { digest } from '../src/digest.js';
import { publishPermit, findPermit, permitDigest, CHAIN_REF, CHAIN_FILES, indexPath } from '../src/executor/github-hook/permit-chain.js';
import { FAILURE_REPORT_TYP, FAILURE_REPORT_MIP_FIELDS, failureReportPayload, signFailureReport } from '../src/executor/github-hook/failure-report.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult, settled, FILES, CHAIN, hex, raw } from './p3/github-world.js';
import { generateKeyPairSync } from 'node:crypto';
import { boundedAfter } from './bounded-after.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

const chainCalls = (gw, appName) => gw.mock.log.filter((e) => e.installationId === gw.apps[appName].installationId && e.path.startsWith('/repos/o/r-permits/'));

test('MIP-CONF-821: chain ref: the executor appends the Permit and the package to the refs/heads/coderifts/permits chain of the separate repo; each element is a commit (permit.cose, package.cbor, previous), the elements build on each other; the check reads from the chain by Permit digest, and the consumption is COMMITTED with it', async () => {
  await withGw({}, async (gw) => {
    const pr1 = openPr(gw, { number: 1 });
    const pr2 = openPr(gw, { number: 2, domain: 'github:o/r#pr2' });
    await settled(gw);
    const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    assert.ok(head);
    assert.equal(gw.mock.repo.refs.has(CHAIN_REF), false); // no chain ref branch in the work repo (MIP-GIT-8, U-187)
    assert.equal(CHAIN_REF, 'refs/heads/coderifts/permits');
    const e2 = gw.chainRepo.commits.get(head);
    const e1 = gw.chainRepo.commits.get(e2.parents[0]);
    assert.deepEqual([e2.parents.length, e1.parents.length], [1, 0]);
    const files = (c) => Object.fromEntries(gw.chainRepo.trees.get(c.tree).map((e) => [e.path, e.content]));
    // receipt-ref-1 (1.2as U-199): the second element's tree also carries the jti index entry of the first (the head is not indexed)
    const jti1 = hex(decode(decode(new Uint8Array(files(e1)['permit.cose']))[2]).get(7));
    assert.deepEqual(Object.keys(files(e2)).sort(), [...Object.values(CHAIN_FILES), indexPath(jti1)].sort());
    assert.deepEqual(Object.keys(files(e1)).sort(), Object.values(CHAIN_FILES).sort());
    assert.deepEqual(decode(new Uint8Array(files(e2)[indexPath(jti1)])), new Map([['element', e1.sha], ['permit_digest', permitDigest(new Uint8Array(files(e1)['permit.cose']))]]));
    assert.equal(files(e2).previous.toString('utf8'), e1.sha);
    assert.equal(files(e1).previous.toString('utf8'), '');
    const digests = [e1, e2].map((c) => hex(permitDigest(new Uint8Array(files(c)['permit.cose']))));
    assert.deepEqual(digests.sort(), [hex(permitDigest(pr1.permit.bytes)), hex(permitDigest(pr2.permit.bytes))].sort());
    for (const c of [e1, e2]) {
      const pp = decode(decode(new Uint8Array(files(c)['permit.cose']))[2]);
      assert.equal(hex(digest('package-hash', new Uint8Array(files(c)['package.cbor']))), hex(pp.get('package_digest'))); // the package is the package of the Permit
    }
    // the check finds the second (older) element by walking the chain backwards
    const found = await findPermit(gw.gh.check, CHAIN, hex(permitDigest(pr1.permit.bytes)));
    assert.equal(hex(found.permitBytes), hex(pr1.permit.bytes));
    // the full path from the chain: reading check, consuming check, merge
    await deliverPr(gw, pr1);
    const h = mergeGroup(gw, pr1);
    await deliverMergeGroup(gw, h, pr1.parent);
    assert.equal(lastResult(gw, 'merge_group').state, 'COMMITTED');
    assert.equal(gw.mock.ref('refs/heads/main'), h);
    assert.ok(chainCalls(gw, 'check').every((e) => e.method === 'GET'));
    assert.ok(chainCalls(gw, 'check').some((e) => /\/git\/blobs\//.test(e.path)));
    assert.equal(gw.mock.log.filter((e) => e.installationId === gw.apps.executor.installationId && !e.path.startsWith('/repos/o/r-permits/') && e.path.startsWith('/repos/')).length, 0);
  });
});

test('MIP-CONF-822: chain ref: the publishing App of the executor writes only the chain repo (404 on the work repo), the check App only reads the chain (write 403); two parallel publications with CAS retry, both elements on the chain', async () => {
  await withGw({}, async (gw) => {
    const blob = { content: Buffer.from('x').toString('base64'), encoding: 'base64' };
    assert.equal((await gw.gh.executor.call('POST', '/repos/o/r/git/blobs', { body: blob })).status, 404);
    assert.equal((await gw.gh.executor.call('GET', '/repos/o/r/git/ref/heads/main')).status, 404);
    assert.equal((await gw.gh.check.call('POST', '/repos/o/r-permits/git/blobs', { body: blob })).status, 403);
    const a = openPr(gw, { number: 1, publish: false });
    const b = openPr(gw, { number: 2, publish: false, domain: 'github:o/r#pr2' });
    const [ra, rb] = await Promise.all([
      publishPermit(gw.gh.executor, CHAIN, { permitBytes: a.permit.bytes, packagePayload: a.sealed.pkg }),
      publishPermit(gw.gh.executor, CHAIN, { permitBytes: b.permit.bytes, packagePayload: b.sealed.pkg }),
    ]);
    assert.ok(Math.max(ra.attempts, rb.attempts) >= 2, `attempts ${ra.attempts}/${rb.attempts}`);
    for (const p of [a, b]) assert.ok(await findPermit(gw.gh.check, CHAIN, hex(permitDigest(p.permit.bytes))));
    // on the empty chain both would create the ref (POST git/refs); the loser gets 422 and retries on top of the new head
    const refWrites = [...gw.mock.calls('POST', /^\/repos\/o\/r-permits\/git\/refs$/), ...gw.mock.calls('PATCH', /^\/repos\/o\/r-permits\/git\/refs\/heads\/coderifts\/permits$/)];
    assert.equal(refWrites.filter((e) => e.status === 422).length, 1);
    assert.equal(refWrites.filter((e) => e.status === 200 || e.status === 201).length, 2);
  });
});

test('MIP-CONF-823: chain ref: the force push and deletion ban on the chain ref is part of the inventory (without it the target is observe); a non-fast-forward step of the chain ref between two inventories makes the inventory tainted; refs/coderifts/* or a chain-ref branch (U-187) in the work repo means observe', async () => {
  await withGw({ chainRuleset: false }, async (gw) => {
    assert.equal(gw.integ.inventory.current(), 'clean');
    assert.deepEqual([gw.integ.inventory.protections.chain_non_fast_forward, gw.integ.inventory.mode], [false, 'observe']);
  });
  await withGw({}, async (gw) => {
    openPr(gw, { number: 1 });
    await settled(gw);
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'clean');
    const orphan = gw.mock.addCommit({ files: [{ path: 'permit.cose', content: 'x' }, { path: 'package.cbor', content: 'y' }, { path: 'previous', content: '' }] }, gw.chainRepo);
    gw.mock.setRef(CHAIN_REF, orphan, gw.chainRepo); // force push on the chain ref (the admin in the mock)
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'tainted');
    assert.match(gw.integ.inventory.tainted.reason, /the chain ref \(refs\/heads\/coderifts\/permits\) history is not fast-forward: [0-9a-f]{40} → [0-9a-f]{40} \(diverged\)/);
  });
  await withGw({}, async (gw) => {
    openPr(gw, { number: 1 });
    await settled(gw);
    await gw.integ.inventory.refresh();
    const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    // fast-forward, but with a false `previous` field (the commit parent is the head, the file names another): the integrity walk catches it
    const bad = gw.mock.addCommit({ parents: [head], files: [{ path: 'permit.cose', content: 'x' }, { path: 'package.cbor', content: 'y' }, { path: 'previous', content: '0'.repeat(40) }] }, gw.chainRepo);
    gw.mock.setRef(CHAIN_REF, bad, gw.chainRepo);
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'tainted');
    assert.match(gw.integ.inventory.tainted.reason, /integrity is broken: the "previous" field of the chain element \([0-9a-f]{40}\) is not the commit's single parent/);
  });
  // the work repo carries a branch with the chain ref name (U-187), or a ref under refs/coderifts/: observe
  for (const ref of [CHAIN_REF, 'refs/coderifts/permits']) {
    await withGw({}, async (gw) => {
      gw.mock.setRef(ref, gw.mock.ref('refs/heads/main'));
      await gw.integ.inventory.refresh();
      assert.deepEqual([gw.integ.inventory.protections.work_repo_coderifts_refs, gw.integ.inventory.mode], [1, 'observe'], ref);
    });
  }
});

test('MIP-CONF-824, MIP-CONF-220: check_rejected: the three rejections before activation (missing trailer, foreign aud, Permit not found on the chain) are check_rejected in the OBJ-42 record; no request goes to the issuer; a rejection by the issuer stays activation_denied', async () => {
  await withGw({}, async (gw) => {
    const P = gw.mock.ref('refs/heads/main');
    const bare = gw.mock.addCommit({ parents: [P], files: FILES, message: 'no trailers\n' });
    await deliverPr(gw, { number: 5, prHead: bare, parent: P });
    const ghost = openPr(gw, { number: 6, publish: false }); // the Permit did not reach the chain
    await deliverPr(gw, ghost);
    const foreign = openPr(gw, { number: 7, domain: 'github:o/r#7' });
    gw.hook.aud = '1:2';
    await deliverPr(gw, foreign);
    gw.hook.aud = `${gw.apps.check.appId}:${gw.apps.check.installationId}`;
    assert.deepEqual(gw.hook.audit.map((a) => a.reason), ['check_rejected', 'check_rejected', 'check_rejected']);
    assert.deepEqual(gw.hook.audit.map((a) => a.detail), ['no Permit-Proof trailer (MIP-GIT-27)', 'the Permit is not found on the chain (CodeRifts-Permit-Digest, MIP-GIT-7)', `the Permit aud is not this consumer's identifier (1:2, MIP-PROTO-24)`]);
    for (const p of [ghost, foreign]) assert.equal(gw.iss.audit.filter((a) => a.jti === p.jti).length, 0);
    const revoked = openPr(gw, { number: 8, domain: 'github:o/r#8' });
    gw.iss.revoke(revoked.jti);
    await deliverPr(gw, revoked);
    assert.equal(gw.hook.audit.at(-1).reason, 'activation_denied'); // the issuer refused, not the check
    // fault injection in the test world: a source bypassing the chain returns a Permit with another jti → the check rejects
    const other = openPr(gw, { number: 9, domain: 'github:o/r#9', publish: false });
    const target = openPr(gw, { number: 10, domain: 'github:o/r#10' });
    gw.hook.faults = { permitSource: () => other.permit, packageSource: () => other.sealed.pkg };
    await deliverPr(gw, target);
    assert.deepEqual([gw.hook.audit.at(-1).reason, gw.hook.audit.at(-1).detail], ['check_rejected', 'the jti of the Permit found on the chain is not the jti of the CodeRifts-Permit trailer']);
  });
});

test('MIP-CONF-825: failure report: after a failed target check, a signed failure-report next to the REJECTED diff_mismatch leaf (the 2.1 fields and the P3b extension), its digest in the check-run output; the issuer files it next to the receipt records and revokes the jti (modelled on MIP-CONF-690)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const evil = [...FILES, { path: 'extra.js', content: 'evil\n' }];
    const head = mergeGroup(gw, pr, { files: evil });
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'diff_mismatch']);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)).get('reason'), 'diff_mismatch');
    const fr = r.failureReport;
    const opened = coseVerify(fr.bytes, gw.K.executor.publicKey, { expectedTyp: FAILURE_REPORT_TYP });
    const p = decode(opened.payload);
    for (const k of FAILURE_REPORT_MIP_FIELDS) assert.ok(p.has(k), String(k));
    assert.equal(hex(p.get(7)), pr.jti);
    assert.equal(hex(p.get('parent_oid')), pr.parent);
    assert.equal(hex(p.get('measured_head_oid')), head);
    assert.deepEqual(p.get('parents').map(hex), [pr.parent, pr.prHead]);
    assert.equal(hex(p.get('package_digest')), hex(pr.sealed.digest));
    assert.ok(p.get('expected_tree_sha256') instanceof Uint8Array && p.get('observed_tree_sha256') instanceof Uint8Array);
    assert.notEqual(hex(p.get('expected_tree_sha256')), hex(p.get('observed_tree_sha256')));
    assert.equal(p.get('check_run_id'), fr.checkRunId);
    const run = gw.mock.repo.checkRuns.get(fr.checkRunId);
    assert.deepEqual([run.status, run.conclusion], ['completed', 'failure']);
    assert.equal(JSON.parse(run.output.summary).failure_report_sha256, fr.sha256);
    assert.equal(fr.issuer.accepted, true);
    assert.equal(gw.integ.failureReports.get(pr.jti).sha256, fr.sha256);
    assert.ok(gw.iss.revokedJtis.has(pr.jti));
    assert.equal(gw.iss.alerts.filter((a) => a.kind === 'failure_report').length, 1);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
  });
});

test('MIP-CONF-826, MIP-CONF-699: failure report: a report signed with another key has no effect, the jti is not revoked (modelled on MIP-CONF-699); the report is terminal: a second report for the same jti has no effect', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await settled(gw);
    const payload = failureReportPayload({ jti: pr.permit.payload.get(7), iat: gw.now(), parentOid: raw(pr.parent), measuredHeadOid: raw(pr.prHead), reason: 'x', packageDigest: pr.sealed.digest, parents: [raw(pr.parent)], expectedTreeSha256: null, observedTreeSha256: null, checkRunId: 1 });
    const rogue = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const forged = gw.integ.recordFailureReport(signFailureReport(payload, rogue));
    assert.equal(forged.accepted, false);
    assert.match(forged.reason, /MIP-CONF-699/);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false);
    assert.equal(gw.integ.recordFailureReport(signFailureReport(payload, gw.K.executor.privateKey)).accepted, true);
    const again = gw.integ.recordFailureReport(signFailureReport(new Map([...payload, ['reason', 'y']]), gw.K.executor.privateKey));
    assert.deepEqual([again.accepted, gw.integ.failureReports.get(pr.jti).reason], [false, 'x']);
  });
});

test('MIP-CONF-827: failure report: the verifier recognises the optional failure-report of the bundle and names it in the failure_report output field; the verdict, proves and the other 5.1 fields equal those of the bundle without the report; a report signed with a foreign key is unknown_signer', () => {
  const dir = new URL('../conformance/bundles/', import.meta.url);
  assert.ok(readdirSync(dir).includes('failure-report-present'));
  const withReport = loadBundleDir(new URL('failure-report-present/', dir).pathname);
  const v = verifyBundle(withReport);
  const { failureReport, ...rest } = withReport;
  const base = verifyBundle(rest);
  assert.ok(failureReport instanceof Uint8Array);
  assert.equal(v.exitCode, base.exitCode);
  assert.deepEqual(v.output.failure_report.signature, 'valid');
  assert.equal(v.output.failure_report.jti_matches_receipt, true);
  assert.equal(base.output.failure_report, undefined);
  const strip = (o) => { const { failure_report: _f, inputs, ...x } = o; return { ...x, inputs: inputs.filter((i) => i.typ !== FAILURE_REPORT_TYP) }; };
  assert.deepEqual(strip(v.output), base.output);
  assert.equal(v.output.inputs.filter((i) => i.typ === FAILURE_REPORT_TYP).length, 1);
  const rogue = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const p = decode(decode(failureReport)[2]);
  const u = verifyBundle({ ...rest, failureReport: signFailureReport(p, rogue) });
  assert.equal(u.output.failure_report.signature, 'unknown_signer');
  assert.equal(u.exitCode, base.exitCode);
  assert.equal(u.output.proves, base.output.proves);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
