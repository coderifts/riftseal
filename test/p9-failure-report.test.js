// Covers: MIP-CONF-689, MIP-CONF-690, MIP-CONF-698, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-716.
// P9: the issuer-side life of the hosted check's failure report (MIP-GIT-17, MIP-PROTO-42, MIP-PROTO-44): the headless activated
// jti without a report, the report without leaves (revoked, binding free after the next anchoring), the report together with an
// ATTEMPTED leaf in either order (RECONCILING until anchoring, then compromise and writer_epoch revocation), and the git
// cas_conflict release when the Permit's target value is an ancestor of the ref (MIP-PROTO-14). Hosted mock GitHub world.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { targetScopeHash } from '../src/issuer/activation.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { failureReportPayload, signFailureReport } from '../src/executor/github-hook/failure-report.js';
import { permitRequest } from '../src/executor/stub.js';
import { bindingBlocker } from '../src/issuer/bindings.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult } from './p3/github-world.js';
import { anchor, approvals, DISPLAY, SPIFFE, M } from './p2a/world.js';

const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { return await fn(gw); } finally { await gw.close(); }
}

/** A PR fej-commitjának bizonyítéka (nonce parent_oid ‖ tree_oid), a hosztolt fogyasztási pontra. */
function evidenceOf(gw, pr) {
  return activationEvidence({ jti: pr.permit.payload.get(7), aud: pr.permit.payload.get(3), iat: gw.now(), packageDigest: pr.sealed.digest, consumptionPointId: 'cp-hosted-1', targetScopeHash: targetScopeHash(gw.targetScope), nonce: new Uint8Array(Buffer.concat([raw(pr.parent), raw(pr.treeOid)])) }, gw.K.executor.privateKey);
}

/** A hosztolt fogyasztó check fogyasztása (a HostedCheck nélkül, a hatás a tesztben). */
function hostedConsume(gw, pr, effect) {
  return gw.cp.consume({
    permitBytes: pr.permit.bytes, permit: pr.permit.payload, evidence: evidenceOf(gw, pr), targetScopeHash: targetScopeHash(gw.targetScope), check: 'consume',
    git: new Map([['parent_oid', raw(pr.parent)], ['tree_oid', raw(pr.treeOid)]]), targetKind: 'git', effect,
  });
}

/** A fogyasztási pont regisztrált kulcsával aláírt bukás-jelentés a PR-re. */
function report(gw, pr) {
  const bytes = signFailureReport(failureReportPayload({
    jti: pr.permit.payload.get(7), iat: gw.now(), parentOid: raw(pr.parent), measuredHeadOid: raw(pr.prHead), reason: 'a merge-eredmény fája nem a Permit-Proof tree_oid-ja',
    packageDigest: pr.sealed.digest, parents: [raw(pr.parent)], expectedTreeSha256: null, observedTreeSha256: null, checkRunId: 1,
  }), gw.K.executor.privateKey);
  const r = gw.integ.recordFailureReport(bytes);
  assert.equal(r.accepted, true, r.reason);
  return r;
}

/** Új Permit-kérés ugyanarra a kötésre (ugyanaz a csomag és kötés-index). */
function requestAgain(gw, pr) {
  const req = permitRequest({ pkg: pr.sealed.pkg, aud: gw.iss.config.aud, executorKid: gw.K.executor.kid, targetScope: gw.targetScope, approvals: approvals(gw, pr.sealed.digest), displayDigest: DISPLAY, taskId: `task-${randomBytes(4).toString('hex')}` });
  try { gw.iss.requestPermit(req, { workloadId: SPIFFE }); return null; } catch (e) { return e; }
}

const states = (gw, pr) => gw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === pr.jti).map((r) => r.get('state'));

test('MIP-CONF-689: a hosztolt fogyasztó check bukás-jelentése elmarad: az aktiválást követő második horgonyzáskor az aktivált, fej nélküli jti visszavonva, riasztás', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    // az aktiválás a kibocsátónál sikeres, utána a check sem levelet, sem bukás-jelentést nem ír
    const body = gw.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', pr.permit.bytes], ['evidence', evidenceOf(gw, pr)], ['package_digest', pr.sealed.digest], ['store_id', gw.store.storeId], ['writer_epoch', gw.lease().epoch], ['check', 'consume'], ['run_id', null], ['git', new Map([['parent_oid', raw(pr.parent)], ['tree_oid', raw(pr.treeOid)]])]]));
    assert.equal(body.get('activated'), true);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false, 'az első horgonyzás után még nem');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), true);
    assert.deepEqual(gw.iss.alerts.filter((a) => a.kind === 'fallback_revocation').map((a) => a.detail.jti), [pr.jti]);
    assert.equal(gw.integ.failureReports.has(pr.jti), false, 'bukás-jelentés nem érkezett');
  });
});

test('MIP-CONF-690: a hosztolt check aláírt bukás-jelentése ATTEMPTED és REJECTED levél nélkül megérkezik: a kibocsátó visszavonja a jti-t, és a kötés a jelentést követő horgonyzás után szabad, ha az ATTEMPTED levelet nem mutat', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    report(gw, pr);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), true);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /bukás-jelentés/);
    assert.deepEqual(states(gw, pr), []);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(bindingBlocker(gw.iss, pr.sealed.digest, 0), null, 'a horgonyzás ATTEMPTED levelet nem mutat: a kötés szabad');
    assert.equal(gw.iss.stores.get(gw.store.storeId).compromised, false);
  });
});

test('MIP-CONF-705: bukás-jelentés után, a következő horgonyzás előtt új Permit-kérés ugyanarra a kötésre; elutasítva (E_BINDING_HELD), a kötés csak a horgonyzás után szabad', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    report(gw, pr);
    const e = requestAgain(gw, pr);
    assert.deepEqual([e?.code, /bukás-jelentés/.test(e?.hint ?? '')], ['E_BINDING_HELD', true]);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const after = requestAgain(gw, pr);
    assert.notEqual(after?.code, 'E_BINDING_HELD', `a horgonyzás után a kötés szabad (${after?.code ?? 'kiadva'})`);
  });
});

test('MIP-CONF-706: bukás-jelentés egy már ATTEMPTED jti-re: a horgonyzásig a jti RECONCILING, a kötés foglalt (az átmeneti állapot)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await assert.rejects(hostedConsume(gw, pr, async () => { throw new Error('a check a hatás előtt leállt'); }));
    assert.deepEqual(states(gw, pr), ['ATTEMPTED']);
    report(gw, pr);
    const b = bindingBlocker(gw.iss, pr.sealed.digest, 0);
    assert.match(b, /RECONCILING/);
    assert.match(b, /bukás-jelentés aktivált jti-re/);
    assert.equal(requestAgain(gw, pr)?.code, 'E_BINDING_HELD');
  });
});

test('MIP-CONF-704: ATTEMPTED levél, majd bukás-jelentés ugyanarra a jti-re a horgonyzás előtt; horgonyzáskor kompromittálás, a writer_epoch visszavonva (a horgonyzáskori végkimenet)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await assert.rejects(hostedConsume(gw, pr, async () => { report(gw, pr); throw new Error('leállás a jelentés után'); }));
    assert.deepEqual(states(gw, pr), ['ATTEMPTED']);
    const epoch = gw.lease().epoch;
    const r = anchor(gw.w, gw.store);
    assert.deepEqual([r.accepted, r.compromised], [false, true]);
    assert.match(r.reason, /bukás-jelentés és ATTEMPTED levél/);
    assert.equal(gw.iss.isRevokedEpoch(gw.store.storeId, epoch), true);
    assert.ok(gw.iss.alerts.some((a) => a.kind === 'store_compromised' && a.detail.jti === pr.jti));
  });
});

test('MIP-CONF-698: bukás-jelentés egy sikeres fa után, majd ATTEMPTED ugyanarra a jti-re; horgonyzáskor kompromittálás, a writer_epoch visszavonva', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    // a jelentés az aktiválás után, az ATTEMPTED előtt érkezik; utána a check ATTEMPTED-et ír és a fa egyezik (COMMITTED)
    const activate = gw.cp.activate;
    gw.cp.activate = async (m) => { const res = await activate(m); report(gw, pr); return res; };
    const r = await hostedConsume(gw, pr, async () => ({ outcome: 'TRANSITION_OBSERVED' }));
    assert.equal(r.state, 'COMMITTED');
    assert.deepEqual(states(gw, pr), ['ATTEMPTED', 'COMMITTED']);
    const epoch = gw.lease().epoch;
    const a = anchor(gw.w, gw.store);
    assert.deepEqual([a.accepted, a.compromised], [false, true]);
    assert.equal(gw.iss.isRevokedEpoch(gw.store.storeId, epoch), true);
  });
});

test('P9 (MIP-GIT-17): kompromittált horgonyzáskor egy másik bukás-jelentéses kötés sem szabadul fel (a review találata: mellékhatás nélküli döntés)', async () => {
  await withGw({}, async (gw) => {
    const quiet = openPr(gw, { number: 1, domain: 'github:o/r#pr1' });
    const bad = openPr(gw, { number: 2, domain: 'github:o/r#pr2' });
    report(gw, quiet);
    await assert.rejects(hostedConsume(gw, bad, async () => { report(gw, bad); throw new Error('leállás'); }));
    const a = anchor(gw.w, gw.store);
    assert.equal(a.compromised, true);
    assert.match(bindingBlocker(gw.iss, quiet.sealed.digest, 0), /bukás-jelentés/, 'az elutasított benyújtás nem szabadított');
  });
});

test('P9 (MIP-GIT-17): a REJECTED levél és a bukás-jelentés együtt (a cél-ellenőrzés bukása) nem kompromittálás: a kötés a REJECTED levél szabálya szerint foglalt', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const r = await hostedConsume(gw, pr, async () => { report(gw, pr); return { rejected: true, reason: 'diff_mismatch' }; });
    assert.equal(r.state, 'REJECTED');
    const a = anchor(gw.w, gw.store);
    assert.deepEqual([a.accepted, a.compromised ?? false], [true, false]);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /bizonyíték nélküli REJECTED/);
  });
});

test('MIP-CONF-716: giten a new_tip_oid (a merge-eredmény) a ref őse: a hatás megtörtént, a ref azóta továbblépett; a check cas_conflict REJECTED-et ír, és a kibocsátó saját lekérése nem szabadítja a kötést', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    gw.mock.afterMerge = (g) => {
      const next = gw.mock.addCommit({ parents: [g.headSha], files: [{ path: 'README.md', content: 'later\n' }], message: 'later push' });
      gw.mock.setRef('refs/heads/main', next);
    };
    assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
    const tip = gw.mock.ref('refs/heads/main');
    assert.notEqual(tip, head);
    const c = await gw.gh.check.call('GET', `/repos/o/r/git/commits/${tip}`);
    assert.deepEqual(c.body.parents.map((x) => x.sha), [head], 'a merge-eredmény a ref (közvetlen) őse');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const rec = gw.store.recordOf(pr.permit.payload.get(7));
    const out = await gw.integ.releaseCasConflict(pr.jti, { attemptedAt: rec.get('attempted_at') });
    assert.deepEqual(out, { released: false, reason: 'a Permit célértéke a refről elérhető' });
    assert.ok(bindingBlocker(gw.iss, pr.sealed.digest, 0));
  });
});
