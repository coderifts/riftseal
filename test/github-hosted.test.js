// P3, a hosztolt út a mock ellen (src/executor/github-hook/): webhook → Permit → olvasó check (pull_request, nem fogyaszt) →
// fogyasztó check (merge_group) → a merge queue összevon a mockon → receipt → a check-run outputja (receipt-digest, verifier) →
// push webhook → egyeztetés. A soft-tár változat observe (MIP-GIT-17: TPM nélkül), a TPM-tár változat (swtpm) required_check_post;
// mindkettő verifier exit 0. Továbbá a MIP-CONF-254, a verifier-CONF 539 / 210 / 250 kibocsátói oldala, és a MIP-DEF-25
// megszűnése (a cas_conflict kötés kibocsátói saját lekérése).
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

/** A teljes egy-PR-es út: PR (olvasó check), merge group (fogyasztó check, merge), push (egyeztetés). */
async function flow(gw, o = {}) {
  const pr = openPr(gw, o);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  if (o.beforeMerge) o.beforeMerge(pr, head);
  assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
  return { pr, head, r: lastResult(gw, 'merge_group') };
}

const summaryOf = (gw, id) => JSON.parse(gw.mock.repo.checkRuns.get(id).output.summary);

test('MIP-CONF-107, MIP-CONF-517: P3 végponttól végpontig (soft tár, TPM nélküli hosztolt út): webhook → Permit → olvasó check → merge queue a mockon → receipt → verifier exit 0; enforcement observe, proves ≤ decision, a check-run outputjában a receipt-digest és a verifier-kimenet', async () => {
  await withGw({ store: 'soft' }, async (gw) => {
    const { pr, head, r } = await flow(gw);
    assert.equal(lastResult(gw, 'pull_request').read, true);
    assert.equal(r.state, 'COMMITTED');
    assert.equal(r.outcome, 'TRANSITION_OBSERVED');
    assert.equal(gw.mock.ref('refs/heads/main'), head); // a merge a mockon megtörtént
    assert.equal(r.enforce, false);
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.equal(r.receipt.payload.get('new_tip_oid'), null);
    assert.equal(r.receipt.verifier.exitCode, 0);
    assert.equal(r.receipt.verifier.output.proves_ceiling, 'decision_observe');
    assert.ok(['none', 'decision'].includes(r.receipt.verifier.output.proves));
    const s = summaryOf(gw, r.checkRunId);
    assert.deepEqual([s.receipt_sha256, s.verifier_exit, s.enforcement, s.pr_count], [r.receiptDigest, 0, 'observe', 1]);
    assert.equal(s.verifier_output.receipt_verdict, 'SIGNATURE_VALID');
    assert.equal(gw.store.lastStateOf(pr.permit.payload.get(7)), 'COMMITTED');
    // a push webhook (másodlagos) az egyeztetést indítja: a merge a kibocsátó saját lekérése szerint párosítva, receiptes
    await deliverPush(gw, pr.parent, head);
    assert.equal(lastResult(gw, 'push').state, 'verified');
    assert.equal(gw.integ.receipted.get(head), pr.jti);
    assert.equal(gw.mock.calls('PATCH', /^\/repos\/o\/r\/check-runs\/\d+$/).length, 1);
  });
});

test('P3 végponttól végpontig (TPM-tár, swtpm): a hosztolt út enforce-képes: required_check_post, new_tip_oid = a merge-eredmény commit, issuer_verified (saját lekérés), RFC 3161 horgony, verifier exit 0, proves request / request_row', { skip: SKIP }, async () => {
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
    assert.equal(summaryOf(gw, r.checkRunId).enforcement, 'required_check_post');
  });
});

test('MIP-CONF-814: olvasó check (pull_request): az aktiválás check: read, a tárba nem ír, a jti nem fogy; a fogyasztó (merge_group) check ezután fogyaszt', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await deliverPr(gw, pr);
    await deliverPr(gw, pr, 'synchronize');
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
    assert.equal(gw.iss.permits.get(pr.jti).activated, false);
    assert.deepEqual(gw.mock.repo.checkRuns.get(1).conclusion, 'success');
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent); // az olvasó check sikere nem merge (nem merge_group commit)
  });
});

test('MIP-CONF-816, MIP-CONF-442, MIP-CONF-453: Permit-Proof trailer nélkül vagy más fogyasztó aud-jával: a check bukik, aktiválás és tár-írás nincs; az ok a fogyasztási pont MIP-OBJ-42 audit-rekordjában (P3b óta check_rejected)', async () => {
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
    assert.deepEqual(gw.hook.audit.map((a) => [a.reason, a.detail]), [['check_rejected', 'nincs Permit-Proof trailer (MIP-GIT-27)'], ['check_rejected', 'nincs Permit-Proof trailer (MIP-GIT-27)']]);
    const pr = openPr(gw, { number: 6 });
    gw.hook.aud = '1:2'; // más telepítés checkje (MIP-PROTO-24)
    await deliverPr(gw, pr);
    assert.match(gw.hook.audit.at(-1).detail, /aud-ja nem e fogyasztó azonosítója/);
    assert.equal(gw.iss.audit.filter((a) => a.jti === pr.jti).length, 0); // a kibocsátóhoz kérelem nem ment
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
  });
});

test('MIP-CONF-254: hamis OID a jóváhagyó appnak vagy hamis fa a kibocsátónak; az OID issuer_verified jelölése a kibocsátó saját lekérése szerinti szerverállítás, és nem megbízható szerver mellett legfeljebb proves: request', async () => {
  await withGw({}, async (gw) => {
    const { head, r } = await flow(gw);
    const sign = (p) => signReceipt(p, gw.K.executor.privateKey);
    const withTip = (tip) => new Map([...r.receipt.payload, ['new_tip_oid', tip]]);
    assert.deepEqual((await gw.integ.countersignVerified(sign(withTip(raw(head))))).issuerVerified, { new_tip_oid: true });
    assert.deepEqual((await gw.integ.countersignVerified(sign(withTip(new Uint8Array(randomBytes(20)))))).issuerVerified, { new_tip_oid: false }); // hamis OID
    const p = gw.iss.permits.get(r.receipt.payload.get('permit_ref').get('jti') && Buffer.from(r.receipt.payload.get('permit_ref').get('jti')).toString('hex'));
    p.git = new Map([...p.git, ['tree_oid', new Uint8Array(20).fill(9)]]); // a check hamis fát jelentett a kibocsátónak
    const forged = await gw.integ.countersignVerified(sign(withTip(raw(head))));
    assert.deepEqual([forged.issuerVerified, forged.paired], [{ new_tip_oid: false }, null]);
    // a GitHub nem MIP-DEF-18 megbízható szerver: TRANSITION_OBSERVED atomi írással is a sor plafonja request
    const enforced = new Map([...r.receipt.payload, ['assurance_level', 'L1'], ['enforcement', 'required_check_post']]);
    assert.deepEqual(rowCeiling(enforced, { trustedTransition: false, anchored: true }), { value: 'request', code: 'request_row' });
    assert.equal(gw.iss.policy.payload.get('trusted_servers').some((s) => /github/i.test(s.get('name'))), false);
  });
});

test('MIP-CONF-539: több PR-t tartalmazó merge group commitjára enforcement: required_check_post séma-hiba (MIP-DIV-8); a hosztolt check a PR-számot a merge group first-parent láncából méri, és ilyen groupra observe-ot ír', async () => {
  await withGw({}, async (gw) => {
    const P = gw.mock.ref('refs/heads/main');
    const pr1 = openPr(gw, { number: 1 });
    const m1 = gw.mock.addCommit({ parents: [P, pr1.prHead], files: FILES, message: 'Merge pull request #1' });
    const pr2 = openPr(gw, { number: 2, parent: m1, domain: 'github:o/r#pr2' }); // a PR #1 lease-e a saját doménjén (MIP-PROTO-33)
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

test('MIP-CONF-210: új vetület-mező régi kibocsátóval, issuer_verified jelöléssel: elutasítva (MIP-VER-23), ellenjegyzés nincs', async () => {
  await withGw({}, async (gw) => {
    const { r } = await flow(gw);
    const newer = signReceipt(new Map([...r.receipt.payload, ['projection_version', '2']]), gw.K.executor.privateKey);
    await assert.rejects(gw.integ.countersignVerified(newer, { fields: ['new_tip_oid'] }), (e) => e.code === 'E_PROJECTION_VERSION');
  });
});

test('MIP-CONF-250: a hosztolt kibocsátó vetületen kívüli mezőt issuer_verified-ként jelöl: elutasítva', async () => {
  await withGw({}, async (gw) => {
    const { r } = await flow(gw);
    for (const f of ['outcome', 'workload_id', 'tree_sha256']) {
      await assert.rejects(gw.integ.countersignVerified(r.receipt.bytes, { fields: ['new_tip_oid', f] }), (e) => e.code === 'E_NOT_PROJECTION' && e.message.includes(f));
    }
    const ok = await gw.integ.countersignVerified(r.receipt.bytes, { fields: ['new_tip_oid'] });
    assert.equal(decode(coseVerify(ok.countersignature, gw.K.issuer.publicKey).payload).get('countersign_time'), 'self_asserted');
  });
});

test('MIP-CONF-813, MIP-CONF-711, MIP-CONF-721: a cas_conflict REJECTED kötését a kibocsátó saját lekérése szabadítja fel (a célérték a refről nem érhető el, a ref ≠ parent_oid, a tiltás megszakítás nélkül állt); megszakított tiltásnál a kötés foglalt marad', async () => {
  for (const interrupted of [false, true]) {
    await withGw({}, async (gw) => {
      const { pr, r } = await flow(gw, {
        beforeMerge: (p) => {
          const other = gw.mock.addCommit({ parents: [p.parent], files: [{ path: 'README.md', content: 'concurrent\n' }], message: 'concurrent push' });
          gw.mock.setRef('refs/heads/main', other); // a ref a check és a merge között elmozdult
        },
      });
      assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
      assert.equal(anchor(gw.w, gw.store).accepted, true);
      const pkg = pr.sealed.digest;
      assert.match(bindingBlocker(gw.iss, pkg, 0), /bizonyíték nélküli REJECTED/);
      if (interrupted) {
        const on = protectedRuleset({ checkAppId: gw.apps.check.appId });
        gw.mock.putRuleset({ ...on, enforcement: 'disabled' }, { id: 1, type: 'User' });
        gw.mock.putRuleset(on, { id: 1, type: 'User' });
      }
      const rec = gw.store.recordOf(pr.permit.payload.get(7));
      const out = await gw.integ.releaseCasConflict(pr.jti, { attemptedAt: rec.get('attempted_at') });
      if (interrupted) {
        assert.deepEqual(out, { released: false, reason: 'a ruleset-history szerint a tiltás megszakadt: a kötés a lejáratig foglalt' });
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

test('MIP-CONF-815: hosztolt cél-ellenőrzés: a merge-eredmény fája nem a Permitben kötött tree_sha256 (más fájl a groupban): REJECTED diff_mismatch, a check bukik, merge nincs', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const evil = [...FILES, { path: 'extra.js', content: 'evil\n' }];
    const head = mergeGroup(gw, pr, { files: evil });
    await deliverMergeGroup(gw, head, pr.parent);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'diff_mismatch']);
    assert.match(r.detail, /a merge-eredmény fája nem a Permit-Proof tree_oid-ja/);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
    assert.equal(encode(gw.store.recordOf(pr.permit.payload.get(7)).get('reason')).length > 0, true);
  });
});

test('MIP-CONF-817: (TPM-tár, swtpm) két PR-es merge groupra az attesztáló tár mellett is observe (MIP-GIT-17, MIP-DIV-8): a required_check_post csak egy-PR-es groupra', { skip: SKIP }, async () => {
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
    assert.equal(gw.integ.enforceAllowed(), true); // a leltár és az ág enforce-képes: a PR-szám dönt
    assert.equal(r.receipt.payload.get('enforcement'), 'observe');
    assert.equal(r.receipt.verifier.exitCode, 0);
  });
});
