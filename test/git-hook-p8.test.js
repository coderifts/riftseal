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

const hex = (b) => Buffer.from(b).toString('hex');
const states = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti).map((r) => r.get('state'));
const lastAudit = (hw) => hw.service.audit.at(-1);
const FEATURE = 'refs/heads/feature';
const featureScope = (hw) => new Map([...hw.targetScope, ['ref', FEATURE]]);

async function withWorld(o, fn) {
  const hw = await hookWorld(o);
  try { return await fn(hw); } finally { await hw.close(); }
}

/** A teljes push elutasítva: nem 0 kilépés, egyik ref sem frissült, és a megadott jti-k egyike sem fogyott. */
function wholePushRejected(hw, r, jtis, parent) {
  assert.notEqual(r.code, 0, r.stderr);
  assert.equal(refOf(hw), parent, 'a védett ref változatlan');
  assert.throws(() => git(hw, ['rev-parse', '--verify', FEATURE], { cwd: hw.work }), 'a másik ref sem jött létre');
  for (const j of jtis) assert.deepEqual(states(hw, j), [], `${j}: nincs tárrekord`);
  assert.equal(lastAudit(hw).reason, 'check_rejected');
  assert.match(lastAudit(hw).detail, /pontosan egy ref-sort/);
}

/** Csak a kibocsátói aktiválási kérelmek számlálása. */
function countActivations(hw) {
  const box = { n: 0 };
  const activate = hw.cp.activate;
  hw.cp.activate = async (m) => { box.n += 1; return activate(m); };
  return box;
}

test('MIP-CONF-553: egy push két ref-sorral, mindkettőt más Permit fedi, a két bizonyíték két push optionben; az egész push elutasítva, fogyasztás nélkül', async () => {
  await withWorld({}, async (hw) => {
    const a = preparePush(hw);
    const b = preparePush(hw, { files: { 'README.md': 'feature\n' }, targetScope: featureScope(hw), evidenceScope: featureScope(hw) });
    const r = await push(hw, a, { options: [`permit-proof=${a.proofB64}`, `permit-proof=${b.proofB64}`], refspec: [`${a.tip}:${REF}`, `${b.tip}:${FEATURE}`] });
    wholePushRejected(hw, r, [a.jti, b.jti], a.parent);
  });
});

test('MIP-CONF-567: két ref-sor egy pushban egyetlen bizonyítékkal; az egész push elutasítva, fogyasztás nélkül', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    wholePushRejected(hw, await push(hw, p, { refspec: [`${p.tip}:${REF}`, `${p.tip}:${FEATURE}`] }), [p.jti], p.parent);
  });
});

test('MIP-CONF-568: több ref-sor egy pushban, `--atomic` kéréssel vagy anélkül; az egész push elutasítva, fogyasztás nélkül', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const refspec = [`${p.tip}:${REF}`, `${p.tip}:${FEATURE}`, `${p.tip}:refs/heads/third`];
    for (const extra of [['--atomic'], []]) {
      wholePushRejected(hw, await push(hw, p, { refspec, extra }), [p.jti], p.parent);
      assert.throws(() => git(hw, ['rev-parse', '--verify', 'refs/heads/third'], { cwd: hw.work }));
    }
  });
});

test('MIP-CONF-569: két ref-sor, két érvényes bizonyíték, az egyik ref célspecifikus ellenőrzése bukna; az egész push elutasítva, fogyasztás nélkül, egyik jti sem fogy el', async () => {
  await withWorld({}, async (hw) => {
    const good = preparePush(hw);
    const bad = preparePush(hw, { files: { 'README.md': 'feature\n' }, targetScope: featureScope(hw), evidenceScope: featureScope(hw), boundTreeSha256: new Uint8Array(32).fill(4) });
    const r = await push(hw, good, { options: [`permit-proof=${good.proofB64}`, `permit-proof=${bad.proofB64}`], refspec: [`${good.tip}:${REF}`, `${bad.tip}:${FEATURE}`] });
    wholePushRejected(hw, r, [good.jti, bad.jti], good.parent);
    // a két Permit külön pushban továbbra is a sajátja szerint dől el: a jó elfogadva
    assert.equal((await push(hw, good)).code, 0);
    assert.deepEqual(states(hw, good.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-613: push 0 ref-sorral (a telepített pre-receive üres stdin-nel); elutasítva, fogyasztás nélkül; a valódi kliens üres pushnál a hookot nem hívja', async () => {
  await withWorld({}, async (hw) => {
    const r = await new Promise((ok) => {
      const child = execFile(join(hw.work, 'hooks', 'pre-receive'), [], { cwd: hw.work, env: gitEnv(hw.home, { GIT_DIR: '.', GIT_PUSH_OPTION_COUNT: '0' }) }, (err, stdout, stderr) => ok({ code: err ? err.code : 0, stderr }));
      child.stdin.end('');
    });
    assert.notEqual(r.code, 0);
    assert.match(r.stderr, /0 ref-sort/);
    assert.deepEqual([lastAudit(hw).reason, hw.store.disk.records.filter((x) => x.get('jti')).length], ['check_rejected', 0]);
    const before = hw.service.audit.length;
    const empty = await gitAsync(hw, ['push', '--porcelain', 'origin', `origin/main:${REF}`]);
    assert.equal(empty.code, 0);
    assert.match(empty.stdout + empty.stderr, /up to date/i);
    assert.equal(hw.service.audit.length, before, 'üres pushnál a git a hookot nem hívja');
  });
});

test('MIP-CONF-641: visszavont writer_epoch, érvényes Permit és bizonyíték, önüzemeltetett hook; elutasítás fogyasztás nélkül, a tárban nincs REJECTED rekord, az ok a hook audit-rekordjában', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    hw.iss.revokeWriterEpoch(hw.store.storeId, hw.lease().epoch);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), p.parent);
    assert.deepEqual(states(hw, p.jti), []);
    assert.equal(hw.store.disk.records.filter((x) => x.get('state') === 'REJECTED').length, 0, 'a tárban nincs REJECTED rekord');
    assert.deepEqual([lastAudit(hw).reason, lastAudit(hw).jti], ['activation_denied', p.jti]);
    assert.match(hw.iss.audit.at(-1).detail, /writer_epoch/);
  });
});

test('MIP-CONF-777: a tulajdonos új mandátum-verziót telepít egészben a hookra, a kibocsátó a mandate_epoch-ot nem lépteti, és a régi mandátumra kiadott Permit érkezik; a hook fogyasztás nélkül elutasít (`activation_denied`, `retry: none`), kérelem a kibocsátónak nem megy', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const next = new Map(hw.iss.mandate.payload);
    next.set('mandate_version', next.get('mandate_version') + 1);
    const epoch = hw.iss.mandateEpoch;
    hw.service.installMandate(signAs(hw.K.owner, 'mandate', next));
    assert.equal(hw.iss.mandateEpoch, epoch, 'a kibocsátó epochja nem lépett');
    assert.notEqual(hex(hw.service.installedMandate.digest), hex(p.permit.payload.get('mandate_digest')));
    const calls = countActivations(hw);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.deepEqual(states(hw, p.jti), []);
    assert.equal(calls.n, 0, 'nincs kibocsátói kérelem');
    assert.deepEqual([hw.cp.audit.at(-1).reason, hw.cp.audit.at(-1).retry], ['activation_denied', 'none']);
    assert.equal(lastAudit(hw).reason, 'activation_denied');
    // a régebbi verzió visszatelepítése nem megy (a verzió csak nőhet), és idegen aláírású mandátum sem
    assert.throws(() => hw.service.installMandate(hw.mandateBytes), (e) => e.code === 'E_MANDATE_VERSION');
    const forged = new Map(next); forged.set('mandate_version', next.get('mandate_version') + 1);
    assert.throws(() => hw.service.installMandate(signAs(hw.K.rogueOwner, 'mandate', forged)), (e) => e.code === 'E_MANDATE_SIGNATURE');
  });
});

test('MIP-CONF-779: telepített mandátum nélküli, vagy csak digestet tartalmazó konfigurációjú hook; minden Permit fogyasztás nélkül elutasítva, kérelem a kibocsátónak nem megy; a teljes mandátum telepítése után fogyaszt', async () => {
  await withWorld({ mandate: false }, async (hw) => {
    const calls = countActivations(hw);
    const p = preparePush(hw);
    // csak digest: a fogyasztási ponton a mandátum-digest megvan, a teljes mandátum nincs telepítve
    hw.cp.mandate = undefined;
    assert.ok(hw.cp.mandateDigest instanceof Uint8Array);
    for (let i = 0; i < 2; i += 1) {
      const r = await push(hw, p);
      assert.notEqual(r.code, 0);
      assert.match(lastAudit(hw).detail, /nincs telepített teljes mandátum/);
    }
    assert.deepEqual([states(hw, p.jti), calls.n, lastAudit(hw).reason, lastAudit(hw).retry], [[], 0, 'activation_denied', 'none']);
    hw.service.installMandate(hw.mandateBytes);
    assert.equal((await push(hw, p)).code, 0);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-781: a védett ág refje a Permit kiadása után előrelépett, a push szülője a parent_oid; a CAS-bukást a pre-receive ellenőrzése adja: `state: REJECTED`, `reason: cas_conflict`, E_CAS_CONFLICT a friss OID-dal', async () => {
  await withWorld({}, async (hw) => {
    const parent = git(hw, ['rev-parse', 'origin/main']);
    const stale = preparePush(hw, { files: { 'README.md': 'stale\n' } });
    // a Permit kiadása után a ref előrelép (egy másik, érvényes push)
    const first = preparePush(hw, { parent });
    assert.equal((await push(hw, first)).code, 0);
    assert.equal(refOf(hw), first.tip);
    // nem kényszerített push: a kliens nem fast-forward miatt maga áll meg, a hook nem fut, nincs fogyasztás
    const nonFf = await push(hw, stale);
    assert.notEqual(nonFf.code, 0);
    assert.deepEqual(states(hw, stale.jti), []);
    // a szerverig jutó (force) push: a pre-receive CAS-ellenőrzése
    const r = await push(hw, stale, { refspec: [`+${stale.tip}:${REF}`] });
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), first.tip);
    assert.deepEqual(states(hw, stale.jti), ['REJECTED']);
    assert.equal(hw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === stale.jti)[0].get('reason'), 'cas_conflict');
    assert.match(r.stderr, new RegExp(`E_CAS_CONFLICT, friss kiinduló OID: ${first.tip}`));
  });
});

test('MIP-CONF-783: egy jti-re a pre-receive célspecifikus REJECTED-je mellett a post-receive is kimenetet ír, vagy a post-receive REJECTED-et ír; conformance-hiba (MIP-GIT-3); a hook ilyet nem ír', async () => {
  // a megfelelőség-ellenőrző a két tiltott mintát jelzi
  assert.deepEqual(hookConformance([{ jti: 'a', hook: 'pre-receive', state: 'REJECTED', reason: 'diff_mismatch' }, { jti: 'a', hook: 'post-receive', state: 'COMMITTED' }]).map((v) => v.rule), ['MIP-GIT-3', 'MIP-GIT-3']);
  assert.match(hookConformance([{ jti: 'b', hook: 'pre-receive', state: 'ATTEMPTED' }, { jti: 'b', hook: 'post-receive', state: 'REJECTED', reason: 'cas_conflict' }])[0].detail, /post-receive REJECTED-et írt/);
  assert.deepEqual(hookConformance([{ jti: 'c', hook: 'pre-receive', state: 'ATTEMPTED' }, { jti: 'c', hook: 'post-receive', state: 'COMMITTED' }]), []);
  await withWorld({}, async (hw) => {
    const rejected = preparePush(hw, { boundTreeSha256: new Uint8Array(32).fill(6) });
    assert.notEqual((await push(hw, rejected)).code, 0);
    const ok = preparePush(hw);
    assert.equal((await push(hw, ok)).code, 0);
    // hibainjektálás: a REJECTED jti függő kimenetként a post-receive elé kerül; a post-receive nem ír rá
    hw.service.pending.set(rejected.jti, { ref: REF, newTip: rejected.tip, permit: rejected.permit, at: hw.now() });
    const post = await hw.service.postReceive({ stdin: `${ok.parent} ${rejected.tip} ${REF}\n`, env: { GIT_DIR: hw.work } });
    assert.deepEqual(post.results, [{ jti: rejected.jti, state: null, skipped: true }]);
    assert.deepEqual(states(hw, rejected.jti), ['REJECTED']);
    assert.deepEqual(hw.service.writes.map((w) => [w.hook, w.state]), [['pre-receive', 'REJECTED'], ['pre-receive', 'ATTEMPTED'], ['post-receive', 'COMMITTED']]);
    assert.deepEqual(hookConformance(hw.service.writes), []);
  });
});

test('MIP-CONF-790: a pre-receive átmegy (ATTEMPTED), a ref-frissítés bukik (lock); a post-receive nem kap sort, a jti RECONCILING (`outcome: UNCERTAIN`), a feloldó mutáció a visszaolvasás szerint: nem frissült ref → REJECTED cas_conflict (E_CAS_CONFLICT, a friss OID), frissült ref → COMMITTED', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const lock = join(hw.work, 'refs', 'heads', 'main.lock');
    hw.service.faults = { afterAttempt: () => writeFileSync(lock, '') };
    const r = await push(hw, p);
    rmSync(lock, { force: true });
    hw.service.faults = null;
    assert.notEqual(r.code, 0);
    assert.match(r.stderr, /lock/i);
    assert.equal(refOf(hw), p.parent, 'a ref nem frissült');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED'], 'a post-receive nem futott a refre');
    assert.deepEqual(hw.service.reconcileStale(), [], 'a TTL-en belül még nem');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    const recs = hw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === p.jti);
    assert.deepEqual([recs[1].get('state'), recs[1].get('outcome')], ['RECONCILING', 'UNCERTAIN']);
    assert.deepEqual(hw.service.resolve(p.jti, { humanResolution: true }), { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: p.parent, retry: 'human' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'REJECTED']);
  });
  // a frissült ref ága: a ref-frissítés sikerült, de a post-receive kimenete elmaradt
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
