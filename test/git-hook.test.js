// Covers: MIP-CONF-106, MIP-CONF-215, MIP-CONF-216, MIP-CONF-217, MIP-CONF-218, MIP-CONF-219, MIP-CONF-221, MIP-CONF-222,
// MIP-CONF-317, MIP-CONF-370, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446,
// MIP-CONF-447, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549.
// P7: the self-hosted git server hook path (MIP-GIT-1…14): pre-receive / post-receive installed into temporary bare repositories
// under os.tmpdir(), measured with real `git push`; the evidence travels in a push option, the hook consumes through the shared
// ConsumptionPoint, and the post-receive writes COMMITTED and the receipt. Never runs on the riftseal repository's own hooks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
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
import { SKIP as TPM_SKIP } from './p2a/tpm-world.js';
import { githubWorld } from './p3/github-world.js';
import { M } from './p2a/world.js';

const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const states = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti).map((r) => r.get('state'));
const recordsOf = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti);
const lastAudit = (hw) => hw.service.audit.at(-1);

async function withWorld(o, fn) {
  const hw = await hookWorld(o);
  try { return await fn(hw); } finally { await hw.close(); }
}

/** HTTP GET státuszkód (opcionális Basic auth-tal). */
function httpStatus(url, auth) {
  return new Promise((ok, fail) => {
    http.get(url, { headers: auth ? { authorization: `Basic ${Buffer.from(auth).toString('base64')}` } : {} }, (res) => { res.resume(); ok(res.statusCode); }).on('error', fail);
  });
}

/** Egy elutasított push mérése: nem 0 kilépés, a ref változatlan, és a jti-re nincs tárrekord. */
async function rejectedWithoutConsumption(hw, p, r, kind) {
  assert.notEqual(r.code, 0, `a push elutasítva: ${r.stderr}`);
  assert.equal(refOf(hw), p.parent, 'a ref változatlan');
  assert.deepEqual(states(hw, p.jti), [], 'a jti nem fogyott el (nincs tárrekord)');
  if (kind) assert.equal(lastAudit(hw).reason, kind);
  assert.match(r.stderr, /riftseal: push elutasítva/);
}

test('MIP-CONF-106: önüzemeltetett push érvényes Permittel és push optionben érkező bizonyítékkal: a pre-receive elfogad és fogyaszt (ATTEMPTED), a post-receive kimenete COMMITTED, a receipt a verifierrel exit 0 (soft tár: observe)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(refOf(hw), p.tip);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
    assert.equal(recordsOf(hw, p.jti)[1].get('outcome'), 'TRANSITION_OBSERVED');
    const post = hw.service.lastPost[0];
    assert.deepEqual([post.state, post.enforcement, post.receipt.verifier.exitCode], ['COMMITTED', 'observe', 0]);
    assert.equal(post.receipt.payload.get('new_tip_oid'), null, 'observe receiptben a new_tip_oid null');
    assert.deepEqual(hw.service.audit, []);
    // MIP-GIT-1: a hook tára az egyetlen consume store; ugyanaz a Permit másodszor nem fogyaszt
    const again = await push(hw, p, { refspec: [`${p.tip}:refs/heads/other`] });
    assert.equal(again.code, 0, 'nem védett ref: a hook nem fogyaszt');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
  });
});

test('MIP-CONF-106: TPM-tár mellett a receipt `enforcement: server_hook` a new_tip_oid-dal (a kibocsátó saját visszaolvasásával issuer_verified), a verifier exit 0; tulajdonosi observe-váltás után a receipt observe (MIP-GIT-6, MIP-GIT-14)', { skip: TPM_SKIP }, async () => {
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

test('MIP-CONF-215: a push szülője nem a Permitben rögzített kiinduló OID; elutasítva, `state: REJECTED`, `reason: diff_mismatch`', async () => {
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

test('MIP-CONF-216: két fa azonos OID-val és eltérő tree_sha256-tal (a hook a blob-bájtokból számol, nem az OID-ból); elutasítva, diff_mismatch', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const victim = git(hw, ['rev-parse', `${p.tip}:src/app.js`]);
    // SHA-1-ütközés szimulációja: a szerveren ugyanaz a blob-OID más bájtokat ad
    hw.service.faults = { git: { blob: (oid, b) => (oid === victim ? new TextEncoder().encode('export const x = 2;\n') : b) } };
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(git(hw, ['rev-parse', `${p.tip}^{tree}`]), p.tree, 'a fa OID-ja azonos');
    assert.deepEqual(states(hw, p.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch');
    assert.match(r.stderr, /tree_sha256/);
  });
});

test('MIP-CONF-217: érvényes aláírású, aud-ú és idejű Permit pushát a hook a digest-, fa- vagy szülő-OID-ellenőrzésen elutasítja; a jti elfogyott (REJECTED rekord, és a Permit nem használható újra)', async () => {
  await withWorld({}, async (hw) => {
    const cases = {
      fa: (h) => preparePush(h, { boundTreeSha256: new Uint8Array(32).fill(7) }),
      digest: (h) => preparePush(h, { boundParent: 'f'.repeat(40) }),
      'szülő-OID': (h) => { const parent = git(h, ['rev-parse', 'origin/main']); return preparePush(h, { parents: [parent, git(h, ['commit-tree', git(h, ['rev-parse', `${parent}^{tree}`]), '-m', 'other root'])] }); },
    };
    for (const [name, mk] of Object.entries(cases)) {
      const p = mk(hw);
      const r = await push(hw, p);
      assert.notEqual(r.code, 0, name);
      assert.deepEqual(states(hw, p.jti), ['REJECTED'], name);
      assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch', name);
      const again = await push(hw, p);
      assert.notEqual(again.code, 0, `${name}: a jti elfogyott`);
      assert.deepEqual(states(hw, p.jti), ['REJECTED'], `${name}: második rekord nincs`);
      assert.equal(lastAudit(hw).reason, 'activation_denied');
    }
    assert.equal(refOf(hw), git(hw, ['rev-parse', 'origin/main']));
  });
});

test('MIP-CONF-549: a hookban érvényes Permit és bizonyíték mellett a fa bukik: egyetlen atomi `state: REJECTED` írás `attempted_at`-tal és diff_mismatch-csel (ATTEMPTED nélkül), a jti nem használható újra, és `attempted_at` nélküli REJECTED rekord séma-hiba', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { boundTreeSha256: new Uint8Array(32).fill(9) });
    const before = hw.store.disk.records.length;
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(hw.store.disk.records.length, before + 1, 'egyetlen írás');
    const [rec] = recordsOf(hw, p.jti);
    assert.deepEqual([rec.get('state'), rec.get('reason'), Number.isSafeInteger(rec.get('attempted_at'))], ['REJECTED', 'diff_mismatch', true]);
    assert.equal(rec.get('attempted_at'), hw.now());
    assert.notEqual((await push(hw, p)).code, 0, 'a jti nem használható újra');
    assert.equal(hw.store.disk.records.length, before + 1);
    assert.throws(() => jtiRecord({ jti: raw(p.jti), type: 'REJECTED', seq: 99, packageDigest: p.sealed.digest, bindingIndex: 0, writerEpoch: 1, attemptedAt: undefined, timeErrorBound: 120, reason: 'diff_mismatch' }), RecordError);
  });
});

test('MIP-CONF-513: azonos fa, a fej-commitnak a parent_oid mellett idegen második szülője van; elutasítva, `state: REJECTED`, `reason: diff_mismatch`', async () => {
  await withWorld({}, async (hw) => {
    const parent = git(hw, ['rev-parse', 'origin/main']);
    const foreign = git(hw, ['commit-tree', git(hw, ['rev-parse', `${parent}^{tree}`]), '-m', 'foreign']);
    const p = preparePush(hw, { parents: [parent, foreign] });
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.deepEqual(states(hw, p.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[0].get('reason'), 'diff_mismatch');
    assert.match(r.stderr, /szülőlistája nem \[parent_oid\]/);
  });
});

test('MIP-CONF-218: a post-receive kimenete elmarad: a jti ATTEMPTED marad, a TTL után RECONCILING (`outcome: UNCERTAIN`), és a ref visszaolvasása (emberi feloldással) COMMITTED-et ad; REJECTED-et a post-receive nem ír', async () => {
  await withWorld({ hooks: ['pre-receive'] }, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(refOf(hw), p.tip, 'a ref frissült');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED']);
    assert.deepEqual(hw.service.reconcileStale(), [], 'a TTL-en belül nincs lezárás');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING']);
    assert.equal(recordsOf(hw, p.jti)[1].get('outcome'), 'UNCERTAIN');
    assert.throws(() => hw.service.resolve(p.jti, { humanResolution: false }), (e) => e.code === 'E_HUMAN_REQUIRED');
    assert.deepEqual(hw.service.resolve(p.jti, { humanResolution: true }), { state: 'COMMITTED' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'COMMITTED']);
  });
});

test('MIP-CONF-219: összeomlás a consume-store-írás (ATTEMPTED) és a ref-frissítés között: a két lépés nem egy tranzakció; a ref nem frissült, és az egyeztetés REJECTED cas_conflict-ot ad a MIP-PROTO-14 válaszával', async () => {
  await withWorld({ faults: { crashAfterAttempt: true } }, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p);
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), p.parent, 'a ref nem frissült');
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED'], 'az ATTEMPTED a tárban, kimenet nélkül');
    hw.clock.t = p.permit.payload.get(4) + 1;
    assert.deepEqual(hw.service.reconcileStale(), [p.jti]);
    const res = hw.service.resolve(p.jti, { humanResolution: true });
    assert.deepEqual(res, { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: p.parent, retry: 'human' });
    assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'RECONCILING', 'REJECTED']);
    assert.equal(recordsOf(hw, p.jti)[2].get('reason'), 'cas_conflict');
  });
});

test('P7 2.2: a ref aktuális értéke nem a parent_oid (CAS, MIP-GIT-13): egyetlen REJECTED cas_conflict, a válasz E_CAS_CONFLICT a friss kiinduló OID-dal', async () => {
  await withWorld({}, async (hw) => {
    const first = preparePush(hw);
    assert.equal((await push(hw, first)).code, 0);
    // a második Permit még a régi kiinduló OID-ra szól, a ref közben előrelépett; a fej-commit a régi alapra épül (force push)
    const stale = preparePush(hw, { parent: first.parent, files: { 'README.md': 'x\n' } });
    const r = await push(hw, stale, { refspec: [`+${stale.tip}:${REF}`] });
    assert.notEqual(r.code, 0);
    assert.equal(refOf(hw), first.tip);
    assert.deepEqual(states(hw, stale.jti), ['REJECTED']);
    assert.equal(recordsOf(hw, stale.jti)[0].get('reason'), 'cas_conflict');
    assert.match(r.stderr, new RegExp(`E_CAS_CONFLICT, friss kiinduló OID: ${first.tip}`));
  });
});

test('P7 2.2: elutasítás trailer nélkül, hibás trailerrel, a láncon nem található Permittel, a védett ref törlésekor és a munkarepóba írt refs/coderifts/* refnél; fogyasztás nélkül, `check_rejected`', async () => {
  await withWorld({}, async (hw) => {
    const noTrailer = preparePush(hw, { trailers: 'Signed-off-by: x <x@x>' });
    await rejectedWithoutConsumption(hw, noTrailer, await push(hw, noTrailer), 'check_rejected');
    const badHex = preparePush(hw);
    const p2 = preparePush(hw, { trailers: `CodeRifts-Permit: ${badHex.jti.toUpperCase()}\nCodeRifts-Package: ${hex(badHex.sealed.digest)}` });
    await rejectedWithoutConsumption(hw, p2, await push(hw, p2), 'check_rejected');
    const unpublished = preparePush(hw, { publish: false });
    const r3 = await push(hw, unpublished);
    await rejectedWithoutConsumption(hw, unpublished, r3, 'check_rejected');
    assert.match(r3.stderr, /a láncon nem található/);
    const del = await gitAsync(hw, ['push', '--porcelain', 'origin', `:${REF}`]);
    assert.notEqual(del.code, 0);
    assert.match(del.stderr, /törlése tiltott/);
    const reserved = await gitAsync(hw, ['push', '--porcelain', 'origin', `HEAD:refs/coderifts/permits`]);
    assert.notEqual(reserved.code, 0);
    assert.deepEqual(hw.service.audit.map((a) => a.reason), Array(5).fill('check_rejected'));
    // hibás lánc-elem (két szülő): a hook check_rejected-del utasít el, nem általános hibával; a lánc-ref force pusht nem fogad
    const head = git(hw, ['rev-parse', 'refs/coderifts/permits'], { cwd: hw.permits });
    const empty = git(hw, ['mktree'], { cwd: hw.permits, input: '' });
    const bad = git(hw, ['commit-tree', empty, '-p', head, '-p', head, '-m', 'bad'], { cwd: hw.permits });
    git(hw, ['update-ref', 'refs/coderifts/permits', bad, head], { cwd: hw.permits });
    const afterBad = preparePush(hw, { publish: false });
    const rb = await push(hw, afterBad);
    await rejectedWithoutConsumption(hw, afterBad, rb, 'check_rejected');
    assert.match(rb.stderr, /a Permit-lánc hibás/);
    const forcePermits = await gitAsync(hw, ['push', '--porcelain', hw.permits, `+${head}:refs/coderifts/permits`]);
    assert.notEqual(forcePermits.code, 0, 'receive.denyNonFastForwards');
  });
});

test('MIP-CONF-317: hamis aláírású Permit egy legitim Permit jti-jével (a láncon a legitim elé publikálva); a hook elutasít, és a jti nem fogy el, a legitim Permit utána fogyaszt', async () => {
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

test('MIP-CONF-389: idegen `aud`-ú Permit egy legitim jti-vel (a Permit más fogyasztóra szól); a hook elutasít (`activation_denied`), és a jti nem fogy el', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const own = hw.service.aud;
    hw.service.aud = 'git-hook:other-server';
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.match(lastAudit(hw).detail, /aud/);
    hw.service.aud = own;
    assert.equal((await push(hw, p)).code, 0, 'a saját fogyasztóján a jti még fogyasztható');
  });
});

test('MIP-CONF-390: lejárt Permit egy legitim jti-vel (a hook-változat); a hook elutasít, és a jti nem fogy el', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    hw.clock.t = p.permit.payload.get(4) + LEEWAY + 1;
    const r = await push(hw, p);
    await rejectedWithoutConsumption(hw, p, r, 'activation_denied');
    assert.equal(hw.iss.audit.at(-1).detail, 'lejárt Permit');
  });
});

test('MIP-CONF-391: idegen `cnf`-kulccsal készült bizonyíték (a birtoklás-bizonyítás bukik) egy legitim jti-vel; a hook elutasít, és a jti nem fogy el', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceKey: hw.K.approver1.privateKey });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.notEqual(hw.K.approver1.kid, hw.K.executor.kid);
  });
});

test('MIP-CONF-392: ellopott Permit-másolat birtoklás-bizonyítás nélkül, hibás fával: nem fogyaszt (a `cnf` a fogyasztás előtt bukik, a fa-ellenőrzésig nem jut)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceKey: hw.K.approver1.privateKey, boundTreeSha256: new Uint8Array(32).fill(3) });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.doesNotMatch(lastAudit(hw).detail, /tree_sha256/);
  });
});

test('MIP-CONF-485: érvényes Permit, de a bizonyíték push option nélkül érkezik (köztük `receive.advertisePushOptions = false` mellett, GIT_PUSH_OPTION_COUNT nélkül); a hook elutasít, a jti nem fogy', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [] }), 'activation_denied');
    assert.match(lastAudit(hw).detail, /push option/);
  });
  await withWorld({ advertisePushOptions: false }, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [] }), 'activation_denied');
    // push optionnel a kliens maga áll meg: a szerver nem hirdeti a képességet
    const withOption = await push(hw, p);
    assert.notEqual(withOption.code, 0);
    assert.match(withOption.stderr, /push options/i);
    assert.deepEqual(states(hw, p.jti), []);
  });
});

test('P7 2.4: push option: ismeretlen opció és két bizonyíték-opció elutasítva (`check_rejected`), fogyasztás nélkül; a MIP a kulcsnevet és az ismeretlen opciót nem rögzíti (1.2ap)', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [`permit-proof=${p.proofB64}`, 'ci.skip'] }), 'check_rejected');
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: [`permit-proof=${p.proofB64}`, `permit-proof=${p.proofB64}`] }), 'check_rejected');
    await rejectedWithoutConsumption(hw, p, await push(hw, p, { options: ['permit-proof=@@@'] }), 'check_rejected');
    assert.equal((await push(hw, p)).code, 0, 'egyetlen permit-proof opcióval elfogadva');
  });
});

test('MIP-CONF-486: egy másik push `parent_oid ‖ new_tip_oid` tuple-jére készült bizonyíték push optionben; elutasítva, a jti nem fogy', async () => {
  await withWorld({}, async (hw) => {
    const other = preparePush(hw, { files: { 'README.md': 'other\n' } });
    const p = preparePush(hw, { nonceTip: other.tip });
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.match(hw.iss.audit.at(-1).detail, /parent_oid ‖ new_tip_oid/);
  });
});

test('MIP-CONF-542: a push option bizonyítékának target_scope_hash-e más target_scope-ra készült; a hook elutasít a helyi egyeztetésen, fogyasztás és kibocsátói kérelem nélkül', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw, { evidenceScope: new Map([...hw.targetScope, ['ref', 'refs/heads/release']]) });
    let calls = 0;
    const activate = hw.cp.activate;
    hw.cp.activate = async (m) => { calls += 1; return activate(m); };
    await rejectedWithoutConsumption(hw, p, await push(hw, p), 'activation_denied');
    assert.equal(calls, 0, 'nincs kibocsátói kérelem');
    assert.equal(hw.cp.audit.at(-1).reason, 'activation_denied');
  });
});

test('MIP-CONF-512: egy push két ref-sorral, a Permit target_scope.ref-je csak az egyiket fedi; az egész push elutasítva, fogyasztás nélkül', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    const r = await push(hw, p, { refspec: [`${p.tip}:${REF}`, `${p.tip}:refs/heads/feature`] });
    await rejectedWithoutConsumption(hw, p, r, 'check_rejected');
    assert.throws(() => git(hw, ['rev-parse', '--verify', 'refs/heads/feature'], { cwd: hw.work }), 'a másik ref sem frissült');
    assert.match(lastAudit(hw).detail, /pontosan egy ref-sort/);
  });
});

/** A telepített pre-receive hook közvetlen hívása a git környezetével (a push-tanúsítvány nonce-állapotai, MIP-GIT-2). */
function runHook(hw, line, env) {
  return new Promise((ok) => {
    const child = execFile(join(hw.work, 'hooks', 'pre-receive'), [], { cwd: hw.work, env: gitEnv(hw.home, { GIT_DIR: '.', GIT_PUSH_OPTION_COUNT: '0', ...env }) }, (err, stdout, stderr) => ok({ code: err ? err.code : 0, stderr }));
    child.stdin.end(`${line}\n`);
  });
}

test('MIP-CONF-487: a szerver push-tanúsítványt kér, és a GIT_PUSH_CERT_NONCE_STATUS UNSOLICITED, MISSING, BAD vagy SLOP (értékenként egy eset); elutasítva, fogyasztás nélkül', async () => {
  await withWorld({ signedPush: true, certNonceSeed: 'riftseal-test-seed' }, async (hw) => {
    const p = preparePush(hw);
    const line = `${p.parent} ${p.tip} ${REF}`;
    for (const status of ['UNSOLICITED', 'MISSING', 'BAD', 'SLOP']) {
      const r = await runHook(hw, line, { GIT_PUSH_CERT: '0'.repeat(40), GIT_PUSH_CERT_NONCE_STATUS: status });
      assert.notEqual(r.code, 0, status);
      assert.match(r.stderr, new RegExp(`nonce-állapota ${status}, nem OK`), status);
      assert.equal(lastAudit(hw).reason, 'check_rejected');
    }
    // OK mellett a tanúsítvány-kapun túljut (a fej-commit itt nincs a szerveren: a következő ellenőrzés áll meg)
    const okStatus = await runHook(hw, line, { GIT_PUSH_CERT: '0'.repeat(40), GIT_PUSH_CERT_NONCE_STATUS: 'OK' });
    assert.doesNotMatch(okStatus.stderr, /nonce-állapota/);
    // valódi push aláíratlanul a tanúsítványt kérő szerverre: a nonce-állapot hiányzik, elutasítva
    const r = await push(hw, p);
    await rejectedWithoutConsumption(hw, p, r, 'check_rejected');
    assert.deepEqual(states(hw, p.jti), []);
  });
});

test('MIP-CONF-222: aláírás nélküli observe → enforce váltás (nyers beállítás vagy aláíratlan objektum); elutasítva, a mód nem vált', async () => {
  await withWorld({ mode: { mode: 'observe', configVersion: 0 } }, async (hw) => {
    const payload = encode(M([[6, hw.now()], ['mode', 'enforce'], ['ref', REF], ['config_version', 1]]));
    assert.throws(() => hw.service.setMode({ mode: 'enforce' }), ModeError);
    assert.throws(() => hw.service.setMode(payload), ModeError, 'a nyers CBOR payload nem aláírt objektum');
    assert.deepEqual(hw.service.mode, { mode: 'observe', configVersion: 0 });
  });
});

test('MIP-CONF-370: nem tulajdonosi (végrehajtói) aláírású observe → enforce váltás; elutasítva; a tulajdonosi aláírású váltás elfogadva, a visszajátszott nem', async () => {
  await withWorld({ mode: { mode: 'observe', configVersion: 0 } }, async (hw) => {
    const change = (v, k = hw.K.owner, mode = 'enforce') => signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: HOOK_CONFIG_TYP, payload: encode(M([[6, hw.now()], ['mode', mode], ['ref', REF], ['config_version', v]])) }, k.signRaw);
    assert.throws(() => hw.service.setMode(change(1, hw.K.executor)), /nem tulajdonosi kulccsal/);
    assert.throws(() => hw.service.setMode(coseSign({ alg: ALG.ESP256, typ: HOOK_CONFIG_TYP, payload: encode(M([['mode', 'enforce'], ['ref', REF], ['config_version', 1]])) }, hw.K.executor.privateKey)), ModeError);
    assert.equal(hw.service.mode.mode, 'observe');
    const ok = change(1);
    assert.deepEqual(hw.service.setMode(ok), { mode: 'enforce', configVersion: 1 });
    assert.throws(() => hw.service.setMode(ok), /nem nő/, 'visszajátszás');
  });
});

test('MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-447: a munkarepón `refs/coderifts/*` 0 találat (git-protokollon, explicit fetch-csel is), a Permit-repó és a végrehajtói tükör a sandbox identitásának 401 / 403, az OID-alapú fetch a Permit-objektumra a munkarepón bukik', async () => {
  await withWorld({}, async (hw) => {
    const p = preparePush(hw);
    assert.equal((await push(hw, p)).code, 0);
    const permitOid = git(hw, ['rev-parse', 'refs/coderifts/permits'], { cwd: hw.permits });
    const srv = await gitHttpServer({ root: hw.home, repos: { 'work.git': { auth: null }, 'permits.git': { auth: 'executor:s3cret' } }, mirror: { auth: 'executor:s3cret' } });
    try {
      const sandbox = (args) => gitAsync(hw, args, { cwd: hw.home, env: { GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '/usr/bin/false' } });
      // 221: a munkarepón refs/coderifts/* 0 találat git-protokollon
      const ls = await sandbox(['ls-remote', srv.url('work.git'), 'refs/coderifts/*']);
      assert.deepEqual([ls.code, ls.stdout.trim()], [0, '']);
      const all = await sandbox(['ls-remote', srv.url('work.git')]);
      assert.ok(all.stdout.includes('refs/heads/main') && !all.stdout.includes('refs/coderifts'));
      // 221 / 393: a Permit-repó a sandbox identitásának hitelesítés nélkül 401, más identitással 403
      const refsUrl = `${srv.url('permits.git')}/info/refs?service=git-upload-pack`;
      assert.equal(await httpStatus(refsUrl), 401);
      assert.equal(await httpStatus(refsUrl, 'sandbox:x'), 403);
      // 393: explicit fetch a sandboxból
      const fetchPermits = await sandbox(['-C', hw.wc, 'fetch', srv.url('permits.git'), 'refs/coderifts/permits:refs/x']);
      assert.notEqual(fetchPermits.code, 0);
      assert.match(fetchPermits.stderr, /could not read Username/);
      assert.deepEqual(states(hw, p.jti), ['ATTEMPTED', 'COMMITTED']);
      const fetchWork = await sandbox(['-C', hw.wc, 'fetch', srv.url('work.git'), 'refs/coderifts/permits:refs/x']);
      assert.notEqual(fetchWork.code, 0);
      assert.match(fetchWork.stderr, /couldn't find remote ref/);
      // 445: OID-alapú fetch a munkarepón egy Permit-objektumra: az objektum nincs a munkarepóban
      const byOid = await sandbox(['-C', hw.wc, 'fetch', srv.url('work.git'), permitOid]);
      assert.notEqual(byOid.code, 0);
      assert.throws(() => git(hw, ['cat-file', '-e', permitOid], { cwd: hw.work }));
      // a végrehajtó identitásával a Permit-repó olvasható (a 401 a hitelesítés hiánya, nem a repó hiánya)
      assert.equal(await httpStatus(refsUrl, 'executor:s3cret'), 200);
      // 447: a végrehajtói tükör a sandboxból
      assert.equal(await httpStatus(srv.url('mirror')), 401);
      assert.equal(await httpStatus(srv.url('mirror'), 'sandbox:x'), 403);
      // MIP-GIT-8: a Permit-repón az OID-alapú want mindhárom formája tiltva
      assert.deepEqual(permitRepoViolations(hw.permits), []);
    } finally { await srv.close(); }
  });
});

test('MIP-CONF-446: nyilvános munkarepón REST matching-refs `refs/coderifts/`-ra; üres (hosztolt út, mock GitHub)', async () => {
  const gw = await githubWorld({});
  try {
    const r = await gw.gh.check.call('GET', '/repos/o/r/git/matching-refs/coderifts/');
    assert.deepEqual([r.status, r.body], [200, []]);
    const chain = await gw.gh.check.call('GET', '/repos/o/r-permits/git/matching-refs/coderifts/');
    assert.equal(chain.status, 200, 'a lánc a külön repóban él');
  } finally { await gw.close(); }
});
