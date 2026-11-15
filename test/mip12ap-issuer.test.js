// Covers: MIP-CONF-181, MIP-CONF-246, MIP-CONF-225, MIP-CONF-227, MIP-CONF-228, MIP-CONF-322, MIP-CONF-323, MIP-CONF-324, MIP-CONF-416, MIP-CONF-417,
// MIP-CONF-418, MIP-CONF-437, MIP-CONF-476, MIP-CONF-477, MIP-CONF-538, MIP-CONF-550, MIP-CONF-676, MIP-CONF-830, MIP-CONF-831,
// MIP-CONF-835, MIP-CONF-836, MIP-CONF-837, MIP-CONF-844, MIP-CONF-845, MIP-CONF-848.
// MIP 1.2ap, the issuer side of the decision table: the mandate scope of the target (U-115, MIP-PROTO-46), the owner excluded from
// `writers_outside_executor` and the `writes_suspended` state (U-72, MIP-GIT-22/23), the merge_queue_removed alert (U-73), the
// hosted re-run as an idempotent read (U-74), the hosted base-moved failure per MIP-GIT-17 (U-71), the PROTO-21 snapshot cases
// (U-78) and the transition–code table's deadline codes (U-77).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { LEEWAY } from '../src/issuer/constants.js';
import { selfHostedScope } from '../src/git-hook/scope.js';
import { bindingBlocker } from '../src/issuer/bindings.js';
import { makeWorld, seal, issue, consume, consumptionPoint, signAs, reattestation, anchor, scopeMandate, M, TARGET_SCOPE } from './p2a/world.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult, hostedScope } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';

const hex = (b) => Buffer.from(b).toString('hex');
const owner = { id: 1, type: 'User' };

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { return await fn(gw); } finally { await gw.close(); }
}

const HOSTED = (o = {}) => M([['repository_id', 424242], ['installation_id', 77], ['ref', o.ref ?? 'refs/heads/main'], ['repository_full_name', o.fullName ?? 'o/r']]);

/** Permit-kérés a megadott target_scope-ra: a Rejection, és hogy jti vagy lease keletkezett-e. */
function scopeRejection(w, targetScope, { domain = 'github:o/r#scope' } = {}) {
  const before = w.iss.permits.size;
  const r = issue(w, seal(w, { domain }), { targetScope });
  return { rejection: r.rejection, permits: w.iss.permits.size - before };
}

test('MIP-CONF-835: Permit-kérés a mandátum `scope.branch`-én kívüli refre (hosztolt és önüzemeltetett alakban); E_MANDATE_SCOPE (`field_path: target_scope`), Permit és lease nélkül', () => {
  const w = makeWorld({ mandate: scopeMandate({ repo: 'https://git.example.org/a/tool.git' }) });
  const id = { hostKeys: [{ alg: 'ssh-ed25519', key: new Uint8Array(32).fill(1) }] };
  for (const ts of [M([['repository_id', 1], ['installation_id', 2], ['ref', 'refs/heads/dev'], ['repository_full_name', 'https://git.example.org/a/tool.git']]), selfHostedScope({ repoUrl: 'https://git.example.org/a/tool.git', identity: id, ref: 'refs/heads/dev' })]) {
    const r = scopeRejection(w, ts);
    assert.deepEqual([r.rejection?.code, r.rejection?.fieldPath, r.permits], ['E_MANDATE_SCOPE', 'target_scope', 0]);
    assert.match(r.rejection.hint, /scope\.branch/);
  }
  assert.ok(issue(w, seal(w, { domain: 'git:a#ok' }), { targetScope: selfHostedScope({ repoUrl: 'https://git.example.org/a/tool', identity: id, ref: 'refs/heads/main' }) }).payload, 'a hatókörön belül kiadva');
});

test('MIP-CONF-836: Permit-kérés a mandátum `scope.repo`-ján kívüli repóra (hosztolt: `repository_full_name`, önüzemeltetett: `repo_url_hash`); E_MANDATE_SCOPE, Permit és lease nélkül', () => {
  const w = makeWorld();
  const r1 = scopeRejection(w, HOSTED({ fullName: 'other/r' }));
  assert.deepEqual([r1.rejection?.code, r1.permits], ['E_MANDATE_SCOPE', 0]);
  assert.match(r1.rejection.hint, /scope\.repo/);
  const w2 = makeWorld({ mandate: scopeMandate({ repo: 'https://git.example.org/a/Tool.git' }) });
  const id = { tlsKey: new Uint8Array(65).fill(2) };
  const r2 = scopeRejection(w2, selfHostedScope({ repoUrl: 'https://git.example.org/a/tool.git', identity: id, ref: 'refs/heads/main' }));
  assert.deepEqual([r2.rejection?.code, r2.permits], ['E_MANDATE_SCOPE', 0]);
  assert.match(r2.rejection.hint, /repo_url_hash/);
  // a fixture-mandátum scope.repo-ja (`o/r`) nem URL: önüzemeltetett célra nem ad Permitet
  assert.equal(scopeRejection(w, selfHostedScope({ repoUrl: 'https://git.example.org/o/r', identity: id, ref: 'refs/heads/main' })).rejection?.code, 'E_MANDATE_SCOPE');
  assert.ok(issue(w, seal(w, { domain: 'github:o/r#h' }), { targetScope: HOSTED() }).payload);
});

test('MIP-CONF-837: Permit-kérés a mandátum `scope.hosts`-án kívüli MCP/HTTP-hosztra; E_MANDATE_SCOPE, Permit és lease nélkül; a hoszt kisbetűsen, pontosan egyeztetve', () => {
  const w = makeWorld();
  for (const host of ['evil.example', 'api.github.com.evil.example', 'github.com']) {
    const r = scopeRejection(w, new Map([...TARGET_SCOPE, ['host', host]]));
    assert.deepEqual([r.rejection?.code, r.rejection?.fieldPath, r.permits], ['E_MANDATE_SCOPE', 'target_scope', 0], host);
  }
  assert.ok(issue(w, seal(w, { domain: 'github:o/r#upper' }), { targetScope: new Map([...TARGET_SCOPE, ['host', 'API.GitHub.com']]) }).payload, 'kisbetűsítve egyezik');
  // DB-cél ezen a szabályon kívül esik
  assert.ok(issue(w, seal(w, { domain: 'db:x' }), { targetScope: M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.accounts']]]) }).payload);
});

/** A P5c (MIP-PROTO-21) fogyasztási pontja helyi visszavonási pillanatkép-forrással. */
function snapshotCp(w, snapshot) {
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.revocation = { fetch: snapshot, issuerKey: w.K.issuer.publicKey };
  return cp;
}

test('MIP-CONF-830: pontosan a Permit TTL-jével egyező korú visszavonási pillanatkép a fogyasztási ponton; élesítés (legfeljebb a TTL)', async () => {
  const w = makeWorld();
  const snap = w.iss.revocationSnapshot();
  const iat = decode(coseVerify(snap, w.K.issuer.publicKey).payload).get(6);
  w.clock.t += 10;
  const p = issue(w, seal(w));
  w.clock.t = iat + (p.payload.get(4) - p.payload.get(5));
  assert.equal((await consume(w, p, { cp: snapshotCp(w, () => snap) })).result.state, 'COMMITTED');
});

test('MIP-CONF-831: nem a kibocsátó aláírt visszavonási pillanatképe a fogyasztási ponton; nincs élesítés, tárrekord nélkül', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const forged = signAs(w.K.owner, 'revocation-snapshot', decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload));
  const r = (await consume(w, p, { cp: snapshotCp(w, () => forged) })).result;
  assert.deepEqual([r.activated, r.reason, r.detail], [false, 'activation_denied', 'E_SIGNER_UNKNOWN']);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
});

test('MIP-CONF-848: a csomag határideje: az első kérésre, ha az `expires_at` nem hagy `veto_window + lease_queue_max + margin` időt, E_PRECONDITION_FAILED; a regisztrált csomagra a határidő − leeway után E_EXPIRED, állapot EXPIRED', () => {
  const w = makeWorld();
  const tight = issue(w, seal(w, { expiresAt: w.now() + 5, domain: 'github:o/r#tight' }));
  assert.equal(tight.rejection?.code, 'E_PRECONDITION_FAILED');
  const s = seal(w, { n: 2, domain: 'github:o/r#late' });
  assert.ok(issue(w, s, { bindingIndex: 0 }).payload, 'az első kérés regisztrálja a csomagot');
  w.clock.t = s.pkg.get('expires_at') - LEEWAY + 1;
  const late = issue(w, s, { bindingIndex: 1 });
  assert.equal(late.rejection?.code, 'E_EXPIRED');
  assert.equal(w.iss.packages.get(hex(s.digest)).state, 'EXPIRED');
});

// ---- U-72: a leltár (MIP-GIT-18, MIP-GIT-22, MIP-GIT-23) ----
const inv = (gw) => gw.integ.inventory;
async function refreshed(gw, mutate) { mutate?.(gw); await inv(gw).refresh(); return gw; }
const suspendedHint = (gw) => gw.integ.blocker(hostedScope(gw.apps.check));
const ruleset = (gw, extra) => ({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), ...extra });

test('MIP-CONF-227: `writers_outside_executor` > 0 (a tulajdonoson kívüli író); az observe második lépcsője nem indul; a tulajdonos admin-collaboratorként nem számít', async () => {
  await withGw({}, async (gw) => {
    assert.deepEqual([inv(gw).writers, gw.integ.observeAllowed()], [0, true], 'a tulajdonos (owner-admin) kimarad');
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'dev', role_name: 'write', permissions: { push: true, pull: true } }));
    assert.deepEqual([inv(gw).writers, gw.integ.observeAllowed()], [1, false]);
  });
});

test('MIP-CONF-324: nem leltározott write-jogú App vagy collaborator; `writers_outside_executor` > 0, az observe második lépcsője nem indul', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.otherInstallations.push({ id: 991, app_id: 991001, app_slug: 'auto-merger', permissions: { contents: 'write' } }));
    assert.deepEqual([inv(gw).writerList, gw.integ.observeAllowed()], [['app:991001'], false]);
  });
});

test('MIP-CONF-228: a leltár után megjelenő új író; az írások felfüggesztve (`writes_suspended`)', async () => {
  await withGw({}, async (gw) => {
    assert.equal(suspendedHint(gw), null);
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    assert.match(suspendedHint(gw), /writes_suspended/);
  });
});

test('MIP-CONF-844: új író a leltár után: a cél `writes_suspended`, új Permit nincs (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`)', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    const e = openPr(gw).rejection;
    assert.deepEqual([e?.code, e?.fieldPath, e?.nextAction], ['E_PRECONDITION_FAILED', 'target_scope', 'human']);
    assert.match(e.hint, /writes_suspended/);
  });
});

test('MIP-CONF-845: a `writes_suspended` cél a tulajdonos aláírt újraattesztálása után feloldva, új Permit kiadható; nem tulajdonosi aláírással nem', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    const ids = { counterId: new Uint8Array(32).fill(3), chainId: new Uint8Array(32).fill(4) };
    assert.throws(() => gw.integ.clearWritesSuspended(reattestation(gw.K.executor, ids)), (e) => e.code === 'E_REATTESTATION');
    assert.match(suspendedHint(gw), /writes_suspended/);
    assert.deepEqual(gw.integ.clearWritesSuspended(reattestation(gw.K.owner, ids)), []);
    assert.equal(suspendedHint(gw), null);
    assert.ok(openPr(gw).permit, 'új Permit kiadva');
    // a nyugtázás után megjelenő újabb író ismét felfüggeszt
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'later', role_name: 'write', permissions: { push: true } }));
    assert.match(suspendedHint(gw), /collaborator:later/);
  });
});

/** Egy leltár-mutáció után: a leltár nem nulla, és az írások felfüggesztve. */
async function nonZeroSuspended(gw, mutate, key) {
  await refreshed(gw, mutate);
  assert.ok(inv(gw).writers > 0, 'a leltár nem nulla');
  if (key) assert.ok(inv(gw).writerList.some((k) => k.startsWith(key)), JSON.stringify(inv(gw).writerList));
  assert.match(suspendedHint(gw), /writes_suspended/);
  assert.equal(gw.integ.observeAllowed(), false);
}

test('MIP-CONF-225: a rulesets `bypass_actors`-ában nem leltározott szereplő, vagy integrációs auto-merge (más `contents: write` App); az írások felfüggesztve', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 77, actor_type: 'Integration', bypass_mode: 'always' }] }), owner), 'bypass:'));
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.otherInstallations.push({ id: 992, app_id: 992001, app_slug: 'auto-merge', permissions: { contents: 'write' } }), 'app:992001'));
});

test('MIP-CONF-322: admin bypass-szereplő a rulesetben; a leltár nem nulla, az írások felfüggesztve', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 5, actor_type: 'RepositoryRole', bypass_mode: 'always' }] }), owner), 'bypass:1:RepositoryRole:5'));
});

test('MIP-CONF-323: a leltárból hiányzik egy deploy key (a leltár-App jelentése kihagyja): hiányos leltár, tainted, az írások felfüggesztve (új Permit nincs)', async () => {
  await withGw({ faults: { inventory: { omit: (s) => ({ ...s, keys: [] }) } } }, async (gw) => {
    gw.mock.repo.keys.push({ id: 41, title: 'ci-deploy', read_only: false });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(suspendedHint(gw), /tainted/);
    assert.ok(openPr(gw).rejection, 'új Permit nincs');
  });
});

test('MIP-CONF-416: a rulesetben `bypass_mode: exempt` értékű `bypass_actors` elem; a leltár nem nulla, az írások felfüggesztve', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 9, actor_type: 'Team', bypass_mode: 'exempt' }] }), owner), 'bypass:1:Team:9:exempt'));
});

test('MIP-CONF-417: write-jogú csapat a repón a leltáron kívül; a leltár nem nulla, az írások felfüggesztve', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.repo.teams.push({ slug: 'platform', permission: 'push' }), 'team:platform'));
});

test('MIP-CONF-418: az Actions app explicit bypass-szereplő; a leltár nem nulla, az írások felfüggesztve', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 15368, actor_type: 'Integration', bypass_mode: 'always' }] }), owner), 'bypass:1:Integration:15368'));
});

test('MIP-CONF-476: `bypass_mode: always` nem-admin bypass-szereplő a required-check ruleseten; a leltár nem nulla', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 12, actor_type: 'Team', bypass_mode: 'always' }] }), owner), 'bypass:1:Team:12:always'));
});

test('MIP-CONF-477: `bypass_mode: pull_request` bypass-szereplő; a leltár nem nulla', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 13, actor_type: 'Team', bypass_mode: 'pull_request' }] }), owner), 'bypass:1:Team:13:pull_request'));
});

test('MIP-CONF-550: a védett ág rulesetjéből a `merge_queue` szabályt menet közben eltávolítják; a leltár méri, a cél observe-only, riasztás a tulajdonosnak (`merge_queue_removed`)', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).mode, 'enforce');
    const r = ruleset(gw);
    await refreshed(gw, (g) => g.mock.putRuleset({ ...r, rules: r.rules.filter((x) => x.type !== 'merge_queue') }, owner));
    assert.equal(inv(gw).mode, 'observe');
    assert.equal(gw.integ.enforceAllowed(), false);
    assert.deepEqual(gw.iss.alerts.filter((a) => a.kind === 'merge_queue_removed').map((a) => a.detail.ref), ['refs/heads/main']);
  });
});

// ---- U-74, U-71: a hosztolt fogyasztó check ----
test('MIP-CONF-437: a hosztolt fogyasztó check újrafutása egy már fogyasztott jti-re a tárolt rekord idempotens olvasása; új aktiválás nincs, a kimenet a tárolt rekordé', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
    assert.equal(lastResult(gw, 'merge_group').state, 'COMMITTED');
    const activations = gw.iss.audit.filter((a) => a.kind === 'activation_denied').length;
    const records = gw.store.disk.records.length;
    assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200, 're-run');
    const again = lastResult(gw, 'merge_group');
    assert.deepEqual([again.idempotent, again.state, again.ok], [true, 'COMMITTED', true]);
    assert.equal(gw.store.disk.records.length, records, 'nincs új levél');
    assert.equal(gw.iss.audit.filter((a) => a.kind === 'activation_denied').length, activations, 'nincs kibocsátói aktiválási kérelem');
    assert.ok(!gw.iss.alerts.some((a) => a.kind === 'second_activation'));
  });
});

/** A merge group alapja a Permit kiadása után elmozdult: a group a ref új fejére épül. */
async function baseMoved(gw) {
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const moved = gw.mock.addCommit({ parents: [pr.parent], files: [{ path: 'README.md', content: 'concurrent\n' }], message: 'concurrent push' });
  gw.mock.setRef('refs/heads/main', moved);
  const head = mergeGroup(gw, pr, { base: moved });
  assert.equal((await deliverMergeGroup(gw, head, moved)).status, 200);
  return { pr, moved, r: lastResult(gw, 'merge_group') };
}

test('MIP-CONF-538: a merge group alapja a Permit kiadása után elmozdult (nem a `parent_oid`); a fogyasztó check aktivál, ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, és a kötés a REJECTED levél szabálya szerint a Permit lejáratáig foglalt', async () => {
  await withGw({}, async (gw) => {
    const { pr, r } = await baseMoved(gw);
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'diff_mismatch']);
    assert.deepEqual(gw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === pr.jti).map((x) => x.get('state')), ['ATTEMPTED', 'REJECTED']);
    assert.ok(r.failureReport && gw.integ.failureReports.has(pr.jti), 'bukás-jelentés');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /bizonyíték nélküli REJECTED/);
  });
});

test('MIP-CONF-676: a hosztolt merge group alapja elmozdult (új `parent_oid`); a check ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, a kibocsátó a jti-t visszavonja, és az új `parent_oid`-ra kért új csomag Permitje kiadva', async () => {
  await withGw({}, async (gw) => {
    const { pr, moved, r } = await baseMoved(gw);
    assert.equal(r.reason, 'diff_mismatch');
    assert.ok(gw.iss.revokedJtis.has(pr.jti));
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const next = openPr(gw, { number: 2, parent: moved, domain: 'github:o/r#pr2' });
    assert.ok(next.permit, `az új parent_oid-ra kiadva (${next.rejection?.code ?? ''})`);
    assert.notEqual(hex(next.sealed.digest), hex(pr.sealed.digest), 'új csomag, új kötés');
  });
});

test('MIP-CONF-246: az ügynök mandátumon kívüli írást kísérel meg (a cél a mandátum scope-ján kívül); visszatartva, Permit és lease nincs (E_MANDATE_SCOPE, MIP-PROTO-46)', () => {
  const w = makeWorld();
  const before = w.iss.permits.size;
  for (const ts of [new Map([...TARGET_SCOPE, ['host', 'payments.example']]), HOSTED({ fullName: 'o/other' }), HOSTED({ ref: 'refs/heads/release' })]) {
    const r = issue(w, seal(w, { domain: 'github:o/r#out' }), { targetScope: ts });
    assert.equal(r.rejection?.code, 'E_MANDATE_SCOPE');
  }
  assert.equal(w.iss.permits.size, before, 'Permit nincs');
});

test('MIP-CONF-181: az F2 séma hashe eltér a fordító-regiszterben pinnelttől (MIP-SEAL-14, U-57 (e)); elutasítva (E_SCHEMA_UNPINNED)', async () => {
  const { SCHEMAS, testRegistry, vectorPackage, MATERIALS } = await import('../src/fixtures/render-cases.js');
  const { renderBinding } = await import('../src/xlt/render.js');
  const m = MATERIALS.transfer;
  const p = vectorPackage(m);
  assert.ok(renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: testRegistry(), schemas: SCHEMAS }), 'kontroll: a pinnelt sémával');
  const tampered = structuredClone(SCHEMAS);
  for (const k of Object.keys(tampered)) tampered[k] = { ...tampered[k], description: 'tampered after pinning' };
  assert.throws(() => renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: testRegistry(), schemas: tampered }), /E_SCHEMA_UNPINNED/);
});

