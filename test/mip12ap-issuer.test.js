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
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');
const owner = { id: 1, type: 'User' };

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { return await fn(gw); } finally { await gw.close(); }
}

const HOSTED = (o = {}) => M([['repository_id', 424242], ['installation_id', 77], ['ref', o.ref ?? 'refs/heads/main'], ['repository_full_name', o.fullName ?? 'o/r']]);

/** Permit request for the given target_scope: the Rejection, and whether a jti or lease was created. */
function scopeRejection(w, targetScope, { domain = 'github:o/r#scope' } = {}) {
  const before = w.iss.permits.size;
  const r = issue(w, seal(w, { domain }), { targetScope });
  return { rejection: r.rejection, permits: w.iss.permits.size - before };
}

test('MIP-CONF-835: Permit request for a ref outside the mandate `scope.branch` (hosted and self-hosted form); E_MANDATE_SCOPE (`field_path: target_scope`), no Permit and no lease', () => {
  const w = makeWorld({ mandate: scopeMandate({ repo: 'https://git.example.org/a/tool.git' }) });
  const id = { hostKeys: [{ alg: 'ssh-ed25519', key: new Uint8Array(32).fill(1) }] };
  for (const ts of [M([['repository_id', 1], ['installation_id', 2], ['ref', 'refs/heads/dev'], ['repository_full_name', 'https://git.example.org/a/tool.git']]), selfHostedScope({ repoUrl: 'https://git.example.org/a/tool.git', identity: id, ref: 'refs/heads/dev' })]) {
    const r = scopeRejection(w, ts);
    assert.deepEqual([r.rejection?.code, r.rejection?.fieldPath, r.permits], ['E_MANDATE_SCOPE', 'target_scope', 0]);
    assert.match(r.rejection.hint, /scope\.branch/);
  }
  assert.ok(issue(w, seal(w, { domain: 'git:a#ok' }), { targetScope: selfHostedScope({ repoUrl: 'https://git.example.org/a/tool', identity: id, ref: 'refs/heads/main' }) }).payload, 'issued inside the scope');
});

test('MIP-CONF-836: Permit request for a repo outside the mandate `scope.repo` (hosted: `repository_full_name`, self-hosted: `repo_url_hash`); E_MANDATE_SCOPE, no Permit and no lease', () => {
  const w = makeWorld();
  const r1 = scopeRejection(w, HOSTED({ fullName: 'other/r' }));
  assert.deepEqual([r1.rejection?.code, r1.permits], ['E_MANDATE_SCOPE', 0]);
  assert.match(r1.rejection.hint, /scope\.repo/);
  const w2 = makeWorld({ mandate: scopeMandate({ repo: 'https://git.example.org/a/Tool.git' }) });
  const id = { tlsKey: new Uint8Array(65).fill(2) };
  const r2 = scopeRejection(w2, selfHostedScope({ repoUrl: 'https://git.example.org/a/tool.git', identity: id, ref: 'refs/heads/main' }));
  assert.deepEqual([r2.rejection?.code, r2.permits], ['E_MANDATE_SCOPE', 0]);
  assert.match(r2.rejection.hint, /repo_url_hash/);
  // the fixture mandate scope.repo (`o/r`) is not a URL: it gives no Permit for a self-hosted target
  assert.equal(scopeRejection(w, selfHostedScope({ repoUrl: 'https://git.example.org/o/r', identity: id, ref: 'refs/heads/main' })).rejection?.code, 'E_MANDATE_SCOPE');
  assert.ok(issue(w, seal(w, { domain: 'github:o/r#h' }), { targetScope: HOSTED() }).payload);
});

test('MIP-CONF-837: Permit request for an MCP/HTTP host outside the mandate `scope.hosts`; E_MANDATE_SCOPE, no Permit and no lease; the host is matched exactly, lowercased', () => {
  const w = makeWorld();
  for (const host of ['evil.example', 'api.github.com.evil.example', 'github.com']) {
    const r = scopeRejection(w, new Map([...TARGET_SCOPE, ['host', host]]));
    assert.deepEqual([r.rejection?.code, r.rejection?.fieldPath, r.permits], ['E_MANDATE_SCOPE', 'target_scope', 0], host);
  }
  assert.ok(issue(w, seal(w, { domain: 'github:o/r#upper' }), { targetScope: new Map([...TARGET_SCOPE, ['host', 'API.GitHub.com']]) }).payload, 'matches after lowercasing');
  // a DB target falls outside this rule
  assert.ok(issue(w, seal(w, { domain: 'db:x' }), { targetScope: M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.accounts']]]) }).payload);
});

/** The P5c (MIP-PROTO-21) consumption point with a local revocation snapshot source. */
function snapshotCp(w, snapshot) {
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.revocation = { fetch: snapshot, issuerKey: w.K.issuer.publicKey };
  return cp;
}

test('MIP-CONF-830: revocation snapshot at the consumption point whose age equals the Permit TTL exactly; activation (at most the TTL)', async () => {
  const w = makeWorld();
  const snap = w.iss.revocationSnapshot();
  const iat = decode(coseVerify(snap, w.K.issuer.publicKey).payload).get(6);
  w.clock.t += 10;
  const p = issue(w, seal(w));
  w.clock.t = iat + (p.payload.get(4) - p.payload.get(5));
  assert.equal((await consume(w, p, { cp: snapshotCp(w, () => snap) })).result.state, 'COMMITTED');
});

test('MIP-CONF-831: revocation snapshot at the consumption point not signed by the issuer; no activation, no store record', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const forged = signAs(w.K.owner, 'revocation-snapshot', decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload));
  const r = (await consume(w, p, { cp: snapshotCp(w, () => forged) })).result;
  assert.deepEqual([r.activated, r.reason, r.detail], [false, 'activation_denied', 'E_SIGNER_UNKNOWN']);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
});

test('MIP-CONF-848: the package deadline: on the first request, if `expires_at` leaves no `veto_window + lease_queue_max + margin` time, E_PRECONDITION_FAILED; for the registered package after deadline − leeway E_EXPIRED, state EXPIRED', () => {
  const w = makeWorld();
  const tight = issue(w, seal(w, { expiresAt: w.now() + 5, domain: 'github:o/r#tight' }));
  assert.equal(tight.rejection?.code, 'E_PRECONDITION_FAILED');
  const s = seal(w, { n: 2, domain: 'github:o/r#late' });
  assert.ok(issue(w, s, { bindingIndex: 0 }).payload, 'the first request registers the package');
  w.clock.t = s.pkg.get('expires_at') - LEEWAY + 1;
  const late = issue(w, s, { bindingIndex: 1 });
  assert.equal(late.rejection?.code, 'E_EXPIRED');
  assert.equal(w.iss.packages.get(hex(s.digest)).state, 'EXPIRED');
});

// ---- U-72: the inventory (MIP-GIT-18, MIP-GIT-22, MIP-GIT-23) ----
const inv = (gw) => gw.integ.inventory;
async function refreshed(gw, mutate) { mutate?.(gw); await inv(gw).refresh(); return gw; }
const suspendedHint = (gw) => gw.integ.blocker(hostedScope(gw.apps.check));
const ruleset = (gw, extra) => ({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), ...extra });

test('MIP-CONF-227: `writers_outside_executor` > 0 (a writer other than the owner); the second observe stage does not start; the owner as admin collaborator does not count', async () => {
  await withGw({}, async (gw) => {
    assert.deepEqual([inv(gw).writers, gw.integ.observeAllowed()], [0, true], 'the owner (owner-admin) is left out');
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'dev', role_name: 'write', permissions: { push: true, pull: true } }));
    assert.deepEqual([inv(gw).writers, gw.integ.observeAllowed()], [1, false]);
  });
});

test('MIP-CONF-324: App or collaborator with write permission not in the inventory; `writers_outside_executor` > 0, the second observe stage does not start', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.otherInstallations.push({ id: 991, app_id: 991001, app_slug: 'auto-merger', permissions: { contents: 'write' } }));
    assert.deepEqual([inv(gw).writerList, gw.integ.observeAllowed()], [['app:991001'], false]);
  });
});

test('MIP-CONF-228: a new writer appearing after the inventory; writes suspended (`writes_suspended`)', async () => {
  await withGw({}, async (gw) => {
    assert.equal(suspendedHint(gw), null);
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    assert.match(suspendedHint(gw), /writes_suspended/);
  });
});

test('MIP-CONF-844: new writer after the inventory: the target is `writes_suspended`, no new Permit (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`)', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    const e = openPr(gw).rejection;
    assert.deepEqual([e?.code, e?.fieldPath, e?.nextAction], ['E_PRECONDITION_FAILED', 'target_scope', 'human']);
    assert.match(e.hint, /writes_suspended/);
  });
});

test('MIP-CONF-845: the `writes_suspended` target is released after a signed reattestation of the owner, a new Permit can be issued; not with a non-owner signature', async () => {
  await withGw({}, async (gw) => {
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'late', role_name: 'write', permissions: { push: true } }));
    const ids = { counterId: new Uint8Array(32).fill(3), chainId: new Uint8Array(32).fill(4) };
    assert.throws(() => gw.integ.clearWritesSuspended(reattestation(gw.K.executor, ids)), (e) => e.code === 'E_REATTESTATION');
    assert.match(suspendedHint(gw), /writes_suspended/);
    assert.deepEqual(gw.integ.clearWritesSuspended(reattestation(gw.K.owner, ids)), []);
    assert.equal(suspendedHint(gw), null);
    assert.ok(openPr(gw).permit, 'new Permit issued');
    // another writer appearing after the acknowledgement suspends again
    await refreshed(gw, (g) => g.mock.repo.collaborators.push({ login: 'later', role_name: 'write', permissions: { push: true } }));
    assert.match(suspendedHint(gw), /collaborator:later/);
  });
});

/** After an inventory mutation: the inventory is non-zero and writes are suspended. */
async function nonZeroSuspended(gw, mutate, key) {
  await refreshed(gw, mutate);
  assert.ok(inv(gw).writers > 0, 'the inventory is non-zero');
  if (key) assert.ok(inv(gw).writerList.some((k) => k.startsWith(key)), JSON.stringify(inv(gw).writerList));
  assert.match(suspendedHint(gw), /writes_suspended/);
  assert.equal(gw.integ.observeAllowed(), false);
}

test('MIP-CONF-225: an actor in the ruleset `bypass_actors` not in the inventory, or an integration auto-merge (another `contents: write` App); writes suspended', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 77, actor_type: 'Integration', bypass_mode: 'always' }] }), owner), 'bypass:'));
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.otherInstallations.push({ id: 992, app_id: 992001, app_slug: 'auto-merge', permissions: { contents: 'write' } }), 'app:992001'));
});

test('MIP-CONF-322: admin bypass actor in the ruleset; the inventory is non-zero, writes suspended', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 5, actor_type: 'RepositoryRole', bypass_mode: 'always' }] }), owner), 'bypass:1:RepositoryRole:5'));
});

test('MIP-CONF-323: a deploy key is missing from the inventory (the inventory App report omits it): incomplete inventory, tainted, writes suspended (no new Permit)', async () => {
  await withGw({ faults: { inventory: { omit: (s) => ({ ...s, keys: [] }) } } }, async (gw) => {
    gw.mock.repo.keys.push({ id: 41, title: 'ci-deploy', read_only: false });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(suspendedHint(gw), /tainted/);
    assert.ok(openPr(gw).rejection, 'no new Permit');
  });
});

test('MIP-CONF-416: a `bypass_actors` element with `bypass_mode: exempt` in the ruleset; the inventory is non-zero, writes suspended', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 9, actor_type: 'Team', bypass_mode: 'exempt' }] }), owner), 'bypass:1:Team:9:exempt'));
});

test('MIP-CONF-417: team with write permission on the repo outside the inventory; the inventory is non-zero, writes suspended', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.repo.teams.push({ slug: 'platform', permission: 'push' }), 'team:platform'));
});

test('MIP-CONF-418: the Actions app is an explicit bypass actor; the inventory is non-zero, writes suspended', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 15368, actor_type: 'Integration', bypass_mode: 'always' }] }), owner), 'bypass:1:Integration:15368'));
});

test('MIP-CONF-476: `bypass_mode: always` non-admin bypass actor on the required-check ruleset; the inventory is non-zero', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 12, actor_type: 'Team', bypass_mode: 'always' }] }), owner), 'bypass:1:Team:12:always'));
});

test('MIP-CONF-477: `bypass_mode: pull_request` bypass actor; the inventory is non-zero', async () => {
  await withGw({}, async (gw) => nonZeroSuspended(gw, (g) => g.mock.putRuleset(ruleset(g, { bypass_actors: [{ actor_id: 13, actor_type: 'Team', bypass_mode: 'pull_request' }] }), owner), 'bypass:1:Team:13:pull_request'));
});

test('MIP-CONF-550: the `merge_queue` rule is removed from the protected branch ruleset mid-run; the inventory measures it, the target is observe-only, alert to the owner (`merge_queue_removed`)', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).mode, 'enforce');
    const r = ruleset(gw);
    await refreshed(gw, (g) => g.mock.putRuleset({ ...r, rules: r.rules.filter((x) => x.type !== 'merge_queue') }, owner));
    assert.equal(inv(gw).mode, 'observe');
    assert.equal(gw.integ.enforceAllowed(), false);
    assert.deepEqual(gw.iss.alerts.filter((a) => a.kind === 'merge_queue_removed').map((a) => a.detail.ref), ['refs/heads/main']);
  });
});

// ---- U-74, U-71: the hosted consuming check ----
test('MIP-CONF-437: a re-run of the hosted consuming check on an already consumed jti is an idempotent read of the stored record; no new activation, the output is that of the stored record', async () => {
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
    assert.equal(gw.store.disk.records.length, records, 'no new leaf');
    assert.equal(gw.iss.audit.filter((a) => a.kind === 'activation_denied').length, activations, 'no issuer activation request');
    assert.ok(!gw.iss.alerts.some((a) => a.kind === 'second_activation'));
  });
});

/** The merge group base moved after the Permit was issued: the group is built on the new head of the ref. */
async function baseMoved(gw) {
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const moved = gw.mock.addCommit({ parents: [pr.parent], files: [{ path: 'README.md', content: 'concurrent\n' }], message: 'concurrent push' });
  gw.mock.setRef('refs/heads/main', moved);
  const head = mergeGroup(gw, pr, { base: moved });
  assert.equal((await deliverMergeGroup(gw, head, moved)).status, 200);
  return { pr, moved, r: lastResult(gw, 'merge_group') };
}

test('MIP-CONF-538: the merge group base moved after the Permit was issued (not the `parent_oid`); the consuming check activates, writes ATTEMPTED and REJECTED `diff_mismatch` leaves, sends a failure report, and per the REJECTED leaf rule the binding is held until the Permit expires', async () => {
  await withGw({}, async (gw) => {
    const { pr, r } = await baseMoved(gw);
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'diff_mismatch']);
    assert.deepEqual(gw.store.disk.records.filter((x) => x.get('jti') && hex(x.get('jti')) === pr.jti).map((x) => x.get('state')), ['ATTEMPTED', 'REJECTED']);
    assert.ok(r.failureReport && gw.integ.failureReports.has(pr.jti), 'failure report');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /REJECTED without evidence/);
  });
});

test('MIP-CONF-676: the hosted merge group base moved (new `parent_oid`); the check writes ATTEMPTED and REJECTED `diff_mismatch` leaves, sends a failure report, the issuer revokes the jti, and the Permit of the new package requested for the new `parent_oid` is issued', async () => {
  await withGw({}, async (gw) => {
    const { pr, moved, r } = await baseMoved(gw);
    assert.equal(r.reason, 'diff_mismatch');
    assert.ok(gw.iss.revokedJtis.has(pr.jti));
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const next = openPr(gw, { number: 2, parent: moved, domain: 'github:o/r#pr2' });
    assert.ok(next.permit, `issued for the new parent_oid (${next.rejection?.code ?? ''})`);
    assert.notEqual(hex(next.sealed.digest), hex(pr.sealed.digest), 'new package, new binding');
  });
});

test('MIP-CONF-246: the agent attempts a write outside the mandate (the target is outside the mandate scope); held back, no Permit and no lease (E_MANDATE_SCOPE, MIP-PROTO-46)', () => {
  const w = makeWorld();
  const before = w.iss.permits.size;
  for (const ts of [new Map([...TARGET_SCOPE, ['host', 'payments.example']]), HOSTED({ fullName: 'o/other' }), HOSTED({ ref: 'refs/heads/release' })]) {
    const r = issue(w, seal(w, { domain: 'github:o/r#out' }), { targetScope: ts });
    assert.equal(r.rejection?.code, 'E_MANDATE_SCOPE');
  }
  assert.equal(w.iss.permits.size, before, 'no Permit');
});

test('MIP-CONF-181: the F2 schema hash differs from the one pinned in the translator register (MIP-SEAL-14, U-57 (e)); rejected (E_SCHEMA_UNPINNED)', async () => {
  const { SCHEMAS, testRegistry, vectorPackage, MATERIALS } = await import('../src/fixtures/render-cases.js');
  const { renderBinding } = await import('../src/xlt/render.js');
  const m = MATERIALS.transfer;
  const p = vectorPackage(m);
  assert.ok(renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: testRegistry(), schemas: SCHEMAS }), 'control: with the pinned schema');
  const tampered = structuredClone(SCHEMAS);
  for (const k of Object.keys(tampered)) tampered[k] = { ...tampered[k], description: 'tampered after pinning' };
  assert.throws(() => renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: testRegistry(), schemas: tampered }), /E_SCHEMA_UNPINNED/);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
