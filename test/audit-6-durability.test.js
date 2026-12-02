// Covers: no new CONF row; audit-6-durability (MIP 1.2at U-216): the durable write (M6: the temporary file fsynced, renamed, the
// directory fsynced; the call order is read from the node:fs calls the writers make, not from a power cut), the issuer-signed
// issued-Permit book (M6b), the store's two files as one recoverable write (M5: a stop between the two renames, the next opening),
// the lease of a never activated Permit (M2: free after not_after + leeway), the retry count across a restart (M3), a restarted
// keys or credentials step next to an existing file (M12), and the list reads of the hosted path (H8: the second page, the page
// ceiling, the compare of the merge pairing beyond its first page, the fallback poller's page ceiling).
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs, { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { writeAtomic, JOURNAL_FILE } from '../src/provision/journal.js';
import { writeEpochs } from '../src/issuer/epochs.js';
import { SignCountBook } from '../src/issuer/sign-counts.js';
import { openFileStore, STORE_FILES } from '../src/store/soft/file-store.js';
import { PermitBook, restoreIssuedPermits } from '../src/issuer/permit-book.js';
import { openPermit } from '../src/issuer/activation.js';
import { LEEWAY } from '../src/issuer/constants.js';
import { listAll, LIST_MAX_PAGES } from '../src/issuer/github/inventory.js';
import { FallbackPoller, openPullsMissingCheck } from '../src/executor/github-hook/fallback.js';
import { makeWorld, seal, issue, keys, anchor } from './p2a/world.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult, FILES, SCOPE } from './p3/github-world.js';
import { machine, provision } from './p5/provisioned.js';

const hex = (b) => Buffer.from(b).toString('hex');
const withDir = (f) => { const dir = mkdtempSync(join(tmpdir(), 'rs-audit6-')); try { return f(dir); } finally { rmSync(dir, { recursive: true, force: true }); } };
const errOf = (f) => { try { f(); return null; } catch (e) { return e; } };

// ---- M6: the call order of a durable write, from the node:fs calls (the module object and, synced, its named exports) ----

/** Runs `f` with the fs calls recorded: [op, path] (write, fsync), [rename, from, to]; a file descriptor is named by its path. */
function recordFs(f, { throwOnRename = null } = {}) {
  const ops = []; const fds = new Map();
  const wrap = (name, before, after) => {
    const orig = fs[name];
    mock.method(fs, name, function wrapped(...a) { before?.(a); const r = orig.apply(fs, a); after?.(a, r); return r; });
  };
  // a stop (throwOnRename) is the process gone: from it on no write, rename or removal reaches the directory
  let stopped = null;
  const gone = () => { if (stopped) throw stopped; };
  wrap('openSync', (a) => { if (a[1] && a[1] !== 'r') gone(); }, (a, fd) => fds.set(fd, String(a[0])));
  wrap('writeFileSync', (a) => { gone(); ops.push(['write', typeof a[0] === 'number' ? fds.get(a[0]) : String(a[0])]); });
  wrap('fsyncSync', (a) => ops.push(['fsync', fds.get(a[0])]));
  wrap('rmSync', gone);
  wrap('linkSync', gone);
  wrap('renameSync', (a) => {
    gone();
    ops.push(['rename', String(a[0]), String(a[1])]);
    if (throwOnRename?.(String(a[1]))) {
      stopped = Object.assign(new Error(`test: the process stops before the rename onto ${a[1]}`), { code: 'TEST_STOP' });
      throw stopped;
    }
  });
  syncBuiltinESMExports();
  try { return { ops, value: f() }; } catch (e) { return { ops, error: e }; } finally { mock.restoreAll(); syncBuiltinESMExports(); }
}

/** The steps of the write onto `target`: 'write, fsync, rename, dir fsync' when all four are there in that order, else what was. */
function durableOrder(ops, target) {
  const r = ops.findIndex((o) => o[0] === 'rename' && o[2] === target);
  if (r < 0) return `no rename onto ${target}`;
  const tmp = ops[r][1];
  const w = ops.findIndex((o, i) => i < r && o[0] === 'write' && o[1] === tmp);
  const synced = ops.some((o, i) => i > w && i < r && o[0] === 'fsync' && o[1] === tmp);
  const dirSynced = ops.some((o, i) => i > r && o[0] === 'fsync' && o[1] === dirname(target));
  return [w >= 0 ? 'write' : null, synced ? 'fsync' : null, 'rename', dirSynced ? 'dir fsync' : null].filter(Boolean).join(', ');
}

const DURABLE = 'write, fsync, rename, dir fsync';

test('audit-6 M6 (U-216) the writes a decision rests on are durable: the journal (and every provisioning file through it), the epochs file, the sign counts, the store\'s two files and the issued-Permit book each go write, fsync of the new file, rename, fsync of the directory', () => withDir((dir) => {
  const w = makeWorld();
  const got = {};
  const order = (name, target, f) => { const r = recordFs(f); assert.equal(r.error, undefined, r.error?.message); got[name] = durableOrder(r.ops, target); };
  order('journal', join(dir, JOURNAL_FILE), () => writeAtomic(join(dir, JOURNAL_FILE), '{}\n'));
  order('epochs', join(dir, 'epochs.json'), () => writeEpochs(join(dir, 'epochs.json'), { policy: [{ epoch: 1, digest: 'ab'.repeat(32) }], mandate: [{ epoch: 1, digest: 'ab'.repeat(32) }] }));
  order('sign counts', join(dir, 'sign-counts.json'), () => new SignCountBook({ file: join(dir, 'sign-counts.json') }).record('aa', 1));
  const store = join(dir, 'store');
  let r = recordFs(() => openFileStore({ dir: store, storeId: 'exec-store-1', signingKey: keys().executor.privateKey, now: w.now }));
  assert.equal(r.error, undefined, r.error?.message);
  got['store counter'] = durableOrder(r.ops, join(store, STORE_FILES.counter));
  got['store disk'] = durableOrder(r.ops, join(store, STORE_FILES.disk));
  r = recordFs(() => new PermitBook({ file: join(dir, 'issued-permits.json'), openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY }).save());
  assert.equal(r.error, undefined, r.error?.message);
  got['issued-Permit book'] = durableOrder(r.ops, join(dir, 'issued-permits.json'));
  assert.deepEqual(got, Object.fromEntries(Object.keys(got).map((k) => [k, DURABLE])));
}));

// ---- M6b: the issued-Permit book is signed by the issuer ----

/** A world whose issuer writes the book at `file` (a restart: a second world restored from the same file). */
function bookWorld(file, o = {}) {
  const w = makeWorld(o);
  const book = new PermitBook({ file, openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY });
  book.save();
  w.iss.config = { ...w.iss.config, permitBook: book };
  restoreIssuedPermits(w.iss, book, { recordOf: () => null, storeId: 'exec-store-1' });
  return w;
}
const entriesOf = (doc) => doc.entries ?? doc; // the signed form keeps the entries under `entries`; the earlier form is the map itself
const reopen = (file, w) => errOf(() => new PermitBook({ file, openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY })) ?? new PermitBook({ file, openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY });

test('audit-6 M6b (U-216) the issued-Permit book is chained and signed by the issuer: an entry whose revocation was removed, a revocation-only entry deleted, an activated bit cleared, each stops the next start by name (E_EPOCH_FILE); the book as written loads with both revocations', () => withDir((dir) => {
  const file = join(dir, 'issued-permits.json');
  const w = bookWorld(file);
  const p = issue(w, seal(w, { domain: 'book:1' }));
  assert.ok(p.payload, p.rejection?.message);
  const jti = hex(p.payload.get(7));
  w.iss.markActivated(jti, { storeId: 'exec-store-1', writerEpoch: 1 });
  w.iss.revoke(jti, 'failure_report');
  const other = '33'.repeat(16);
  w.iss.revoke(other, 'final_activation_rejection');
  const written = readFileSync(file, 'utf8');
  assert.deepEqual(reopen(file, w).revokedJtis?.().sort(), [jti, other].sort(), 'the book as written');
  const changes = {
    'revocation removed': (d) => { delete entriesOf(d)[jti].revoked; },
    'revocation-only entry deleted': (d) => { delete entriesOf(d)[other]; },
    'activated bit cleared': (d) => { entriesOf(d)[jti].activated = false; },
  };
  const got = {};
  for (const [name, change] of Object.entries(changes)) {
    const doc = JSON.parse(written);
    change(doc);
    writeFileSync(file, JSON.stringify(doc, null, 2));
    const r = reopen(file, w);
    got[name] = r instanceof Error ? r.code : `accepted, revoked ${JSON.stringify(r.revokedJtis())}, activated ${r.restored().map((x) => x.activated).join(',')}`;
  }
  writeFileSync(file, written);
  assert.deepEqual(got, { 'revocation removed': 'E_EPOCH_FILE', 'revocation-only entry deleted': 'E_EPOCH_FILE', 'activated bit cleared': 'E_EPOCH_FILE' });
}));

// ---- M5: the store's two files, a stop between the two renames ----

test('audit-6 M5 (U-216) a stop between the store\'s two renames (the counter file renamed, the disk file not, the process gone): at the store\'s first write and at every write of an attempt, the next opening finishes the interrupted write and the store opens, with no commit record or .next file left', () => withDir((dir) => {
  const now = () => 1_700_000_000;
  const open = (d) => openFileStore({ dir: d, storeId: 'exec-store-1', signingKey: keys().executor.privateKey, now }).store;
  const lease = { storeId: 'exec-store-1', epoch: 1, holder: 'h', expiresAt: now() + 3600 };
  const arg = { jti: new Uint8Array(16).fill(1), packageDigest: new Uint8Array(32).fill(2), bindingIndex: 0, attemptedAt: now(), timeErrorBound: 0, heldUntil: now() + 600 };
  const atDisk = (d) => (to) => to === join(d, STORE_FILES.disk);
  const reopened = (d) => { const e = errOf(() => open(d)); return e ? e.code : `opened, record ${open(d).recordOf(arg.jti)?.get('state') ?? 'none'}, left ${readdirSync(d).filter((n) => n.endsWith('.next') || n === 'store-commit.json').length}`; };
  const got = {};
  // the store's first write (the provisioning)
  const first = join(dir, 'first');
  const p = recordFs(() => open(first), { throwOnRename: atDisk(first) });
  assert.equal(p.error?.code, 'TEST_STOP', p.error?.message ?? 'no stop');
  got.provision = reopened(first);
  // an attempt writes the store more than once (a mutating call inside it, then its own write): a stop at each of its disk renames
  const base = join(dir, 'base');
  open(base).setEpoch(1);
  const n = recordFs(() => open(base).attempt(arg, lease)).ops.filter((o) => o[0] === 'rename' && o[2] === join(base, STORE_FILES.disk)).length;
  rmSync(base, { recursive: true, force: true });
  open(base).setEpoch(1);
  for (let k = 1; k <= n; k += 1) {
    const d = join(dir, `attempt-${k}`);
    cpSync(base, d, { recursive: true });
    let seen = 0;
    const r = recordFs(() => open(d).attempt(arg, lease), { throwOnRename: (to) => atDisk(d)(to) && (seen += 1) === k });
    assert.equal(r.error?.code, 'TEST_STOP', r.error?.message ?? 'no stop');
    got[`attempt write ${k} of ${n}`] = reopened(d);
  }
  // every stop opens again with nothing left over; the stop at the call's last write is rolled forward to its ATTEMPTED record
  const opened = Object.fromEntries(Object.entries(got).map(([k, v]) => [k, /^opened, record \w+, left 0$/.test(v) ? 'opened, left 0' : v]));
  assert.deepEqual(opened, Object.fromEntries(Object.keys(got).map((k) => [k, 'opened, left 0'])));
  assert.equal(got[`attempt write ${n} of ${n}`], 'opened, record ATTEMPTED, left 0');
}));

// ---- M2: the lease of a Permit that is never activated ----

test('audit-6 M2 (U-216, MIP-PROTO-33) a Permit issued and never activated holds its domain\'s lease until not_after + leeway, not longer: the next package of the domain waits (E_HUMAN_PENDING) up to that instant and gets its Permit after it; the issuer\'s audit names the expired lease', () => {
  const w = makeWorld();
  const p1 = issue(w, seal(w, { domain: 'lease:one' }));
  assert.ok(p1.payload, p1.rejection?.message);
  // audit-6 Folytatás 2: the next package is decided 30 s before that instant, within lease_queue_max (60 s; a package decided
  // earlier waits longer than lease_queue_max and is refused, test/audit-6-f2.test.js)
  w.clock.t = p1.payload.get(4) + LEEWAY - 30;
  const s2 = seal(w, { domain: 'lease:one' });
  const r = {};
  r.behind = issue(w, s2).rejection?.code ?? 'issued';
  w.clock.t = p1.payload.get(4) + LEEWAY;
  r.atWindowEnd = issue(w, s2).rejection?.code ?? 'issued';
  w.clock.t += 1;
  r.afterWindow = issue(w, s2).rejection?.code ?? 'issued';
  assert.deepEqual(r, { behind: 'E_HUMAN_PENDING', atWindowEnd: 'E_HUMAN_PENDING', afterWindow: 'issued' });
  assert.equal(w.iss.audit.filter((a) => a.kind === 'lease_expired').length, 1);
});

// ---- M3: the retry count across a restart ----

test('audit-6 M3 (U-216, MIP-PROTO-32) the retry count of a task survives a restart from the issuer\'s book: retry_limit requests, then a restart within the window and one beyond it, each refuses the next request of the task (E_BUDGET); another task is not counted', () => withDir((dir) => {
  const file = join(dir, 'issued-permits.json');
  const a = bookWorld(file);
  const limit = a.iss.policy.payload.get('retry_limit');
  for (let i = 0; i < limit; i += 1) {
    const p = issue(a, seal(a, { domain: `retry:${i}` }), { taskId: 'task-retry' });
    assert.ok(p.payload, p.rejection?.message);
  }
  const r = {};
  const within = bookWorld(file, { t: a.clock.t });
  r.within = issue(within, seal(within, { domain: 'retry:w' }), { taskId: 'task-retry' }).rejection?.code ?? 'issued';
  const beyond = bookWorld(file, { t: a.clock.t + 3600 });
  r.beyond = issue(beyond, seal(beyond, { domain: 'retry:b' }), { taskId: 'task-retry' }).rejection?.code ?? 'issued';
  r.otherTask = issue(beyond, seal(beyond, { domain: 'retry:o' }), { taskId: 'task-other' }).rejection?.code ?? 'issued';
  assert.deepEqual(r, { within: 'E_BUDGET', beyond: 'E_BUDGET', otherTask: 'issued' });
}));

// ---- M12: a restarted keys or credentials step next to an existing file ----

test('audit-6 M12 (U-216) a restarted keys step does not overwrite the owner key file, a restarted credentials step not the authenticator state: E_OWNER_KEY_EXISTS and E_AUTHENTICATOR_EXISTS, the files keep their bytes; with the file moved away the keys step runs', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    const k1 = await provision(gw, m, ['keys', '--owner-key', m.ownerKey], { faults: { crashAt: 'keys:after-owner' } });
    assert.equal(k1.code, 'interrupted');
    const owner = readFileSync(m.ownerKey);
    const k2 = await provision(gw, m, ['keys', '--owner-key', m.ownerKey]);
    const got = { keys: [k2.code, (/^E_[A-Z_]+/.exec(k2.err) ?? [k2.err])[0], readFileSync(m.ownerKey).equals(owner)] };
    renameSync(m.ownerKey, `${m.ownerKey}.interrupted`);
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0, 'moved away: the step writes a new owner key');
    const state = join(dirname(m.ownerKey), 'authenticator-state.json');
    writeFileSync(state, '{"kept":true}\n', { mode: 0o600 });
    const jf = join(m.runtimeDir, JOURNAL_FILE);
    const j = JSON.parse(readFileSync(jf, 'utf8'));
    writeFileSync(jf, `${JSON.stringify({ ...j, steps: { ...j.steps, credentials: { state: 'started', at: j.steps.keys.at } } }, null, 2)}\n`); // an interrupted credentials step
    const c = await provision(gw, m, ['credentials', '--software-authenticator', '--state', state]);
    got.credentials = [c.code, (/^E_[A-Z_]+/.exec(c.err) ?? [c.err])[0], readFileSync(state, 'utf8') === '{"kept":true}\n'];
    assert.deepEqual(got, { keys: [1, 'E_OWNER_KEY_EXISTS', true], credentials: [1, 'E_AUTHENTICATOR_EXISTS', true] });
  } finally {
    m.cleanup();
    await gw.close();
  }
});

// ---- H8: the list reads ----

const ROWS = 101;
const pagesAsked = (gw, paths) => { const pages = Object.fromEntries(paths.map((p) => [p, []])); gw.mock.faults = { refuse: (e) => { if (e.method === 'GET' && pages[e.path]) pages[e.path].push(e.query?.page ?? null); return null; } }; return pages; };

test('audit-6 H8 (MIP-GIT-18, MIP-GIT-20) the deploy keys, teams and organization installations lists are read past their first page (101 rows): page=2 is asked for each, and the writer key and the writer team on the second page are counted', async () => {
  const gw = await githubWorld();
  try {
    for (let i = 0; i < ROWS; i += 1) {
      gw.mock.repo.keys.push({ id: 7000 + i, title: `read-${i}`, read_only: true });
      gw.mock.repo.teams.push({ slug: `readers-${i}`, permission: 'pull' });
      gw.mock.otherInstallations.push({ id: 9000 + i, app_id: 9000 + i, app_slug: `reader-${i}`, permissions: { metadata: 'read' }, repository_selection: 'selected', repos: ['o/other'], updated_at: '2026-11-01T00:00:00Z' });
    }
    gw.mock.repo.keys.push({ id: 7999, title: 'late-writer-key', read_only: false });
    gw.mock.repo.teams.push({ slug: 'late-writers', permission: 'push' });
    const pages = pagesAsked(gw, ['/repos/o/r/keys', '/repos/o/r/teams', '/orgs/o/installations']);
    await gw.integ.inventory.refresh();
    assert.deepEqual(Object.fromEntries(Object.entries(pages).map(([k, v]) => [k, v.includes('2')])), { '/repos/o/r/keys': true, '/repos/o/r/teams': true, '/orgs/o/installations': true }, JSON.stringify(pages));
    const keysSeen = gw.integ.writersAtConsumption().keys.join(' ');
    assert.ok(keysSeen.includes('7999') && keysSeen.includes('late-writers'), keysSeen);
  } finally { await gw.close(); }
});

test('audit-6 H8 (MIP-GIT-20) listAll: a ruleset history of 101 versions is read on two pages (the Link header\'s rel="next"); a list that still has a next page after LIST_MAX_PAGES pages is a failed read, not a short list', async () => {
  const calls = [];
  const rows = Array.from({ length: ROWS }, (_, i) => ({ version_id: i + 1 }));
  const app = (endless) => ({
    call: async (method, path, { query }) => {
      calls.push(query.page);
      const items = endless ? rows.slice(0, 100) : rows.slice((query.page - 1) * 100, query.page * 100);
      const next = endless || query.page * 100 < rows.length;
      return { status: 200, body: items, headers: next ? { link: `<https://api.github.com${path}?page=${query.page + 1}>; rel="next"` } : {} };
    },
  });
  const h = await listAll(app(false), '/repos/o/r/rulesets/1/history');
  assert.deepEqual([h.status, h.body.length, calls], [200, ROWS, [1, 2]]);
  calls.length = 0;
  const endless = await listAll(app(true), '/repos/o/r/rulesets/1/history');
  assert.deepEqual([endless.status, endless.body, calls.length], [0, null, LIST_MAX_PAGES]);
  assert.match(endless.reason, /more than 100 pages/);
});

test('audit-6 H8 (MIP-DEF-25, MIP-CONF-813) the merge pairing reads the whole compare: the Permit\'s target value on the ref, 101 commits below the ref head (on the compare\'s first page, the head on its second), is reachable, so the cas_conflict binding is not released', async () => {
  const gw = await githubWorld({});
  try {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    const other = gw.mock.addCommit({ parents: [pr.parent], files: [{ path: 'README.md', content: 'concurrent\n' }], message: 'concurrent push' });
    gw.mock.setRef('refs/heads/main', other); // the ref moved between the check and the merge: REJECTED cas_conflict
    assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
    const r = lastResult(gw, 'merge_group');
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    // the target value (the Permit's tree on parent_oid) lands on the ref after all, with 101 commits on top of it
    let tip = gw.mock.addCommit({ parents: [pr.parent], files: FILES, message: 'the target value' });
    for (let i = 0; i < ROWS; i += 1) tip = gw.mock.addCommit({ parents: [tip], files: [...FILES, { path: `n${i}.txt`, content: `${i}\n` }], message: `later ${i}` });
    gw.mock.setRef('refs/heads/main', tip);
    const rec = gw.store.recordOf(pr.permit.payload.get(7));
    const out = await gw.integ.releaseCasConflict(pr.jti, { attemptedAt: rec.get('attempted_at') });
    assert.deepEqual(out, { released: false, reason: 'the Permit target value is reachable from the ref' });
  } finally { await gw.close(); }
});

test('audit-6 H8 the fallback poller\'s open PR list, and the preflight forecast over it: still a full page after the page ceiling (10 pages of 100) is a named poll error (the heads it read are still checked) and a failed forecast, not a silently short list', async () => {
  const pages = [];
  const app = {
    appId: 1,
    call: async (method, path, { query = {} } = {}) => {
      if (path.endsWith('/pulls')) { pages.push(query.page ?? 1); return { status: 200, body: Array.from({ length: 100 }, (_, i) => ({ number: i + 1, head: { sha: 'a'.repeat(40) } })), headers: {} }; }
      if (path.includes('/matching-refs/')) return { status: 200, body: [], headers: {} };
      if (path.endsWith('/check-runs')) return { status: 200, body: { total_count: 1 }, headers: {} };
      return { status: 404, body: null, headers: {} };
    },
  };
  const p = new FallbackPoller({ app, scope: SCOPE, hook: { inFlight: () => false }, pollS: 300, probeS: 300, probe: async () => ({ ok: true }) });
  const out = await p.tick();
  assert.equal(pages.length, 10, JSON.stringify(pages));
  assert.ok(out.errors.some((e) => /more than 10 pages/.test(e)), `errors: ${JSON.stringify(out.errors)}`);
  // the preflight's forecast over the same list: a failed read, not a partial count
  const forecast = await openPullsMissingCheck({ app, scope: SCOPE });
  assert.match(forecast.error ?? `missing ${forecast.missing}`, /more than 10 pages/);
});

test('audit-6 M22 the CI fixtures gate of .github/workflows/ci.yml, its shell line run after the generators in a fresh repository: an untracked file fails it (exit not 0), a clean tree passes it', () => withDir((dir) => {
  const ci = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const line = /run: npm run fixtures && (.+)$/m.exec(ci)?.[1];
  assert.ok(line, 'the fixtures step runs the generators and then the gate');
  const git = (...a) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.invalid', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, encoding: 'utf8' });
  git('init', '-q');
  writeFileSync(join(dir, 'tracked.txt'), 'a\n');
  git('add', 'tracked.txt');
  git('commit', '-q', '-m', 'one');
  const gate = () => spawnSync('sh', ['-c', line], { cwd: dir, encoding: 'utf8' }).status;
  const clean = gate();
  writeFileSync(join(dir, 'untracked-new.txt'), 'b\n');
  assert.deepEqual({ clean, untracked: gate() === 0 ? 0 : 'not 0' }, { clean: 0, untracked: 'not 0' });
}));
