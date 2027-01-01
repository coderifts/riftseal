// Covers: MIP-CONF-1127…MIP-CONF-1129 (release-084-prep, MIP 1.2bi, U-244): what fix-084 left open, at the two verifiers (a retirement
// without the named snapshot, the key register and the revocation snapshot of a revoked signer, the precedence of MIP-VER-29) and at the
// Gitea gate (two heads of one pull request at the same time).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keyRegisterPayload, revocationPayload, T0 } from '../src/fixtures/build.js';
import { buildBundle, DEFAULT_KSS, kstate, signObject } from '../src/fixtures/bundle-build.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { giteaDomain } from '../src/forge/gitea/service.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { giteaWorld } from './p3/gitea-world.js';

const at = (p) => new URL(`../${p}`, import.meta.url).pathname;

const PYTHON = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => {
  try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return true; } catch { return false; }
});

/** The fixture bundle of `o`, read by the two verifiers' command lines, which agree byte for byte. */
function read(t, o) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-rel084-'));
  try {
    for (const [name, v] of Object.entries(buildBundle(loadKeys(), o).files)) writeFileSync(join(dir, name), v instanceof Uint8Array ? v : JSON.stringify(v));
    const args = ['--bundle', dir, '--pin', join(dir, 'pin.json')];
    const js = spawnSync(process.execPath, [at('bin/riftseal-verify.js'), ...args], { encoding: 'utf8' });
    if (PYTHON) {
      const py = spawnSync(PYTHON, ['-m', 'riftseal_verifier.cli', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: at('python') } });
      assert.deepEqual([py.status, py.stdout, py.stderr], [js.status, js.stdout, js.stderr], 'the Python verifier');
    } else t.diagnostic('no Python with the cryptography module here: the Python verifier is not measured');
    const r = verifyBundle(loadBundleDir(dir));
    assert.deepEqual([js.status, js.stdout], [r.exitCode, r.json]);
    return {
      exit: r.exitCode, codes: r.detail.reasons.map((x) => x.code), executor: r.output.signers.executor, issuer: r.output.signers.issuer,
      evaluation: r.output.key_status_evaluation, proves: r.output.proves,
    };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** The fields of `want` in what the verifiers read, for each [name, input, want]; every case runs, so a failure names them all. */
function table(t, rows) {
  const got = {}; const wanted = {};
  for (const [name, input, want] of rows) {
    const r = read(t, input);
    got[name] = Object.fromEntries(Object.keys(want).map((k) => [k, r[k]]));
    wanted[name] = want;
  }
  assert.deepEqual(got, wanted);
}

const states = (o = {}) => (k) => ['issuer', 'issuer2', 'executor'].map((n) => kstate(k[n], ...(o[n] ?? ['active'])));
const snap = (id, previous, dt, o, signer) => ({ id, previous, iat: T0 + dt, states: states(o), ...(signer ? { signer } : {}) });
const REVOKED = ['revoked', null, T0 + 30];
const retired = (dt) => ['retired', T0 + dt, null];
const NTS = { anchor: null, asOf: { value: T0 + 200, source: 'nts' } };
const SELF = { asOf: { value: T0 + 200, source: 'self_asserted' } };
const D = DEFAULT_KSS;
const [k1] = D;

test('MIP-CONF-1127 a retirement with an anchored as_of when the bundle has not the snapshot the countersignature names (release-084-prep, U-244): the anchored time is there, so the retirement counts as with the named one: signed after it, KEY_RETIRED_AFTER_SIGNING and exit 1, beside E_SNAPSHOT_BEHIND and not_evaluated; with a self_asserted as_of it stays not_evaluated (MIP-VER-4, MIP-VER-19)', (t) => {
  const pin = (o) => [snap('r-1', null, 100, o)];
  const missing = { codes: ['E_SNAPSHOT_BEHIND'], evaluation: 'not_evaluated' };
  const after = { exit: 1, executor: 'KEY_RETIRED_AFTER_SIGNING', proves: 'none' };
  table(t, [
    ['the named one is there', { kss: { own: pin({ executor: retired(-100) }), presented: D } }, { ...after, codes: [], evaluation: 'evaluated' }],
    ['pinned', { kss: { own: pin({ executor: retired(-100) }), presented: [k1] } }, { ...after, ...missing }],
    ['pinned, no presented one', { kss: { own: pin({ executor: retired(-100) }), presented: [] } }, { ...after, ...missing }],
    ['presented', { kss: { presented: [snap('kss-1', null, -3600, { executor: retired(-100) })] } }, { ...after, ...missing }],
    ['the issuer\'s key', { kss: { own: pin({ issuer: retired(-100) }), presented: [k1] } }, { exit: 1, issuer: 'KEY_RETIRED_AFTER_SIGNING', executor: 'SIGNATURE_VALID', evaluation: 'not_evaluated' }],
    ['the earliest of two', { kss: { own: [...pin({ executor: retired(5000) }), snap('q-1', null, 90, { executor: retired(-100) })], presented: [k1] } }, { ...after, ...missing }],
    ['signed before it, anchored after it', { kss: { own: pin({ executor: retired(150) }), presented: [k1] } }, { ...missing, exit: 1, executor: 'RETIRED_KEY_UNANCHORED' }],
    ['signed and anchored before it', { kss: { own: pin({ executor: retired(5000) }), presented: [k1] } }, { ...missing, exit: 0, executor: 'RETIRED_KEY_VALID_AT_ISSUE', proves: 'request' }],
    ['a retirement without a time', { kss: { own: pin({ executor: ['retired', null, null] }), presented: [k1] } }, { ...missing, exit: 1, executor: 'UNKNOWN_KEY_STATUS' }],
    ['a revocation beside it', { kss: { own: [...pin({ executor: retired(5000) }), snap('q-1', null, 90, { executor: REVOKED })], presented: [k1] } }, { ...missing, exit: 1, executor: 'REVOKED_KEY' }],
    ['no retirement', { kss: { own: pin({}), presented: [k1] } }, { ...missing, exit: 0, executor: 'SIGNATURE_VALID', proves: 'request' }],
    ['self_asserted', { ...SELF, kss: { own: pin({ executor: retired(-100) }), presented: [k1] } }, { exit: 0, codes: [], executor: 'SIGNATURE_VALID', evaluation: 'not_evaluated', proves: 'request' }],
    ['anchored without that anchor', { asOf: { value: T0 + 201, source: 'anchored' }, kss: { own: pin({ executor: retired(-100) }), presented: [k1] } }, { exit: 0, codes: ['E_ASOF_ANCHOR'], executor: 'SIGNATURE_VALID', evaluation: 'not_evaluated' }],
  ]);
});

/** `post` of the fixture bundle: the key register or the revocation snapshot signed by the key `signer`. */
const signedBy = (register, revocation) => (files, { keys }) => {
  files['key-register.cbor'] = signObject(keys[register], 'key-register', keyRegisterPayload(keys));
  files['revocation-snapshot.cbor'] = signObject(keys[revocation], 'revocation-snapshot', revocationPayload());
};

test('MIP-CONF-1129 a key register or a revocation snapshot whose signer a key status snapshot in use gives as revoked (release-084-prep, U-244): it is not used, so the executor\'s key is unknown, or there is no revocation state, and the exit is 1, whatever the as_of (MIP-VER-19, MIP-PROTO-20)', (t) => {
  const own = [snap('q-3', 'q-2', -30, { issuer: REVOKED }, 'issuer2')];
  const BY_2 = { permitSigner: 'issuer2', countersig: { signer: 'issuer2', snapshotId: 'q-3' } };
  const noRegister = { exit: 1, executor: 'UNKNOWN_KEY_STATUS', codes: ['E_EXECUTOR_UNKNOWN'] };
  const noRevocation = { exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_OR_PERMIT_INVALID', codes: ['E_REVOCATION_MISSING', 'E_WRITER_EPOCH_UNVERIFIABLE'] };
  table(t, [['nts', NTS], ['anchored', {}], ['self_asserted', SELF]].flatMap(([name, mode]) => {
    const row = (register, revocation) => ({ ...mode, ...BY_2, kss: { own, presented: [] }, post: signedBy(register, revocation) });
    return [
      [`${name}, both by the other key`, row('issuer2', 'issuer2'), { exit: 0, codes: [] }],
      [`${name}, the register by the revoked key`, row('issuer', 'issuer2'), noRegister],
      [`${name}, the revocation snapshot by the revoked key`, row('issuer2', 'issuer'), noRevocation],
      [`${name}, a retired signer`, { ...row('issuer', 'issuer'), kss: { own: [snap('q-3', 'q-2', -30, { issuer: retired(-100) }, 'issuer2')], presented: [] } }, { exit: 0, codes: [] }],
    ];
  }));
});

test('MIP-VER-29 the precedence of the receipt\'s errors beside a revoked key (release-084-prep, U-244): an envelope or schema error of the receipt is MALFORMED and exit 2 before the verdict of the key; an own proves above the row ceiling is MALFORMED only with an accepting executor verdict, so beside the revoked key it is REVOKED_KEY and exit 1', (t) => {
  const own = [snap('kss-3', 'kss-2', 100, { executor: REVOKED })];
  const damaged = { post: (files) => { files['receipt.cbor'] = files['receipt.cbor'].slice(0, 60); } };
  const claims = { receipt: (r) => new Map([...r, ['proves', 'resource_transition']]) };
  table(t, [
    ['a damaged receipt', { kss: { own, presented: D }, ...damaged }, { exit: 2, executor: 'MALFORMED' }],
    ['above the ceiling, active', { kss: { presented: D }, ...claims }, { exit: 2, executor: 'MALFORMED' }],
    ['above the ceiling, revoked', { kss: { own, presented: D }, ...claims }, { exit: 1, executor: 'REVOKED_KEY' }],
    ['above the ceiling, revoked, not evaluated', { ...SELF, kss: { own, presented: D }, ...claims }, { exit: 1, executor: 'REVOKED_KEY' }],
  ]);
  const vector = JSON.parse(readFileSync(at('test/vectors/mutation-parity.json'), 'utf8')).mutations.filter((m) => m.bundle === 'revoked-executor-claims-transition');
  assert.deepEqual(vector.filter((m) => ['anchor', 'policy'].includes(m.object)).map((m) => [m.object, m.exit_code]).sort(), [['anchor', 1], ['policy', 1]]);
});

const DOMAIN = (head, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, head);
async function onGitea(o, fn) { const gw = giteaWorld(o); try { await fn(gw); } finally { await gw.close(); } }

/** The client's reads of the heads in `held` wait for release(); `fails`: the heads whose read then fails. */
function slowHeads(gw) {
  const { commit } = gw.client;
  let release; const wait = new Promise((r) => { release = r; });
  const held = new Set(); const fails = new Set();
  gw.client.commit = async (sha, ...a) => {
    if (held.has(sha)) await wait;
    if (fails.has(sha)) throw new Error('the tree is not readable');
    return commit.call(gw.client, sha, ...a);
  };
  return { held, fails, release };
}

test('MIP-CONF-1128 two heads of one pull request at the same time (release-084-prep, U-244): the one that is no longer the current one ends superseded, without a Permit and without a status success, whichever of the two has its tree first and also when its tree cannot be read; the new head has one Permit (MIP-FORGE-2, MIP-FORGE-3)', async () => {
  for (const [name, slow, unreadable] of [['the old one is slow', 'old', false], ['the new one is slow', 'new', false], ['the old one is slow and not readable', 'old', true]]) {
    await onGitea({}, async (gw) => {
      const s = slowHeads(gw);
      const old = gw.mock.openPull(7, { 'README.md': 'hello\n', 'a.txt': 'one\n' });
      s.held.add(old);
      if (unreadable) s.fails.add(old);
      const first = gw.gate.evaluate(7);
      await new Promise((r) => { setTimeout(r, 20); }); // the first evaluation has read the pull request and waits for its tree
      const head = gw.mock.pushHead(7, { 'README.md': 'hello\n', 'a.txt': 'two\n' });
      if (slow === 'old') {
        await gw.gate.evaluate(7);
        await gw.gate.settled();
        assert.equal(gw.gate.record(DOMAIN(head)).state, 'dispatched', name);
        s.release();
        await first;
      } else {
        const { branchHead } = gw.client;
        let go; const wait = new Promise((r) => { go = r; });
        gw.client.branchHead = async (...a) => { await wait; return branchHead.apply(gw.client, a); };
        const second = gw.gate.evaluate(7);
        await new Promise((r) => { setTimeout(r, 20); });
        s.release(); // the first evaluation drops the old head and goes on with the new one
        await new Promise((r) => { setTimeout(r, 20); });
        go();
        await Promise.all([first, second]);
      }
      await gw.gate.settled();
      const success = (gw.mock.statuses.get(old) ?? []).filter((x) => x.status === 'success').length;
      assert.deepEqual([gw.gate.record(DOMAIN(old)).state, gw.gate.record(DOMAIN(head)).state, gw.iss.permits.size, gw.approver.texts.length, success], ['superseded', 'dispatched', 1, 1, 0], name);
    });
  }
});

test('MIP-CONF-1128 the head that counts is the pull request\'s own (release-084-prep, U-244): with the answers of two readings in the other order the current head has the one Permit, after a force push back to a head that was dropped it is evaluated, and an evaluation that ends late leaves a dispatched record as it is (MIP-FORGE-3)', async () => {
  const files = (x) => ({ 'README.md': 'hello\n', 'a.txt': `${x}\n` });
  const tick = () => new Promise((r) => { setTimeout(r, 20); });
  const gateOf = () => { let go; const wait = new Promise((r) => { go = r; }); return { wait, go }; };
  const summary = (gw, a, b) => [gw.gate.record(DOMAIN(a)).state, gw.gate.record(DOMAIN(b)).state, gw.iss.permits.size];
  await onGitea({}, async (gw) => { // the first reading is served last, and has the new head
    const a = gw.mock.openPull(7, files('one'));
    const s = slowHeads(gw); s.held.add(a);
    const { pull } = gw.client; const g = gateOf(); let n = 0;
    gw.client.pull = async (...x) => { n += 1; if (n === 1) await g.wait; return pull.apply(gw.client, x); };
    const first = gw.gate.evaluate(7);
    const second = gw.gate.evaluate(7);
    await tick();
    const b = gw.mock.pushHead(7, files('two'));
    g.go(); await first; s.release(); await second; await gw.gate.settled();
    assert.deepEqual(summary(gw, a, b), ['superseded', 'dispatched', 1], 'the answers in the other order');
  });
  await onGitea({}, async (gw) => { // the answer of the old head's second reading is overtaken by the new head's whole evaluation
    const a = gw.mock.openPull(7, files('one'));
    const { pull } = gw.client; const g = gateOf(); let n = 0;
    gw.client.pull = async (...x) => { n += 1; const late = n === 2; const r = await pull.apply(gw.client, x); if (late) await g.wait; return r; };
    const first = gw.gate.evaluate(7);
    await tick();
    const b = gw.mock.pushHead(7, files('two'));
    await gw.gate.evaluate(7); await gw.gate.settled();
    g.go(); await first; await gw.gate.settled();
    assert.deepEqual(summary(gw, a, b), ['superseded', 'dispatched', 1], 'an overtaken second reading');
  });
  await onGitea({}, async (gw) => { // dropped, then the pull request's head again
    const a = gw.mock.openPull(7, files('one'));
    const s = slowHeads(gw); s.held.add(a);
    const first = gw.gate.evaluate(7);
    await tick();
    const b = gw.mock.pushHead(7, files('two'));
    s.release(); await first; await gw.gate.settled();
    assert.deepEqual(summary(gw, a, b), ['superseded', 'dispatched', 1], 'the evaluation goes on with the new head');
    gw.mock.pulls.get(7).head.sha = a;
    await gw.gate.evaluate(7); await gw.gate.settled();
    assert.equal(gw.gate.record(DOMAIN(a)).state, 'dispatched', 'a force push back');
  });
  await onGitea({}, async (gw) => { // the record of this head was made and dispatched, then a new head came, while an evaluation of it read
    const a = gw.mock.openPull(7, files('one'));
    const { branchHead } = gw.client; const g = gateOf(); let n = 0;
    gw.client.branchHead = async (...x) => { n += 1; if (n === 1) await g.wait; return branchHead.apply(gw.client, x); };
    const late = gw.gate.evaluate(7);
    await gw.gate.evaluate(7); await gw.gate.settled();
    const { jti } = gw.gate.record(DOMAIN(a));
    gw.mock.pushHead(7, files('two'));
    g.go(); await late; await gw.gate.settled();
    assert.deepEqual([gw.gate.record(DOMAIN(a)).state, gw.gate.record(DOMAIN(a)).jti], ['dispatched', jti], 'a dispatched record');
  });
});

test('MIP-CONF-1128 the events of a new head and a pull request that cannot be read again (release-084-prep, U-244): a push while the first tree is read and the pushes after it reach the gate; a second GET that fails drops no head; a late first answer does not supersede the record of the current head; a pull request closed meanwhile has no record (MIP-FORGE-3)', async () => {
  const files = (x) => ({ 'README.md': 'hello\n', 'a.txt': `${x}\n` });
  const tick = () => new Promise((r) => { setTimeout(r, 20); });
  const stateOf = (gw, h) => gw.gate.record(DOMAIN(h))?.state ?? null;
  const push = (gw, sha) => gw.gate.webhook({ event: 'push', payload: gw.mock.pushEvent(`refs/heads/${gw.mock.pulls.get(7).head.ref}`, '0'.repeat(40), sha) });
  await onGitea({}, async (gw) => { // the pushes come as push events
    const a = gw.mock.openPull(7, files('one'));
    const s = slowHeads(gw); s.held.add(a);
    const first = gw.gate.evaluate(7);
    await tick();
    const b = gw.mock.pushHead(7, files('two'));
    assert.equal((await push(gw, b)).state, 'EVALUATED', 'a push before the first record');
    s.release(); await first; await gw.gate.settled();
    assert.deepEqual([stateOf(gw, a), stateOf(gw, b), gw.iss.permits.size], ['superseded', 'dispatched', 1]);
    const c = gw.mock.pushHead(7, files('three'));
    assert.equal((await push(gw, c)).state, 'EVALUATED', 'a later push');
    await gw.gate.settled();
    assert.equal(stateOf(gw, c), 'dispatched');
  });
  for (const tree of [true, false]) {
    await onGitea({}, async (gw) => { // the second GET fails, with a tree that can be read and with one that cannot
      const a = gw.mock.openPull(7, files('one'));
      const s = slowHeads(gw); if (!tree) s.fails.add(a);
      const { pull } = gw.client; let n = 0;
      gw.client.pull = async (...x) => { n += 1; if (n === 2) throw new Error('502'); return pull.apply(gw.client, x); };
      await gw.gate.evaluate(7); await gw.gate.settled();
      assert.equal(stateOf(gw, a), tree ? 'dispatched' : 'refused', 'a second GET that fails');
      const b = gw.mock.pushHead(7, files('two'));
      await push(gw, b); await gw.gate.settled();
      assert.equal(stateOf(gw, b), 'dispatched', 'the push after it');
    });
  }
  for (const pending of [true, false]) {
    await onGitea({}, async (gw) => { // the first answer has the old head and comes after the new head's evaluation
      const a = gw.mock.openPull(7, files('one'));
      const { pull, protection } = gw.client; let go; const wait = new Promise((r) => { go = r; }); let n = 0;
      let decide; const held = new Promise((r) => { decide = r; });
      gw.client.pull = async (...x) => { n += 1; const late = n === 1; const r = await pull.apply(gw.client, x); if (late) await wait; return r; };
      if (pending) gw.client.protection = async (...x) => { await held; return protection.apply(gw.client, x); };
      const first = gw.gate.evaluate(7);
      await tick();
      const b = gw.mock.pushHead(7, files('two'));
      await gw.gate.evaluate(7);
      if (!pending) await gw.gate.settled();
      go(); await first;
      assert.equal(stateOf(gw, b), pending ? 'pending' : 'dispatched', 'the record of the current head');
      decide(); await gw.gate.settled();
      assert.deepEqual([stateOf(gw, a), stateOf(gw, b), gw.iss.permits.size], [null, 'dispatched', 1], 'a late first answer');
    });
  }
  await onGitea({}, async (gw) => { // a late answer that finds its record already made does not take the work from the new head, whose next GET fails
    const a = gw.mock.openPull(7, files('one'));
    await gw.gate.evaluate(7); await gw.gate.settled();
    const { pull } = gw.client; let go; const wait = new Promise((r) => { go = r; }); let late = true; let failing = false;
    gw.client.pull = async (...x) => {
      if (failing) { failing = false; throw new Error('502'); }
      const held = late; late = false;
      const r = await pull.apply(gw.client, x); if (held) await wait; return r;
    };
    const stale = gw.gate.evaluate(7);
    await tick();
    const b = gw.mock.pushHead(7, files('two'));
    const s = slowHeads(gw); s.held.add(b);
    const second = gw.gate.evaluate(7);
    await tick();
    go(); await stale;
    failing = true; s.release(); await second; await gw.gate.settled();
    assert.deepEqual([stateOf(gw, b), gw.iss.permits.size, failing], ['dispatched', 2, false], 'a late answer and a GET that fails');
    assert.notEqual(stateOf(gw, a), 'dispatched');
  });
  await onGitea({}, async (gw) => {
    const a = gw.mock.openPull(7, files('one'));
    const s = slowHeads(gw); s.held.add(a);
    const first = gw.gate.evaluate(7);
    await tick();
    gw.mock.pulls.get(7).state = 'closed';
    s.release(); assert.equal((await first).state, 'IGNORED');
    assert.deepEqual([stateOf(gw, a), gw.iss.permits.size], [null, 0], 'closed while its tree was read');
  });
});
