// Covers: MIP-CONF-1081, MIP-CONF-1089, MIP-CONF-1102.
// Part 2 of 3 of test/github-runtime.test.js (release-085-prep): Node 22 counts --test-timeout for the whole file, and under the load of
// `npm test` the one file reached it. The tests are moved unchanged, in their order; the header of the other file describes them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync, rmSync, unlinkSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { STORE_FILES } from '../src/store/soft/file-store.js';
import { observeOf } from '../src/issuer/github/config.js';
import { RUNTIME_FILES } from '../src/issuer/github/runtime.js';
import { githubWorld, finishPr, deliverPr, mergeGroup, deliverMergeGroup } from './p3/github-world.js';
import { encode, decode } from '../src/cbor.js';
import { signAs } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';
import { digest } from '../src/digest.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { approvedPrep, prToCommit, pendingActivation, agent, commitRun, receiptPayload, receiptDirs, runtimeWorld, epochWorld } from './p3/github-runtime-helpers.js';

test('hygiene-2 (2) the receipt index next to the store: written with each receipt (directory name to jti); a deployment without it (from before hygiene-2) reads every receipt directory once, says so in the log, and writes the index from that read', async () => {
  await runtimeWorld(async (gw, d) => {
    const indexFile = join(d.storeDir, 'receipt-index.json');
    const a = await pendingActivation(gw, d, 81);
    const one = await commitRun(gw, d, a.head);
    assert.equal(one.result.receiptPending, false);
    const dirsOf = () => JSON.parse(readFileSync(indexFile, 'utf8')).dirs;
    assert.deepEqual(Object.keys(dirsOf()), receiptDirs(d));
    assert.equal(Object.values(dirsOf())[0], a.jti);
    assert.doesNotMatch(one.run.err, /receipt index /, 'the first receipt: an empty directory needs no read');
    unlinkSync(indexFile); // a deployment from before this round: no index
    const b = await pendingActivation(gw, d, 82);
    const two = await commitRun(gw, d, b.head);
    assert.equal(two.result.receiptPending, false);
    assert.match(two.run.err, new RegExp(`^runtime: receipt index ${indexFile.replace(/[/.]/g, '\\$&')}: missing \\(a deployment from before hygiene-2\\); every receipt directory's permit\\.cose was read \\(1\\), and the index is written from that read$`, 'm'));
    assert.deepEqual(Object.keys(dirsOf()).sort(), receiptDirs(d));
    assert.deepEqual(Object.values(dirsOf()).sort(), [a.jti, b.jti].sort());
    const c = await pendingActivation(gw, d, 83);
    const three = await commitRun(gw, d, c.head);
    assert.doesNotMatch(three.run.err, /receipt index /, 'with the index: no full read, no line');
    assert.equal(Object.keys(dirsOf()).length, 3);
  });
});

test('hosted-sweep-1 (14) receiptJtisOf: the jtis of the readable receipt directories and, apart, the names of the ones whose permit.cose cannot be read or decoded (one unreadable directory no longer hides the others)', async () => {
  const { receiptJtisOf } = await import('../src/issuer/github/runtime.js');
  const dir = mkdtempSync(join(tmpdir(), 'rs-receipt-jtis-'));
  try {
    const jtiA = 'aa'.repeat(16);
    const permitOf = (jti) => encode([encode(new Map([[1, -7]])), new Map(), encode(new Map([[7, Buffer.from(jti, 'hex')]])), new Uint8Array(64)]);
    const a = `00000000-${'1'.repeat(64)}`; const broken = `00000001-${'2'.repeat(64)}`; const missing = `00000002-${'3'.repeat(64)}`;
    for (const n of [a, broken, missing]) mkdirSync(join(dir, n));
    writeFileSync(join(dir, a, 'permit.cose'), permitOf(jtiA));
    writeFileSync(join(dir, broken, 'permit.cose'), 'not cbor');
    const r = receiptJtisOf(dir);
    assert.deepEqual([[...r.jtis], r.unreadable], [[jtiA], [broken, missing]]);
    assert.deepEqual(receiptJtisOf(join(dir, 'none')), { jtis: new Set(), unreadable: [] }, 'no receipt directory yet');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('hosted-sweep-1 (5) runtime: a receipt written past the Permit\'s not_after (the merge observed 400 s after the activation) is one its own verifier rejects (E_PERMIT_EXPIRED): the finished receipt directory stays on disk, nothing is published on the receipt ref, the entry stops as receipt_invalid', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 79);
    gw.clock.t += 400;
    const refBefore = gw.mock.repos.get('o/r-permits')?.refs.get('refs/heads/coderifts/receipts') ?? null;
    const { result } = await commitRun(gw, d, head);
    assert.equal(result.receiptInvalid, true);
    assert.equal(result.receiptRef ?? null, null, 'not published');
    const [name] = receiptDirs(d);
    assert.ok(name, 'the receipt directory is there');
    for (const f of ['receipt.cose', 'permit.cose', 'verifier-output.json', 'bundle.cbor']) assert.ok(existsSync(join(d.receiptDir, name, f)), `${name}/${f} stays`);
    assert.equal(JSON.parse(readFileSync(join(d.receiptDir, name, 'verifier-output.json'), 'utf8')).receipt_verdict, 'SIGNATURE_OR_PERMIT_INVALID');
    assert.deepEqual(receiptDirs(d).filter((n) => /\.tmp-\d+$/.test(n)), []);
    const entries = JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8'));
    assert.deepEqual(entries.map((e) => [e.jti, e.phase, e.verifier_exit, e.verifier_reason?.split(':')[0]]), [[jti, 'receipt_invalid', 1, 'E_PERMIT_EXPIRED']]);
    assert.equal(gw.mock.repos.get('o/r-permits')?.refs.get('refs/heads/coderifts/receipts') ?? null, refBefore, 'the receipt ref did not move');
  });
});

test('mip-window-1 (MIP 1.2at U-208) a Permit issued before a serve restart activates after it: the policy and mandate epochs come from the epochs file next to the store, not from a count of this process\'s loads', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    reattest(gw, d);
    let pr = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 62);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
    });
    assert.equal(run1.code, 0, run1.err);
    let merged = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const head = mergeGroup(gw, pr);
      merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      merged.summary = [...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === head).map((x) => x.output?.summary);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual([merged.ok, merged.state], [true, 'COMMITTED'], `${JSON.stringify(merged)}\n${run2.err}`);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});
const epochsOf = (file) => JSON.parse(readFileSync(file, 'utf8'));
const policyDigestHex = (gw) => Buffer.from(gw.iss.policy.digest).toString('hex');
const mandateDigestHex = (gw) => Buffer.from(gw.iss.mandate.digest).toString('hex');

test('mip-window-1 (MIP 1.2at U-208) the epochs file: a new deployment starts at 0 and writes it at the first load (1, the digest it stepped to); a restart on the same policy and mandate keeps both epochs; a new policy digest steps the policy epoch and writes the file; the new epoch revokes a Permit of the old one', async () => {
  await epochWorld(async (gw, d, file) => {
    assert.deepEqual(epochsOf(file), { policy: [{ epoch: 1, digest: policyDigestHex(gw) }], mandate: [{ epoch: 1, digest: mandateDigestHex(gw) }] }, 'written at the first serve');
    let pr = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      assert.deepEqual([svc.integ.iss.policyEpoch, svc.integ.iss.mandateEpoch], [1, 1], 'a restart on the same policy and mandate keeps both');
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 63);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(epochsOf(file).policy.length, 1);
    const policy = decode(decode(gw.policyBytes)[2]);
    const next = new Map(policy); next.set('margin', policy.get('margin') + 1);
    const nextBytes = signAs(gw.K.owner, 'policy', next);
    writeFileSync(join(d.dir, RUNTIME_FILES.policy), nextBytes);
    let merged = null; let epochs = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      epochs = [svc.integ.iss.policyEpoch, svc.integ.iss.mandateEpoch];
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      merged = JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body).result;
    });
    assert.equal(run2.code, 0, run2.err);
    assert.deepEqual(epochs, [2, 1]);
    const h = epochsOf(file);
    assert.deepEqual(h.policy.map((e) => e.epoch), [1, 2]);
    assert.equal(h.policy[1].digest, Buffer.from(digest('policy-digest', decode(nextBytes)[2])).toString('hex'));
    assert.deepEqual(h.mandate, [{ epoch: 1, digest: mandateDigestHex(gw) }]);
    assert.equal(merged.ok, false, 'the Permit of policy epoch 1 is refused');
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: the Permit policy or mandate epoch is not the current one/);
  });
});

test('mip-window-1 (MIP 1.2at U-208) a Permit consumed before a restart comes back from the issued-Permit book as activated (the store\'s record of its jti), so the issuer\'s single-use guard holds across the restart: a second consuming activation is refused by name', async () => {
  await epochWorld(async (gw, d) => {
    let jti = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const before = new Set(svc.integ.iss.permits.keys());
      assert.equal((await prToCommit(gw, d, svc, 65)).state, 'COMMITTED');
      [jti] = [...svc.integ.iss.permits.keys()].filter((k) => !before.has(k));
    });
    assert.equal(run1.code, 0, run1.err);
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const p = svc.integ.iss.permits.get(jti);
      assert.ok(p, 'kept across the restart');
      assert.deepEqual([p.activated, p.storeId], [true, 'hosted-store-1'], 'activated, from the store\'s record');
    });
    assert.equal(run2.code, 0, run2.err);
  });
});

test('mip-window-1 (MIP 1.2at U-208) a damaged or unreadable epochs file, and one whose epochs step back, stop serve by name (E_EPOCH_FILE); the epochs are not reset to 0 and the file is left as it was', async () => {
  await epochWorld(async (gw, d, file) => {
    const good = readFileSync(file, 'utf8');
    const cases = [
      ['{"policy": [', /E_EPOCH_FILE: .*epochs\.json is not a readable epochs file/],
      [JSON.stringify({ policy: [], mandate: epochsOf(file).mandate }), /E_EPOCH_FILE: .*the policy history is not a non-empty list/],
      [JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }, { epoch: 2, digest: policyDigestHex(gw) }, { epoch: 1, digest: 'aa'.repeat(32) }] }), /E_EPOCH_FILE: .*entry 2 steps the epoch from 2 to 1, not up by one/],
      [JSON.stringify({ ...epochsOf(file), mandate: [{ epoch: 5, digest: mandateDigestHex(gw) }] }), /E_EPOCH_FILE: .*the mandate history entry 0 steps the epoch from 0 to 5, not up by one/],
    ];
    for (const [text, re] of cases) {
      writeFileSync(file, text);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(readFileSync(file, 'utf8'), text, 'the file is left as it was');
    }
    chmodSync(file, 0o000);
    try {
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      if (process.getuid() !== 0) { assert.equal(run.code, 2, run.err); assert.match(run.err, /E_EPOCH_FILE: .*not a readable epochs file/); }
    } finally { chmodSync(file, 0o600); }
    writeFileSync(file, good);
    // mip-window-1b (Grok 5): a dangling symlink in the place of either file is not a missing file (not a new deployment)
    for (const [name, re] of [['epochs.json', /E_EPOCH_FILE: .*epochs\.json is not a readable regular file/], ['issued-permits.json', /E_EPOCH_FILE: .*issued-permits\.json is not a readable regular file/]]) {
      const at = join(d.storeDir, name);
      const keep = existsSync(at) ? readFileSync(at) : null;
      rmSync(at, { force: true });
      symlinkSync(join(d.storeDir, 'nowhere', name), at);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(lstatSync(at).isSymbolicLink(), true, 'the link is left as it was');
      unlinkSync(at);
      if (keep) writeFileSync(at, keep);
    }
    // the issued-Permit book next to it: damaged, or (audit-6, U-216) a book of the earlier unsigned form, is the same named stop
    const book = join(d.storeDir, 'issued-permits.json');
    for (const [text, re] of [['[', /E_EPOCH_FILE: .*issued-permits\.json is not a readable issued-Permit book/], [JSON.stringify({ ab: { permit: 'ab', auto: false, solo: null } }), /E_EPOCH_FILE: .*issued-permits\.json is not a signed issued-Permit book \(riftseal-issued-permits\/2; a book of the earlier, unsigned form is not taken\)/]]) {
      writeFileSync(book, text);
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(run.code, 2, run.err);
      assert.match(run.err, re);
      assert.equal(readFileSync(book, 'utf8'), text, 'the book is not emptied');
    }
  });
});

test('mip-window-1 (MIP 1.2at U-208) an epochs file replaced by an older one (its policy epoch below that of an issued Permit in the issued-Permit book) stops serve by name: the epoch stepped back', async () => {
  await epochWorld(async (gw, d, file) => {
    // the policy epoch 2: the recorded digest is another one, so this start steps it; a Permit is issued at 2
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }] }));
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      assert.equal(svc.integ.iss.policyEpoch, 2);
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 64);
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
    });
    assert.equal(run1.code, 0, run1.err);
    // the older file: policy epoch 1 on this very digest, so the start keeps 1, below the Permit's 2
    const older = JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: policyDigestHex(gw) }] });
    writeFileSync(file, older);
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run2.code, 2, run2.err);
    assert.match(run2.err, /E_EPOCH_FILE: .*policy epoch 1 and mandate epoch 1, below the 2 and 1 of a Permit this issuer issued .*the epochs stepped back/);
    assert.equal(readFileSync(file, 'utf8'), older, 'not rewritten');
  });
});

test('mip-window-1b (Grok 1, U-208) the activated bit in the issued-Permit book: a Permit consumed, the store\'s two files put back to an earlier matching pair without its record, the book kept; after the restart the Permit comes back activated from the book and a second consuming activation is refused by name (second_activation)', async () => {
  await epochWorld(async (gw, d) => {
    // the earlier matching pair: the store's two files before the consumption
    const saved = Object.fromEntries(Object.values(STORE_FILES).map((f) => [f, readFileSync(join(d.storeDir, f))]));
    let pr = null; let head = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 66);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      head = mergeGroup(gw, pr);
      assert.equal(JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result.state, 'COMMITTED');
    });
    assert.equal(run1.code, 0, run1.err);
    const book = JSON.parse(readFileSync(join(d.storeDir, 'issued-permits.json'), 'utf8'));
    for (const [f, bytes] of Object.entries(saved)) writeFileSync(join(d.storeDir, f), bytes);
    let alerts = null; let activated = null; let recorded = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      recorded = svc.hook.cp.store.recordOf(Buffer.from(pr.jti, 'hex'));
      activated = svc.integ.iss.permits.get(pr.jti)?.activated;
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      await deliverMergeGroup(shim, head, pr.parent);
      alerts = svc.integ.iss.alerts.map((a) => a.kind);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(recorded, null, 'the store put back has no record of the jti');
    assert.equal(activated, true, 'activated from the book\'s bit');
    assert.ok(alerts.includes('second_activation'), `alerts: ${alerts.join(', ')}\n${run2.err}`);
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: second consuming activation request for the same jti/);
    assert.equal(book.entries[pr.jti]?.activated, true, 'the book carried the activated bit before the store was put back');
  });
});

test('mip-window-1b (Grok note 6, U-208) the book is written only after the epoch comparison: an E_EPOCH_FILE stop leaves the issued-Permit book as it was, an expired entry included', async () => {
  await epochWorld(async (gw, d, file) => {
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: 'aa'.repeat(32) }] }));
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      for (const n of [67, 68]) {
        const { prep } = await approvedPrep(gw, d, shim, n);
        assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
        if (n === 67) gw.clock.t += 400; // the first Permit is past not_after + leeway before the second is issued
      }
    });
    assert.equal(run1.code, 0, run1.err);
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const bookBefore = readFileSync(bookFile, 'utf8');
    assert.equal(Object.keys(JSON.parse(bookBefore).entries).length, 2, 'the expired entry and the live one');
    writeFileSync(file, JSON.stringify({ ...epochsOf(file), policy: [{ epoch: 1, digest: policyDigestHex(gw) }] }));
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run.code, 2, run.err);
    assert.match(run.err, /E_EPOCH_FILE: .*the epochs stepped back/);
    assert.equal(readFileSync(bookFile, 'utf8'), bookBefore, 'the book is left as it was');
  });
});

test('audit-1 H4 (MIP-OBJ-27, U-208) a revocation survives a restart: a tainted inventory refuses the activation for good and revokes the jti; after the restart the Permit comes back revoked from the issued-Permit book, a second activation is refused (revoked Permit), and the revocation snapshot names the jti', async () => {
  await epochWorld(async (gw, d) => {
    let pr = null; let head = null; let first = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 69);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      // tests only: the inventory turns tainted between the reading check and the merge group (a final activation rejection)
      svc.integ.inventory.tainted = { reason: 'audit-1 test: a ruleset mutation' };
      head = mergeGroup(gw, pr);
      first = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      assert.equal(svc.integ.iss.revokedJtis.has(pr.jti), true, 'revoked in this process');
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(first.ok, false, JSON.stringify(first));
    assert.match(run1.err, /activation rejected \(issuer\): \S+ retry none: the inventory is tainted/);
    let second = null; let snapshotJtis = null; let revoked = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      revoked = svc.integ.iss.revokedJtis.has(pr.jti);
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      second = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
      snapshotJtis = decode(decode(svc.integ.iss.revocationSnapshot())[2]).get('revoked_jtis').map((j) => Buffer.from(j).toString('hex'));
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(revoked, true, 'the Permit comes back revoked from the book');
    assert.equal(second.ok, false, JSON.stringify(second));
    assert.match(run2.err, /activation rejected \(issuer\): \S+ retry none: revoked Permit \(MIP-OBJ-27\)/);
    assert.ok(snapshotJtis.includes(pr.jti), `the snapshot after the restart names the jti: ${snapshotJtis.join(', ')}`);
  });
});

test('audit-1 H4 (MIP-PROTO-9, MIP-OBJ-27) a revoked writer epoch survives a restart: the issuer writes it into epochs.json at once, the restarted issuer has it revoked and its revocation snapshot names it', async () => {
  await epochWorld(async (gw, d, file) => {
    let revokedEpoch = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      // the store's writer epoch of this run, revoked the way the issuer's fallback revocation does it
      revokedEpoch = svc.hook.cp.store.disk.epoch;
      svc.integ.iss.revokeWriterEpoch(svc.hook.cp.store.storeId, revokedEpoch);
    });
    assert.equal(run1.code, 0, run1.err);
    assert.deepEqual(epochsOf(file).revoked_writer_epochs, [{ store_id: 'hosted-store-1', writer_epoch: revokedEpoch }], 'written at once');
    let isRevoked = null; let listed = null;
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      isRevoked = svc.integ.iss.isRevokedEpoch('hosted-store-1', revokedEpoch);
      listed = decode(decode(svc.integ.iss.revocationSnapshot())[2]).get('revoked_writer_epochs').map((e) => [e.get('store_id'), e.get('writer_epoch')]);
    });
    assert.equal(run2.code, 0, run2.err);
    assert.equal(isRevoked, true);
    assert.deepEqual(listed, [['hosted-store-1', revokedEpoch]]);
  });
});

test('mip-window-1 (MIP 1.2at U-205) measurement: the hosted receipt bundle carries no consume-leaf.cbor and the receipt no attempted_at; the store\'s attempted_at (the observation start) is inside the Permit window, so a merge observed 400 s later is measured on the receipt iat (the verifier\'s fallback without a consume leaf): E_PERMIT_EXPIRED', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head } = await pendingActivation(gw, d, 80);
    gw.clock.t += 400;
    await commitRun(gw, d, head);
    const [name] = receiptDirs(d);
    const files = decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'bundle.cbor'))));
    assert.equal(files.has('consume-leaf.cbor'), false, 'no consume leaf in the hosted bundle');
    const receipt = receiptPayload(d, name);
    assert.equal([...receipt.keys()].includes('attempted_at'), false, 'the receipt core has no attempted_at');
    const permit = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'permit.cose'))))[2]);
    const [entry] = JSON.parse(readFileSync(join(d.storeDir, 'observations.json'), 'utf8'));
    assert.ok(entry.started_at >= permit.get(5) && entry.started_at <= permit.get(4), `attempted_at ${entry.started_at} inside [${permit.get(5)}, ${permit.get(4)}]`);
    assert.ok(receipt.get(6) > permit.get(4) + 30, 'the receipt iat is after not_after + leeway');
    assert.equal(entry.verifier_reason.split(':')[0], 'E_PERMIT_EXPIRED');
  });
});

test('MIP-CONF-1081 the merge queue\'s Permit stays 300 s (fix-081, U-240, live-7b), whatever the observation window: a merge seen 329 s after the issuance has a receipt its verifier reads with exit 0, published; one seen 331 s after it is receipt_invalid, COMMITTED and not published; RIFTSEAL_GITHUB_OBSERVE_WINDOW_S keeps its default of 1800 s and has no ceiling', async () => {
  assert.equal(observeOf({}).windowS, 1800);
  assert.equal(observeOf({ RIFTSEAL_GITHUB_OBSERVE_WINDOW_S: '7200' }).windowS, 7200);
  for (const [at, number, exit] of [[329, 81, 0], [331, 82, 1]]) {
    await runtimeWorld(async (gw, d) => {
      d.env.RIFTSEAL_GITHUB_OBSERVE_WINDOW_S = '7200';
      const { head } = await pendingActivation(gw, d, number);
      gw.clock.t += at;
      const { result } = await commitRun(gw, d, head);
      const [name] = receiptDirs(d);
      const permit = decode(decode(new Uint8Array(readFileSync(join(d.receiptDir, name, 'permit.cose'))))[2]);
      const read = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, name, 'bundle.cbor')))));
      assert.deepEqual([permit.get(4) - permit.get(6), result.state, read.exitCode, result.receiptInvalid ?? false, Boolean(result.receiptRef)], [300, 'COMMITTED', exit, exit !== 0, exit === 0], result.receiptError);
    });
  }
});

test('MIP-CONF-1089 the merge queue: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 and published (fix-082, U-241)', async () => {
  await runtimeWorld(async (gw, d) => {
    const got = [];
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      for (const n of [91, 92]) {
        assert.equal((await prToCommit(gw, d, svc, n)).state, 'COMMITTED');
        const r = [...svc.hook.observer.headResults.values()].at(-1);
        const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d).at(-1), 'bundle.cbor')))));
        got.push([r.receiptInvalid ?? false, Boolean(r.receiptRef), v.exitCode, v.detail.reasons.map((x) => x.code)]);
        gw.clock.t += 301;
      }
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(receiptDirs(d).length, 2);
    assert.deepEqual(got, [[false, true, 0, []], [false, true, 0, []]]);
  });
});

test('MIP-CONF-1102 a receipt the merge queue cannot write (fix-082): one merge_receipt_failed alert for the record, also after further attempts and a restart; a receipt without its ingredients has one too (MIP-GIT-3)', async () => {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 93);
    const failed = () => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => [a.detail.jti, a.detail.head]);
    let on = true;
    const faults = { at: (point) => { if (on && point === 'receipt:in-write') throw new Error('ENOSPC'); } };
    const first = await commitRun(gw, d, head, { faults });
    assert.deepEqual([first.result.receiptPending, failed()], [true, [[jti, head]]]);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); gw.clock.t += 3600; await svc.hook.observer.poll(); }, faults);
    assert.equal(run.code, 0, run.err);
    assert.equal(failed().length, 1);
    on = false;
  });
  await runtimeWorld(async (gw, d) => {
    const { head } = await pendingActivation(gw, d, 94);
    writeFileSync(join(d.storeDir, 'observations.json'), 'garbage');
    await commitRun(gw, d, head);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); });
    assert.equal(readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').length, 1);
  });
  // a COMMITTED record resumed without its entry: no attempt is made, the start has the one alert, a second start none
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, 97);
    await commitRun(gw, d, head, { faults: { at: (point) => { if (point === 'receipt:in-write') throw new Error('ENOSPC'); } } });
    rmSync(join(d.storeDir, 'observations.json'));
    rmSync(join(d.storeDir, ALERTS_FILE));
    rmSync(join(d.storeDir, 'receipt-alerts.json')); // fix-083: the alert's mark is not in the observations file any more
    for (let i = 0; i < 2; i += 1) assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); })).code, 0);
    assert.deepEqual(readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => [a.detail.jti, a.detail.message]), [[jti, 'the receipt was not written: its ingredients are missing (no entry in the observations file)']]);
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
