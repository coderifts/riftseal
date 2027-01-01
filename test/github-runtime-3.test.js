// Covers: MIP-CONF-1104, MIP-CONF-1111, MIP-CONF-1103, MIP-CONF-1081, MIP-CONF-910, MIP-CONF-912, MIP-CONF-911,
// MIP-CONF-913, MIP-CONF-1138, MIP-CONF-914, MIP-CONF-923, MIP-CONF-926.
// Part 3 of 3 of test/github-runtime.test.js (release-085-prep): Node 22 counts --test-timeout for the whole file, and under the load of
// `npm test` the one file reached it. The tests are moved unchanged, in their order; the header of the other file describes them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, rmSync, renameSync } from 'node:fs';
import { freePort } from './free-port.js';
import { fullDisk } from './p9/full-disk.js';
import { join } from 'node:path';
import { runProvisionCli } from '../src/provision/cli.js';
import { RUNTIME_FILES, RUNTIME_KEYS } from '../src/issuer/github/runtime.js';
import { githubWorld, finishPr, deliverPr } from './p3/github-world.js';
import { decode } from '../src/cbor.js';
import { createHash } from 'node:crypto';
import { reattestation } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';
import { digest } from '../src/digest.js';
import { TimeError } from '../src/time/nts.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { readCheckpoints, pinHeadOf, RECEIPT_CHECKPOINTS_FILE } from '../src/issuer/github/receipt-checkpoint.js';
import { pinExtend } from '../src/provision/pin-extend.js';
import { fakeTsa } from './p3/fake-tsa.js';
import { p384TsaSigner } from '../src/fixtures/tsa-build.js';
import { createPublicKey } from 'node:crypto';
import { RUNTIME_MODULE, UID, deployment, cli, reattest, PINNED_POLICY, TSA_POLICY } from './p3/hosted-runtime-world.js';
import { approvedPrep, prToCommit, pendingActivation, agent, commitRun, receiptDirs, runtimeWorld, epochWorld } from './p3/github-runtime-helpers.js';

/** The merge_receipt_failed alerts of the runtime, by jti. */
const mergeAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'merge_receipt_failed').map((a) => a.detail.jti);
/** `fn` in a serve with a pending activation of PR `number`, `disk` (the named file of the store directory) and `at` (the runtime's fault points). */
async function withDisk(number, name, at, fn, then = async () => {}) {
  await runtimeWorld(async (gw, d) => {
    const { head, jti } = await pendingActivation(gw, d, number);
    const disk = fullDisk(join(d.storeDir, name));
    const poll = (svc) => svc.hook.observer.poll().catch(() => {}); // as the poll's timer: an error does not end the serve
    try {
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
        gw.mock.setRef('refs/heads/main', head);
        svc.hook.observer.faults = { at: (point) => at(point, disk) };
        await fn({ gw, d, svc, head, jti, disk, poll });
      }, { at: (point) => at(point, disk) });
      assert.equal(run.code, 0, run.err);
    } finally { disk.close(); }
    await then({ gw, d, jti });
  });
}

test('MIP-CONF-1104 the alert of a merge receipt that is not written (fix-083): it follows the store\'s COMMITTED record, so it goes out while observations.json cannot be written, from the evidence on and at the last attempt, once; it waits for the write of its own mark, and a restart gives no second one; a receipt that can be written is written and published while observations.json cannot be (MIP-GIT-3)', async () => {
  for (const [number, point] of [[101, 'observer:after-commit'], [102, 'receipt:in-write']]) {
    let broken = true;
    await withDisk(number, 'observations.json', (p, disk) => {
      if (p === point) disk.on = true;
      if (broken && p === 'receipt:in-write') throw Object.assign(new Error('E_RECEIPT_DIR_DAMAGED'), point === 'receipt:in-write' ? { code: 'E_RECEIPT_DIR_DAMAGED' } : {});
    }, async ({ gw, d, svc, jti, disk, poll }) => {
      await poll(svc);
      assert.ok(disk.failed > 0, 'observations.json was not written');
      assert.deepEqual(mergeAlerts(d), [jti], point);
      gw.clock.t += 3600;
      await poll(svc);
      disk.on = false;
      gw.clock.t += 3600;
      await poll(svc);
      assert.deepEqual(mergeAlerts(d), [jti], 'one alert');
      broken = false;
    });
  }
  // the receipt can be written: it is written and published
  await withDisk(103, 'observations.json', (p, disk) => { if (p === 'observer:after-commit') disk.on = true; }, async ({ d, svc, head, poll }) => {
    await poll(svc);
    const r = svc.hook.observer.resultOfHead(head);
    assert.deepEqual([r?.state, r?.receipt?.verifier?.exitCode, Boolean(r?.receiptRef), mergeAlerts(d)], ['COMMITTED', 0, true, []]);
  });
  // its own mark cannot be written: the alert waits for it
  await withDisk(104, 'receipt-alerts.json', (p, disk) => {
    if (p === 'observer:after-commit' && disk.failed === 0) disk.on = true;
    if (p === 'receipt:in-write') throw new Error('ENOSPC');
  }, async ({ d, svc, jti, disk, poll }) => {
    await poll(svc);
    assert.deepEqual([disk.failed > 0, mergeAlerts(d)], [true, []]);
    disk.on = false;
    await poll(svc);
    assert.deepEqual(mergeAlerts(d), [jti]);
  }, async ({ gw, d, jti }) => {
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await svc.hook.observer.poll(); }, { at: (p) => { if (p === 'receipt:in-write') throw new Error('ENOSPC'); } });
    assert.equal(run.code, 0, run.err);
    assert.deepEqual(mergeAlerts(d), [jti], 'the restart');
  });
});

test('MIP-CONF-1111 the age of a hosted key status snapshot (fix-083, U-242): with a trusted clock 200 s past the process\'s, a snapshot signed 160 s earlier by the trusted clock is older than half of the 300 s TTL, so the endpoint and the next receipt take a new one, dated by the trusted clock (MIP-PROTO-21, MIP-PROTO-41)', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.clock = testClock(gw, { ahead: 200 }).clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const get = async () => { const r = await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/key-status'); assert.equal(r.status, 200); return decode(decode(r.body.get('object'))[2]); };
      assert.equal((await prToCommit(gw, d, svc, 1)).state, 'COMMITTED');
      const signed = decode(decode(svc.integ.iss.kssChain.at(-1).bytes)[2]).get(6);
      assert.equal(signed, gw.now() + 200, 'signed by the trusted clock');
      gw.clock.t += 160;
      const got = await get();
      assert.equal(got.get(6), gw.now() + 200, `the endpoint's snapshot is ${gw.now() + 200 - got.get(6)} s old by the trusted clock`);
      gw.clock.t += 160;
      assert.equal((await prToCommit(gw, d, svc, 2)).state, 'COMMITTED');
      const receipt = payloadOf(join(d.receiptDir, receiptDirs(d).at(-1), 'receipt.cose'));
      const named = svc.integ.iss.kssChain.find((k) => k.id === receipt.get('key_status_snapshot_id'));
      assert.ok(receipt.get(6) - named.iat <= 150, `the receipt names a snapshot ${receipt.get(6) - named.iat} s old`);
    });
    assert.equal(run.code, 0, run.err);
  } finally { d?.cleanup(); await gw.close(); }
});

test('MIP-CONF-1103 the merge queue\'s receipt at the Permit\'s end (fix-082): a merge seen 1 s before and 1 s after the end of the 300 s Permit has a published receipt read with exit 0 (the verifier\'s 30 s leeway; the end of it: MIP-CONF-1081); GET /v1/snapshots/key-status gives a new snapshot once the last is older than half of the TTL (MIP-GIT-3, U-240, U-241)', async () => {
  for (const [at, number] of [[299, 95], [301, 96]]) {
    await runtimeWorld(async (gw, d) => {
      const { head } = await pendingActivation(gw, d, number);
      gw.clock.t += at;
      const { result } = await commitRun(gw, d, head);
      const read = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(d.receiptDir, receiptDirs(d)[0], 'bundle.cbor')))));
      assert.deepEqual([result.state, read.exitCode, result.receiptInvalid ?? false, Boolean(result.receiptRef)], ['COMMITTED', 0, false, true], `${at} s`);
    });
  }
  await runtimeWorld(async (gw, d) => {
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {
      const get = async () => { const r = await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/key-status'); assert.equal(r.status, 200); return decode(decode(r.body.get('object'))[2]); };
      const a = await get();
      gw.clock.t += 150;
      const b = await get();
      gw.clock.t += 1;
      const c = await get();
      assert.deepEqual([b.get('snapshot_id'), c.get('previous_snapshot_id'), c.get(6) - a.get(6)], [a.get('snapshot_id'), a.get('snapshot_id'), 151]);
    });
    assert.equal(run.code, 0, run.err);
  });
});

/** audit-6 follow-up 1: `riftseal-provision book sign --runtime runtime` on the deployment (the owner's step), in this process. */
async function bookSign(gw, d, faults = null) {
  let out = ''; let err = '';
  const code = await runProvisionCli(['book', 'sign', '--runtime', 'runtime'], { baseDir: d.baseDir, env: {}, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, ask: async (q) => { throw new Error(`unexpected question: ${q}`); }, faults });
  return { code, out, err };
}

test('audit-6 follow-up 1 (U-216) book sign: an issued-Permit book of the earlier unsigned form (a revoked Permit, an activated one) is refused while a serve runs (E_LEASE_HELD) and by the serve (E_EPOCH_FILE); signed by the owner\'s step with the serve stopped, the serve starts with the revocation and the activated bit, the unsigned bytes stay as .book.v1, and a second run changes nothing', async () => {
  await epochWorld(async (gw, d) => {
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const got = {};
    const jtis = [];
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      for (const n of [71, 72]) {
        const { prep } = await approvedPrep(gw, d, shim, n);
        assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req)).status, 200);
      }
      jtis.push(...svc.integ.iss.permits.keys());
      svc.integ.iss.revoke(jtis[0], 'failure_report');
      svc.integ.iss.markActivated(jtis[1], { storeId: 'exec-store-1', writerEpoch: 1 });
      const r = await bookSign(gw, d);
      got.underServe = [r.code, (/^E_[A-Z_]+/.exec(r.err) ?? [r.err.trim()])[0]];
    });
    assert.equal(run1.code, 0, run1.err);
    assert.equal(jtis.length, 2);
    // the book as a release before this one wrote it: a map of jti to entry, no format, no chain, no signature
    const doc = JSON.parse(readFileSync(bookFile, 'utf8'));
    const unsigned = `${JSON.stringify(doc.format ? Object.fromEntries(Object.entries(doc.entries).map(([k, { prev, ...e }]) => [k, e])) : doc, null, 2)}\n`;
    writeFileSync(bookFile, unsigned);
    const refused = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    got.serveUnsigned = [refused.code, /E_EPOCH_FILE: .*issued-permits\.json is not a signed issued-Permit book/.test(refused.err)];
    const signed = await bookSign(gw, d);
    got.sign = [signed.code, /signed with the issuer key \(riftseal-issued-permits\/2, 2 entries, 1 revoked, 1 activated, each entry unchanged\)/.test(signed.out), existsSync(`${bookFile}.book.v1`) && readFileSync(`${bookFile}.book.v1`, 'utf8') === unsigned];
    const signedBytes = existsSync(bookFile) ? readFileSync(bookFile, 'utf8') : null;
    const again = await bookSign(gw, d);
    got.again = [again.code, /already a signed book/.test(again.out), readFileSync(bookFile, 'utf8') === signedBytes];
    const run3 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      got.restored = [svc.integ.iss.revokedJtis.has(jtis[0]), svc.integ.iss.permits.get(jtis[1])?.activated === true, existsSync(join(d.storeDir, 'serve.pid'))];
    });
    got.restored = [...(got.restored ?? []), run3.code, existsSync(join(d.storeDir, 'serve.pid'))];
    assert.deepEqual(got, {
      underServe: [1, 'E_LEASE_HELD'], serveUnsigned: [2, true], sign: [0, true, true], again: [0, true, true],
      restored: [true, true, true, 0, false],
    }, `${run3.err}`);
  });
});

test('audit-6 follow-up 2 (U-216) book sign and the serve\'s start: book sign run while a serve starts, before the serve loads the issued-Permit book, stops (E_LEASE_HELD), the serve writes its pid file before that; a start that stops after writing it leaves no pid file, nor does the serve after its close; audit-7-f2: book sign holds the pid file for its run (at its write the file names its process, removed at its end), so no serve starts between its load and its write', async () => {
  await epochWorld(async (gw, d) => {
    const pidFile = join(d.storeDir, 'serve.pid');
    const bookFile = join(d.storeDir, 'issued-permits.json');
    const named = (r) => (/^E_[A-Z_]+/.exec(r.err) ?? [r.err.trim() || 'exit 0'])[0];
    const got = {};
    // (1) at the serve's start, before the book is loaded (the runtime's failure point start:before-book)
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {}, { at: async (p) => {
      if (p !== 'start:before-book') return;
      const pidThen = existsSync(pidFile);
      const r = await bookSign(gw, d);
      got.early = [r.code, named(r), pidThen];
    } });
    got.serve = [run.code, existsSync(pidFile)];
    // (2) a start that stops after the pid file was written (a throw at the same point)
    let thrown = null;
    try {
      await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => {}, { at: (p) => { if (p === 'start:before-book') throw new Error('test: the start stops before the book'); } });
    } catch (e) { thrown = e.message; }
    got.stopped = [thrown, existsSync(pidFile)];
    // (3) audit-7-f2: book sign holds the pid file while it signs (a serve that starts then stops: test/audit-7-f2.test.js)
    writeFileSync(bookFile, '{}\n');
    let atWrite = null;
    const r = await bookSign(gw, d, { at: (p) => { if (p === 'book-sign:before-write') atWrite = existsSync(pidFile) ? readFileSync(pidFile, 'utf8') : null; } });
    got.beforeWrite = [r.code, named(r), atWrite === `${process.pid}\n`, existsSync(pidFile), existsSync(`${bookFile}.book.v1`)];
    assert.deepEqual(got, {
      early: [1, 'E_LEASE_HELD', true], serve: [0, false], stopped: ['test: the start stops before the book', false],
      beforeWrite: [0, 'exit 0', true, false, true],
    });
  });
});

test('hotfix-011 runtime: without a trusted clock the hosted writer does not start: exit 2, E_NTS_CLOCK, and no store directory is opened', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    d.clock = null;
    const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /runtime: E_NTS_CLOCK: no trusted clock was given: the hosted writer does not start without one \(MIP-PROTO-41\)/);
    assert.equal(existsSync(d.storeDir), false, 'the clock is resolved before the store is opened');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

/** hotfix-011-b2: a trusted clock for a test: `ahead` s past the world's clock with `bound` ms; `fail(stack)` → a code makes the read throw. */
function testClock(gw, { ahead = 7, bound = 37, fail = () => null } = {}) {
  const readings = [];
  const clock = {
    read: () => {
      const code = fail(new Error().stack ?? '');
      if (code) throw new TimeError(code, 'test: the NTS sources do not answer');
      const t = { now: gw.now() + ahead, timeErrorBound: bound };
      readings.push(t);
      return t;
    },
  };
  return { clock, readings };
}
const payloadOf = (file) => decode(decode(new Uint8Array(readFileSync(file)))[2]);
const timeAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'trusted_time_unavailable');

test('hotfix-011 runtime: the receipt\'s iat and time_error_bound, the bundle\'s as_of, the Permit\'s issued_at / not_before / not_after and the countersignature time are readings of the trusted clock; a clock that cannot read stops the consumption by its code and is one alerts.jsonl line', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let failing = null;
    const tc = testClock(gw, { fail: () => failing });
    d.clock = tc.clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let refused = null; let ttl = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      ttl = svc.integ.iss.config.permitTtl;
      const r = await prToCommit(gw, d, svc, 1);
      assert.equal(r.state, 'COMMITTED');
      for (let i = 0; i < 200 && readdirSync(d.receiptDir).length === 0; i++) await new Promise((ok) => { setTimeout(ok, 10); });
      // the second PR's Permit is issued while the clock reads; the clock fails before its reading check
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 2);
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      failing = 'E_NTS_UNREACHABLE';
      refused = JSON.parse((await deliverPr(shim, pr)).body).result;
      refused.summary = [...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === pr.prHead).map((x) => x.output?.summary).join('\n');
    });
    assert.equal(run.code, 0, run.err);
    const dirs = readdirSync(d.receiptDir);
    assert.equal(dirs.length, 1, 'one receipt: the second consumption was refused');
    const dir = join(d.receiptDir, dirs[0]);
    const payload = payloadOf(join(dir, 'receipt.cose'));
    const out = JSON.parse(readFileSync(join(dir, 'verifier-output.json'), 'utf8'));
    const nows = tc.readings.map((t) => t.now);
    assert.equal(payload.get('time_error_bound'), 37, 'the bound of the reading, not the fixed 120');
    assert.equal(payload.get('clock_source'), 'nts');
    assert.ok(nows.includes(payload.get(6)), 'iat is a reading of the trusted clock');
    assert.deepEqual(out.as_of, { value: payload.get(6), source: 'nts' }, 'as_of is the same reading');
    // hotfix-011-b2: the Permit's times and the countersignature time are readings of the same clock (7 s past the world's clock)
    const permit = payloadOf(join(dir, 'permit.cose'));
    assert.ok(nows.includes(permit.get(6)), `issued_at ${permit.get(6)} is a reading of the trusted clock`);
    assert.ok(permit.get(6) > gw.now(), 'issued_at is not the process time');
    assert.equal(permit.get(5), permit.get(6), 'not_before = issued_at');
    assert.equal(permit.get(4), permit.get(6) + ttl, 'not_after = issued_at + the Permit TTL');
    const cs = payloadOf(join(dir, 'countersignature.cose'));
    assert.ok(nows.includes(cs.get(6)) && cs.get(6) > gw.now(), `the countersignature time ${cs.get(6)} is a reading of the trusted clock`);
    assert.equal(refused.ok, false);
    assert.match(refused.summary, /^reading activation rejected: E_NTS_UNREACHABLE \(retry: allowed\)$/m, 'the check run names the trusted clock\'s code');
    const alerts = timeAlerts(d);
    assert.equal(alerts.length, 1, 'one alert per failure code');
    assert.equal(alerts[0].detail.code, 'E_NTS_UNREACHABLE');
    assert.ok(Number.isSafeInteger(alerts[0].at));
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('hotfix-011-b2 runtime: with the trusted clock unreadable no Permit is issued: the time error\'s own code E_NTS_UNREACHABLE (the MIP-PROTO-8 list, semakor-a-2), retryable, and exactly one alerts.jsonl line', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let failing = null;
    d.clock = testClock(gw, { fail: () => failing }).clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let first = null; let second = null; let permits = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const { prep } = await approvedPrep(gw, d, shim, 1);
      failing = 'E_NTS_UNREACHABLE';
      first = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      const again = await approvedPrep(gw, d, shim, 2);
      second = await agent(d, 'client-in-scope').call('POST', '/v1/permit', again.prep.req);
      permits = svc.integ.iss.permits.size;
    });
    assert.equal(run.code, 0, run.err);
    for (const res of [first, second]) {
      assert.equal(res.status, 422);
      assert.equal(res.body.get('code'), 'E_NTS_UNREACHABLE');
      assert.equal(res.body.get('hint'), "the issuer's trusted time cannot be read; MIP-PROTO-41; no Permit is issued");
      assert.equal(res.body.get('retryable'), true);
      assert.equal(res.body.get('next_action'), 'retry');
    }
    assert.equal(permits, 0, 'no Permit was issued');
    const alerts = timeAlerts(d);
    assert.equal(alerts.length, 1, 'two refused requests, one alert line (one per code)');
    assert.equal(alerts[0].detail.code, 'E_NTS_UNREACHABLE');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('hotfix-011-b2 runtime: a reading that fails at the receipt (after the consumption) writes no receipt and one alert; the observer retries, and the next reading writes it', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    let receiptFails = true;
    // only the receipt's own reading fails (receiptTime in src/issuer/github/runtime.js), so the consumption goes through
    const tc = testClock(gw, { fail: (stack) => (receiptFails && stack.includes('receiptTime') ? 'E_NTS_UNREACHABLE' : null) });
    d.clock = tc.clock;
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    let before = null; let pendingAlerts = null; let after = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const r = await prToCommit(gw, d, svc, 1);
      assert.equal(r.state, 'COMMITTED', 'the consumption is not stopped by the receipt\'s reading');
      before = readdirSync(d.receiptDir).length;
      pendingAlerts = timeAlerts(d).length;
      receiptFails = false;
      await svc.hook.observer.retryReceipts();
      after = readdirSync(d.receiptDir).length;
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(before, 0, 'no receipt while the reading fails');
    assert.equal(pendingAlerts, 1, 'one alert');
    assert.equal(timeAlerts(d)[0].detail.code, 'E_NTS_UNREACHABLE');
    assert.equal(after, 1, 'the retry with a reading writes the receipt');
    assert.match(run.err, /no receipt: the trusted time is not available \(E_NTS_UNREACHABLE: test: the NTS sources do not answer; MIP-PROTO-41\)/);
    const payload = payloadOf(join(d.receiptDir, readdirSync(d.receiptDir)[0], 'receipt.cose'));
    assert.ok(tc.readings.some((t) => t.now === payload.get(6)) && payload.get('time_error_bound') === 37);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

// semakor-a-4 (T4a, MIP-PROTO-49; T4b, MIP-PROTO-50): the hosted runs of the receipt-chain checkpoints and the RFC 3161 anchoring
const receiptsOf = (d) => readdirSync(d.receiptDir).filter((n) => /^\d{8}-[0-9a-f]{64}$/.test(n)).sort();
const coseOf = (d, name, file) => decode(readFileSync(join(d.receiptDir, name, file)));
const anchorAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'anchor_unavailable');
const checkpointAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => /^checkpoint_/.test(a.kind));
const issuerPublic = (d) => createPublicKey(readFileSync(join(d.baseDir, RUNTIME_KEYS.issuer)));

async function hostedRun(fn, { env = {}, policy = PINNED_POLICY } = {}) {
  const gw = await githubWorld({ policy });
  let d = null;
  try {
    d = await deployment(gw);
    Object.assign(d.env, env);
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    await fn({ gw, d, serve: (count, from = 1) => cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      for (let i = 0; i < count; i += 1) assert.equal((await prToCommit(gw, d, svc, from + i)).state, 'COMMITTED');
    }) });
  } finally {
    d?.cleanup();
    await gw.close();
  }
}

test('MIP-CONF-910, MIP-CONF-912 hosted: after every receipt one signed checkpoint, receipt_count and chain_head equal to receipt-chain.json, issued_at the receipt\'s iat; pin-head prints the last one as the pin\'s receipt_chain_head, and pin-extend --receipt-chain-head writes it: the last bundle is at_head and proven under the new pin, the first below_head', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    const run = await serve(2);
    assert.equal(run.code, 0, run.err);
    const cps = readCheckpoints(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE), [issuerPublic(d)]);
    const names = receiptsOf(d);
    assert.deepEqual(cps.map((c) => c.receipt_count), [1, 2]);
    // release-021-1: a fresh deployment (an empty chain at the start) raises no checkpoint alert
    assert.deepEqual(checkpointAlerts(d), []);
    const chain = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual([cps[1].receipt_count, cps[1].chain_head], [chain.seq, chain.previous_core_digest]);
    names.forEach((n, i) => {
      const payload = decode(coseOf(d, n, 'receipt.cose')[2]);
      assert.equal(cps[i].issued_at, payload.get(6), 'issued_at is the receipt\'s trusted reading');
      assert.equal(cps[i].chain_head, Buffer.from(digest('receipt-core', coseOf(d, n, 'receipt.cose')[2])).toString('hex'));
    });
    // pin-head
    const ph = await cli(gw, d, ['pin-head']);
    assert.equal(ph.code, 0, ph.err);
    assert.deepEqual(JSON.parse(ph.out), pinHeadOf(cps[1]));
    // pin-extend --receipt-chain-head over the bundle's own pin (its mandate history is already the whole one)
    const last = join(d.receiptDir, names[1], 'bundle.cbor');
    writeFileSync(join(d.baseDir, 'pin-old.json'), `${JSON.stringify(loadBundleFile(last).pin, null, 2)}\n`);
    let out = '';
    pinExtend({ baseDir: d.baseDir, runtimeDir: d.dir, out: (t) => { out += t; } }, { from: 'pin-old.json', to: 'pin-new.json', receiptChainHead: true });
    assert.match(out, /receipt_chain_head receipt_seq 1 \([0-9a-f]{64}\), every other field unchanged/);
    const pin = JSON.parse(readFileSync(join(d.baseDir, 'pin-new.json'), 'utf8'));
    assert.deepEqual(pin.receipt_chain_head, pinHeadOf(cps[1]));
    const atHead = verifyBundle(loadBundleFile(last, { pin }));
    assert.equal(atHead.exitCode, 0, JSON.stringify(atHead.detail.reasons));
    assert.deepEqual(atHead.output.receipt_chain_head, { relation: 'at_head', membership: 'proven' });
    assert.deepEqual(verifyBundle(loadBundleFile(join(d.receiptDir, names[0], 'bundle.cbor'), { pin })).output.receipt_chain_head, { relation: 'below_head', membership: 'unproven' });
  });
});

test('MIP-CONF-911 hosted: a changed checkpoint record stops the start (E_RECEIPT_CHECKPOINT, exit 2, nothing consumed); a record one checkpoint behind is continued at the start, and pin-head names a record that does not match the chain; a continued record (behind, or removed over a receipt) is one checkpoint_behind or checkpoint_missing alert and the serve runs', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    const file = join(d.storeDir, RECEIPT_CHECKPOINTS_FILE);
    const good = readFileSync(file, 'utf8');
    const line = JSON.parse(good);
    writeFileSync(file, `${JSON.stringify({ ...line, issued_at: line.issued_at + 1 })}\n`);
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2);
    assert.match(stopped.err, /^runtime: E_RECEIPT_CHECKPOINT: .*receipt-checkpoints\.jsonl: line 1: the signature is not the issuer's$/m);
    // pin-head refuses the same record by name
    const ph = await cli(gw, d, ['pin-head']);
    assert.equal(ph.code, 2);
    assert.match(ph.err, /^pin-head: E_RECEIPT_CHECKPOINT: /m);
    // one behind (an empty record over one receipt is the stop after the chain record): continued, and pin-head names it until then
    writeFileSync(file, '');
    const behind = await cli(gw, d, ['pin-head']);
    assert.equal(behind.code, 2);
    assert.match(behind.err, /does not match the receipt chain/);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(run.code, 0, run.err);
    assert.match(run.err, /the checkpoint of receipt 0 was missing \(a stop after the chain record\); appended from the receipt's iat/);
    assert.deepEqual(readCheckpoints(file, [issuerPublic(d)]).map((c) => c.receipt_count), [1]);
    // release-021-1: the continuation is one alert with the chain's head and receipt count
    const head = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_behind', 1, head.previous_core_digest]]);
    // the record removed over one receipt: checkpoint_missing, the serve runs and consumes, the record begins at the head
    rmSync(file);
    // the state of a deployment from 0.1.2 (receipts, no record): pin-head refuses until a start begins the record
    const none = await cli(gw, d, ['pin-head']);
    assert.equal(none.code, 2);
    assert.match(none.err, /^pin-head: E_RECEIPT_CHECKPOINT: .*does not match the receipt chain \(its last checkpoint: none; the chain: 1 receipt\(s\)/m);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.match(again.err, /no checkpoint record; it begins at the current head \(receipt 0\)/);
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_behind', 1, head.previous_core_digest], ['checkpoint_missing', 1, head.previous_core_digest]]);
    assert.deepEqual(readCheckpoints(file, [issuerPublic(d)]).map((c) => c.receipt_count), [1, 2]);
  });
});

test('MIP-CONF-913 hosted: with the policy\'s tsa source and RIFTSEAL_RUNTIME_TSA_URL the receipt carries the RFC 3161 token (270) before it is written, the countersignature is anchored with the same token, the bundle verifies (exit 0, anchor tsa); an as_of after the grace caps the unanchored receipt at decision_grace, not the anchored one', async (t) => {
  await hostedRun(async ({ gw, d, serve }) => {
    // the first receipt without a TSA URL: no token (and one anchor_unavailable alert), as before
    assert.equal((await serve(1)).code, 0);
    const tsa = await fakeTsa(gw.K, { now: gw.now });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1, 2);
      assert.equal(run.code, 0, run.err);
      assert.equal(tsa.requests.length, 1, 'one request for the one receipt');
    } finally { await tsa.close(); }
    const [plain, anchored] = receiptsOf(d);
    const receipt = coseOf(d, anchored, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    assert.equal(coseOf(d, plain, 'receipt.cose')[1].size, 0);
    const cs = coseOf(d, anchored, 'countersignature.cose');
    assert.equal(decode(cs[2]).get('countersign_time'), 'anchored');
    assert.deepEqual(Buffer.from(cs[1].get(270)), Buffer.from(receipt[1].get(270)));
    assert.equal(decode(coseOf(d, plain, 'countersignature.cose')[2]).get('countersign_time'), 'self_asserted');
    // the directory name is the SHA-256 of the final bytes (the token included), and the published bundle carries them
    assert.equal(anchored.slice(9), createHash('sha256').update(readFileSync(join(d.receiptDir, anchored, 'receipt.cose'))).digest('hex'));
    const bundle = loadBundleFile(join(d.receiptDir, anchored, 'bundle.cbor'));
    assert.deepEqual(Buffer.from(bundle.receipt), readFileSync(join(d.receiptDir, anchored, 'receipt.cose')));
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    // the proves at the receipt's own time and after the grace (the measurement of the report)
    const late = (b) => { const notAfter = decode(decode(b.permit)[2]).get(4); return verifyBundle({ ...b, asOf: { value: notAfter + 600, source: 'nts' } }); };
    const lateAnchored = late(bundle);
    const latePlain = late(loadBundleFile(join(d.receiptDir, plain, 'bundle.cbor')));
    assert.ok(!lateAnchored.detail.caps.some((c) => c.code === 'decision_grace'), JSON.stringify(lateAnchored.detail.caps));
    assert.ok(latePlain.detail.caps.some((c) => c.code === 'decision_grace'), JSON.stringify(latePlain.detail.caps));
    const own = verifyBundle(loadBundleFile(join(d.receiptDir, plain, 'bundle.cbor')));
    t.diagnostic(`measured: unanchored at its time ${own.output.proves}/${own.output.proves_ceiling} caps ${own.detail.caps.map((c) => c.code).join(',')} anchor ${own.detail.anchor_kind}; anchored ${v.output.proves}/${v.output.proves_ceiling} caps ${v.detail.caps.map((c) => c.code).join(',')}; after the grace anchored ${lateAnchored.output.proves}/${lateAnchored.output.proves_ceiling} caps ${lateAnchored.detail.caps.map((c) => c.code).join(',')}, unanchored ${latePlain.output.proves}/${latePlain.output.proves_ceiling} caps ${latePlain.detail.caps.map((c) => c.code).join(',')}`);
  }, { policy: TSA_POLICY });
});

test('MIP-CONF-1138 hosted: an anchored receipt gives one receipt.anchored step and one log line with the name of the policy\'s source and the token\'s time, without the TSA\'s URL; a receipt without a token gives neither (gate-provision-1, MIP-PROTO-50)', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    const first = await serve(1);
    assert.equal(first.code, 0, first.err);
    const text = (r) => `${r.out}\n${r.err}`;
    assert.doesNotMatch(text(first), /receipt\.anchored|receipt anchor: RFC 3161 token of/);
    const tsa = await fakeTsa(gw.K, { now: gw.now });
    let run;
    try { d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url; run = await serve(1, 2); } finally { await tsa.close(); }
    assert.equal(run.code, 0, run.err);
    assert.equal(text(run).match(/receipt\.anchored/g)?.length, 1, text(run));
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, receiptsOf(d)[1], 'bundle.cbor'))).output;
    assert.deepEqual([v.anchor.kind, v.countersign_time], ['tsa', 'anchored']);
    const line = text(run).match(/receipt anchor: RFC 3161 token of .*/g);
    assert.deepEqual(line?.map((l) => l.replace(/"\}?$/, '')), [`receipt anchor: RFC 3161 token of ${JSON.stringify(v.anchor.source)}, token time ${new Date(v.anchor.time * 1000).toISOString().replace('.000Z', 'Z')}`]);
    assert.equal(text(run).includes(tsa.url), false);
  }, { policy: TSA_POLICY });
});

test('MIP-CONF-914 hosted: an unreachable TSA, a token of another signer, a token with another nonce and a reply nested deeper than the DER reader reads give no token: the receipt without 270, a self_asserted countersignature, one anchor_unavailable alert per cause (two receipts, one line), and the consumption COMMITTED', async () => {
  const port = await freePort();
  await hostedRun(async ({ gw, d, serve }) => {
    const run = await serve(2);
    assert.equal(run.code, 0, run.err);
    for (const n of receiptsOf(d)) {
      assert.equal(coseOf(d, n, 'receipt.cose')[1].size, 0, n);
      assert.equal(decode(coseOf(d, n, 'countersignature.cose')[2]).get('countersign_time'), 'self_asserted', n);
    }
    assert.deepEqual(anchorAlerts(d).map((a) => a.detail.code), ['E_TSA_UNAVAILABLE']);
    assert.match(anchorAlerts(d)[0].detail.message, /cannot be reached/);
    // release-021-1: a reply of 33 nested SEQUENCEs (src/der.js MAX_DEPTH 32)
    let deep = Uint8Array.of(0x30, 0x00);
    for (let i = 1; i < 33; i += 1) deep = Uint8Array.of(0x30, deep.length, ...deep);
    for (const [o, code, from] of [[{ signer: 'def18' }, 'E_ANCHOR_SOURCE', 3], [{ nonce: (n) => n + 1n }, 'E_TSA_UNAVAILABLE', 4], [{ reply: deep }, 'E_TSA_UNAVAILABLE', 5]]) {
      const tsa = await fakeTsa(gw.K, { now: gw.now, ...o });
      try {
        d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
        assert.equal((await serve(1, from)).code, 0);
      } finally { await tsa.close(); }
      const last = receiptsOf(d).at(-1);
      assert.equal(coseOf(d, last, 'receipt.cose')[1].size, 0, code);
      assert.equal(anchorAlerts(d).at(-1).detail.code, code);
    }
    assert.match(anchorAlerts(d).at(-1).detail.message, /the reply is not a TimeStampResp \(nesting deeper than 32 levels\)/);
    assert.equal(anchorAlerts(d).length, 4, 'one line per cause');
  }, { env: { RIFTSEAL_RUNTIME_TSA_URL: `http://127.0.0.1:${port}/tsa` }, policy: TSA_POLICY });
});

// semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the hosted anchoring with a token of the P-384 TSA key that names its signer by
// issuerAndSerialNumber and carries its certificate (the public TSA shape)
test('MIP-CONF-923 hosted: a TSA answering with an issuerAndSerialNumber sid, its certificate in the token and an ecdsa-with-SHA512 P-384 signature: the receipt carries the token (270) before it is written, the countersignature is anchored with the same token, the bundle verifies (exit 0, anchor tsa)', async () => {
  const P384 = p384TsaSigner();
  const policy = (p) => {
    TSA_POLICY(p);
    p.set('anchor_sources', [...p.get('anchor_sources').filter((x) => x.get('kind') !== 'tsa'), new Map([['kind', 'tsa'], ['name', 'tsa-p384-test'], ['public_key', P384.coseKey]])]);
    return p;
  };
  await hostedRun(async ({ gw, d, serve }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, token: { signerKey: P384, sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] } });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1);
      assert.equal(run.code, 0, run.err);
      assert.equal(tsa.requests.length, 1);
    } finally { await tsa.close(); }
    const [name] = receiptsOf(d);
    const receipt = coseOf(d, name, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    const cs = coseOf(d, name, 'countersignature.cose');
    assert.equal(decode(cs[2]).get('countersign_time'), 'anchored');
    assert.deepEqual(Buffer.from(cs[1].get(270)), Buffer.from(receipt[1].get(270)));
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, name, 'bundle.cbor')));
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    assert.deepEqual(anchorAlerts(d), [], 'no anchor_unavailable alert');
  }, { policy });
});

// semakor-b-3b (MIP 1.2aw): the hosted anchoring with an ecdsa-with-SHA384 token of the P-384 TSA key (the fake TSA passes the builder's
// profile option on)
test('MIP-CONF-926 hosted: a TSA answering with an ecdsa-with-SHA384 P-384 token (issuerAndSerialNumber sid, its certificate): the receipt carries the token (270), the countersignature is anchored, the bundle verifies (exit 0, anchor tsa)', async () => {
  const P384 = p384TsaSigner();
  const policy = (p) => {
    TSA_POLICY(p);
    p.set('anchor_sources', [...p.get('anchor_sources').filter((x) => x.get('kind') !== 'tsa'), new Map([['kind', 'tsa'], ['name', 'tsa-p384-test'], ['public_key', P384.coseKey]])]);
    return p;
  };
  await hostedRun(async ({ gw, d, serve }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, token: { signerKey: P384, hash: 'sha384', sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] } });
    try {
      d.env.RIFTSEAL_RUNTIME_TSA_URL = tsa.url;
      const run = await serve(1);
      assert.equal(run.code, 0, run.err);
    } finally { await tsa.close(); }
    const [name] = receiptsOf(d);
    const receipt = coseOf(d, name, 'receipt.cose');
    assert.ok(receipt[1].get(270) instanceof Uint8Array, 'the token in the receipt header 270');
    assert.equal(decode(coseOf(d, name, 'countersignature.cose')[2]).get('countersign_time'), 'anchored');
    const v = verifyBundle(loadBundleFile(join(d.receiptDir, name, 'bundle.cbor')));
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail.reasons));
    assert.deepEqual([v.detail.anchor_kind, v.output.countersign], ['tsa', 'valid']);
    assert.deepEqual(anchorAlerts(d), [], 'no anchor_unavailable alert');
  }, { policy });
});

test('fix-041 hosted: a checkpoint record continued at a start that then stops for the re-attestation (E_REATTESTATION_REQUIRED, exit 2) is still one checkpoint_missing alert; the next start, re-attested, finds the record continued and adds no second one', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    rmSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE));
    const reattestation = join(d.dir, RUNTIME_FILES.reattestation);
    renameSync(reattestation, `${reattestation}.away`);
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2);
    assert.match(stopped.err, /E_REATTESTATION_REQUIRED/);
    const head = JSON.parse(readFileSync(join(d.storeDir, 'receipt-chain.json'), 'utf8'));
    assert.deepEqual(checkpointAlerts(d).map((a) => [a.kind, a.detail.receipt_count, a.detail.chain_head]), [['checkpoint_missing', 1, head.previous_core_digest]]);
    renameSync(`${reattestation}.away`, reattestation);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual(checkpointAlerts(d).map((a) => a.kind), ['checkpoint_missing'], 'no second alert');
  });
});

test('fix-050 (review-041) hosted: the alert of a checkpoint record continued at a start is written before the continued line: when alerts.jsonl cannot take it the start stops (exit 2) and the record is not continued; the next start continues it with its one checkpoint_missing alert', async () => {
  await hostedRun(async ({ gw, d, serve }) => {
    assert.equal((await serve(1)).code, 0);
    rmSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE));
    const alerts = join(d.storeDir, ALERTS_FILE);
    const kept = existsSync(alerts);
    if (kept) renameSync(alerts, `${alerts}.away`);
    mkdirSync(alerts); // a directory where the file is appended: the alert line cannot be written
    const stopped = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(stopped.code, 2, stopped.err);
    assert.match(stopped.err, /the checkpoint_missing alert cannot be written .*: the record is not continued/);
    assert.equal(existsSync(join(d.storeDir, RECEIPT_CHECKPOINTS_FILE)), false, 'not continued');
    rmSync(alerts, { recursive: true });
    if (kept) renameSync(`${alerts}.away`, alerts);
    const again = await serve(1, 2);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual(checkpointAlerts(d).map((a) => a.kind), ['checkpoint_missing']);
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
