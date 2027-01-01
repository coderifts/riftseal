// Covers: MIP-CONF-1086…MIP-CONF-1088, MIP-CONF-1091…MIP-CONF-1098 (fix-082, MIP 1.2bh, U-241): what the review of 0.8.2 (review-082)
// named, at the hook, the tool and the Gitea gate (the hosted runtime's: MIP-CONF-1099…MIP-CONF-1103 beside the two below). Two receipts of one
// issuer whose times are the Permit's TTL and 1 s apart, at the hook, the tool and the Gitea gate (the merge queue's: MIP-CONF-1089 in
// test/github-runtime-2.test.js, the deployment gate's: MIP-CONF-1090 in test/deploy-gate.test.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verify as coseVerify } from '../src/cose.js';
import { decode } from '../src/cbor.js';
import { giteaDomain } from '../src/forge/gitea/service.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { giteaWorld } from './p3/gitea-world.js';
import { fullDisk, onDisk } from './p9/full-disk.js';
import { hookWorld, postInput, preInput, send } from './p9/hook-world.js';
import { toolCall, toolWorld, turn } from './p9/tool-world.js';

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const DOMAIN = (head, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, head);
const FILES = { 'README.md': 'hello\n', 'src/a.js': 'export const a = 1;\n' };
const readOf = (path) => { const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(path, BUNDLE_FILE_NAME))))); return [v.exitCode, v.detail.reasons.map((r) => r.code)]; };
const ttlOf = (rec) => { const p = decode(decode(raw(rec.permit))[2]); return p.get(4) - p.get(6); };
const turns = async (n = 30) => { for (let i = 0; i < n; i += 1) await turn(); };
const READ = [0, []];

test('MIP-CONF-1086 the hook gate: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 (fix-082, U-241)', async () => {
  const hw = hookWorld();
  try {
    const got = [];
    for (let i = 0; i < 2; i += 1) {
      const pre = preInput(hw);
      assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
      await send(hw, 'PostToolUse', postInput(pre));
      const rec = hw.service.record('sess-1', pre.tool_use_id);
      assert.equal(ttlOf(rec), 360);
      got.push([rec.state, ...readOf(rec.receipt_path)]);
      hw.clock.t += ttlOf(rec) + 1;
    }
    assert.deepEqual(got, [['receipted', ...READ], ['receipted', ...READ]]);
  } finally { await hw.close(); }
});

test('MIP-CONF-1087 the tool gate: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 (fix-082, U-241)', async () => {
  const tw = toolWorld();
  try {
    const c = tw.client();
    const got = [];
    for (const id of [1, 2]) {
      await c.call(toolCall(id, 'echo'));
      await turns();
      const rec = tw.records().at(-1);
      assert.equal(ttlOf(rec), 1860);
      got.push([rec.state, ...readOf(rec.receipt_path)]);
      tw.clock.t += ttlOf(rec) + 1;
    }
    assert.deepEqual(got, [['receipted', ...READ], ['receipted', ...READ]]);
  } finally { await tw.close(); }
});

test('MIP-CONF-1088 the Gitea gate: two receipts of one serve whose times are the Permit\'s TTL + 1 s apart are both read with exit 0 (fix-082, U-241)', async () => {
  const gw = giteaWorld();
  try {
    const got = [];
    for (const n of [7, 8]) {
      const head = gw.mock.openPull(n, { ...FILES, 'n.txt': `${n}\n` });
      await gw.event('pull_request', gw.mock.pullEvent(n, 'opened'));
      gw.mock.merge(n);
      await gw.gate.tick();
      const rec = gw.gate.record(DOMAIN(head, n));
      assert.equal(ttlOf(rec), 3600);
      got.push([rec.state, ...readOf(rec.receipt_path)]);
      gw.clock.t += ttlOf(rec) + 1;
      gw.w.lease = gw.controller.acquire('exec-store-1', gw.w.lease.holder, { store: gw.store }); // renewed, as the runner's
    }
    assert.deepEqual(got, [['receipted', ...READ], ['receipted', ...READ]]);
  } finally { await gw.close(); }
});

const kinds = (g) => g.alerts.map((a) => a.kind);
const textOf = (m) => m.result.content[0].text;
const permitOf = (rec) => decode(decode(raw(rec.permit))[2]);
const snapshotOf = (iss, bytes) => decode(coseVerify(bytes, iss.signer.publicKey).payload);
/** `fn` on a world with the disk of its pending file under control. */
async function on(world, file, fn) {
  const disk = fullDisk(file);
  try { await fn(world, disk); } finally { disk.close(); await world.close(); }
}
const onHook = (o, fn) => { const hw = hookWorld(o); return on(hw, join(hw.hookDir, 'store', 'hook-pending.json'), fn); };
const onTool = (o, fn) => { const tw = toolWorld(o); return on(tw, tw.file, fn); };
const onGitea = (o, fn) => { const gw = giteaWorld(o); return on(gw, gw.gate.store.file, fn); };
const DIFFER = (p) => new Map([...p, ['lease_queue_max', 200]]);

test('MIP-CONF-1091 the chain of key status snapshots (fix-082, U-241): one as old as half of the Permit\'s TTL is used again, one 1 s older is followed by a new one at the chain\'s end that names it; the earlier ones stay as they were; GET /v1/snapshots/key-status, the countersignature and a receipt take the same; a shorter Permit asks for a fresher one (MIP-PROTO-21, MIP-VER-19)', async () => {
  await onHook({}, async (hw) => {
    const { iss } = hw;
    const first = iss.latestKeyStatus();
    hw.clock.t += 180; // the TTL is 360 s
    assert.equal(iss.snapshot('key-status'), first);
    hw.clock.t += 1;
    const second = iss.snapshot('key-status');
    assert.equal(iss.latestKeyStatus(), second);
    assert.deepEqual([snapshotOf(iss, second).get('previous_snapshot_id'), snapshotOf(iss, second).get(6)], [snapshotOf(iss, first).get('snapshot_id'), hw.clock.t]);
    assert.deepEqual([iss.kssChain.map((k) => k.bytes), iss.keyStatusSince(first), iss.keyStatusSince(second)], [[first, second], [first, second], [second]]);
    hw.clock.t += 31;
    assert.equal(iss.latestKeyStatus(), second);
    assert.notEqual(iss.latestKeyStatus(60), second);
    assert.equal(iss.kssChain.length, 3);
  });
  // the half passes between the receipt and its countersignature: the bundle carries the snapshot that each of the two names
  await onHook({}, async (hw) => {
    const { iss } = hw;
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    iss.latestKeyStatus();
    hw.clock.t += 180;
    const { countersign } = iss;
    iss.countersign = (...a) => { hw.clock.t += 1; return countersign.apply(iss, a); };
    await send(hw, 'PostToolUse', postInput(pre));
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    const bundle = loadBundleFile(new Uint8Array(readFileSync(join(rec.receipt_path, BUNDLE_FILE_NAME))));
    assert.deepEqual([rec.state, iss.kssChain.length, bundle.keyStatusSnapshots.length, readOf(rec.receipt_path)], ['receipted', 2, 2, READ]);
    assert.equal(snapshotOf(iss, bundle.countersignature).get('key_status_snapshot_id'), iss.kssChain[1].id); // fix-083: the ids carry a random part of the start
  });
});

test('MIP-CONF-1092 the Gitea gate\'s window is the observation\'s (fix-082): a PR merged before its end and read first after it has a receipt the verifier reads with exit 0; a PR that could not be read then is read again; an observed end whose receipt could not be written gets it after the window; one read open after the end is the last reading (MIP-FORGE-4)', async () => {
  for (const how of ['merged', 'unread', 'unwritten', 'open']) {
    await onGitea({ observeWindowS: 600 }, async (gw) => {
      const head = gw.mock.openPull(7, FILES);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      const rec = () => gw.gate.record(DOMAIN(head));
      const issued = permitOf(rec()).get(6);
      const { receiptDir } = gw.gate;
      const { pull } = gw.gate.client;
      gw.clock.t = issued + 595;
      if (how !== 'open') gw.mock.merge(7);
      if (how === 'unwritten') { gw.gate.receiptDir = join(gw.gate.store.file, 'x'); await gw.gate.tick(); assert.deepEqual([rec().state, kinds(gw.gate)], ['receipt_pending', ['gitea_receipt_failed']]); }
      gw.clock.t = issued + 610;
      if (how === 'unread') { gw.gate.client.pull = async () => { throw new Error('HTTP 502'); }; assert.deepEqual([await gw.gate.tick(), rec().state], [[], 'dispatched']); }
      Object.assign(gw.gate, { receiptDir });
      gw.gate.client.pull = pull;
      await gw.gate.tick();
      if (how !== 'open') { assert.deepEqual([rec().state, rec().ended, readOf(rec().receipt_path)], ['receipted', 'merged', READ], how); return; }
      gw.mock.merge(7);
      await gw.gate.tick();
      assert.deepEqual([rec().state, rec().ended, kinds(gw.gate)], ['receipt_window_passed', 'merged', ['gitea_receipt_window']]);
      assert.match(gw.gate.alerts[0].detail.message, /ended 600 s after .* a merge observed from here on has no valid receipt$/);
    });
  }
});

test('MIP-CONF-1093 a combined status that is not whole and has a foreign creator (fix-082): what was read is one write; when it fails and the gate stops, the restart reads the status again and its gitea_context_foreign alert is the one (U-230)', async () => {
  await onGitea({}, async (gw, disk) => {
    const head = gw.mock.openPull(7, FILES);
    gw.mock.foreignStatus(head);
    const { combinedStatus } = gw.client;
    gw.client.combinedStatus = async (...a) => ({ ...(await combinedStatus.apply(gw.client, a)), truncated: 'page 2 of 3' });
    disk.when = (records) => records.some((r) => r.status_truncated);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const old = gw.gate;
    assert.equal(onDisk(old.store.file)[0].status_read_at, undefined, 'neither of the two is on the disk');
    gw.restart(); // the disk is full at the stop
    disk.on = false;
    await gw.gate.tick();
    assert.deepEqual([kinds(old), kinds(gw.gate), gw.gate.record(DOMAIN(head)).status_truncated], [[], ['gitea_context_foreign'], 'page 2 of 3']);
  });
});

test('MIP-CONF-1094 the tool gate\'s forwarding mark cannot be written (fix-082): the call is not sent and the client is told that it was refused; the record is refused, the store\'s record of the consumed Permit is REJECTED, one tool_rejected alert after the write; a REJECTED the store could not write is written at the tick (MIP-TOOL-5)', async () => {
  for (const storeFails of [false, true]) {
    await onTool({}, async (tw, disk) => {
      disk.when = (records) => records.some((r) => r.state === 'forwarding');
      const { store } = tw.cp;
      const { reject } = store;
      if (storeFails) store.reject = () => { store.reject = reject; throw new Error('EIO'); };
      const c = tw.client();
      const answer = await c.call(toolCall(1, 'lost'));
      assert.match(textOf(answer), /was refused and not sent to the server: the gate failed before the call was sent: ENOSPC/);
      assert.deepEqual([answer.result.isError, c.up.received.some((m) => m.method === 'tools/call'), onDisk(tw.file)[0].state, kinds(tw.gate), tw.stateOf(tw.records()[0])], [true, false, 'consuming', [], 'ATTEMPTED']);
      disk.on = false;
      await tw.gate.tick();
      await tw.gate.tick();
      const [rec] = onDisk(tw.file);
      assert.deepEqual([rec.state, rec.reason, tw.stateOf(rec), kinds(tw.gate)], ['refused', 'gate', 'REJECTED', ['tool_rejected']]);
      await tw.gate.tick();
      assert.deepEqual([kinds(tw.gate).length, tw.gate.unwritten.size], [1, 0]);
    });
  }
});

test('MIP-CONF-1095 a short window with a policy whose lease queue is longer (fix-082, U-240): the TTL is lease_queue_max + margin + 1 s of the loaded policy, not of the default, at the hook and the tool gate, and the receipt is read with exit 0; a queue no Permit can hold is E_TIMING (MIP-PROTO-2)', async () => {
  const margin = 30;
  await onHook({ waitS: 60, policy: DIFFER }, async (hw) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    await send(hw, 'PostToolUse', postInput(pre));
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.deepEqual([ttlOf(rec), rec.state, readOf(rec.receipt_path)[0]], [200 + margin + 1, 'receipted', 0]);
  });
  await onTool({ responseWaitS: 60, policy: DIFFER }, async (tw) => {
    const c = tw.client();
    await c.call(toolCall(1, 'echo'));
    await turns();
    const [rec] = tw.records();
    assert.deepEqual([ttlOf(rec), rec.state], [200 + margin + 1, 'receipted']);
  });
  assert.throws(() => hookWorld({ waitS: 60, config: { packageDeadline: 9000 }, policy: (p) => new Map([...p, ['lease_queue_max', 3570]]) }), (e) => e.code === 'E_TIMING');
});

test('MIP-CONF-1096 the hook gate\'s RECONCILING that the store could not write (fix-082): the record is reconciling with its one alert, and the tick writes the store\'s record again, also after a restart (MIP-HOOK-4)', async () => {
  for (const restart of [false, true]) {
    await onHook({}, async (hw) => {
      const pre = preInput(hw);
      assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
      const { store } = hw.cp;
      const { reconcile, check } = store;
      let checked = 0;
      // as a failed file write leaves it: in the memory RECONCILING (or, for a restart, still ATTEMPTED), and an error
      store.reconcile = (...a) => { store.reconcile = reconcile; if (!restart) reconcile.apply(store, a); throw new Error('EIO'); };
      store.check = (...a) => { checked += 1; return check.apply(store, a); };
      hw.clock.t += 301;
      await hw.service.tick();
      const old = hw.service;
      const rec = () => hw.service.record('sess-1', pre.tool_use_id);
      assert.deepEqual([rec().state, kinds(old), store.lastStateOf(raw(rec().jti))], ['reconciling', ['hook_unobserved'], restart ? 'ATTEMPTED' : 'RECONCILING']);
      if (restart) hw.restart();
      const before = checked;
      await hw.service.tick();
      assert.ok(checked > before, 'written again');
      const after = checked;
      await hw.service.tick();
      assert.deepEqual([store.lastStateOf(raw(rec().jti)), checked, kinds(old)], ['RECONCILING', after, ['hook_unobserved']]);
    });
  }
});

test('MIP-CONF-1097 a disk full for the receipt and for the record (fix-082): the receipt_failed alert of the hook and the tool gate waits for the disk and goes out once, after the write that marks it (MIP-HOOK-4, MIP-TOOL-5)', async () => {
  await onHook({}, async (hw, disk) => {
    const pre = preInput(hw);
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
    const { receiptDir } = hw.service;
    hw.service.receiptDir = join(hw.service.file, 'x');
    disk.when = (records) => records.some((r) => r.state === 'receipt_pending');
    await send(hw, 'PostToolUse', postInput(pre));
    await hw.service.tick();
    const rec = () => hw.service.record('sess-1', pre.tool_use_id);
    assert.deepEqual([rec().state, kinds(hw.service)], ['receipt_pending', []]);
    disk.on = false;
    await hw.service.tick();
    hw.service.receiptDir = receiptDir;
    await hw.service.tick();
    assert.deepEqual([rec().state, kinds(hw.service)], ['receipted', ['hook_receipt_failed']]);
  });
  await onTool({}, async (tw, disk) => {
    const { receiptDir } = tw.gate;
    tw.gate.receiptDir = join(tw.file, 'x');
    disk.when = (records) => records.some((r) => r.state === 'receipt_pending');
    const c = tw.client();
    await c.call(toolCall(1, 'echo'));
    await turns();
    await tw.gate.tick();
    assert.deepEqual([tw.records()[0].state, kinds(tw.gate)], ['receipt_pending', []]);
    disk.on = false;
    await tw.gate.tick();
    tw.gate.receiptDir = receiptDir;
    await tw.gate.tick();
    assert.deepEqual([tw.records()[0].state, kinds(tw.gate)], ['receipted', ['tool_receipt_failed']]);
  });
});

test('MIP-CONF-1098 a receipt at the Permit\'s end (fix-082): the hook and the tool gate\'s, written late, is read with exit 0 1 s before the end, 1 s after it (the verifier\'s 30 s leeway) and with exit 1 31 s after it, when the record stays receipt_pending; the Gitea gate writes none after the end, and its alert says how the PR ended (MIP-HOOK-4, MIP-TOOL-5, MIP-FORGE-4)', async () => {
  for (const at of [-1, 1, 31]) {
    await onHook({}, async (hw) => {
      const pre = preInput(hw);
      assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
      const { receiptDir } = hw.service;
      hw.service.receiptDir = join(hw.service.file, 'x');
      await send(hw, 'PostToolUse', postInput(pre));
      const rec = () => hw.service.record('sess-1', pre.tool_use_id);
      hw.service.receiptDir = receiptDir;
      hw.clock.t = permitOf(rec()).get(4) + at;
      await hw.service.tick();
      assert.deepEqual([rec().state, readOf(rec().receipt_path)[0]], at < 31 ? ['receipted', 0] : ['receipt_pending', 1], `hook ${at}`);
    });
    await onTool({}, async (tw) => {
      const { receiptDir } = tw.gate;
      tw.gate.receiptDir = join(tw.file, 'x');
      const c = tw.client();
      await c.call(toolCall(1, 'echo'));
      await turns();
      tw.gate.receiptDir = receiptDir;
      tw.clock.t = permitOf(tw.records()[0]).get(4) + at;
      await tw.gate.tick();
      const [rec] = tw.records();
      assert.deepEqual([rec.state, readOf(rec.receipt_path)[0]], at < 31 ? ['receipted', 0] : ['receipt_pending', 1], `tool ${at}`);
    });
    await onGitea({}, async (gw) => {
      const head = gw.mock.openPull(7, FILES);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      const rec = () => gw.gate.record(DOMAIN(head));
      gw.clock.t = permitOf(rec()).get(4) + at;
      gw.w.lease = gw.controller.acquire('exec-store-1', gw.w.lease.holder, { store: gw.store }); // renewed, as the runner's
      gw.mock.merge(7);
      await gw.gate.tick();
      if (at < 0) { assert.deepEqual([rec().state, readOf(rec().receipt_path)], ['receipted', READ]); return; }
      assert.deepEqual([rec().state, rec().ended, rec().receipt_path, kinds(gw.gate)], ['receipt_window_passed', 'merged', undefined, ['gitea_receipt_window']]);
      assert.match(gw.gate.alerts[0].detail.message, /the pull request, merged, has no receipt$/);
    });
  }
});
