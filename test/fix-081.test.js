// Covers: MIP-CONF-1067…MIP-CONF-1074, MIP-CONF-1076, MIP-CONF-1078…MIP-CONF-1080, MIP-CONF-1083…MIP-CONF-1085 (fix-081, MIP 1.2bg,
// U-240): what the review of 0.8.1 (review-081) and the measurement of the Permit's window named. A gate goes by its records' intent: a
// write that fails is owed to the tick (src/owed-records.js), at the Gitea, hook and tool gates (the deployment gate's: MIP-CONF-1075 and
// MIP-CONF-1077 in test/fix-050-deploy-gate.test.js); the receipt of each gate at the two sides of its window (the merge queue's:
// MIP-CONF-1081 in test/github-runtime-2.test.js, the deployment gate's: MIP-CONF-1082 in test/deploy-gate.test.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { giteaDomain, giteaObserveOf } from '../src/forge/gitea/service.js';
import { checkTiming } from '../src/issuer/policy-loader.js';
import { DEFAULT_CONFIG, gatePermitTtl } from '../src/issuer/issuer.js';
import { OwedRecords } from '../src/owed-records.js';
import { upstreamEnv } from '../src/tool/upstream.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { giteaWorld } from './p3/gitea-world.js';
import { fullDisk, onDisk } from './p9/full-disk.js';
import { hookWorld, postInput, preInput, send } from './p9/hook-world.js';
import { toolCall, toolWorld, turn } from './p9/tool-world.js';

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const kinds = (g) => g.alerts.map((a) => a.kind);
const textOf = (m) => m.result.content[0].text;
const DOMAIN = (head, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, head);
const FILES = { 'README.md': 'hello\n', 'src/a.js': 'export const a = 1;\n' };
const statuses = (gw, sha) => (gw.mock.statuses.get(sha) ?? []).map((s) => s.status);
const exitOf = (path) => verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(path, BUNDLE_FILE_NAME))))).exitCode;
const receiptsIn = (dir) => (existsSync(dir) ? readdirSync(dir).filter((x) => /^\d{8}-/.test(x)) : []);
const turns = async (n = 30) => { for (let i = 0; i < n; i += 1) await turn(); };
const ttlOf = (rec) => { const p = decode(decode(raw(rec.permit))[2]); return p.get(4) - p.get(6); };

async function gitea(o, fn) {
  const gw = giteaWorld(o);
  const disk = fullDisk(gw.gate.store.file);
  try { await fn(gw, disk, gw.gate.store.file); } finally { disk.close(); await gw.close(); }
}
async function hook(o, fn) {
  const hw = hookWorld(o);
  const file = join(hw.hookDir, 'store', 'hook-pending.json');
  const disk = fullDisk(file);
  try { await fn(hw, disk, file); } finally { disk.close(); await hw.close(); }
}
async function tool(o, fn) {
  const tw = toolWorld(o);
  const disk = fullDisk(tw.file);
  try { await fn(tw, disk); } finally { disk.close(); await tw.close(); }
}

test('MIP-CONF-1067 the owed records (fix-081): a put whose write fails changes the memory and does not throw; the file stays; any write that succeeds pays every owed record; assertWritten throws the write\'s error while a record is owed; what waits for the write runs once, after it, and at once for a record that is not owed', () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsow-')));
  const file = join(home, 'pending.json');
  const disk = fullDisk(file);
  try {
    const lines = []; const out = [];
    const r = new OwedRecords({ file, log: (t) => lines.push(t) });
    r.put({ domain: 'a', state: 'pending' });
    r.whenWritten('a', () => out.push('now'));
    disk.on = true;
    assert.equal(r.patch('a', { state: 'refused' }).state, 'refused');
    r.whenWritten('a', () => out.push('later'));
    r.put({ domain: 'b', state: 'pending' });
    assert.deepEqual([r.owes('a'), r.owes('b'), out, onDisk(file)], [true, true, ['now'], [{ domain: 'a', state: 'pending' }]]);
    r.whenWritten('b', () => { throw new Error('the sink'); });
    r.whenWritten('b', () => out.push('after it'));
    assert.throws(() => r.assertWritten('a'), /ENOSPC/);
    assert.equal(r.write(), false);
    assert.match(lines.at(-1), /was not written \(ENOSPC.*2 record\(s\) are owed, written at the tick/);
    disk.on = false;
    assert.equal(r.write(), true);
    assert.deepEqual([out, onDisk(file).map((x) => x.state), r.write()], [['now', 'later', 'after it'], ['refused', 'pending'], true]);
    assert.match(lines.at(-1), /b: what waited for the write failed: the sink/);
    r.assertWritten('a');
  } finally { disk.close(); rmSync(home, { recursive: true, force: true }); }
});

test('MIP-CONF-1068 gitea: the write after the 201 of the status success fails: the success is not sent again, the store is COMMITTED, the tick writes the record, and the merge gets its receipt (MIP-FORGE-4)', async () => {
  await gitea({}, async (gw, disk, file) => {
    const head = gw.mock.openPull(7, FILES);
    disk.when = (records) => records.some((r) => r.status_success);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.ok(disk.failed > 0);
    assert.deepEqual([rec.state, gw.cp.store.lastStateOf(raw(rec.jti)), onDisk(file)[0].state], ['dispatched', 'COMMITTED', 'consuming']);
    for (let i = 0; i < 3; i += 1) await gw.gate.tick();
    disk.on = false;
    await gw.gate.tick();
    assert.deepEqual([statuses(gw, head), onDisk(file)[0].state, Number.isSafeInteger(onDisk(file)[0].status_success)], [['pending', 'success'], 'dispatched', true]);
    gw.mock.merge(7);
    await gw.gate.tick();
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, exitOf(gw.gate.record(DOMAIN(head)).receipt_path), statuses(gw, head), kinds(gw.gate)], ['receipted', 0, ['pending', 'success'], []]);
  });
});

test('MIP-CONF-1069 gitea: the write of the Permit, of the consuming mark or of the refusal fails: the approved head is consumed after the tick\'s write under the same Permit, with no "no decision within N s" and no restart; nothing is consumed before the mark is on the disk; a refusal\'s failure status goes out once and its one alert after the write; an ATTEMPTED that the store could not write sends no success until it is written; a head superseded while the tick reads the inventory is not consumed (MIP-FORGE-4)', async () => {
  for (const state of ['permitted', 'consuming']) {
    await gitea({}, async (gw, disk, file) => {
      const head = gw.mock.openPull(7, FILES);
      disk.when = (records) => records.some((r) => r.state === state);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      const { jti, state: kept } = gw.gate.record(DOMAIN(head));
      assert.deepEqual([kept, gw.cp.store.lastStateOf(raw(jti)), statuses(gw, head)], ['permitted', null, ['pending']], state);
      await gw.gate.tick();
      assert.equal(gw.cp.store.lastStateOf(raw(jti)), null, 'the disk is still full');
      disk.on = false;
      await gw.gate.tick();
      const rec = gw.gate.record(DOMAIN(head));
      assert.deepEqual([rec.state, rec.jti, onDisk(file)[0].state, statuses(gw, head), kinds(gw.gate)], ['dispatched', jti, 'dispatched', ['pending', 'success'], []], state);
    });
  }
  await gitea({ approver: { mode: 'veto' } }, async (gw, disk, file) => {
    const head = gw.mock.openPull(7, FILES);
    disk.when = (records) => records.some((r) => r.state === 'refusing');
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, onDisk(file)[0].state, statuses(gw, head), kinds(gw.gate)], ['refused', 'pending', ['pending', 'failure'], []]);
    disk.on = false;
    await gw.gate.tick();
    await gw.gate.tick();
    assert.deepEqual([onDisk(file)[0].state, statuses(gw, head), kinds(gw.gate)], ['refused', ['pending', 'failure'], ['gitea_rejected']]);
  });
  // the store's own write of ATTEMPTED fails: the record is in its memory (as FileStore leaves it)
  await gitea({}, async (gw) => {
    const { store } = gw.cp; let full = false;
    for (const name of ['attempt', 'check', 'commit']) {
      const real = store[name].bind(store);
      store[name] = (...a) => { const r = real(...a); if (name === 'attempt') full = true; if (full) throw new Error('ENOSPC: the store'); return r; };
    }
    const head = gw.mock.openPull(7, FILES);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    await gw.gate.tick();
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, statuses(gw, head)], ['consuming', ['pending']]);
    full = false;
    await gw.gate.tick();
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, statuses(gw, head)], ['dispatched', ['pending', 'success']]);
  });
  // a new head while the tick reads the inventory of a permitted one
  await gitea({}, async (gw, disk) => {
    const head = gw.mock.openPull(7, FILES);
    disk.when = (records) => records.some((r) => r.state === 'consuming');
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const { jti, state } = gw.gate.record(DOMAIN(head));
    assert.equal(state, 'permitted');
    disk.on = false;
    const read = gw.client.protection.bind(gw.client); let next = null;
    gw.client.protection = async (...a) => {
      if (!next) { next = gw.mock.pushHead(7, { ...FILES, 'src/b.js': 'export const b = 2;\n' }); await gw.gate.evaluate(7); }
      return read(...a);
    };
    await gw.gate.tick();
    await gw.gate.settled();
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, gw.cp.store.lastStateOf(raw(jti)), statuses(gw, head)], ['superseded', null, ['pending']]);
    assert.deepEqual(statuses(gw, next), ['pending', 'success']);
  });
});

test('MIP-CONF-1070 gitea: the first write of a head fails: the webhook\'s answer stays PENDING (HTTP 200), the head is pending in the memory with its status, and it is decided and consumed after the tick\'s write (MIP-FORGE-4)', async () => {
  await gitea({}, async (gw, disk, file) => {
    const head = gw.mock.openPull(7, FILES);
    disk.on = true;
    assert.deepEqual(await gw.event('pull_request', gw.mock.pullEvent(7, 'opened')), { state: 'PENDING', domain: DOMAIN(head) });
    assert.deepEqual([statuses(gw, head), onDisk(file), gw.gate.record(DOMAIN(head)).state], [['pending'], [], 'permitted']);
    disk.on = false;
    await gw.gate.tick();
    assert.deepEqual([onDisk(file)[0].state, statuses(gw, head)], ['dispatched', ['pending', 'success']]);
  });
});

test('MIP-CONF-1071 gitea: the write of the status read back fails: the gitea_context_foreign alert goes out after the tick\'s write, once, and the receipt names the foreign creator; after a stop before that write the restart reads the status again (U-230)', async () => {
  await gitea({}, async (gw, disk) => {
    const head = gw.mock.openPull(7, FILES);
    gw.mock.foreignStatus(head);
    disk.when = (records) => records.some((r) => r.status_creator);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.deepEqual([gw.gate.record(DOMAIN(head)).status_creator, kinds(gw.gate)], ['dev', []]);
    disk.on = false;
    await gw.gate.tick();
    assert.deepEqual(kinds(gw.gate), ['gitea_context_foreign']);
    gw.mock.merge(7);
    await gw.gate.tick();
    const rec = gw.gate.record(DOMAIN(head));
    assert.deepEqual([rec.state, JSON.parse(readFileSync(join(rec.receipt_path, 'gitea.json'), 'utf8')).status_creator, kinds(gw.gate)], ['receipted', 'dev', ['gitea_context_foreign']]);
  });
  await gitea({}, async (gw, disk) => {
    const head = gw.mock.openPull(7, FILES);
    gw.mock.foreignStatus(head);
    disk.when = (records) => records.some((r) => r.status_creator);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const first = gw.gate;
    disk.on = false;
    gw.restart(); // a stop that can write pays what is owed, with its alert
    await gw.gate.tick();
    assert.deepEqual([kinds(first), kinds(gw.gate)], [['gitea_context_foreign'], []]);
  });
  for (const how of ['merged', 'superseded']) {
    await gitea({}, async (gw, disk, file) => {
      const head = gw.mock.openPull(7, FILES);
      gw.mock.foreignStatus(head);
      disk.when = (records) => records.some((r) => r.status_creator);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      assert.equal(onDisk(file)[0].status_read_at, undefined);
      gw.restart(); // the disk is full at the stop
      disk.on = false;
      if (how === 'merged') { gw.mock.merge(7); await gw.gate.tick(); } else { await gw.event('push', gw.mock.pushEvent('refs/heads/feature-7', head, gw.mock.pushHead(7, { ...FILES, 'src/b.js': 'export const b = 2;\n' }))); }
      const rec = gw.gate.record(DOMAIN(head));
      assert.deepEqual([rec.state, rec.ended, rec.status_creator, kinds(gw.gate)], ['receipted', how, 'dev', ['gitea_context_foreign']]);
    });
  }
});

test('MIP-CONF-1072 gitea: a record whose step throws does not end the tick: the records after it go on (MIP-FORGE-4)', async () => {
  await gitea({}, async (gw) => {
    const heads = [7, 8].map((n) => gw.mock.openPull(n, { ...FILES, [`n${n}.txt`]: `${n}\n` }));
    for (const n of [7, 8]) await gw.event('pull_request', gw.mock.pullEvent(n, 'opened'));
    for (const n of [7, 8]) gw.mock.merge(n);
    const patch = gw.gate.store.patch.bind(gw.gate.store);
    gw.gate.store.patch = (d, f) => { if (d === DOMAIN(heads[0]) && f.merged) throw new Error('EIO'); return patch(d, f); };
    assert.deepEqual(await gw.gate.tick(), [{ domain: DOMAIN(heads[1], 8), state: 'RECEIPTED' }]);
    assert.ok(gw.lines.some((l) => l.includes(DOMAIN(heads[0])) && /EIO/.test(l)));
    gw.gate.store.patch = patch;
    assert.deepEqual(await gw.gate.tick(), [{ domain: DOMAIN(heads[0]), state: 'RECEIPTED' }]);
  });
});

test('MIP-CONF-1073 gitea: the write of a merge seen by a push fails: the receipt says observed_via push, not poll (MIP-FORGE-4)', async () => {
  await gitea({}, async (gw, disk, file) => {
    const head = gw.mock.openPull(7, FILES);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const parent = gw.mock.refs.get('main');
    const merge = gw.mock.merge(7);
    disk.when = (records) => records.some((r) => r.merged);
    await gw.event('push', gw.mock.pushEvent('refs/heads/main', parent, merge));
    assert.equal(onDisk(file)[0].state, 'dispatched');
    disk.on = false;
    await gw.gate.tick();
    const rec = gw.gate.record(DOMAIN(head));
    const payload = decode(decode(new Uint8Array(readFileSync(join(rec.receipt_path, 'receipt.cose'))))[2]);
    assert.deepEqual([onDisk(file)[0].state, payload.get('observed_via'), payload.get('outcome'), kinds(gw.gate)], ['receipted', 'push', 'TRANSITION_OBSERVED', []]);
  });
});

test('MIP-CONF-1074 a record write that fails at the hook gate (fix-081): the Permit is not consumed without the consuming record on the disk and the call is denied; the observed outcome is on the disk before the store\'s COMMITTED, and the tick commits it and writes the receipt; the alert goes out after the write, once, also across a stop (MIP-HOOK-4)', async () => {
  await hook({}, async (hw, disk, file) => {
    disk.when = (records) => records.some((r) => r.state === 'consuming');
    const pre = preInput(hw);
    const r = await send(hw, 'PreToolUse', pre);
    assert.deepEqual([r.exit, hw.cp.store.records.length], [2, 0]);
    assert.match(r.stderr, /the gate cannot write its record \(ENOSPC.*the Permit is not consumed/);
    assert.deepEqual([onDisk(file)[0].state, kinds(hw.service)], ['pending', []]);
    disk.on = false;
    await hw.service.tick();
    assert.deepEqual([onDisk(file)[0].state, kinds(hw.service)], ['refused', ['hook_rejected']]);
    assert.deepEqual(await hw.service.tick(), []);
  });
  await hook({}, async (hw, disk, file) => {
    const pre = preInput(hw);
    disk.when = (records) => records.some((r) => r.state === 'attempted');
    assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0, 'the consuming record is on the disk: a stop finds the store\'s ATTEMPTED');
    assert.equal((await send(hw, 'PostToolUse', postInput(pre))).exit, 0);
    const { jti } = hw.service.record('sess-1', pre.tool_use_id);
    assert.deepEqual([onDisk(file)[0].state, hw.cp.store.lastStateOf(raw(jti))], ['consuming', 'ATTEMPTED']);
    await hw.service.tick();
    assert.equal(hw.cp.store.lastStateOf(raw(jti)), 'ATTEMPTED', 'the disk is still full');
    disk.on = false;
    await hw.service.tick();
    assert.deepEqual([onDisk(file)[0].state, onDisk(file)[0].outcome, hw.cp.store.lastStateOf(raw(jti)), kinds(hw.service)], ['receipted', 'ok', 'COMMITTED', []]);
  });
  // the window's refusal is owed at a stop: its alert did not go out, the restart's is the one
  await hook({ approver: { mode: 'never' }, waitS: 60 }, async (hw, disk) => {
    disk.when = (records) => records.some((r) => r.state === 'refused');
    assert.equal((await send(hw, 'PreToolUse', preInput(hw))).exit, 2);
    const old = hw.service;
    const svc = hw.restart(); // the disk is full at the stop
    disk.on = false;
    await svc.tick();
    await svc.tick();
    assert.deepEqual([kinds(old), kinds(svc)], [[], ['hook_rejected']]);
  });
});

test('MIP-CONF-1076 the tool gate\'s end of a call is owed at a stop: the client was told, its alert did not go out, and the restart\'s alert is the one; a stop that can write pays what is owed with its alert, and the restart has none (MIP-TOOL-5)', async () => {
  for (const full of [true, false]) {
    await tool({}, async (tw, disk) => {
      const c = tw.client();
      c.send(toolCall(1, 'lost'));
      await c.until(() => c.up.received.some((m) => m.method === 'tools/call'), 'the call sent');
      disk.on = true;
      tw.clock.t += 1801;
      await tw.gate.tick();
      assert.match(textOf(c.answer(1)), /dispatched, result unknown: no response within 1800 s/);
      const old = tw.gate;
      assert.deepEqual(kinds(old), []);
      disk.on = full;
      await old.stop();
      disk.on = false;
      const gate = tw.restart();
      await gate.tick();
      await gate.tick();
      assert.deepEqual([kinds(old), kinds(gate)], full ? [[], ['tool_unobserved']] : [['tool_unobserved'], []]);
      assert.deepEqual([tw.records()[0].state, tw.stateOf(tw.records()[0])], ['reconciling', 'RECONCILING']);
    });
  }
});

test('MIP-CONF-1078 the hook gate\'s window and its Permit (fix-081, U-240): the TTL is RIFTSEAL_HOOK_WAIT_S + 60 s; a Post 1 s before the end of the longest window (3540 s) has a receipt the verifier reads with exit 0; 1 s after it the call is RECONCILING with one hook_unobserved alert and no receipt (MIP-HOOK-4)', async () => {
  for (const at of [3539, 3541]) {
    await hook({ waitS: 3540 }, async (hw) => {
      const pre = preInput(hw);
      assert.equal((await send(hw, 'PreToolUse', pre)).exit, 0);
      hw.clock.t = hw.service.record('sess-1', pre.tool_use_id).attempted_at + at;
      await hw.service.tick();
      await send(hw, 'PostToolUse', postInput(pre));
      const rec = hw.service.record('sess-1', pre.tool_use_id);
      assert.equal(ttlOf(rec), 3600);
      if (at < 3540) assert.deepEqual([rec.state, exitOf(rec.receipt_path), kinds(hw.service)], ['receipted', 0, []]);
      else assert.deepEqual([rec.state, receiptsIn(join(hw.hookDir, 'receipts')), kinds(hw.service)], ['reconciling', [], ['hook_unobserved']]);
    });
  }
});

test('MIP-CONF-1079 the tool gate\'s response window and its Permit (fix-081, U-240): the TTL is RIFTSEAL_TOOL_RESPONSE_WAIT_S + 60 s; a response 1 s before the end of the window (the default 1800 s and the longest, 3540 s) has a receipt the verifier reads with exit 0, also the ones 330 and 331 s after the Permit that 0.8.1 could not give; 1 s after it the call is RECONCILING and the client is told that the result is unknown (MIP-TOOL-5)', async () => {
  for (const [responseWaitS, at] of [[1800, 330], [1800, 331], [1800, 1799], [1800, 1801], [3540, 3539], [3540, 3541]]) {
    await tool({ responseWaitS }, async (tw) => {
      const c = tw.client();
      c.send(toolCall(1, 'hold'));
      await c.until(() => c.up.held.length, 'the call sent');
      tw.clock.t = tw.records()[0].forwarded_at + at;
      await tw.gate.tick();
      c.up.release();
      await turns();
      const [rec] = tw.records();
      assert.equal(ttlOf(rec), responseWaitS + 60);
      const how = `${at} s of ${responseWaitS} s`;
      if (at < responseWaitS) {
        assert.equal(textOf(c.answer(1)), 'held');
        assert.deepEqual([rec.state, exitOf(rec.receipt_path), kinds(tw.gate)], ['receipted', 0, []], how);
      } else {
        assert.match(textOf(c.answer(1)), new RegExp(`dispatched, result unknown: no response within ${responseWaitS} s`));
        assert.deepEqual([rec.state, receiptsIn(join(tw.home, 'receipts')), kinds(tw.gate)], ['reconciling', [], ['tool_unobserved']], how);
      }
    });
  }
  // a Permit that waited before the call was sent: the wait for the response ends with the Permit
  await tool({ responseWaitS: 100 }, async (tw) => {
    const c = tw.client();
    const consume = tw.cp.consume.bind(tw.cp);
    tw.gate.cp = Object.assign(Object.create(tw.cp), { consume: async (o) => { tw.clock.t += 120; return consume(o); } });
    c.send(toolCall(1, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    tw.clock.t += 41;
    await tw.gate.tick();
    assert.match(textOf(c.answer(1)), /no response within 40 s/);
  });
});

test('MIP-CONF-1080 the Gitea gate\'s receipt window (fix-081, U-240): the TTL is 3600 s; a merge observed 1 s before the end of RIFTSEAL_GITEA_OBSERVE_WINDOW_S (default 3540, 1 to 3540, from the Permit\'s issuance) has a receipt the verifier reads with exit 0; 1 s after it the record is receipt_window_passed with one gitea_receipt_window alert, the merge is still observed and no receipt is written; the status success stays (MIP-FORGE-4)', async () => {
  assert.deepEqual([giteaObserveOf(undefined), giteaObserveOf('1'), giteaObserveOf('3540')], [3540, 1, 3540]);
  for (const bad of ['0', '3541', '1.5', 'x']) assert.throws(() => giteaObserveOf(bad), /RIFTSEAL_GITEA_OBSERVE_WINDOW_S must be a whole number of seconds from 1 to 3540/);
  for (const [observeWindowS, at] of [[3540, 3539], [3540, 3541], [600, 599], [600, 601]]) {
    await gitea({ observeWindowS }, async (gw, _disk, file) => {
      const head = gw.mock.openPull(7, FILES);
      await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
      const before = gw.gate.record(DOMAIN(head));
      assert.equal(ttlOf(before), 3600);
      gw.clock.t = decode(decode(raw(before.permit))[2]).get(6) + at;
      const how = `${at} s of ${observeWindowS} s`;
      if (at > observeWindowS) {
        assert.deepEqual(await gw.gate.tick(), [{ domain: DOMAIN(head), state: 'RECEIPT_WINDOW_PASSED' }], how);
        assert.deepEqual(await gw.gate.tick(), []);
      }
      const merge = gw.mock.merge(7);
      await gw.gate.tick();
      const rec = gw.gate.record(DOMAIN(head));
      assert.deepEqual([rec.ended, rec.merge_commit_sha, statuses(gw, head)], ['merged', merge, ['pending', 'success']], how);
      if (at < observeWindowS) assert.deepEqual([rec.state, exitOf(rec.receipt_path), kinds(gw.gate)], ['receipted', 0, []], how);
      else {
        gw.restart();
        await gw.gate.tick();
        assert.deepEqual([onDisk(file)[0].state, receiptsIn(join(gw.dir, 'receipts')), kinds(gw.gate)], ['receipt_window_passed', [], []], how);
      }
    });
  }
  // the end seen for the first time after the window: one alert, also when the PR gets a new head
  await gitea({}, async (gw) => {
    const head = gw.mock.openPull(7, FILES);
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    gw.clock.t += 3601; // fix-082: past the Permit's end, until which an end that is read gets its receipt
    gw.mock.pushHead(7, { ...FILES, 'b.txt': 'b\n' });
    await gw.gate.tick();
    await gw.gate.settled();
    assert.deepEqual([gw.gate.record(DOMAIN(head)).state, gw.gate.record(DOMAIN(head)).ended, kinds(gw.gate)], ['receipt_window_passed', 'superseded', ['gitea_receipt_window']]);
    assert.equal(gw.gate.store.all().length, 2, 'the new head has its own record');
  });
});

test('MIP-CONF-1083 a tool gate that is stopping (fix-081): a tools/call on an open connection gets a result that says so and makes no record, a cancel of a sent call is heard, another line is not read (MIP-TOOL-4)', async () => {
  await tool({}, async (tw) => {
    const c = tw.client();
    let consumed = null;
    const consume = tw.cp.consume.bind(tw.cp);
    tw.gate.cp = Object.assign(Object.create(tw.cp), { consume: async (o) => { const r = await consume(o); await new Promise((ok) => { consumed = ok; }); return r; } });
    c.send(toolCall(1, 'echo'));
    await c.until(() => consumed, 'the consumption under way');
    let free = null;
    c.session.upstream.stop = () => new Promise((ok) => { free = ok; });
    const stopped = tw.gate.stop();
    await c.until(() => free, 'the stop under way');
    c.send(toolCall(2, 'echo'));
    assert.match(textOf(c.answer(2)), /refused and not sent to the server: the gate is stopping/);
    c.send({ id: 3, method: 'ping' });
    c.send({ method: 'notifications/cancelled', params: { requestId: 1 } });
    consumed();
    await turns();
    assert.deepEqual([c.answer(1), c.answer(3), tw.records().length, tw.records()[0].state, tw.records()[0].outcome], [null, null, 1, 'reconciling', 'cancelled']);
    assert.equal(c.up.received.length, 0, 'nothing went to the server');
    assert.equal(c.ended, null);
    free();
    await stopped;
    assert.equal(c.ended, 'the gate stops');
  });
});

test('MIP-CONF-1084 a server line with an id and neither a result nor an error is no response (fix-081): it is dropped and named in the log, the call waits on and gets the server\'s answer (MIP-TOOL-4)', async () => {
  await tool({}, async (tw) => {
    const c = tw.client();
    c.send(toolCall(1, 'hold'));
    await c.until(() => c.up.held.length, 'the call sent');
    c.up.write({ jsonrpc: '2.0', id: 1 });
    assert.deepEqual([c.answer(1), tw.records()[0].state, kinds(tw.gate)], [null, 'forwarding', []]);
    assert.ok(tw.lines.some((l) => /neither a request, a notification nor a response; dropped/.test(l)));
    c.up.release();
    assert.equal(textOf(c.answer(1)), 'held');
  });
});

test('MIP-CONF-1085 an environment file whose mode cannot be read is E_ENV by name, whatever the error (fix-081): a link to itself (ELOOP), a path under a file (ENOTDIR), a missing file (ENOENT) (MIP-TOOL-7)', () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsen-')));
  try {
    const loop = join(home, 'loop.env');
    symlinkSync(loop, loop);
    for (const [envFile, code] of [[loop, 'ELOOP'], [join(process.execPath, 'x.env'), 'ENOTDIR'], [join(home, 'gone.env'), 'ENOENT']]) {
      assert.throws(() => upstreamEnv({ envFile, env: {} }), (e) => e.code === 'E_ENV' && e.message.includes(`cannot be read (${code})`));
    }
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test('fix-081 the Permit TTL of a gate: the window and 60 s, at most 3600 s (MIP-OBJ-4), and not below what the issuer\'s timing asks for (MIP-PROTO-2), so a window of 1 s starts too', () => {
  assert.deepEqual([1, 30, 31, 300, 600.5, 1800, 3540].map((s) => gatePermitTtl(s)), [91, 91, 91, 360, 661, 1860, 3600]);
  for (const w of [1, 31, 3540]) assert.equal(checkTiming({ ...DEFAULT_CONFIG, permitTtl: gatePermitTtl(w) }), true);
});
