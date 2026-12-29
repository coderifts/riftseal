// Covers: MIP-CONF-1007…MIP-CONF-1010 (gitea-gate-1, MIP 1.2bd, the four review-061 notes of the Claude Code hook gate, MIP-HOOK-4,
// MIP-HOOK-5): one serve per hook directory (the serve's pid file), a consuming record whose store record is in another state than
// ATTEMPTED after a stop, the first word of a settings handler's command (the absolute path of node), and the service side's deadline
// of a request line that does not end. Each test fails on the code of the v0.6.1 tag.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { join } from 'node:path';
import { serveHookGate } from '../src/hook/ipc.js';
import { settingsIssue } from '../src/hook/check.js';
import { hookSettings } from '../src/hook/init.js';
import { startHookRunner, HOOK_CONFIG_FORMAT, HOOK_FILES, HOOK_SERVE_PID, HookRunnerError } from '../src/hook/runner.js';
import { hookWorld, preInput, send, fakeApprover } from './p9/hook-world.js';
import { SPIFFE, reattestation } from './p2a/world.js';

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const kinds = (svc) => svc.alerts.map((a) => a.kind);

async function withWorld(o, fn) {
  const hw = hookWorld(o);
  try { await fn(hw); } finally { await hw.close(); }
}

/** A hook directory the runner starts from (the files of hook-gate-2's MIP-CONF-988), with the owner's re-attestation. */
async function runnerDir(hw) {
  const dir = join(hw.home, 'runner');
  mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
  const K = hw.K;
  writeFileSync(join(dir, 'hook-config.json'), JSON.stringify({ format: HOOK_CONFIG_FORMAT, workload_id: SPIFFE, aud: hw.iss.config.aud, workspace: hw.workspace, same_machine: false, approver: { port: 1, rp_id: 'approver.riftseal.test' } }));
  writeFileSync(join(dir, HOOK_FILES.ownerKey), K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.issuerKey), K.issuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.executorKey), K.executor.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, HOOK_FILES.policy), hw.policyBytes);
  writeFileSync(join(dir, HOOK_FILES.mandate), hw.mandateBytes);
  const lazy = { api: null };
  const approver = { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) };
  const start = () => startHookRunner({ hookDir: dir, env: {}, now: hw.now, approver, log: () => {} });
  let ids = null;
  await assert.rejects(start(), (e) => { ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return true; });
  writeFileSync(join(dir, HOOK_FILES.reattestation), reattestation(K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') }));
  return { dir, start, lazy };
}

test('MIP-CONF-1007 one serve per hook directory (review-061 Note a): while a serve runs, a second serve on the same hook directory stops by name and starts nothing; after the first one closes the pid file is gone and a serve starts again; a pid file of a process that is gone is taken over (MIP-HOOK-4)', async () => {
  await withWorld({}, async (hw) => {
    const { dir, start, lazy } = await runnerDir(hw);
    const first = await start();
    try {
      lazy.api = fakeApprover({ iss: first.service.iss, K: hw.K, now: hw.now });
      assert.equal(readFileSync(join(dir, HOOK_SERVE_PID), 'utf8'), `${process.pid}\n`);
      await assert.rejects(start(), (e) => e instanceof HookRunnerError && e.message.startsWith(`another riftseal-hook serve runs on ${dir} (process ${process.pid}, ${join(dir, HOOK_SERVE_PID)}): a second serve does not start on the same hook directory; nothing was started`));
      // the first serve still answers on its socket
      assert.equal(readFileSync(join(dir, HOOK_SERVE_PID), 'utf8'), `${process.pid}\n`);
    } finally { await first.close(); }
    assert.throws(() => readFileSync(join(dir, HOOK_SERVE_PID)), { code: 'ENOENT' });
    // a pid file of a process that is gone (99999999 names no process): taken over
    writeFileSync(join(dir, HOOK_SERVE_PID), '99999999\n');
    const again = await start();
    try { assert.equal(readFileSync(join(dir, HOOK_SERVE_PID), 'utf8'), `${process.pid}\n`); } finally { await again.close(); }
  });
});

test('MIP-CONF-1008 a consuming record whose store record is not ATTEMPTED after a stop (review-061 Note b): the tick refuses it with one hook_rejected alert naming the store state, not a log line only; the record is refused and a second tick writes nothing more (MIP-HOOK-4)', async () => {
  await withWorld({ waitS: 60 }, async (hw) => {
    const consume = hw.cp.consume.bind(hw.cp);
    hw.cp.consume = async (a) => { await consume(a); throw new Error('the process stops after the store write'); };
    const pre = preInput(hw);
    await assert.rejects(send(hw, 'PreToolUse', pre), /the process stops after the store write/);
    hw.cp.consume = consume;
    const rec = hw.service.record('sess-1', pre.tool_use_id);
    assert.equal(rec.state, 'consuming');
    // the operator's reconciliation (or another writer) moved the store's record on before the restart
    hw.cp.store.reconcile(raw(rec.jti), hw.cp.lease());
    assert.equal(hw.cp.store.lastStateOf(raw(rec.jti)), 'RECONCILING');
    const svc = hw.restart();
    assert.deepEqual(await svc.tick(), [{ domain: rec.domain, state: 'REFUSED' }]);
    assert.equal(svc.record('sess-1', pre.tool_use_id).state, 'refused');
    assert.deepEqual(kinds(svc), ['hook_rejected']);
    assert.equal(svc.alerts[0].detail.cause, 'restart');
    assert.match(svc.alerts[0].detail.message, new RegExp(`the consumption of jti ${rec.jti} is RECONCILING in the store`));
    assert.deepEqual(await svc.tick(), []);
    assert.deepEqual(kinds(svc), ['hook_rejected']);
  });
});

test('MIP-CONF-1009 riftseal-hook check (b) binds the first word to node (review-061 Note c): the printed entries pass with the node path they name, and with a path that resolves to the same file; a relative "node", another absolute program, or another node fail naming the node path the check wants (MIP-HOOK-5)', async () => {
  await withWorld({}, async (hw) => {
    const binPath = '/opt/riftseal/bin/riftseal-hook.js';
    const hookDir = '/h/hook';
    const nodePath = process.execPath;
    const good = hookSettings({ nodePath, binPath, hookDir, waitS: 300 });
    assert.equal(settingsIssue(good, { nodePath, binPath, hookDir, waitS: 300 }), null);
    // a symlink to the same node binary names the same file
    const link = join(hw.home, 'node-link');
    symlinkSync(nodePath, link);
    assert.equal(settingsIssue(hookSettings({ nodePath: link, binPath, hookDir, waitS: 300 }), { nodePath, binPath, hookDir, waitS: 300 }), null);
    for (const first of ['node', '/bin/sh', join(hw.home, 'no-such-node')]) {
      const s = hookSettings({ nodePath: first, binPath, hookDir, waitS: 300 });
      assert.equal(settingsIssue(s, { nodePath, binPath, hookDir, waitS: 300 }), `no PreToolUse handler runs ${nodePath} ${binPath} pre --hook-dir ${hookDir}`, first);
    }
  });
});

test('MIP-CONF-1010 the service side\'s deadline of a request line (review-061 Note d): a connection that sends part of a line without a newline (below MAX_LINE) is closed by the service after the deadline, the window + 60 s by default; a line that ends before the deadline is answered (MIP-HOOK-4)', async () => {
  await withWorld({}, async (hw) => {
    const sock = join(hw.home, 'd.sock');
    const service = { workspace: hw.workspace, waitS: 1, handle: async () => ({ exit: 0, stdout: '', stderr: '' }) };
    const server = await serveHookGate(service, sock, { deadlineMs: 300 });
    try {
      const closed = await new Promise((ok) => {
        const c = net.createConnection(sock);
        const t0 = Date.now();
        const guard = setTimeout(() => { c.destroy(); ok({ closed: false }); }, 3000);
        c.on('connect', () => c.write('{"event":"PreToolUse","stdin":"{'));
        c.on('close', () => { clearTimeout(guard); ok({ closed: true, ms: Date.now() - t0 }); });
        c.on('error', () => {});
      });
      assert.equal(closed.closed, true, 'the service closes the connection');
      assert.ok(closed.ms >= 250 && closed.ms < 3000, `closed after ${closed.ms} ms`);
      // a line that ends within the deadline (in two parts) is answered
      const reply = await new Promise((ok) => {
        const c = net.createConnection(sock);
        let out = '';
        c.on('connect', () => { c.write('{"ping"'); setTimeout(() => c.write(':true}\n'), 100); });
        c.on('data', (d) => { out += d; });
        c.on('end', () => ok(out));
        c.on('error', () => ok(out));
      });
      assert.deepEqual(JSON.parse(reply), { pong: true, workspace: hw.workspace });
    } finally { await new Promise((r) => server.close(r)); }
  });
});
