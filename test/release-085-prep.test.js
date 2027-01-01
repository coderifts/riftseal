// Covers: MIP-CONF-1140, MIP-CONF-1141 (release-085-prep, MIP 1.2bj, U-246): a Permit that was consumed is presented again after the
// gate's store was lost and the serve started again inside the Permit's TTL. The hook, tool and Gitea gates run from their directories by
// their runners (the world's keys as the owner's objects, the approver in this process); the deployment gate in the hosted world. In each
// case the store directory is deleted, moved away, or only the store's two files are gone.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { consumeForge } from '../src/forge/core.js';
import { GITEA_POINT_ID } from '../src/forge/gitea/service.js';
import { GITEA_CONFIG_FORMAT, GITEA_FILES, startGiteaRunner } from '../src/forge/gitea/runner.js';
import { WEBHOOK_PATH } from '../src/forge/gitea/webhook.js';
import { p256, publicPem } from '../src/provision/material.js';
import { HOOK_CONFIG_FORMAT, HOOK_FILES, startHookRunner } from '../src/hook/runner.js';
import { HOOK_POINT_ID } from '../src/hook/service.js';
import { STORE_FILES } from '../src/store/soft/file-store.js';
import { startToolRunner, TOOL_FILES } from '../src/tool/runner.js';
import { TOOL_POINT_ID } from '../src/tool/service.js';
import { initToolDir, TOOL_WORKLOAD } from '../src/tool/setup.js';
import { reattestation, scopeMandate, SPIFFE } from './p2a/world.js';
import { fakeApprover, hookWorld, preInput } from './p9/hook-world.js';
import { ownerParts, toolCall, toolWorld, turn } from './p9/tool-world.js';
import { BOT_TOKEN, giteaWorld, SECRET } from './p3/gitea-world.js';

const TOOL_BIN = fileURLToPath(new URL('../bin/riftseal-tool.js', import.meta.url));
const CHILD = fileURLToPath(new URL('./p3/tool-child.js', import.meta.url));
const RP_ID = 'approver.riftseal.test';
const pem = (k) => k.privateKey.export({ type: 'pkcs8', format: 'pem' });

/** The ways a store is lost. */
const LOSSES = {
  'deleted': (store) => rmSync(store, { recursive: true }),
  'moved away': (store) => renameSync(store, `${store}-old`),
  'without its two files': (store) => { for (const f of [STORE_FILES.counter, STORE_FILES.disk]) rmSync(join(store, f)); },
};

/** A hook directory of the runner, and one approved call at it. */
async function hookRunner() {
  const hw = hookWorld();
  const dir = join(hw.home, 'runner');
  mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
  const put = (f, b) => writeFileSync(join(dir, f), b);
  put('hook-config.json', JSON.stringify({ format: HOOK_CONFIG_FORMAT, workload_id: SPIFFE, aud: hw.iss.config.aud, workspace: hw.workspace, same_machine: true, approver: { port: 1, rp_id: RP_ID } }));
  put(HOOK_FILES.ownerKey, hw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  put(HOOK_FILES.issuerKey, pem(hw.K.issuer)); put(HOOK_FILES.executorKey, pem(hw.K.executor));
  put(HOOK_FILES.policy, hw.policyBytes); put(HOOK_FILES.mandate, hw.mandateBytes);
  const lazy = {};
  return {
    w: hw, dir, lazy, pointId: HOOK_POINT_ID, targetKind: 'hook', reattestation: HOOK_FILES.reattestation, gateOf: (r) => r.service,
    start: () => startHookRunner({ hookDir: dir, env: {}, now: hw.now, approver: { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) }, log: () => {} }),
    call: async (r) => { const a = await r.service.handle({ event: 'PreToolUse', stdin: JSON.stringify(preInput(hw)), projectDir: hw.workspace }); assert.equal(a.exit, 0, JSON.stringify(a)); },
    sent: () => 0, close: () => hw.close(),
  };
}

/** One line to a shim process, and its answer. */
function shimCall(dir, message) {
  const p = spawn(process.execPath, [TOOL_BIN, 'shim', '--tool-dir', dir], { env: { PATH: process.env.PATH, CLAUDE_CODE_SESSION_ID: 'sess-loss' }, stdio: ['pipe', 'pipe', 'inherit'] });
  return new Promise((ok, fail) => {
    let out = '';
    p.stdout.on('data', (d) => { out += d; if (out.includes('\n')) { p.stdin.end(); ok(JSON.parse(out.split('\n')[0])); } });
    p.on('exit', () => fail(new Error('the shim ended without an answer')));
    p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  });
}

async function toolRunner() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsloss-')));
  mkdirSync(join(home, 'p'));
  const { toolDir: dir, config } = initToolDir({ toolDir: join(home, 't'), upstreamCmd: process.execPath, upstreamArgs: [CHILD, 'real'], projectDir: join(home, 'p'), nodePath: process.execPath, binPath: TOOL_BIN, now: () => Math.floor(Date.now() / 1000), out: () => {} });
  rmSync(join(dir, 'store'), { recursive: true });
  const tw = toolWorld({ mandate: (m) => { const s = new Map(m.get('scope')); s.set('workloads', [...s.get('workloads'), TOOL_WORKLOAD]); return scopeMandate()(new Map([...m, ['scope', s]])); } });
  const put = (f, b) => writeFileSync(join(dir, f), b);
  put(TOOL_FILES.ownerKey, tw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  put(TOOL_FILES.issuerKey, pem(tw.K.issuer)); put(TOOL_FILES.executorKey, pem(tw.K.executor));
  put(TOOL_FILES.policy, tw.policyBytes); put(TOOL_FILES.mandate, tw.mandateBytes); put(TOOL_FILES.mandateHistory, ownerParts(tw).mandateHistory[0]);
  put('tool-config.json', JSON.stringify({ ...config, issuer_listen: '127.0.0.1:0', approver: { port: config.approver.port, rp_id: RP_ID } }));
  const lazy = {};
  return {
    w: tw, dir, lazy, pointId: TOOL_POINT_ID, targetKind: 'tool', reattestation: TOOL_FILES.reattestation, gateOf: (r) => r.gate,
    start: () => startToolRunner({ toolDir: dir, env: { PATH: process.env.PATH, HOME: home }, now: tw.now, approver: { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) }, sleep: async () => { tw.clock.t += 1; await turn(); }, log: () => {}, alert: () => {} }),
    call: async () => { const a = await shimCall(dir, toolCall(1, 'echo', { text: 'once' })); assert.equal(a.result?.isError, undefined, JSON.stringify(a)); },
    sent: () => 0, close: async () => { await tw.close(); rmSync(home, { recursive: true, force: true }); },
  };
}

async function giteaRunner() {
  const gw = giteaWorld();
  const dir = join(gw.home, 'gate');
  mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
  const put = (f, b) => writeFileSync(join(dir, f), b);
  writeFileSync(join(gw.home, 'bot.token'), `${BOT_TOKEN}\n`);
  put('gitea-config.json', JSON.stringify({ format: GITEA_CONFIG_FORMAT, workload_id: SPIFFE, aud: gw.iss.config.aud, server: 'https://gitea.test', owner: 'o', repo: 'r', branch: 'main', token_file: join(gw.home, 'bot.token'), listen: '127.0.0.1:0', approver: { port: 1, rp_id: RP_ID } }));
  put(GITEA_FILES.serverKey, publicPem(p256().privateKey)); put(GITEA_FILES.webhookSecret, `${SECRET}\n`);
  put(GITEA_FILES.ownerKey, gw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  put(GITEA_FILES.issuerKey, pem(gw.K.issuer)); put(GITEA_FILES.executorKey, pem(gw.K.executor));
  put(GITEA_FILES.policy, gw.policyBytes); put(GITEA_FILES.mandate, gw.mandateBytes);
  const lazy = {};
  return {
    w: gw, dir, lazy, pointId: GITEA_POINT_ID, targetKind: 'git', reattestation: GITEA_FILES.reattestation, gateOf: (r) => r.gate,
    start: () => startGiteaRunner({ giteaDir: dir, env: {}, now: gw.now, approver: { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) }, transport: gw.mock.transport(), sleep: async () => { gw.clock.t += 1; }, log: () => {} }),
    call: async (r) => {
      gw.mock.openPull(9, { 'README.md': 'hello\n', 'r.txt': 'r\n' });
      const d = gw.mock.delivery('pull_request', gw.mock.pullEvent(9, 'opened'), SECRET);
      assert.equal((await globalThis.fetch(`http://${r.address}${WEBHOOK_PATH}`, { method: 'POST', headers: d.headers, body: d.raw })).status, 200);
      await r.gate.settled();
    },
    sent: () => [...gw.mock.statuses.values()].flat().filter((s) => s.status === 'success').length, close: () => gw.close(),
  };
}

/** The serve stops and names its store's ids; the owner signs them. @returns the ids */
async function attest(x) {
  let ids = null;
  await assert.rejects(x.start(), (e) => { ids = /^E_REATTESTATION_REQUIRED: .*counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return ids !== null; });
  return { ids: ids.slice(1, 3), sign: () => writeFileSync(join(x.dir, x.reattestation), reattestation(x.w.K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') })) };
}

async function serve(x) {
  const r = await x.start();
  x.lazy.api = fakeApprover({ iss: x.gateOf(r).iss, K: x.w.K, now: x.w.now });
  return r;
}

/** The Permit at the gate's consumption point again, with a fresh evidence. @returns { r, effects } */
async function present(x, r, permit) {
  const gate = x.gateOf(r);
  let effects = 0;
  const out = await consumeForge({ cp: gate.cp, permit, executorKey: x.w.K.executor.privateKey, pointId: x.pointId, ownTargetScope: permit.payload.get('target_scope'), now: x.w.now, targetKind: x.targetKind, effect: async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; } });
  return { out, effects, denied: gate.iss.audit.filter((a) => a.kind === 'activation_denied').map((a) => a.detail) };
}

async function lossOf(open, loss) {
  const x = await open();
  let r = null;
  try {
    const first = await attest(x); first.sign();
    r = await serve(x);
    await x.call(r);
    const [issued] = [...x.gateOf(r).iss.permits.values()];
    const permit = { bytes: issued.bytes, payload: issued.payload };
    assert.equal(issued.activated, true, 'the call consumed its Permit');
    const again = await present(x, r, permit);
    assert.deepEqual([again.out.activated, again.out.idempotent, again.effects], [false, true, 0], 'with its store the gate reads the record');
    const sent = x.sent();
    await r.close(); r = null;
    LOSSES[loss](join(x.dir, 'store'));
    // the start on the new store stops, with the re-attestation of the lost one in the directory
    const second = await attest(x);
    assert.notDeepEqual(second.ids, first.ids);
    assert.equal((await attest(x)).ids[0], second.ids[0], 'and again: the store is not provisioned over');
    second.sign();
    r = await serve(x);
    assert.ok(x.w.now() < permit.payload.get(4), 'inside the Permit\'s TTL');
    await x.gateOf(r).tick?.();
    const replay = await present(x, r, permit);
    assert.deepEqual([replay.out.activated, replay.out.idempotent ?? false, replay.effects, replay.denied.at(-1)], [false, false, 0, 'not a Permit of this issuer']);
    assert.equal(x.gateOf(r).cp.store.recordOf(permit.payload.get(7)), null, 'no record of it in the new store');
    assert.equal(x.sent(), sent, 'nothing is sent a second time');
  } finally { if (r) await r.close(); await x.close(); }
}

for (const [name, open] of [['hook', hookRunner], ['tool', toolRunner], ['Gitea', giteaRunner]]) {
  for (const loss of Object.keys(LOSSES)) {
    test(`MIP-CONF-1140 the ${name} gate, its store ${loss} after a Permit was consumed: the next serve stops with E_REATTESTATION_REQUIRED and other ids, and after the owner's signature the same Permit inside its TTL is not consumed again`, () => lossOf(open, loss));
  }
}
