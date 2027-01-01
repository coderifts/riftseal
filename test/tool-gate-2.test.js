// Covers: MIP-CONF-1041…MIP-CONF-1045 (tool-gate-1, MIP 1.2be, MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7): the MCP tool gate's stops (S1 to S19
// of the mcp-broker-measure table: a new gate over the files the old one left), the real child process with its environment, the runner
// with the shim through the bin, and init.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RP_ID } from '../src/fixtures/build.js';
import { TOOL_FILE } from '../src/tool/receipt.js';
import { fullDisk } from './p9/full-disk.js';
import { ownerParts, toolCall, toolWorld, turn } from './p9/tool-world.js';

const BIN = fileURLToPath(new URL('../bin/riftseal-tool.js', import.meta.url));
const CHILD = fileURLToPath(new URL('./p3/tool-child.js', import.meta.url));
const kinds = (g) => g.alerts.map((a) => a.kind);
const never = () => new Promise(() => {});
const receiptsOf = (tw) => (existsSync(join(tw.home, 'receipts')) ? readdirSync(join(tw.home, 'receipts')).filter((x) => /^\d{8}-/.test(x)) : []);

/** One call stopped at a point: `prepare` makes the step after the point never go on; then a restart and one tick. */
async function stopped(prepare, { tool = 'echo', o = {}, until = null, between = () => {} } = {}) {
  const tw = toolWorld(o);
  const c = tw.client();
  await prepare(tw, c);
  c.send(toolCall(1, tool));
  if (until) await c.until(() => until(tw, c)); else for (let i = 0; i < 20; i += 1) await turn();
  const before = tw.records()[0] ?? null;
  between(tw);
  const atServer = () => tw.mock.instances.flatMap((i) => i.received).filter((m) => m.method === 'tools/call').length;
  const sent = atServer();
  const old = tw.gate;
  const gate = tw.restart();
  const out = await gate.tick();
  assert.equal(atServer(), sent, 'a stop never sends a call again');
  return { tw, c, gate, old, before, out: out.map((x) => x.state), rec: tw.records()[0] ?? null };
}
const storeOf = (tw, rec) => (rec.jti ? tw.stateOf(rec) : null);
/** An object with some members replaced; the others stay those of the object itself (its private fields too). */
const over = (obj, fields) => new Proxy(obj, { get: (t, k) => { if (k in fields) return fields[k]; const v = Reflect.get(t, k, t); return typeof v === 'function' ? v.bind(t) : v; } });
const overCp = (tw, fields) => { tw.gate.cp = over(tw.cp, fields); };

test('MIP-CONF-1041 a stop before the consumption (S1, S2, S3, S5, S6, S17, S19): no record, nothing to do; a pending record is refused at the first tick after the stop; a consuming record without a store record is refused and its Permit was not consumed; with the store in another state it is refused; each with one tool_rejected alert, no receipt and no call to the server; a pending file that cannot be read stops the gate (E_STORE_FILE) (MIP-TOOL-4)', async () => {
  const worlds = [];
  const run = async (...a) => { const r = await stopped(...a); worlds.push(r.tw); return r; };
  try {
    // S1: the line read, no record written
    const s1 = await run((tw) => { tw.gate.take = () => {}; });
    assert.deepEqual([s1.rec, s1.out, kinds(s1.gate)], [null, [], []]);
    // S2: the record is there, the approval request not
    const s2 = await run((tw) => { tw.approver.submit = never; });
    assert.equal(s2.before.state, 'pending');
    // S3: the approval request is there, no decision
    const s3 = await run((tw) => { tw.approver.take = never; }, { until: (tw) => tw.approver.texts.length });
    assert.ok(s3.before.package_hex);
    // S5: the Permit is there, the consuming mark not (the decision never comes back to the gate)
    const s5 = await run((tw) => { const take = tw.approver.take.bind(tw.approver); tw.approver.take = async (id) => { await take(id); return never(); }; });
    for (const s of [s2, s3, s5]) {
      assert.deepEqual([s.out, s.rec.state, s.rec.reason, kinds(s.gate)], [['REFUSED'], 'refused', 'restart', ['tool_rejected']]);
      assert.deepEqual([s.tw.cp.store.disk.records.length, receiptsOf(s.tw)], [0, []]);
      assert.deepEqual(await s.gate.tick(), []);
    }
    // S6: consuming is durable, the store has no record
    const s6 = await run((tw) => overCp(tw, { consume: never }), { until: (tw) => tw.records()[0]?.state === 'consuming' });
    assert.equal(s6.before.state, 'consuming');
    assert.deepEqual([s6.out, s6.rec.state, s6.tw.cp.store.disk.records.length, kinds(s6.gate)], [['REFUSED'], 'refused', 0, ['tool_rejected']]);
    assert.match(s6.rec.message, /the Permit was not consumed$/);
    // S17: the store's record is in another state
    const s17 = await run((tw) => { const consume = tw.cp.consume.bind(tw.cp); overCp(tw, { consume: async (x) => { await consume(x); return never(); } }); }, {
      until: (tw) => tw.cp.store.disk.records.length, between: (tw) => tw.cp.store.reconcile(new Uint8Array(Buffer.from(tw.records()[0].jti, 'hex')), tw.cp.lease()),
    });
    assert.deepEqual([s17.before.state, s17.out, s17.rec.state, kinds(s17.gate)], ['consuming', ['REFUSED'], 'refused', ['tool_rejected']]);
    assert.match(s17.rec.message, /is RECONCILING in the store/);
    // S19: the pending file is not readable
    writeFileSync(s2.tw.file, '{"a":');
    assert.throws(() => s2.tw.restart(), (e) => e.code === 'E_STORE_FILE' && /cannot be read as the gate's pending records/.test(e.message));
  } finally { for (const tw of worlds) await tw.close(); }
});

test('MIP-CONF-1042 a stop from the consumption on (S7, S8, S9, S10, S13 to S16): ATTEMPTED without the forwarding mark, a sent call and a response that was not durable are RECONCILING with one tool_unobserved alert and never sent again; a durable outcome is committed at the tick and gets its receipt, a committed record its receipt, once; a receipt that cannot be written is receipt_pending with one tool_receipt_failed alert until it is written (MIP-TOOL-4, MIP-TOOL-5)', async () => {
  const worlds = [];
  const run = async (...a) => { const r = await stopped(...a); worlds.push(r.tw); return r; };
  const lost = (s, state) => {
    assert.equal(s.before.state, state);
    assert.deepEqual([s.out, s.rec.state, s.rec.outcome, storeOf(s.tw, s.rec), kinds(s.gate), receiptsOf(s.tw)], [['RECONCILING'], 'reconciling', 'unobserved', 'RECONCILING', ['tool_unobserved'], []]);
  };
  try {
    // S7: ATTEMPTED in the store, no forwarding mark
    lost(await run((tw) => { const consume = tw.cp.consume.bind(tw.cp); overCp(tw, { consume: async (x) => { await consume(x); return never(); } }); }, { until: (tw) => tw.cp.store.disk.records.length }), 'consuming');
    // S8, S9: the forwarding mark, the write does not come back
    lost(await run((tw, c) => { c.session.upstream.send = never; }, { until: (tw) => tw.records()[0]?.state === 'forwarding' }), 'forwarding');
    // S10: sent, no response
    lost(await run(() => {}, { tool: 'lost', until: (_tw, c) => c.up.received.length }), 'forwarding');
    // S13: the response came, its outcome is not durable: the client does not get it as a result
    let disk = null;
    const s13 = await run((tw) => { disk = fullDisk(tw.file, { when: (records) => records.some((r) => r.outcome) }); }, { until: (tw) => tw.records()[0]?.outcome, between: () => disk.close() });
    lost(s13, 'forwarding');
    assert.equal(s13.c.answer(1), null, 'fix-081: the client waits for the durable outcome');
    // a stop between the record's reconciling and the store's RECONCILING
    const half = await run((tw) => overCp(tw, { store: over(tw.cp.store, { reconcile: () => { throw new Error('stopped'); } }) }), { tool: 'epipe', until: (tw) => tw.records()[0]?.state === 'reconciling' });
    assert.equal(storeOf(half.tw, half.rec), 'RECONCILING');

    // S14: the outcome is durable, the store's COMMITTED missing
    const s14 = await run((tw) => overCp(tw, { store: over(tw.cp.store, { commit: () => { throw new Error('stopped'); } }) }), { until: (tw) => tw.records()[0]?.outcome });
    assert.equal(s14.c.answer(1), null, 'fix-080: the client waits for COMMITTED (MIP-CONF-1061)');
    assert.deepEqual([s14.before.state, s14.before.outcome], ['forwarding', 'ok']);
    // S15: COMMITTED, the receipt missing (the record as the stop leaves it)
    const s15 = await run((tw) => { const put = tw.gate.store.put.bind(tw.gate.store); let dead = false; tw.gate.store.put = (r) => { if (dead) return r; dead = r.state === 'committed'; return put(r); }; }, { until: (_tw, c) => c.answer(1) });
    for (const s of [s14, s15]) {
      assert.deepEqual([s.out, s.rec.state, storeOf(s.tw, s.rec), kinds(s.gate), receiptsOf(s.tw).length], [['RECEIPTED'], 'receipted', 'COMMITTED', [], 1], s.tw.lines.join('\n'));
      assert.deepEqual(await s.gate.tick(), []);
      assert.equal(JSON.parse(readFileSync(join(s.rec.receipt_path, TOOL_FILE), 'utf8')).outcome, 'ok');
    }
    assert.equal(s15.before.state, 'committed');

    // S16: the receipt cannot be written: one alert, then it is written
    const tw = toolWorld();
    worlds.push(tw);
    const countersign = tw.iss.countersign.bind(tw.iss);
    tw.iss.countersign = () => { throw new Error('EIO'); };
    await tw.client().call(toolCall(1, 'echo'));
    assert.equal(tw.records()[0].state, 'receipt_pending');
    await tw.gate.tick();
    const gate = tw.restart();
    await gate.tick();
    assert.deepEqual(kinds(gate), [], 'one alert for the record, also after a restart');
    tw.iss.countersign = countersign;
    assert.deepEqual((await gate.tick()).map((x) => x.state), ['RECEIPTED']);
    assert.equal(receiptsOf(tw).length, 1);
  } finally { for (const tw of worlds) await tw.close(); }
});

/** A shim process on a tool directory: its answers by id, its stderr, its exit. */
function shim(dir, env = {}) {
  const p = spawn(process.execPath, [BIN, 'shim', '--tool-dir', dir], { env: { PATH: process.env.PATH, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  const s = { p, got: [], err: '', waiting: new Map(), exit: new Promise((r) => { p.on('exit', r); }) };
  let rest = '';
  p.stdout.setEncoding('utf8');
  p.stdout.on('data', (d) => {
    const lines = (rest + d).split('\n');
    rest = lines.pop();
    for (const l of lines) { const m = JSON.parse(l); s.got.push(m); s.waiting.get(m.id)?.(m); }
  });
  p.stderr.on('data', (d) => { s.err += d; });
  s.call = (m) => new Promise((ok, fail) => {
    const t = setTimeout(() => fail(new Error(`no answer to ${m.id}: ${s.err}`)), 20000);
    s.waiting.set(m.id, (r) => { clearTimeout(t); ok(r); });
    p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
  });
  return s;
}

/** A tool directory of the runner, its owner's objects those of the P2a world, and its serve over the in-process approver. */
async function runnerWorld() {
  const { initToolDir, TOOL_WORKLOAD } = await import('../src/tool/setup.js');
  const { TOOL_FILES, startToolRunner, ToolRunnerError } = await import('../src/tool/runner.js');
  const { reattestation, scopeMandate } = await import('./p2a/world.js');
  const { fakeApprover } = await import('./p9/hook-world.js');
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstr-')));
  const project = join(home, 'p');
  mkdirSync(project);
  const envFile = join(home, 'up.env');
  writeFileSync(envFile, 'UP_MODE=blue\nUP_TOKEN=tok-secret-7f3a\n', { mode: 0o600 });
  const out = [];
  const made = initToolDir({ toolDir: join(home, 't'), upstreamCmd: process.execPath, upstreamArgs: [CHILD, 'real'], envFile, projectDir: project, nodePath: process.execPath, binPath: BIN, now: () => Math.floor(Date.now() / 1000), out: (t) => out.push(t) });
  const dir = made.toolDir;
  // gate-provision-1: init provisions the store; this world goes on as a directory made before it, whose first serve does
  rmSync(join(dir, 'store'), { recursive: true });
  const tw = toolWorld({ mandate: (m) => { const s = new Map(m.get('scope')); s.set('workloads', [...s.get('workloads'), TOOL_WORKLOAD]); return scopeMandate()(new Map([...m, ['scope', s]])); } });
  const K = tw.K;
  // the config's aud and the test keys of the world stand for what the owner signs over
  const pem = (k) => k.privateKey.export({ type: 'pkcs8', format: 'pem' });
  writeFileSync(join(dir, TOOL_FILES.ownerKey), K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(dir, TOOL_FILES.issuerKey), pem(K.issuer));
  writeFileSync(join(dir, TOOL_FILES.executorKey), pem(K.executor));
  writeFileSync(join(dir, TOOL_FILES.policy), tw.policyBytes);
  writeFileSync(join(dir, TOOL_FILES.mandate), tw.mandateBytes);
  writeFileSync(join(dir, TOOL_FILES.mandateHistory), ownerParts(tw).mandateHistory[0]);
  // the world's authenticators sign for the RP id and the default origin of the fixtures, not for an approver instance on this machine
  const file = join(dir, 'tool-config.json');
  const { origin, ...approver } = made.config.approver;
  assert.equal(origin, 'https://approve.riftseal.invalid:8453');
  writeFileSync(file, JSON.stringify({ ...made.config, issuer_listen: '127.0.0.1:0', approver: { ...approver, rp_id: RP_ID } }));
  const lazy = { api: null };
  const lines = [];
  const alerts = [];
  const start = (env = {}) => startToolRunner({
    toolDir: dir, env: { PATH: process.env.PATH, HOME: home, CLAUDE_CODE_SESSION_ID: 'serve-side', ANTHROPIC_API_KEY: 'key-secret-91', ...env }, now: tw.now, approver: { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) },
    sleep: async () => { tw.clock.t += 1; await turn(); }, log: (t) => lines.push(t), alert: (kind, d) => alerts.push([kind, d.message]),
  });
  const attest = async () => {
    let ids = null;
    await assert.rejects(start(), (e) => { ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return e instanceof ToolRunnerError && /^E_REATTESTATION_REQUIRED: the store was provisioned now/.test(e.message); });
    writeFileSync(join(dir, TOOL_FILES.reattestation), reattestation(K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') }));
  };
  const serve = async (env) => { const r = await start(env); lazy.api = fakeApprover({ iss: r.gate.iss, K, now: tw.now }); return r; };
  return { home, project, dir, made, out, lines, alerts, start, attest, serve, lazy, envFile, close: async () => { await tw.close(); rmSync(home, { recursive: true, force: true }); } };
}

test('MIP-CONF-1043 the real path: two shims of the bin over the unix socket of one serve get two server processes; the server\'s environment is PATH, HOME, LANG and TMPDIR of the serve and the environment file, nothing of the shim\'s; its stderr reaches the client; an accented argument comes back byte for byte; the server\'s exit during a call is RECONCILING and ends the shim with exit 1; the client\'s EOF ends the shim with exit 0 (MIP-TOOL-4, MIP-TOOL-7)', async () => {
  const x = await runnerWorld();
  try {
    await x.attest();
    const r = await x.serve();
    try {
      const secret = { CLAUDE_CODE_SESSION_ID: 'sess-real', ANTHROPIC_API_KEY: 'key-secret-91', SHIM_ONLY: 'shim-secret-44' };
      const a = shim(x.dir, secret);
      const b = shim(x.dir, { CLAUDE_CODE_SESSION_ID: 'sess-two' });
      assert.equal((await a.call({ id: 'server-discover-probe-1', method: 'server/discover' })).result.label, 'real');
      const first = await a.call(toolCall(1, 'env', {}, { toolUseId: 'toolu_E' }));
      assert.equal(first.result.isError, undefined, `${first.result.content[0].text}\n${x.lines.join('\n')}`);
      const env = JSON.parse(first.result.content[0].text);
      const extra = env.names.filter((n) => !['PATH', 'HOME', 'LANG', 'TMPDIR', 'UP_MODE', 'UP_TOKEN'].includes(n) && n !== '__CF_USER_TEXT_ENCODING');
      assert.deepEqual([extra, env.mode], [[], 'blue']);
      assert.ok(env.names.includes('UP_TOKEN'));
      const text = 'árvíztűrő tükörfúrógép 🔏 '.repeat(4000);
      assert.equal(JSON.parse((await a.call(toolCall(2, 'echo', { text }))).result.content[0].text).text, text);
      const pids = [(await a.call(toolCall(3, 'pid'))).result.content[0].text, (await b.call(toolCall(3, 'pid'))).result.content[0].text];
      assert.notEqual(pids[0], pids[1]);
      assert.ok(a.err.includes('real: started\n'), a.err);
      const domains = r.gate.store.all().map((rec) => rec.domain);
      assert.equal(domains[0], 'claude-code:sess-real#toolu_E');
      assert.ok(domains.at(-1).startsWith('claude-code:sess-two#'));
      assert.ok(r.gate.store.all().every((rec) => rec.state === 'receipted'), x.lines.join('\n'));
      const gone = await b.call(toolCall(4, 'exit'));
      assert.match(gone.result.content[0].text, /dispatched, result unknown: the server ended \(exit 3\)/);
      assert.equal(await b.exit, 1);
      assert.match(b.err, /riftseal-tool shim: the tool gate ended the connection \(the server ended \(exit 3\)\)/);
      a.p.stdin.end();
      assert.equal(await a.exit, 0);
      assert.deepEqual(x.alerts.map((q) => q[0]), ['tool_unobserved']);
      // MIP-TOOL-7: no value of either environment in the log, the records, the receipts, the render or init's output; the names are there
      const files = readdirSync(x.dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => readFileSync(join(f.parentPath, f.name)).toString('latin1'));
      const all = [...x.lines, ...x.out, ...x.lazy.api.texts, ...files, ...x.alerts.flat()].join('\n');
      for (const v of ['tok-secret-7f3a', 'key-secret-91', 'shim-secret-44']) assert.equal(all.includes(v), false, v);
      assert.ok(x.lines.some((l) => /environment names: .*UP_MODE, UP_TOKEN/.test(l)));
    } finally { await r.close(); }
    const dead = shim(x.dir);
    assert.equal(await dead.exit, 1);
    assert.match(dead.err, /the tool gate's serve is not reachable \(ENOENT at .*tool\.sock\); start riftseal-tool serve/);
  } finally { await x.close(); }
});

test('MIP-CONF-1044 the runner: a second serve on the tool directory stops by name; the serve warns when the shim runs as its own uid; a window out of range, an environment file with a bad line (its value not shown), an upstream that is gone and an unreadable pending file stop it by name; after a restart the serve goes on over its store (MIP-TOOL-5, MIP-TOOL-7)', async () => {
  const x = await runnerWorld();
  try {
    await assert.rejects(x.start({ RIFTSEAL_TOOL_WAIT_S: '901' }), /RIFTSEAL_TOOL_WAIT_S must be a whole number of seconds from 1 to 900/);
    await x.attest();
    const r = await x.serve();
    try {
      await assert.rejects(x.start(), /another riftseal-tool serve runs on .* a second serve does not start on the same tool directory; nothing was started/);
      assert.equal(statSync(r.socketPath).mode & 0o777, 0o600);
      const a = shim(x.dir);
      await a.call(toolCall(1, 'echo'));
      assert.ok(x.lines.some((l) => l.includes(`WARNING: the shim runs as uid ${process.getuid()}, the uid of this serve`)), x.lines.join('\n'));
      a.p.stdin.end();
      await a.exit;
    } finally { await r.close(); }
    const again = await x.serve();
    try {
      const a = shim(x.dir);
      await a.call(toolCall(1, 'echo'));
      assert.match(x.lazy.api.texts[0], /the same content was asked for 1 time before/);
      a.p.stdin.end();
      await a.exit;
    } finally { await again.close(); }
    writeFileSync(x.envFile, 'UP_MODE=blue\nUP_TOKEN=$(secret-99)\n');
    await assert.rejects(x.start(), (e) => /line 2 \(UP_TOKEN\)/.test(e.message) && !e.message.includes('secret-99'));
    writeFileSync(x.envFile, 'UP_MODE=blue\n');
    chmodSync(x.envFile, 0o644);
    await assert.rejects(x.start(), /^ToolRunnerError: E_ENV: the environment file .*up\.env is 0644, wider than 0600/);
    chmodSync(x.envFile, 0o600);
    const file = join(x.dir, 'tool-config.json');
    const config = JSON.parse(readFileSync(file, 'utf8'));
    writeFileSync(file, JSON.stringify({ ...config, upstream: { ...config.upstream, command: '/nonexistent/server' } }));
    await assert.rejects(x.start(), /the upstream command \/nonexistent\/server cannot be read as an executable \(ENOENT\)/);
    writeFileSync(file, JSON.stringify({ ...config, upstream: { ...config.upstream, command: 'node' } }));
    await assert.rejects(x.start(), /tool-config\.json is not a riftseal-tool-config\/1 object/);
    writeFileSync(file, JSON.stringify(config));
    writeFileSync(join(x.dir, 'store', 'tool-pending.json'), '[]');
    await assert.rejects(x.start(), /^ToolRunnerError: E_STORE_FILE/);
  } finally { await x.close(); }
});

test('MIP-CONF-1045 riftseal-tool init: a new tool directory (0700) with the configuration, the key material and approver.env; it names the environment file and prints the names in it, never a value; it prints the command that adds the shim and the mcp/1 digest the owner signs; it refuses an existing directory, one inside the project, and a command that is no executable; the server identity is the digest of [realpath(command), argv, cwd] (MIP-TOOL-1, MIP-TOOL-7)', async () => {
  const { serverIdentityOf } = await import('../src/executor/package.js');
  const { newestBuiltin, translatorDigest } = await import('../src/xlt/registry.js');
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsti-')));
  try {
    const project = join(home, 'project');
    mkdirSync(project);
    const envFile = join(home, 'up.env');
    writeFileSync(envFile, 'UP_TOKEN=tok-secret-7f3a\n');
    const init = (...args) => spawnSync(process.execPath, [BIN, 'init', ...args], { encoding: 'utf8' });
    const dir = join(home, 'tool');
    const base = ['--upstream-cmd', process.execPath, '--upstream-arg', CHILD, '--upstream-arg', 'x y', '--env-file', envFile, '--project-dir', project];
    const r = init('--tool-dir', dir, ...base);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(statSync(dir).mode & 0o777, 0o700);
    const config = JSON.parse(readFileSync(join(dir, 'tool-config.json'), 'utf8'));
    assert.deepEqual([config.workload_id, config.aud, config.project_dir, config.same_machine], ['spiffe://riftseal.com/workload/tool-gate', 'riftseal:cp-tool-1', project, false]);
    assert.deepEqual(config.upstream, { command: process.execPath, args: [CHILD, 'x y'], cwd: project, env_file: envFile });
    const id = Buffer.from(serverIdentityOf({ command: realpathSync(process.execPath), args: [CHILD, 'x y'], cwd: project })).toString('hex');
    assert.ok(r.stdout.includes(`server_identity_hash ${id}`));
    assert.ok(r.stdout.includes(`mcp/1 ${Buffer.from(translatorDigest(newestBuiltin('mcp'))).toString('hex')}`));
    assert.ok(r.stdout.includes(`claude mcp add --scope project <name> -- '${process.execPath}' '${BIN}' 'shim' '--tool-dir' '${dir}'`));
    assert.ok(r.stdout.includes('names: UP_TOKEN'));
    assert.equal(r.stdout.includes('tok-secret-7f3a') || readFileSync(join(dir, 'tool-config.json'), 'utf8').includes('tok-secret-7f3a'), false);
    for (const [args, why] of [
      [['--tool-dir', dir, ...base], /exists: init does not write over a tool directory/],
      [['--tool-dir', join(project, 'in'), ...base], /is inside the project directory/],
      [['--tool-dir', join(home, 'b'), '--upstream-cmd', './server', '--project-dir', project], /is not an executable file/],
    ]) {
      const x = init(...args);
      assert.equal(x.status, 2);
      assert.match(x.stderr, why);
    }
    assert.equal(existsSync(join(home, 'b')), false);
    assert.equal(init('--tool-dir', dir).status, 2);
  } finally { rmSync(home, { recursive: true, force: true }); }
});
