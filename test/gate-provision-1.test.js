// Covers: MIP-CONF-1130…MIP-CONF-1139 (gate-provision-1, MIP 1.2bj, U-245): a hook gate and a tool gate set up with the released commands
// (the store's ids and store-attest, sign without GitHub, pin.json), the hook serve's alert output, and the verifier output's anchor and
// countersign_time. MIP-CONF-1138 (the anchoring step and log line) is in test/github-runtime-3.test.js, beside the hosted TSA runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decode } from '../src/cbor.js';
import { HOOK_WORKLOAD } from '../src/hook/init.js';
import { TOOL_WORKLOAD } from '../src/tool/setup.js';
import { pathScopeIssue } from '../src/issuer/path-scope.js';
import { realPost, realPre } from './p9/hook-approver-world.js';
import { githubWorld } from './p3/github-world.js';
import { enroll, machine, provision } from './p5/provisioned.js';
import { gateDirectory, ownerBase, verifyUnder } from './p9/gate-provision-world.js';

const OWNER_FILES = ['policy.cose', 'mandate.cose', 'mandate-history.cose', 'owner-public.pem'];
const WORKLOADS = { hook: HOOK_WORKLOAD, tool: TOOL_WORKLOAD };
const payloadOf = (file) => decode(decode(new Uint8Array(readFileSync(file)))[2]);
const hex = (b) => Buffer.from(b).toString('hex');

/** An owner's base with the keys and the two gates' workloads approved. */
async function approvedBase(kinds = ['hook', 'tool']) {
  const b = ownerBase();
  await b.keys();
  for (const k of kinds) await b.approve(WORKLOADS[k]);
  return b;
}

/** init, serve, sign, store-attest, serve: the whole way of one gate. @returns { b, g, first, serve, approver } */
async function gateUp(kind) {
  const b = await approvedBase();
  const g = await gateDirectory(kind);
  const first = await g.stops();
  await b.ok('sign', '--credentials', b.credentials, '--dir', g.dir);
  const second = await g.stops();
  const attest = await b.ok('store-attest', '--dir', g.dir);
  const serve = await g.serve();
  return { b, g, first, second, attest, serve, close: async () => { await g.close(); b.close(); } };
}

async function fullWay(kind) {
  const x = await gateUp(kind);
  const { g } = x;
  try {
    assert.equal(x.first.code, 2);
    assert.match(x.first.err, /owner-public\.pem/, 'without the owner\'s objects the serve names them');
    assert.equal(x.second.code, 2);
    assert.match(x.second.err, /E_REATTESTATION_REQUIRED: the store: the owner signs a re-attestation of counter_id [0-9a-f]+ and chain_id [0-9a-f]+ into .*store-reattestation\.cose \(MIP-PROTO-43\): riftseal-provision store-attest --dir /);
    const ids = g.ids();
    assert.deepEqual(Object.keys(ids), ['format', 'iat', 'counter_id', 'chain_id', 'predecessor_chain_id']);
    assert.deepEqual([ids.format, ids.predecessor_chain_id], ['riftseal-store-ids/1', null]);
    const [, counter, chain] = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(x.second.err);
    assert.deepEqual([ids.counter_id, ids.chain_id], [counter, chain], 'the file names the store the serve prints');
    const p = payloadOf(join(g.dir, 'store-reattestation.cose'));
    assert.deepEqual([[...p.keys()], hex(p.get('counter_id')), hex(p.get('chain_id')), p.get('predecessor_chain_id')], [[6, 'chain_id', 'counter_id', 'predecessor_chain_id'], counter, chain, null]);
    assert.equal(x.serve.up, true, x.serve.p.err);
    assert.match(x.attest.out, new RegExp(`counter_id ${counter} and chain_id ${chain}`));
  } finally { await x.close(); }
}

test('MIP-CONF-1130 the hook gate set up with the released commands: init leaves store-ids.json, a serve stops with E_REATTESTATION_REQUIRED and the file names its store, store-attest signs the ids, and the serve starts', async () => { await fullWay('hook'); });

test('MIP-CONF-1131 the tool gate set up with the released commands: the same way from init to a serve that starts', async () => { await fullWay('tool'); });

test('MIP-CONF-1130 a directory made before store-ids.json and pin.json: the serve that stops with E_REATTESTATION_REQUIRED writes both', async () => {
  const b = await approvedBase(['hook']);
  const g = await gateDirectory('hook');
  try {
    await b.ok('sign', '--credentials', b.credentials, '--dir', g.dir);
    const issuer = g.pin().issuer_keys;
    for (const f of ['store', 'store-ids.json', 'pin.json']) rmSync(join(g.dir, f), { recursive: true });
    const r = await g.stops();
    assert.match(r.err, /E_REATTESTATION_REQUIRED: the store was provisioned now/);
    assert.ok(r.err.includes(g.ids().counter_id));
    assert.deepEqual([g.pin().issuer_keys, g.pin().owner_keys], [issuer, []]);
  } finally { await g.close(); b.close(); }
});

test('MIP-CONF-1132 store-attest signs nothing without a readable store-ids.json, without the owner key, for another owner\'s gate, without a yes, or over another store\'s re-attestation, and leaves the journal as it is; a re-attestation over other ids does not start the gate', async () => {
  const b = await approvedBase();
  const other = ownerBase();
  const g = await gateDirectory('tool');
  const file = join(g.dir, 'store-reattestation.cose');
  const attest = (o) => b.run(['store-attest', '--dir', g.dir], o);
  const refused = async (r, why) => { const x = await r; assert.equal(x.code, 1, x.out); assert.match(x.err, why); assert.equal(existsSync(file), false); };
  try {
    await b.ok('sign', '--credentials', b.credentials, '--dir', g.dir);
    const journal = readFileSync(b.journal, 'utf8');
    const ids = join(g.dir, 'store-ids.json');
    const good = readFileSync(ids, 'utf8');
    for (const bad of ['{', '{}', JSON.stringify({ ...JSON.parse(good), format: 'riftseal-store-ids/2' }), JSON.stringify({ ...JSON.parse(good), chain_id: 'zz' }), JSON.stringify({ ...JSON.parse(good), predecessor_chain_id: 'aa' })]) {
      writeFileSync(ids, bad);
      await refused(attest(), /E_STORE_IDS: .*store-ids\.json is not a riftseal-store-ids\/1 object/);
    }
    rmSync(ids);
    await refused(attest(), /E_STORE_IDS: .*store-ids\.json is not there: riftseal-hook init and riftseal-tool init write it/);
    writeFileSync(ids, good);
    await refused(attest({ answer: 'y' }), /E_NOT_CONFIRMED/);
    renameSync(b.ownerKey, `${b.ownerKey}.away`);
    await refused(attest(), /E_OWNER_KEY: the owner signing key .* cannot be read/);
    renameSync(`${b.ownerKey}.away`, b.ownerKey);
    await other.keys();
    await refused(other.run(['store-attest', '--dir', g.dir]), /E_OWNER_KEY: .*owner-public\.pem is not the public key of this base's owner signing key/);
    // ids that are not the store's: signed (the file is not trusted by anyone), and the gate does not start on them
    writeFileSync(ids, JSON.stringify({ ...JSON.parse(good), counter_id: 'ab'.repeat(34) }));
    assert.equal((await attest()).code, 0);
    assert.match((await g.stops()).err, /E_REATTESTATION_REQUIRED|E_REATTESTATION/);
    assert.equal(readFileSync(ids, 'utf8').includes('abab'), false, 'the serve names its own store again');
    const wrong = await attest();
    assert.equal(wrong.code, 1);
    assert.match(wrong.err, /E_STORE_EXISTS: .* is the re-attestation of another store/);
    rmSync(file);
    assert.equal((await attest()).code, 0);
    const again = await attest();
    assert.deepEqual([again.code, again.asked], [0, []]);
    assert.match(again.out, /already; nothing was signed/);
    assert.equal(readFileSync(b.journal, 'utf8'), journal, 'the provisioning journal is as it was');
    for (const args of [['store-attest'], ['store-attest', '--dir', g.dir, '--dir', g.dir], ['store', '--dir', g.dir], ['keys', '--gates'], ['sign', '--gates', '--hosted']]) assert.equal((await b.run(args)).code, 2, args.join(' '));
  } finally { await g.close(); b.close(); other.close(); }
});

test('MIP-CONF-1132 store-attest and sign --dir work on a directory that holds the gate\'s two unsigned files alone (the owner\'s machine)', async () => {
  const b = await approvedBase();
  const g = await gateDirectory('hook');
  const carry = mkdtempSync(join(tmpdir(), 'rsgp-carry-'));
  try {
    for (const f of ['store-ids.json', 'pin.json']) writeFileSync(join(carry, f), readFileSync(join(g.dir, f)));
    await b.ok('sign', '--credentials', b.credentials, '--dir', carry);
    await b.ok('store-attest', '--dir', carry);
    assert.deepEqual(readdirSync(carry).sort(), [...OWNER_FILES, 'pin.json', 'store-ids.json', 'store-reattestation.cose'].sort());
    for (const f of readdirSync(carry)) writeFileSync(join(g.dir, f), readFileSync(join(carry, f)));
    const s = await g.serve();
    assert.equal(s.up, true, s.p.err);
  } finally { await g.close(); b.close(); rmSync(carry, { recursive: true, force: true }); }
});

test('MIP-CONF-1133 sign in a base without GitHub and with approved gate workloads: the policy, the mandate and the history without a network call; the scope has the workloads alone; the checks of both gates read the mandate as PASS, and no git target is in its scope', async () => {
  const b = await approvedBase();
  const hook = await gateDirectory('hook');
  const tool = await gateDirectory('tool');
  const connect = Socket.prototype.connect;
  let connections = 0;
  try {
    Socket.prototype.connect = function counted(...a) { connections += 1; return connect.apply(this, a); };
    let r;
    try { r = await b.ok('sign', '--credentials', b.credentials, '--dir', hook.dir, '--dir', tool.dir); } finally { Socket.prototype.connect = connect; }
    assert.equal(connections, 0);
    assert.match(r.out, /without GitHub/);
    const scope = payloadOf(join(b.baseDir, 'runtime/mandate.cose')).get('scope');
    assert.deepEqual(['repo', 'branch', 'hosts', 'visible_paths', 'workloads'].map((k) => scope.get(k)), ['', '', [], [], [HOOK_WORKLOAD, TOOL_WORKLOAD]]);
    for (const g of [hook, tool]) for (const f of OWNER_FILES) assert.deepEqual(readFileSync(join(g.dir, f)), readFileSync(join(b.baseDir, 'runtime', f)), f);
    const h = hook.command('check'); await h.done;
    assert.match(h.out, /^PASS \(e\) mandate: /m, h.out);
    const t = tool.command('check'); await t.done;
    for (const s of ['(f) mandate', '(g) translator', '(h) owner files']) assert.match(t.out, new RegExp(`^PASS ${s.replace(/[()]/g, '\\$&')}: `, 'm'), t.out);
    assert.match(t.out, /^FAIL \(i\) reattestation: store-reattestation\.cose is not there and the store is provisioned/m);
    assert.notEqual(pathScopeIssue(scope.get('visible_paths')), null, 'an empty path scope takes no git target (MIP-PROTO-48)');
    // adopted: signed once, delivered again; a mandate signed for gates is named by status
    const again = await b.ok('sign', '--dir', hook.dir);
    assert.deepEqual(again.asked, []);
    assert.equal(payloadOf(join(b.baseDir, 'runtime/mandate.cose')).get('mandate_version'), 1);
    assert.match((await b.ok('status')).out, /^the mandate is signed for gates without GitHub/m);
  } finally { await hook.close(); await tool.close(); b.close(); }
});

test('MIP-CONF-1134 the hosted sign refuses a base without the Apps and the writers, also by name; the gates\' one refuses a hosted base, a base without an approved agent and a directory whose workload is not in the mandate; a mandate for gates is not the hosted sign step', async () => {
  const b = ownerBase();
  const tool = await gateDirectory('tool');
  const code = async (args, o, want) => { const r = await b.run(args, o); assert.equal(r.code, 1, r.out); assert.match(r.err, want); };
  try {
    await b.keys();
    await code(['sign'], {}, /^E_STEP_ORDER: sign needs apps, writers done first/);
    await code(['sign', '--hosted'], {}, /^E_STEP_ORDER: sign needs apps, writers done first/);
    await code(['sign', '--gates'], {}, /^E_SIGN_SCOPE: no agent is approved/);
    await b.approve(HOOK_WORKLOAD);
    await code(['sign', '--hosted'], {}, /^E_STEP_ORDER: sign needs apps, writers done first/);
    const org = { env: { RIFTSEAL_GITHUB_ORG: 'example-org' } };
    await code(['sign'], org, /^E_STEP_ORDER: sign needs apps, writers done first/);
    await code(['sign', '--gates'], org, /^E_SIGN_SCOPE: .*RIFTSEAL_GITHUB_ORG is given/);
    assert.equal(existsSync(join(b.baseDir, 'runtime/mandate.cose')), false);
    const pin = readFileSync(join(tool.dir, 'pin.json'), 'utf8');
    await code(['sign', '--credentials', b.credentials, '--dir', tool.dir], {}, /^E_SIGN_SCOPE: .*does not hold spiffe:\/\/riftseal\.com\/workload\/tool-gate/);
    assert.equal(readFileSync(join(tool.dir, 'pin.json'), 'utf8'), pin);
    assert.equal(existsSync(join(tool.dir, 'mandate.cose')), false);
    await code(['store'], {}, /^E_STEP_ORDER: store needs apps, writers, sign done first/);
  } finally { await tool.close(); b.close(); }
});

test('MIP-CONF-1134 a base signed for gates and made a hosted deployment later: run signs the hosted mandate with the next mandate_version, asks for the path scope (the gates\' empty one is not taken over), and the journal has the hosted sign', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const yes = { 'Type "yes"': 'yes' };
  const bare = { ...m, env: Object.fromEntries(Object.entries(m.env).filter(([k]) => !k.startsWith('RIFTSEAL_GITHUB_') || k.startsWith('RIFTSEAL_GITHUB_WEBHOOK') || k === 'RIFTSEAL_GITHUB_AGENT_WORKDIRS')) };
  const ok = async (who, args, o) => { const r = await provision(gw, who, args, o); assert.equal(r.code, 0, `${args.join(' ')}: ${r.err}`); return r; };
  const mandate = () => payloadOf(join(m.runtimeDir, 'mandate.cose'));
  try {
    await ok(bare, ['keys', '--owner-key', m.ownerKey]);
    const e = await enroll(m);
    await ok(bare, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    await ok(bare, ['sign', '--credentials', 'credentials.json'], { answers: yes });
    assert.deepEqual([mandate().get('mandate_version'), mandate().get('scope').get('repo'), mandate().get('scope').get('visible_paths')], [1, '', []]);
    const { RIFTSEAL_VISIBLE_PATHS: _, ...env } = m.env;
    const run = await ok({ ...m, env }, ['run', '--credentials', 'credentials.json'], { answers: { ...yes, 'paths': 'src/' } });
    assert.ok(run.asked.some((q) => /path/i.test(q)), run.asked.join('\n'));
    const scope = mandate().get('scope');
    assert.deepEqual([mandate().get('mandate_version'), scope.get('repo'), scope.get('visible_paths'), scope.get('hosts')], [2, m.env.RIFTSEAL_GITHUB_REPOSITORY, ['src/'], ['api.github.com']]);
    assert.doesNotMatch((await ok(m, ['status'])).out, /signed for gates/);
  } finally { await gw.close?.(); m.cleanup(); }
});

test('MIP-CONF-1133 a mandate for gates is renewed by sign in its last week, with the credentials file signed before and not with the software authenticator of the credentials step', async () => {
  const b = await approvedBase(['hook']);
  const g = await gateDirectory('hook');
  const mandate = () => payloadOf(join(g.dir, 'mandate.cose'));
  const ids = () => mandate().get('credentials').map((c) => hex(c.get('credential_id'))).sort();
  try {
    await b.ok('credentials', '--software-authenticator', '--state', join(b.home, 'sa-step.json'));
    await b.ok('sign', '--gates', '--dir', g.dir);
    const software = ids();
    await b.ok('sign', '--gates', '--credentials', b.credentials, '--dir', g.dir);
    const own = ids();
    assert.notDeepEqual(own, software);
    b.late = 22 * 86400;
    await b.ok('sign', '--gates', '--dir', g.dir);
    assert.equal(mandate().get('mandate_version'), 2, 'eight days left: adopted');
    b.late = 31 * 86400;
    const r = await b.ok('sign', '--gates', '--dir', g.dir);
    assert.match(r.out, /the signed mandate ended at /);
    assert.deepEqual([mandate().get('mandate_version'), ids()], [3, own]);
  } finally { await g.close(); b.close(); }
});

/** One approved call at the gate, and the receipt of it. */
async function receiptOf(x, { toolUseId = 'toolu_gp_0001' } = {}) {
  const { g, b } = x;
  const before = g.receipts().length;
  let end;
  if (g.kind === 'hook') {
    const pre = realPre(g, { toolUseId });
    const p = g.command('pre', { stdin: pre });
    await g.approve(b.statePath);
    assert.equal(await p.done, 0, p.err);
    const q = g.command('post', { stdin: realPost(g, pre) });
    assert.equal(await q.done, 0, q.err);
    end = async () => {};
  } else {
    const line = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'echo', arguments: { q: 1 }, _meta: { 'claudecode/toolUseId': toolUseId, progressToken: 1, 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } });
    const { spawn } = await import('node:child_process');
    const c = spawn(process.execPath, [fileURLToPath(new URL('../bin/riftseal-tool.js', import.meta.url)), 'shim', '--tool-dir', g.dir], { env: { PATH: process.env.PATH, HOME: process.env.HOME ?? '', CLAUDE_CODE_SESSION_ID: 'sess-real' } });
    const answer = new Promise((ok) => { c.stdout.once('data', (d) => ok(String(d))); });
    c.stdin.write(`${line}\n`);
    await g.approve(b.statePath);
    assert.match(await answer, /"id":1/);
    end = async () => { c.stdin.end(); await new Promise((ok) => { c.once('close', ok); }); };
  }
  for (let i = 0; i < 100 && g.receipts().length === before; i += 1) await new Promise((ok) => { setTimeout(ok, 50); });
  await end();
  assert.equal(g.receipts().length, before + 1, x.serve.p.err);
  return g.receipts().sort().at(-1);
}

async function pinOf(kind) {
  const x = await gateUp(kind);
  const { g, b } = x;
  try {
    const ap = await g.approver();
    assert.equal(ap.up, true, ap.p.err);
    const receipt = await receiptOf(x);
    const pin = g.pin();
    assert.deepEqual([pin.issuer_keys.length, pin.owner_keys.length, pin.recovery_keys.length, pin.mandate_history.length, pin.key_status_snapshots], [1, 1, 1, 1, []]);
    assert.equal(pin.mandate_history[0], hex(readFileSync(join(g.dir, 'mandate-history.cose'))));
    const v = verifyUnder(join(g.dir, 'pin.json'), receipt);
    assert.equal(v.code, 0, v.err);
    assert.deepEqual([v.output.proves, v.output.countersign, v.output.countersign_time, v.output.anchor], ['decision', 'valid', 'self_asserted', null]);
    // the pin of init alone: the issuer's key without an owner accepts nothing
    const bare = join(g.home, 'bare.json');
    writeFileSync(bare, JSON.stringify({ owner_keys: [], issuer_keys: pin.issuer_keys, mandate_history: [], key_status_snapshots: [] }));
    assert.notEqual(verifyUnder(bare, receipt).code, 0);
    // signed again (another credentials file): the next receipt of the gate is good under the pin completed again
    // MIP-DEF-21 measures in whole seconds: a mandate signed within the second of the receipt's as_of is the current one at it, so the
    // new signature waits for the next second
    const second = Math.floor(Date.now() / 1000);
    while (Math.floor(Date.now() / 1000) <= second) await new Promise((ok) => { setTimeout(ok, 50); });
    const more = join(b.home, 'credentials-2.json');
    b.writeCredentials(more, [...b.entries].reverse());
    await b.ok('sign', '--credentials', more, '--dir', g.dir);
    assert.equal(g.pin().mandate_history.length, 2);
    g.procs[0].c.kill('SIGTERM');
    await g.procs[0].done;
    x.serve = await g.serve();
    assert.equal(x.serve.up, true, x.serve.p.err);
    const next = await receiptOf(x, { toolUseId: 'toolu_gp_0002' });
    for (const [n, r] of [['before', receipt], ['after', next]]) { const q = verifyUnder(join(g.dir, 'pin.json'), r); assert.equal(q.code, 0, `${n}: ${q.err}${JSON.stringify(q.output)}`); }
    assert.doesNotMatch(x.serve.p.err, /receipt_failed/);
    // the owner key rotated: the pin before is kept, and each receipt verifies under the pin of its own time
    await b.ok('owner-key', 'rotate', '--reason', 'planned', '--out', b.home);
    const late = await b.run(['sign', '--dir', g.dir]);
    assert.equal(late.code, 0, late.err);
    const [kept] = readdirSync(g.dir).filter((f) => /^pin\.owner-[0-9a-f]{16}\.json$/.test(f));
    assert.ok(late.out.includes(kept), late.out);
    assert.equal(g.pin().owner_keys.length, 1);
    assert.equal(verifyUnder(join(g.dir, kept), next).code, 0);
    await b.ok('store-attest', '--dir', g.dir);
  } finally { await x.close(); }
}

test('MIP-CONF-1135 the hook gate\'s pin.json, completed by sign --dir: the gate\'s receipt is exit 0 under it in both verifiers; with the issuer key alone it is not accepted', async () => { await pinOf('hook'); });

test('MIP-CONF-1136 the tool gate\'s pin.json, completed by sign --dir: the same for the receipt of a tool call', async () => { await pinOf('tool'); });

test('MIP-CONF-1137 riftseal-hook serve prints each alert on its error output as the tool gate\'s serve does', async () => {
  const x = await gateUp('hook');
  const { g } = x;
  try {
    // no approver service runs: the call is denied, and the operator sees the alert where the serve runs
    const p = g.command('pre', { stdin: realPre(g, { toolUseId: 'toolu_gp_alert' }) });
    assert.equal(await p.done, 2);
    for (let i = 0; i < 100 && !/^ALERT /m.test(x.serve.p.err); i += 1) await new Promise((ok) => { setTimeout(ok, 50); });
    assert.deepEqual(x.serve.p.err.match(/^ALERT .*/gm)?.map((l) => l.split(': ')[0]), ['ALERT hook_rejected']);
  } finally { await x.close(); }
});

const BUNDLES = new URL('../conformance/expected-outputs/', import.meta.url);

test('MIP-CONF-1139 the verifier output of every conformance bundle has countersign_time and anchor: the time basis of a valid countersignature, the kind, the source and the time of the anchor used, and null for the rest and for an input that is not assessable (the two verifiers give these outputs byte for byte: test/conformance, python/tests)', () => {
  const outputs = readdirSync(BUNDLES).filter((f) => f.endsWith('.json')).map((f) => [f, JSON.parse(readFileSync(new URL(f, BUNDLES), 'utf8'))]).filter(([, o]) => o.output_jcs).map(([f, o]) => [f, JSON.parse(o.output_jcs)]);
  assert.ok(outputs.length >= 200, String(outputs.length));
  const seen = new Set();
  for (const [f, o] of outputs) {
    assert.ok('anchor' in o && 'countersign_time' in o, f);
    assert.ok(o.countersign === 'valid' ? ['anchored', 'self_asserted'].includes(o.countersign_time) : o.countersign_time === null, f);
    if (o.anchor !== null) {
      assert.deepEqual(Object.keys(o.anchor).sort(), ['kind', 'source', 'time'], f);
      assert.ok(['log', 'tsa'].includes(o.anchor.kind) && Number.isSafeInteger(o.anchor.time) && (o.anchor.source === null || typeof o.anchor.source === 'string'), f);
    }
    if (o.proves_ceiling === 'none_unjudgeable') assert.deepEqual([o.anchor, o.countersign_time], [null, null], f);
    seen.add(`${o.anchor?.kind ?? 'none'}/${o.countersign_time}`);
  }
  for (const k of ['none/null', 'none/self_asserted']) assert.ok(seen.has(k), [...seen].join(' '));
  assert.ok([...seen].some((k) => /^(log|tsa)\/anchored$/.test(k)), [...seen].join(' '));
});
