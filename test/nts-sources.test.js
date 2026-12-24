// Covers: no CONF row; provision-nts-1 (MIP-PROTO-41, MIP-DEF-21): `riftseal-provision nts-sources show | set` and `pin-extend`
// (src/provision/nts-sources.js, src/provision/pin-extend.js) on a synthetic deployment against the P3 mock GitHub: the policy with the
// named sources, the next mandate version and its chained history element; the refusals by the existing codes; a later sign keeps the
// list; the hosted runtime reads its time through the signed policy and consumes, and with an empty list it does not; the receipts of
// before and after the change under the old and the extended pin. No test asks a network source: the samples are given.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { mandateHistoryCheck } from '../src/issuer/github/preflight.js';
import { RUNTIME_KEYS } from '../src/issuer/github/runtime.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { mandateDigestOf, MANDATE_VALIDITY, policyDigestOf } from '../src/provision/objects.js';
import { NTS_EMPTY } from '../src/provision/nts-policy.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';
import { DEMO_NTS_SOURCES, liveClock } from '../src/time/nts-client.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { descriptorOf, newestBuiltin } from '../src/xlt/registry.js';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, addPrApp } from './p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';
import { boundedAfter } from './bounded-after.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const GIT = descriptorOf(newestBuiltin('git'));
const DEMO = DEMO_NTS_SOURCES.map((s) => s.name);
const YES = { answers: { 'Type "yes"': 'yes' } };
const OBJECTS = ['policy.cose', 'mandate.cose', 'mandate-history.cose'];
const hex = (b) => Buffer.from(b).toString('hex');
const payloadOf = (path) => decode(decode(new Uint8Array(readFileSync(path)))[2]);
const inRuntime = (m, f) => payloadOf(join(m.runtimeDir, f));
const bytesOf = (m) => Object.fromEntries([...OBJECTS, JOURNAL_FILE].map((f) => [f, readFileSync(join(m.runtimeDir, f)).toString('hex')]));
const archives = (m) => readdirSync(m.runtimeDir).filter((n) => n.startsWith('mandate-history-archive.'));
const editJournal = (m, fn) => { const f = join(m.runtimeDir, JOURNAL_FILE); writeFileSync(f, `${JSON.stringify(fn(JSON.parse(readFileSync(f, 'utf8'))), null, 2)}\n`); };

/** A deployment whose owner objects are signed (keys, apps, writers, sign), around `fn`. */
async function signedDeployment(fn) {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    for (const args of [['keys', '--owner-key', m.ownerKey], ['apps'], ['writers']]) assert.equal((await provision(gw, m, args)).code, 0, args[0]);
    const early = await provision(gw, m, ['nts-sources', 'set', ...DEMO]);
    assert.deepEqual([early.code, early.asked.length], [1, 0]);
    assert.match(early.err, /^E_STEP_ORDER: nts-sources set needs sign done first/);
    const sign = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], YES);
    assert.equal(sign.code, 0, sign.err);
    await fn({ gw, m, sign });
  } finally { m.cleanup(); await gw.close(); }
}

test('provision-nts-1 set: the policy changes in iat and nts_sources only, the mandate in its times, version and policy_digest only; the history is one element longer, the archived file is the head of before; the changed lines are starred; show, status and a later sign carry the list', async () => {
  await signedDeployment(async ({ gw, m, sign }) => {
    // a first signature has no source, and sign, status and show say what that means
    assert.deepEqual(inRuntime(m, 'policy.cose').get('nts_sources'), []);
    assert.equal(NTS_EMPTY, 'nts_sources is empty: the hosted path will not consume until riftseal-provision nts-sources set names two independent sources');
    const warned = (r) => r.out.split('\n').filter((l) => l === `warning: ${NTS_EMPTY}`).length;
    assert.equal(warned(sign), 1, 'sign');
    assert.equal(warned(await provision(gw, m, ['sign'])), 1, 'an adopted sign');
    assert.equal(warned(await provision(gw, m, ['status'])), 1, 'status');
    const empty = await provision(gw, m, ['nts-sources', 'show']);
    assert.equal(empty.code, 0, empty.err);
    assert.match(empty.out, /^nts_sources of the signed policy: none\nsource table: built in \(src\/time\/nts-client\.js\)\n {2}time\.cloudflare\.com: operator Cloudflare, ASN 13335\n {2}ptbtime1\.ptb\.de: operator PTB, ASN 680\nwarning: /);

    const before = { policy: inRuntime(m, 'policy.cose'), mandate: inRuntime(m, 'mandate.cose'), head: readFileSync(join(m.runtimeDir, 'mandate-history.cose')) };
    const no = bytesOf(m);
    const refused = await provision(gw, m, ['nts-sources', 'set', ...DEMO], { answers: { 'Type "yes"': 'y' } });
    assert.equal(refused.code, 1);
    assert.match(refused.err, /^E_NOT_CONFIRMED: not signed/);
    assert.deepEqual(bytesOf(m), no, 'anything but yes writes nothing');

    gw.clock.t += 60;
    const set = await provision(gw, m, ['nts-sources', 'set', ...DEMO], YES);
    assert.equal(set.code, 0, set.err);
    const policy = inRuntime(m, 'policy.cose'); const mandate = inRuntime(m, 'mandate.cose'); const history = inRuntime(m, 'mandate-history.cose');
    const changed = (a, b) => [...b.keys()].filter((k) => JSON.stringify([a.get(k)], (_, v) => (v instanceof Map ? [...v] : v)) !== JSON.stringify([b.get(k)], (_, v) => (v instanceof Map ? [...v] : v))).map(String).sort();
    assert.deepEqual(policy.get('nts_sources'), DEMO);
    assert.deepEqual([changed(before.policy, policy), policy.get(6)], [['6', 'nts_sources'], gw.now()]);
    assert.deepEqual(changed(before.mandate, mandate), ['4', '5', '6', 'mandate_version', 'policy_digest']);
    assert.deepEqual([mandate.get(5), mandate.get(4), mandate.get('mandate_version')], [gw.now(), gw.now() + MANDATE_VALIDITY, before.mandate.get('mandate_version') + 1]);
    assert.equal(hex(mandate.get('policy_digest')), hex(policyDigestOf(policy)));
    assert.deepEqual([hex(history.get('mandate_digest')), hex(history.get('previous_mandate_digest')), history.get('valid_from')], [hex(mandateDigestOf(mandate)), hex(mandateDigestOf(before.mandate)), gw.now()]);
    assert.deepEqual(archives(m), ['mandate-history-archive.0.cose']);
    assert.equal(readFileSync(join(m.runtimeDir, 'mandate-history-archive.0.cose')).equals(before.head), true, 'the archived element is the head of before');
    assert.equal(mandateHistoryCheck({ RIFTSEAL_RUNTIME_DIR: m.runtimeDir }, m.baseDir, gw.now).ok, true);
    // the text shown before the question: the stars are on the changed lines and on no other
    const part = (from, to) => set.out.slice(set.out.indexOf(`\n${from}\n`), set.out.indexOf(`\n${to}`)).split('\n').filter((l) => l.startsWith('*')).map((l) => l.slice(1).trim().split(':')[0]);
    assert.deepEqual(part('POLICY', 'MANDATE\n').sort(), ['[0]', '[1]', 'iat', 'nts_sources']);
    assert.deepEqual(part('MANDATE', 'MANDATE HISTORY').sort(), ['expires (exp)', 'iat', 'mandate_version', 'policy_digest', 'valid_from (nbf)']);
    const record = JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).steps.sign;
    assert.deepEqual([record.state, record.result.policy_digest, record.result.mandate_digest, record.result.mandate_version, record.result.visible_paths], ['done', hex(policyDigestOf(policy)), hex(mandateDigestOf(mandate)), 2, ['/']]);
    assert.deepEqual(readdirSync(m.runtimeDir).filter((n) => /\.sign\.(staged|old)$/.test(n)), []);

    const show = await provision(gw, m, ['nts-sources', 'show']);
    assert.match(show.out, /^nts_sources of the signed policy: 2\n {2}time\.cloudflare\.com: operator Cloudflare, ASN 13335\n {2}ptbtime1\.ptb\.de: operator PTB, ASN 680\n[\s\S]*^the runtime accepts these sources/m);
    const status = await provision(gw, m, ['status']);
    const until = new Date((gw.now() + MANDATE_VALIDITY) * 1000).toISOString().replace('.000Z', 'Z');
    assert.ok(status.out.includes(`\nnts_sources: ${DEMO.join(', ')}\nmandate: version 2, valid until ${until} (30 full day(s) left)\n`), status.out);
    assert.equal(warned(status), 0);

    // a later sign: adopted as it is, and signed again (another path scope) with the list kept
    const adopted = await provision(gw, m, ['sign']);
    assert.match(adopted.out, /^sign: done \(\d+\), adopting the existing result\n$/);
    m.env.RIFTSEAL_VISIBLE_PATHS = 'src/';
    const again = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], YES);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual([inRuntime(m, 'policy.cose').get('nts_sources'), inRuntime(m, 'mandate.cose').get('mandate_version'), warned(again)], [DEMO, 3, 0]);
    gw.clock.t += MANDATE_VALIDITY + 1;
    assert.match((await provision(gw, m, ['status'])).out, /^mandate: version 3, expired at \S+$/m);
  });
});

test('provision-nts-1 set refuses by name, with the existing codes, and writes nothing: an unknown name, one name, sources that share an operator or an ASN, a name given twice, a serve that runs, a foreign or missing owner key, a history head of another mandate, an open rotate, an open sign', async () => {
  await signedDeployment(async ({ gw, m }) => {
    const refused = async (names, re, what) => {
      const was = bytesOf(m);
      const r = await provision(gw, m, ['nts-sources', 'set', ...names]); // no answer is given: a question fails the test
      assert.equal(r.code, 1, what);
      assert.match(r.err, re, what);
      assert.deepEqual(bytesOf(m), was, `${what}: nothing written`);
      assert.deepEqual(archives(m), [], what);
    };
    await refused([DEMO[0], 'time.example'], /^E_NTS_SOURCES: the policy names NTS source\(s\) the source table does not have: time\.example; the source table is built in .* and has time\.cloudflare\.com, ptbtime1\.ptb\.de; nothing was written$/m, 'an unknown name');
    await refused([DEMO[0]], /^E_NTS_SOURCES: fewer than two NTS sources named by the policy; /, 'one name');
    await refused([DEMO[0], DEMO[0]], /^E_NTS_SOURCES: fewer than two NTS sources named by the policy; /, 'one name twice');
    await refused([...DEMO, DEMO[0]], /^nts-sources set: a name is given twice/, 'a name repeated');
    // the deployment's own table, as serve reads it: the environment file's line over the environment's
    writeFileSync(join(m.baseDir, 'nts.json'), JSON.stringify([
      { name: 'a', host: 'a.example', operator: 'op-a', asn: 64501 }, { name: 'a2', host: 'a2.example', operator: 'op-a', asn: 64502 },
      { name: 'b', host: 'b.example', operator: 'op-b', asn: 64501 }, { name: 'c', host: 'c.example', operator: 'op-c', asn: 'unmeasured' }]));
    writeFileSync(join(m.runtimeDir, 'riftseal.env'), 'RIFTSEAL_RUNTIME_NTS_SOURCES_FILE=nts.json\n', { mode: 0o600 });
    for (const [names, what] of [[['a', 'a2'], 'the same operator'], [['a', 'b'], 'the same ASN'], [['a', 'c'], 'an unmeasured ASN']]) await refused(names, /^E_NTS_INDEPENDENCE: the sources share an operator or ASN .*the source table is nts\.json \(RIFTSEAL_RUNTIME_NTS_SOURCES_FILE\)/, what);
    await refused(DEMO, /^E_NTS_SOURCES: /, 'the built-in names under another table');
    writeFileSync(join(m.baseDir, 'nts.json'), '[]');
    await refused(DEMO, /^E_NTS_TABLE: /, 'an invalid table');
    rmSync(join(m.runtimeDir, 'riftseal.env'));

    // a serve that runs (its pid file names a living process: this one)
    const store = join(m.runtimeDir, 'store'); const pid = join(store, 'serve.pid');
    mkdirSync(store); writeFileSync(pid, `${process.pid}\n`);
    await refused(DEMO, new RegExp(`^E_LEASE_HELD: a serve or another owner step runs on .* \\(process ${process.pid}, `), 'a serve that runs');
    assert.equal(existsSync(pid), true, 'the pid file of the serve stays');
    rmSync(store, { recursive: true });

    // the owner key at the journal's path: missing, then another key
    renameSync(m.ownerKey, `${m.ownerKey}.away`);
    await refused(DEMO, /^E_OWNER_KEY: the owner signing key .* cannot be read/, 'no owner key');
    writeFileSync(m.ownerKey, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    await refused(DEMO, /^E_OWNER_KEY: the owner signing key at .* is not the key of owner-public\.pem; nothing was written$/m, 'a foreign owner key');
    renameSync(`${m.ownerKey}.away`, m.ownerKey);

    editJournal(m, (j) => ({ ...j, owner_key_rotation_in_progress: { generation: 0 } }));
    await refused(DEMO, /^E_STEP_ORDER: an owner key rotate is open/, 'an open rotate');
    editJournal(m, ({ owner_key_rotation_in_progress: _open, ...j }) => j);

    // an interrupted set is an open sign: set refuses, sign rolls it back to the objects of before, and set goes on from there
    const was = bytesOf(m);
    assert.equal((await provision(gw, m, ['nts-sources', 'set', ...DEMO], { ...YES, faults: { crashAt: 'sign:after-policy' } })).code, 'interrupted');
    const open = await provision(gw, m, ['nts-sources', 'set', ...DEMO]);
    assert.deepEqual([open.code, open.asked.length], [1, 0]);
    assert.match(open.err, /^E_STEP_ORDER: a sign is open in the provisioning journal: riftseal-provision sign rolls it back first; nothing was written$/m);
    const back = await provision(gw, m, ['sign']);
    assert.match(back.out, /^sign: an interrupted sign \(mandate_version 2\) was rolled back/);
    for (const f of OBJECTS) assert.equal(bytesOf(m)[f], was[f], f);

    // the pid file of a process that is gone does not stop it, and the step leaves none behind
    mkdirSync(store); writeFileSync(pid, '999999\n');
    assert.equal((await provision(gw, m, ['nts-sources', 'set', ...DEMO], YES)).code, 0);
    assert.equal(existsSync(pid), false);
    // a history head that is not the current mandate's
    writeFileSync(join(m.runtimeDir, 'mandate-history.cose'), readFileSync(join(m.runtimeDir, 'mandate-history-archive.0.cose')));
    const head = await provision(gw, m, ['nts-sources', 'set', ...DEMO]);
    assert.equal(head.code, 1);
    assert.match(head.err, /^E_MANDATE: the current mandate history element is not the current mandate's/);
    // a policy the owner key does not open: sign does not take its list for an empty one
    writeFileSync(join(m.runtimeDir, 'policy.cose'), Buffer.from('80', 'hex'));
    m.env.RIFTSEAL_VISIBLE_PATHS = 'src/';
    const lost = await provision(gw, m, ['sign', '--credentials', 'credentials.json']);
    assert.equal(lost.code, 1);
    assert.match(lost.err, /^E_MANDATE: the signed policy .* is not opened by the owner signing key/);
  });
});

test('provision-nts-1 usage: nts-sources without show or set, set without a name, show with a name and pin-extend without two files are usage errors (exit 2)', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    for (const args of [['nts-sources'], ['nts-sources', 'set'], ['nts-sources', 'show', 'x'], ['pin-extend'], ['pin-extend', 'a.json'], ['nts-sources', 'set', 'a', 'b', '--yes']]) {
      const r = await provision(gw, m, args);
      assert.equal(r.code, 2, args.join(' '));
      assert.match(r.err, /^usage: riftseal-provision\.js .*nts-sources set <name> <name> \.\.\. \| anchor-sources show \| anchor-sources set-tsa <url> <public key file> \| pin-extend <current pin\.json> <new pin\.json> \[--receipt-chain-head\]/m);
    }
  } finally { m.cleanup(); await gw.close(); }
});

/**
 * The runtime's clock over the loaded policy: the real liveClock (table lookup, TrustedClock, the sampler's log line) at the world's
 * time, each source's sample given in place of its network exchange.
 */
const sampledClock = (gw) => ({ policy, table, log }) => {
  const never = () => { throw new Error('a test does not ask a network source'); };
  const { clock, sampler } = liveClock({ policy, table, log, ke: never, exchange: never });
  Object.assign(sampler, {
    now: gw.now, start: () => {},
    refresh: async () => {
      sampler.sources.forEach((s, i) => sampler.latest.set(s.name, { rootDelay: 2, rootDispersion: 1, delta: 10, epsilon: 0.1, psi: 0.1, theta: 1 + i, sampledAt: gw.now(), extension: 0x0404 }));
      return { ok: sampler.sources.length, failed: [] };
    },
  });
  clock.localNow = gw.now;
  return { clock, sampler };
};

/** An approved Permit request of the enrolled agent for PR `number`. @returns { res, go (the PR, the merge group) → its result } */
async function requestPermit(gw, m, svc, number) {
  const [host, port] = envFile(m).RIFTSEAL_ISSUER_LISTEN.split(':');
  const pem = (f) => readFileSync(join(m.agentHome, f));
  const agent = issuerClient({ host, port: Number(port), tls: { key: pem('agent.key.pem'), cert: pem('agent.cert.pem'), ca: pem('issuer-ca.pem') } });
  const key = (k) => createPrivateKey(readFileSync(join(m.baseDir, k)));
  const executor = key(RUNTIME_KEYS.executor);
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer, K: { ...gw.K, issuer: { publicKey: createPublicKey(key(RUNTIME_KEYS.issuer)) }, executor: { kid: thumbprint(coseKeyFromKeyObject(createPublicKey(executor))), privateKey: executor } } };
  const prep = preparePr(shim, { number, translators: [GIT] });
  const recs = []; let shown = null;
  for (const who of ['approver1', 'approver2']) {
    const nonce = (await agent.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]))).body.get('nonce');
    const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce });
    shown = a.displayDigest;
    recs.push(assertionRecord(m.creds[who], a.request.get('content'), { nonce, iat: gw.now(), origin: m.env.RIFTSEAL_APPROVAL_ORIGIN, rpId: m.env.RIFTSEAL_RP_ID }));
  }
  prep.req.set('approvals', recs); prep.req.set('display_digest', shown);
  const res = await agent.call('POST', '/v1/permit', prep.req);
  return {
    res,
    go: async () => {
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true, 'the reading check');
      return JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body).result;
    },
  };
}

test('provision-nts-1 hosted path: with the empty list the runtime issues and consumes nothing (E_NTS_SOURCES); after set it samples 2 of 2, consumes and writes the receipt; the new mandate is not current under the old pin, and the extended pin verifies the receipts of before and after', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  const receipts = () => { const dir = join(m.runtimeDir, 'receipts'); return existsSync(dir) ? readdirSync(dir).sort().map((n) => join(dir, n)) : []; };
  const serve = async (session) => {
    const r = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), session);
    assert.equal(r.code, 0, r.err);
    return r;
  };
  const commit = async (number) => serve(async (svc) => {
    const p = await requestPermit(gw, m, svc, number);
    assert.equal(p.res.status, 200, `Permit: ${p.res.body?.get?.('code')} ${p.res.body?.get?.('hint')}`);
    assert.equal((await p.go()).state, 'COMMITTED');
  });
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['run', '--credentials', 'credentials.json'], YES)).code, 0);

    // a receipt of before the change (the clock of the mock world, as before 0.1.1) and the deployment's pin of that time
    await commit(61);
    assert.equal(receipts().length, 1);
    const oldPin = loadBundleFile(join(receipts()[0], 'bundle.cbor')).pin;
    writeFileSync(join(m.baseDir, 'pin.json'), `${JSON.stringify({ ...oldPin, note: 'kept' }, null, 2)}\n`);

    // the runtime's own clock over the signed policy, whose list is empty
    m.clock = sampledClock(gw);
    gw.clock.t += 400;
    let permit = null; let books = null;
    const idle = await serve(async (svc) => {
      const size = () => svc.integ.iss.permits.size;
      const held = size(); permit = (await requestPermit(gw, m, svc, 62)).res; books = [held, size()];
    });
    assert.match(idle.err, /^runtime: nts: 0 of 0 source\(s\) sampled$/m);
    assert.match(idle.err, /^runtime: trusted time: not available \(E_NTS_SOURCES: fewer than two NTS sources named by the policy\); no consumption/m);
    assert.deepEqual([permit.status, permit.body.get('code')], [422, 'E_NTS_SOURCES']);
    assert.equal(permit.body.get('hint'), "the issuer's trusted time cannot be read; MIP-PROTO-41; no Permit is issued");
    assert.equal(books[1], books[0], 'the refused request issued no Permit');
    assert.equal(receipts().length, 1, 'no receipt without a time');
    const alerts = readFileSync(join(m.runtimeDir, 'store', 'alerts.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((a) => a.kind === 'trusted_time_unavailable');
    assert.deepEqual(alerts.map((a) => a.detail.code), ['E_NTS_SOURCES']);

    // the change, while a serve runs: refused; then signed
    await serve(async () => { assert.match((await provision(gw, m, ['nts-sources', 'set', ...DEMO])).err, /^E_LEASE_HELD: /); });
    gw.clock.t += 400;
    const set = await provision(gw, m, ['nts-sources', 'set', ...DEMO], YES);
    assert.equal(set.code, 0, set.err);
    gw.clock.t += 5;
    const live = await commit(63);
    assert.match(live.err, /^runtime: nts: 2 of 2 source\(s\) sampled$/m);
    assert.match(live.err, /^runtime: trusted time: \d+, time_error_bound 11 ms$/m); // ⌈(2/2 + 1 + 10/2 + 0.1 + 0.1 + 2) + (2 − 1)⌉
    assert.equal(receipts().length, 2);
    assert.equal(payloadOf(join(receipts()[1], 'receipt.cose')).get('time_error_bound'), 11);

    // the pins
    const extend = await provision(gw, m, ['pin-extend', 'pin.json', 'pin.new.json']);
    assert.equal(extend.code, 0, extend.err);
    const text = readFileSync(join(m.baseDir, 'pin.new.json'));
    assert.ok(extend.out.includes(`mandate_history 1 -> 2 element(s), every other field unchanged; sha256 ${createHash('sha256').update(text).digest('hex')}`), extend.out);
    const newPin = JSON.parse(text);
    assert.deepEqual({ ...newPin, mandate_history: null }, { ...oldPin, note: 'kept', mandate_history: null });
    assert.deepEqual([newPin.mandate_history.length, newPin.mandate_history[0]], [2, oldPin.mandate_history[0]]);
    const judge = (dir, pin) => { const v = verifyBundle(loadBundleFile(join(dir, 'bundle.cbor'), { pin })); return [v.exitCode, v.detail.reasons.map((r) => r.code)]; };
    const [before, after] = receipts();
    assert.deepEqual(judge(before, oldPin), [0, []]);
    assert.deepEqual(judge(after, oldPin), [1, ['E_MANDATE_NOT_CURRENT']], 'the new mandate under the old pin');
    assert.deepEqual(judge(after, newPin), [0, []], 'the new receipt under the extended pin');
    assert.deepEqual(judge(before, newPin), [0, []], 'the earlier receipt under the extended pin');

    // pin-extend refuses an existing target, a pin already extended, another deployment's pin and a file that is no pin
    const again = await provision(gw, m, ['pin-extend', 'pin.json', 'pin.new.json']);
    assert.deepEqual([again.code, /^pin-extend: .*pin\.new\.json exists; nothing was written$/m.test(again.err)], [1, true], again.err);
    assert.equal(readFileSync(join(m.baseDir, 'pin.new.json')).equals(text), true);
    writeFileSync(join(m.baseDir, 'other.json'), JSON.stringify({ ...oldPin, mandate_history: ['00'] }));
    writeFileSync(join(m.baseDir, 'none.json'), '{}');
    for (const [from, re] of [['pin.new.json', /already carries this deployment's whole mandate history \(2 element\(s\)\)/], ['other.json', /is not the beginning of this deployment's/], ['none.json', /carries no mandate_history/], ['missing.json', /is not a readable JSON file \(ENOENT\)/]]) {
      const r = await provision(gw, m, ['pin-extend', from, 'x.json']);
      assert.equal(r.code, 1, from);
      assert.match(r.err, re);
      assert.equal(existsSync(join(m.baseDir, 'x.json')), false, from);
    }
  } finally { m.cleanup(); await gw.close(); }
});

boundedAfter();
