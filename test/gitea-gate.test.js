// Covers: MIP-CONF-1011…MIP-CONF-1026 (gitea-gate-1, MIP 1.2bd, MIP-FORGE-1…MIP-FORGE-8, U-230, U-231, U-232): the Gitea required
// status check gate on the Gitea mock (test/p3/gitea-mock.js, the swagger 29.0.0+dev-661 routes and fields) and the P2a world's
// issuer, store and approver (test/p3/gitea-world.js): the full path from the pull_request event to the receipt after the merge, the
// refusals, the window, a new head, the webhook's signature and headers, a foreign repository, a foreign status creator, the
// protection the serve needs, the inventory, the tree read, the stops between the gate's writes and the store's, the poll, the client's
// TLS pin, and init and check.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { GITEA_FIELDS, GITEA_FILE } from '../src/forge/gitea/receipt.js';
import { giteaDomain } from '../src/forge/gitea/service.js';
import { giteaWorld } from './p3/gitea-world.js';

const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const kinds = (g) => g.alerts.map((a) => a.kind);
const statesOf = (gw, sha) => (gw.mock.statuses.get(sha) ?? []).map((s) => `${s.status}:${s.description}`);

async function withWorld(o, fn) {
  const gw = giteaWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

/** The receipt directory's files and the verifier's reading of its bundle. */
function receiptOf(path) {
  const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(path, BUNDLE_FILE_NAME)))));
  const payload = decode(decode(new Uint8Array(readFileSync(join(path, 'receipt.cose'))))[2]);
  return { v, payload, gitea: JSON.parse(readFileSync(join(path, GITEA_FILE), 'utf8')), files: readdirSync(path).sort() };
}

test('MIP-CONF-1011 the Gitea gate, the full path: a pull_request opened makes a pending record (the head sha from GET pulls/{index}, not the payload) and the status pending; the approvers decide on the git/3 render; the Permit with the self-hosted target is consumed (ATTEMPTED) by the status success (201, COMMITTED, REQUEST_DISPATCHED); a push to the base ref with the merge commit is TRANSITION_OBSERVED via push; the receipt is observe, proves decision, the verifier reads its bundle with exit 0, and gitea.json carries its thirteen fields (MIP-FORGE-1, MIP-FORGE-2, MIP-FORGE-4, MIP-FORGE-6)', async () => {
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'src/a.js': 'export const a = 1;\n' });
    const parent = gw.mock.refs.get('main');
    // U-231: a payload head sha is not read
    const ev = gw.mock.pullEvent(7, 'opened');
    ev.pull_request.head = { sha: 'f'.repeat(40) };
    assert.deepEqual(await gw.event('pull_request', ev), { state: 'PENDING', domain: giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, 7, head) });
    const domain = giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, 7, head);
    const rec = gw.gate.record(domain);
    assert.equal(rec.state, 'dispatched', gw.lines.join('\n'));
    assert.equal(rec.parent_oid, parent);
    assert.deepEqual(rec.material.body.changes, [{ path: 'src/a.js', change: 'added' }]);
    assert.deepEqual(statesOf(gw, head), ['pending:RiftSeal: awaiting an operator decision', `success:RiftSeal: approved under Permit ${rec.jti}`]);
    assert.match(gw.approver.texts[0], /git: repository 4242, refs\/heads\/main/);
    assert.equal(gw.cp.store.lastStateOf(raw(rec.jti)), 'COMMITTED');
    assert.equal(rec.status_creator, 'riftseal-bot');
    const merge = gw.mock.merge(7);
    assert.deepEqual(await gw.event('push', gw.mock.pushEvent('refs/heads/main', parent, merge)), { state: 'OBSERVED' });
    const done = gw.gate.record(domain);
    assert.equal(done.state, 'receipted', gw.lines.join('\n'));
    const r = receiptOf(done.receipt_path);
    assert.equal(r.v.exitCode, 0, JSON.stringify(r.v.output));
    assert.equal(r.v.output.proves, 'decision');
    assert.equal(r.payload.get('enforcement'), 'observe');
    assert.equal(r.payload.get('outcome'), 'TRANSITION_OBSERVED');
    assert.equal(r.payload.get('observed_via'), 'push');
    assert.equal(hex(r.payload.get('observed_tip_oid')), merge);
    assert.deepEqual(Object.keys(r.gitea), [...GITEA_FIELDS]);
    assert.deepEqual(r.gitea, { format: 'riftseal-gitea/1', host: 'gitea.test', owner: 'o', repo: 'r', repository_id: 4242, pr_number: 7, head_sha: head, base_ref: 'refs/heads/main', context: 'riftseal', status_creator: 'riftseal-bot', merged: true, merge_commit_sha: merge, observed_via: 'push' });
    assert.ok(r.files.includes('sidecar.cose'));
    // the sidecar beside the bundle: valid, signed by the receipt's key, with the PR's evidence (MIP-VER-34)
    const withSidecar = verifyBundle({ ...loadBundleFile(new Uint8Array(readFileSync(join(done.receipt_path, BUNDLE_FILE_NAME)))), sidecar: new Uint8Array(readFileSync(join(done.receipt_path, 'sidecar.cose'))) });
    assert.equal(withSidecar.exitCode, 0);
    assert.equal(withSidecar.output.sidecar.status, 'valid', JSON.stringify(withSidecar.output.sidecar));
    assert.equal(withSidecar.output.sidecar.evidence.pr_number, 7);
    assert.equal(withSidecar.output.sidecar.evidence.pr_head_oid, head);
    // INVENTORY_CLEAN: the mock's inventory is the bot alone and the admins' override removed
    assert.equal(r.payload.get('writers_outside_executor_at_consumption'), 0);
    assert.ok(r.payload.get('claims').includes('INVENTORY_CLEAN'));
    assert.deepEqual(kinds(gw.gate), []);
  });
});

const DOMAIN = (head, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, head);

test('MIP-CONF-1012 the approvers give no Permit (a veto): the status failure "RiftSeal: no Permit", the record refused, one gitea_rejected alert; nothing is consumed and no receipt is written (MIP-FORGE-4)', async () => {
  await withWorld({ approver: { mode: 'veto' } }, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'b.txt': 'b\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.equal(rec.state, 'refused', gw.lines.join('\n'));
    assert.deepEqual(statesOf(gw, head), ['pending:RiftSeal: awaiting an operator decision', 'failure:RiftSeal: no Permit']);
    assert.deepEqual(kinds(gw.gate), ['gitea_rejected']);
    assert.equal(rec.jti, undefined);
    assert.equal(gw.cp.store.disk.records ? Object.keys(gw.cp.store.disk.records).length : 0, 0);
    assert.equal(existsSync(join(gw.dir, 'receipts')), false);
  });
});

test('MIP-CONF-1013 the gate\'s window (RIFTSEAL_GITEA_WAIT_S): no decision within the window is the status failure "RiftSeal: no decision within N s" and nothing is consumed; a pending record past its window after a restart is refused at the tick the same way; the window takes 1 to 86400, default 3600 (MIP-FORGE-5)', async () => {
  const { giteaWaitOf } = await import('../src/forge/gitea/service.js');
  assert.equal(giteaWaitOf(undefined), 3600);
  assert.equal(giteaWaitOf('86400'), 86400);
  for (const bad of ['0', '86401', '1.5', 'x']) assert.throws(() => giteaWaitOf(bad), /RIFTSEAL_GITEA_WAIT_S must be a whole number of seconds from 1 to 86400/);
  await withWorld({ waitS: 60, approver: { mode: 'never' } }, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'c.txt': 'c\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.equal(gw.gate.record(DOMAIN(head)).state, 'refused');
    assert.deepEqual(statesOf(gw, head), ['pending:RiftSeal: awaiting an operator decision', 'failure:RiftSeal: no decision within 60 s']);
    assert.equal(gw.gate.alerts[0].detail.cause, 'window');
    // a pending record left by a stop: refused at the tick after its window
    const head2 = gw.mock.openPull(8, { 'README.md': 'hello\n', 'd.txt': 'd\n' });
    const g2 = gw.restart({ approver: { submit: async () => new Promise(() => {}), take: async () => ({ status: 200, json: { state: 'pending' } }) } });
    await g2.webhook({ event: 'pull_request', payload: gw.mock.pullEvent(8, 'opened') });
    assert.equal(g2.record(DOMAIN(head2, 8)).state, 'pending');
    const g3 = gw.restart();
    gw.clock.t += 61;
    assert.deepEqual((await g3.tick()).filter((x) => x.domain === DOMAIN(head2, 8)), [{ domain: DOMAIN(head2, 8), state: 'REFUSED' }]);
    assert.deepEqual(statesOf(gw, head2), ['pending:RiftSeal: awaiting an operator decision', 'failure:RiftSeal: no decision within 60 s']);
  });
});

test('MIP-CONF-1014 a new head sha is a new binding: a push to the PR\'s head branch after the consumption ends the old record superseded with a REQUEST_DISPATCHED receipt (merged false) and its status stays on the old sha; the new head gets its own record, decision and Permit; an edited event with the same head is the same record (MIP-FORGE-2)', async () => {
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'e.txt': 'one\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.equal(gw.gate.record(DOMAIN(head)).state, 'dispatched');
    assert.deepEqual(await gw.event('pull_request', gw.mock.pullEvent(7, 'edited')), { state: 'DISPATCHED', idempotent: true });
    const head2 = gw.mock.pushHead(7, { 'README.md': 'hello\n', 'e.txt': 'two\n' });
    assert.deepEqual(await gw.event('push', gw.mock.pushEvent('refs/heads/feature-7', head, head2)), { state: 'EVALUATED' });
    const old = gw.gate.record(DOMAIN(head));
    assert.equal(old.state, 'receipted');
    assert.equal(old.ended, 'superseded');
    const r = receiptOf(old.receipt_path);
    assert.equal(r.v.exitCode, 0);
    assert.equal(r.payload.get('outcome'), 'REQUEST_DISPATCHED');
    assert.equal(r.payload.get('observed_via'), null);
    assert.equal(r.gitea.merged, false);
    assert.deepEqual(statesOf(gw, head).map((x) => x.split(':')[0]), ['pending', 'success']);
    const next = gw.gate.record(DOMAIN(head2));
    assert.equal(next.state, 'dispatched');
    assert.notEqual(next.jti, old.jti);
    assert.notEqual(next.tree_sha256, old.tree_sha256);
    assert.equal(gw.approver.texts.length, 2);
  });
});

test('MIP-CONF-1015 the webhook\'s signature (X-Gitea-Signature, the hex HMAC-SHA256 of the raw body): a delivery with a wrong signature, without one, or signed over other bytes is 401 and makes no record; the signed delivery makes the pending record (MIP-FORGE-3)', async () => {
  const { serveWebhook, WEBHOOK_PATH } = await import('../src/forge/gitea/webhook.js');
  const { SECRET } = await import('./p3/gitea-world.js');
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'f.txt': 'f\n' });
    const server = await serveWebhook(gw.gate, { host: '127.0.0.1', port: 0, secret: SECRET });
    try {
      const post = async (headers, raw) => {
        const r = await globalThis.fetch(`http://127.0.0.1:${server.address().port}${WEBHOOK_PATH}`, { method: 'POST', headers, body: raw });
        return { status: r.status, body: await r.json() };
      };
      const good = gw.mock.delivery('pull_request', gw.mock.pullEvent(7, 'opened'), SECRET);
      const wrong = gw.mock.delivery('pull_request', gw.mock.pullEvent(7, 'opened'), 'another-secret-0123456789');
      assert.deepEqual(await post(wrong.headers, wrong.raw), { status: 401, body: { error: 'the signature is not the HMAC-SHA256 of the body with the configured secret' } });
      const { 'x-gitea-signature': _, ...unsigned } = good.headers;
      assert.equal((await post(unsigned, good.raw)).status, 401);
      assert.equal((await post(good.headers, Buffer.concat([good.raw, Buffer.from(' ')]))).status, 401);
      assert.equal(Object.keys(gw.gate.records).length, 0);
      const ok = await post(good.headers, good.raw);
      await gw.gate.settled();
      assert.equal(ok.status, 200);
      assert.equal(ok.body.state, 'PENDING');
      assert.equal(gw.gate.record(DOMAIN(head)).state, 'dispatched');
    } finally { await new Promise((r) => server.close(r)); }
  });
});

test('MIP-CONF-1016 a foreign repository or host: a pull_request or push event of another repository, or of the same name on another host, is IGNORED with a log line naming it; nothing is read or written (MIP-FORGE-3)', async () => {
  await withWorld({}, async (gw) => {
    gw.mock.openPull(7, { 'README.md': 'hello\n', 'g.txt': 'g\n' });
    const other = { ...gw.mock.pullEvent(7, 'opened'), repository: { ...gw.mock.repoJson, full_name: 'o/other' } };
    const host = { ...gw.mock.pullEvent(7, 'opened'), repository: { ...gw.mock.repoJson, html_url: 'https://evil.test/o/r' } };
    const calls = gw.mock.calls.length;
    assert.deepEqual(await gw.event('pull_request', other), { state: 'IGNORED' });
    assert.deepEqual(await gw.event('pull_request', host), { state: 'IGNORED' });
    assert.deepEqual(await gw.event('push', { ...gw.mock.pushEvent('refs/heads/main', 'a'.repeat(40), 'b'.repeat(40)), repository: { ...gw.mock.repoJson, full_name: 'x/r' } }), { state: 'IGNORED' });
    assert.equal(gw.mock.calls.length, calls);
    assert.equal(Object.keys(gw.gate.records).length, 0);
    assert.ok(gw.lines.some((l) => l.includes('a pull_request event of o/other on gitea.test, not o/r on gitea.test: ignored')), gw.lines.join('\n'));
    assert.ok(gw.lines.some((l) => l.includes('of o/r on evil.test, not o/r on gitea.test: ignored')));
  });
});

test('MIP-CONF-1017 the status context is not bound to an identity (U-230): a "riftseal" status on the head written by another user is read back after the consumption, one gitea_context_foreign alert names the creator, and gitea.json\'s status_creator names it (MIP-FORGE-7)', async () => {
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'h.txt': 'h\n' });
    gw.mock.foreignStatus(head, 'dev');
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.equal(rec.state, 'dispatched');
    assert.deepEqual(kinds(gw.gate), ['gitea_context_foreign']);
    assert.deepEqual(gw.gate.alerts[0].detail.creators, ['dev']);
    assert.equal(rec.status_creator, 'dev');
    gw.mock.merge(7);
    await gw.gate.tick();
    const r = receiptOf(gw.gate.record(DOMAIN(head)).receipt_path);
    assert.equal(r.gitea.status_creator, 'dev');
    assert.equal(r.v.exitCode, 0);
    assert.equal(r.v.output.proves, 'decision');
  });
});

/** A gate directory the runner starts from, over the mock's transport (the files init writes, the owner's objects of the world). */
async function runnerDir(gw) {
  const { mkdirSync, writeFileSync } = await import('node:fs');
  const { p256, publicPem } = await import('../src/provision/material.js');
  const { GITEA_CONFIG_FORMAT, GITEA_FILES } = await import('../src/forge/gitea/runner.js');
  const { BOT_TOKEN, SECRET } = await import('./p3/gitea-world.js');
  const { SPIFFE } = await import('./p2a/world.js');
  const dir = join(gw.home, 'gate');
  mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
  const K = gw.K;
  writeFileSync(join(gw.home, 'bot.token'), `${BOT_TOKEN}\n`);
  writeFileSync(join(dir, 'gitea-config.json'), JSON.stringify({ format: GITEA_CONFIG_FORMAT, workload_id: SPIFFE, aud: gw.iss.config.aud, server: 'https://gitea.test', owner: 'o', repo: 'r', branch: 'main', token_file: join(gw.home, 'bot.token'), listen: '127.0.0.1:0', approver: { port: 1, rp_id: 'approver.riftseal.test' } }));
  writeFileSync(join(dir, GITEA_FILES.serverKey), publicPem(p256().privateKey));
  writeFileSync(join(dir, GITEA_FILES.webhookSecret), `${SECRET}\n`);
  writeFileSync(join(dir, GITEA_FILES.ownerKey), K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(dir, GITEA_FILES.issuerKey), K.issuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, GITEA_FILES.executorKey), K.executor.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, GITEA_FILES.policy), gw.policyBytes);
  writeFileSync(join(dir, GITEA_FILES.mandate), gw.mandateBytes);
  return dir;
}

test('MIP-CONF-1018 the serve needs the fail-closed path: without a branch protection, with enable_status_check false, or without the context "riftseal" in status_check_contexts, riftseal-gitea serve stops by name before it opens the store; with it the serve starts after the owner\'s re-attestation, a second serve on the directory stops by name, and a signed delivery to its listener makes the pending record (MIP-FORGE-5)', async () => {
  const { startGiteaRunner, GiteaRunnerError, GITEA_FILES } = await import('../src/forge/gitea/runner.js');
  const { writeFileSync } = await import('node:fs');
  const { reattestation } = await import('./p2a/world.js');
  const { fakeApprover } = await import('./p9/hook-world.js');
  const { SECRET } = await import('./p3/gitea-world.js');
  const { WEBHOOK_PATH } = await import('../src/forge/gitea/webhook.js');
  await withWorld({}, async (gw) => {
    const dir = await runnerDir(gw);
    const lazy = { api: null };
    const approver = { submit: (b) => lazy.api.submit(b), take: (id) => lazy.api.take(id) };
    const start = () => startGiteaRunner({ giteaDir: dir, env: {}, now: gw.now, approver, transport: gw.mock.transport(), sleep: async () => { gw.clock.t += 1; }, log: () => {} });
    const p = gw.mock.protections.get('main');
    for (const [bp, why] of [[null, 'the branch main has no branch protection'], [{ ...p, enable_status_check: false }, 'the branch protection of main has enable_status_check false, not true'], [{ ...p, status_check_contexts: ['ci/*'] }, 'the branch protection of main does not name the context "riftseal" in status_check_contexts']]) {
      if (bp) gw.mock.protections.set('main', bp); else gw.mock.protections.delete('main');
      await assert.rejects(start(), (e) => e instanceof GiteaRunnerError && e.message.includes(why) && e.message.includes('without it a merge does not wait on the gate (MIP-FORGE-5); serve does not start'), why);
      assert.equal(existsSync(join(dir, 'store')), false, 'the store is not opened');
    }
    gw.mock.protections.set('main', p);
    let ids = null;
    await assert.rejects(start(), (e) => { ids = /counter_id ([0-9a-f]+) and chain_id ([0-9a-f]+)/.exec(e.message); return /^E_REATTESTATION_REQUIRED: the store was provisioned now/.test(e.message); });
    writeFileSync(join(dir, GITEA_FILES.reattestation), reattestation(gw.K.owner, { counterId: Buffer.from(ids[1], 'hex'), chainId: Buffer.from(ids[2], 'hex') }));
    const r = await start();
    try {
      lazy.api = fakeApprover({ iss: r.gate.iss, K: gw.K, now: gw.now });
      await assert.rejects(start(), (e) => e instanceof GiteaRunnerError && /another riftseal-gitea serve runs on .*gitea-serve\.pid\): a second serve does not start on the same gate directory; nothing was started/.test(e.message));
      const head = gw.mock.openPull(9, { 'README.md': 'hello\n', 'r.txt': 'r\n' });
      const d = gw.mock.delivery('pull_request', gw.mock.pullEvent(9, 'opened'), SECRET);
      const res = await globalThis.fetch(`http://${r.address}${WEBHOOK_PATH}`, { method: 'POST', headers: d.headers, body: d.raw });
      assert.equal(res.status, 200);
      await r.gate.settled();
      assert.equal(r.gate.record(DOMAIN(head, 9)).state, 'dispatched');
      assert.equal(r.gate.iss.config.enforcement, 'observe');
    } finally { await r.close(); }
  });
});

test('MIP-CONF-1019 the inventory\'s writers: block_admin_merge_override false is a writer (the admins\' merge override), a collaborator with write, a team with write and a deploy key not read only are writers, the bot and read-only keys are not; the receipt\'s writers_outside_executor_at_consumption is their number and the receipt carries no INVENTORY_CLEAN (MIP-FORGE-6)', async () => {
  const { protectionWriters } = await import('../src/forge/gitea/inventory.js');
  assert.deepEqual(protectionWriters({ block_admin_merge_override: true, enable_bypass_allowlist: true, bypass_allowlist_usernames: ['u'], bypass_allowlist_teams: ['t'], enable_push: true, enable_push_whitelist: true, push_whitelist_usernames: ['p'] }), ['bypass_user:u', 'bypass_team:t', 'push_user:p']);
  assert.deepEqual(protectionWriters({ block_admin_merge_override: true, enable_bypass_allowlist: false, bypass_allowlist_usernames: ['u'] }), []);
  await withWorld({}, async (gw) => {
    gw.mock.protections.set('main', { ...gw.mock.protections.get('main'), block_admin_merge_override: false });
    gw.mock.collaborators.push({ login: 'dev', permission: 'write' }, { login: 'reader', permission: 'read' });
    gw.mock.teams.push({ id: 3, name: 'core', permission: 'write' });
    gw.mock.keys.push({ id: 11, read_only: false }, { id: 12, read_only: true });
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'i.txt': 'i\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.deepEqual(rec.writers, ['admin_merge_override', 'collaborator:dev', 'deploy_key:11', 'team:core']);
    gw.mock.merge(7);
    await gw.gate.tick();
    const r = receiptOf(gw.gate.record(DOMAIN(head)).receipt_path);
    assert.equal(r.v.exitCode, 0);
    assert.equal(r.payload.get('writers_outside_executor_at_consumption'), 4);
    assert.equal(r.payload.get('claims').includes('INVENTORY_CLEAN'), false);
    assert.equal(r.payload.get('observed_via'), 'poll');
  });
});

test('MIP-CONF-1020 an inventory read that fails is unknown, a transient refusal: the Permit says inventory_state unknown, the activation is refused with retry allowed ("the inventory is unknown (transient)"), nothing is consumed and the record keeps its Permit; once the inventory reads, the tick consumes within the window (MIP-FORGE-6)', async () => {
  await withWorld({}, async (gw) => {
    gw.mock.faults.push({ path: /\/teams$/, status: 500 });
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'j.txt': 'j\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.equal(rec.state, 'permitted', gw.lines.join('\n'));
    assert.equal(rec.inventory_state, 'unknown');
    assert.equal(gw.cp.store.recordOf(raw(rec.jti)), null);
    assert.ok(gw.iss.audit.some((a) => a.kind === 'activation_denied' && a.detail === 'the inventory is unknown (transient)' && a.final === false));
    const permit = gw.iss.permits.get(rec.jti);
    assert.equal(permit.payload.get('inventory_state'), 'unknown');
    assert.deepEqual(statesOf(gw, head), ['pending:RiftSeal: awaiting an operator decision']);
    gw.mock.faults = [];
    assert.deepEqual(await gw.gate.tick(), [{ domain: DOMAIN(head), state: 'COMMITTED' }]);
    assert.equal(gw.cp.store.lastStateOf(raw(rec.jti)), 'COMMITTED');
  });
});

test('MIP-CONF-1021 the tree read: a tree whose listing stays truncated is refused at the event by name (the status failure names the tree, no package, no approval request); a tree listed over several pages is read whole (MIP-FORGE-2)', async () => {
  await withWorld({ mock: { treePage: 1 } }, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'k1.txt': 'k\n', 'k2.txt': 'k\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.equal(gw.gate.record(DOMAIN(head)).state, 'dispatched', 'three pages of one entry');
    gw.mock.truncateAlways = true;
    const head2 = gw.mock.openPull(8, { 'README.md': 'hello\n', 'l.txt': 'l\n' });
    await gw.event('pull_request', gw.mock.pullEvent(8, 'opened'));
    const rec = gw.gate.record(DOMAIN(head2, 8));
    assert.equal(rec.state, 'refused');
    assert.match(rec.message, /is truncated beyond 100 pages: it is not read completely \(fail closed\)/);
    assert.deepEqual(statesOf(gw, head2), [`failure:RiftSeal: the tree of ${head2} cannot be read`]);
    assert.equal(rec.package_digest, undefined);
    assert.equal(gw.approver.texts.length, 1);
  });
});

test('MIP-CONF-1022 a stop between the gate\'s writes and the store\'s goes on by the store\'s record: a status success not taken (before the 201) leaves the store ATTEMPTED and the restarted gate sends it again and commits; a stop after the 201 and before the store\'s COMMITTED commits without a second status; a consuming record without a store record is refused with the status failure and one alert (MIP-FORGE-4)', async () => {
  await withWorld({}, async (gw) => {
    // (1) the success not taken
    gw.mock.faults.push({ method: 'POST', path: /\/statuses\//, status: 500, once: false, when: 'success' });
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'm.txt': 'm\n' });
    const realHandle = gw.mock.handle.bind(gw.mock);
    gw.mock.faults = [];
    let failSuccess = true;
    gw.mock.handle = (req) => (failSuccess && req.method === 'POST' && /"state":"success"/.test(req.body ?? '') ? { status: 500, headers: {}, text: '{"message":"down"}' } : realHandle(req));
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const rec = gw.gate.record(DOMAIN(head));
    assert.equal(rec.state, 'attempted', gw.lines.join('\n'));
    assert.equal(gw.cp.store.lastStateOf(raw(rec.jti)), 'ATTEMPTED');
    failSuccess = false;
    const g = gw.restart();
    assert.deepEqual(await g.tick(), [{ domain: DOMAIN(head), state: 'COMMITTED' }]);
    assert.equal(gw.cp.store.lastStateOf(raw(rec.jti)), 'COMMITTED');
    assert.deepEqual(statesOf(gw, head).map((x) => x.split(':')[0]), ['pending', 'success']);
    // (2) a stop after the 201, before the store's COMMITTED
    const head2 = gw.mock.openPull(8, { 'README.md': 'hello\n', 'n.txt': 'n\n' });
    const commit = gw.cp.store.commit.bind(gw.cp.store);
    gw.cp.store.commit = () => { throw new Error('the process stops before the store write'); };
    await g.webhook({ event: 'pull_request', payload: gw.mock.pullEvent(8, 'opened') });
    await g.settled();
    gw.cp.store.commit = commit;
    const rec2 = g.record(DOMAIN(head2, 8));
    assert.equal(rec2.state, 'consuming');
    assert.ok(Number.isSafeInteger(rec2.status_success));
    assert.equal(gw.cp.store.lastStateOf(raw(rec2.jti)), 'ATTEMPTED');
    const g2 = gw.restart();
    assert.deepEqual((await g2.tick()).find((x) => x.domain === DOMAIN(head2, 8)), { domain: DOMAIN(head2, 8), state: 'COMMITTED' });
    assert.deepEqual(statesOf(gw, head2).map((x) => x.split(':')[0]), ['pending', 'success'], 'no second success');
    // (3) a consuming record whose consumption never reached the store
    const head3 = gw.mock.openPull(9, { 'README.md': 'hello\n', 'o.txt': 'o\n' });
    const consume = gw.cp.consume.bind(gw.cp);
    gw.cp.consume = async () => { throw new Error('the process stops before the store write'); };
    await g2.webhook({ event: 'pull_request', payload: gw.mock.pullEvent(9, 'opened') });
    await g2.settled();
    gw.cp.consume = consume;
    assert.equal(g2.record(DOMAIN(head3, 9)).state, 'consuming');
    const g3 = gw.restart();
    assert.deepEqual((await g3.tick()).find((x) => x.domain === DOMAIN(head3, 9)), { domain: DOMAIN(head3, 9), state: 'REFUSED' });
    assert.deepEqual(statesOf(gw, head3), ['pending:RiftSeal: awaiting an operator decision', 'failure:RiftSeal: no Permit']);
    assert.deepEqual(kinds(g3), ['gitea_rejected']);
    assert.equal(g3.alerts[0].detail.cause, 'restart');
  });
});

test('MIP-CONF-1023 the merge observed without a webhook: a dispatched PR read merged at the tick (GET pulls/{index}) is TRANSITION_OBSERVED via poll with the merge commit as observed_tip_oid; a PR closed without a merge ends its record with a REQUEST_DISPATCHED receipt, merged false (MIP-FORGE-4)', async () => {
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'p.txt': 'p\n' });
    const head2 = gw.mock.openPull(8, { 'README.md': 'hello\n', 'q.txt': 'q\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    await gw.event('pull_request', gw.mock.pullEvent(8, 'opened'));
    assert.deepEqual(await gw.gate.tick(), [], 'open and not merged: nothing');
    const merge = gw.mock.merge(7);
    gw.mock.pulls.set(8, { ...gw.mock.pulls.get(8), state: 'closed' });
    const out = await gw.gate.tick();
    assert.deepEqual(out.map((x) => x.state), ['RECEIPTED', 'RECEIPTED']);
    const a = receiptOf(gw.gate.record(DOMAIN(head)).receipt_path);
    assert.equal(a.v.exitCode, 0);
    assert.equal(a.payload.get('outcome'), 'TRANSITION_OBSERVED');
    assert.equal(a.payload.get('observed_via'), 'poll');
    assert.equal(hex(a.payload.get('observed_tip_oid')), merge);
    const b = receiptOf(gw.gate.record(DOMAIN(head2, 8)).receipt_path);
    assert.equal(b.v.exitCode, 0);
    assert.equal(b.payload.get('outcome'), 'REQUEST_DISPATCHED');
    assert.equal(b.gitea.merged, false);
    assert.equal(b.payload.get('receipt_seq'), 1, 'one chain');
  });
});

test('MIP-CONF-1024 the Forgejo headers (MIP-FORGE-8): a delivery with X-Forgejo-Signature and X-Gitea-Signature of different values, or X-Forgejo-Event and X-Gitea-Event of different values, is refused; the same values are taken; the Forgejo names alone are refused (MIP 1.2be) (MIP-FORGE-3)', async () => {
  const { checkDelivery } = await import('../src/forge/gitea/webhook.js');
  const { SECRET } = await import('./p3/gitea-world.js');
  await withWorld({}, async (gw) => {
    const payload = gw.mock.pullEvent(7, 'opened');
    const same = gw.mock.delivery('pull_request', payload, SECRET, { forgejo: {} });
    assert.deepEqual(checkDelivery(same.headers, same.raw, SECRET), { ok: true, event: 'pull_request' });
    const sig = gw.mock.delivery('pull_request', payload, SECRET, { forgejo: { signature: '0'.repeat(64) } });
    assert.deepEqual(checkDelivery(sig.headers, sig.raw, SECRET), { ok: false, why: 'X-Gitea-Signature and X-Forgejo-Signature differ' });
    const ev = gw.mock.delivery('pull_request', payload, SECRET, { forgejo: { event: 'push' } });
    assert.deepEqual(checkDelivery(ev.headers, ev.raw, SECRET), { ok: false, why: 'X-Gitea-Event and X-Forgejo-Event differ' });
    const { 'x-gitea-signature': _s, 'x-gitea-event': _e, ...forgejoOnly } = same.headers;
    assert.deepEqual(checkDelivery(forgejoOnly, same.raw, SECRET), { ok: false, why: 'no X-Gitea-Signature of 64 lowercase hex characters (X-Forgejo-Signature alone is not taken)' });
    const { 'x-gitea-event': _g, ...eventOfForgejo } = same.headers;
    assert.deepEqual(checkDelivery(eventOfForgejo, same.raw, SECRET), { ok: true, event: 'pull_request' });
  });
});

test('MIP-CONF-1025 the client\'s pinned TLS key (MIP-FORGE-1, MIP-FORGE-7): over a real TLS connection the request with the token goes to a server whose key is the pin, a server with another key gets no request (the client names the key\'s sha256 and that nothing was sent), an http URL is refused; the server identity is the SHA-256 of the pinned key\'s SPKI', async () => {
  const https = await import('node:https');
  const { createHash } = await import('node:crypto');
  const { caCertificate, p256, privatePem, publicPem, serverCertificate } = await import('../src/provision/material.js');
  const { GiteaClient, pinnedTransport, spkiOf, tlsKeyIdentity } = await import('../src/forge/gitea/client.js');
  const { serverIdentityHash } = await import('../src/git-hook/scope.js');
  const ca = p256(); const key = p256(); const other = p256();
  const now = Math.floor(Date.now() / 1000);
  const seen = [];
  const server = https.createServer({ key: privatePem(key.privateKey), cert: serverCertificate(ca.material, key.material, [{ ip: '127.0.0.1' }], now) }, (req, res) => { seen.push(req.headers.authorization); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"login":"riftseal-bot"}'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `https://127.0.0.1:${server.address().port}`;
    const pin = spkiOf(publicPem(key.privateKey));
    const ok = new GiteaClient({ base, token: 'bot-token-0123456789', spki: pin, owner: 'o', repo: 'r' });
    assert.deepEqual((await ok.call('GET', '/user')).body, { login: 'riftseal-bot' });
    assert.deepEqual(seen, ['token bot-token-0123456789']);
    const bad = new GiteaClient({ base, token: 'bot-token-0123456789', spki: spkiOf(publicPem(other.privateKey)), owner: 'o', repo: 'r' });
    const r = await bad.call('GET', '/user');
    assert.equal(r.status, null);
    assert.equal(r.error, `the TLS key of ${base} is not the pinned key (sha256 ${createHash('sha256').update(pin).digest('hex')}): nothing was sent`);
    assert.equal(seen.length, 1, 'no request with the token to the other key');
    assert.throws(() => pinnedTransport({ base: 'http://127.0.0.1:3000', spki: pin }), /is not an https URL without userinfo/);
    assert.deepEqual(tlsKeyIdentity(pin), serverIdentityHash({ tlsKey: pin }));
  } finally { await new Promise((r) => server.close(r)); }
});

test('MIP-CONF-1026 riftseal-gitea init and check (MIP-FORGE-7): init writes a new gate directory (0700; the webhook secret 0600, not printed; the token file\'s path, never the token), refuses an existing directory; check over the pinned server: (a) to (g) PASS with a webhook to the listen address and the admins\' override removed, (h) SKIP; block_admin_merge_override false FAILs (e), no webhook FAILs (f), an unreadable inventory FAILs (g) (MIP-FORGE-5, MIP-FORGE-6)', async () => {
  const { statSync, writeFileSync } = await import('node:fs');
  const { p256, publicPem } = await import('../src/provision/material.js');
  const { initGiteaDir, runGiteaCheck, GiteaInitError } = await import('../src/forge/gitea/setup.js');
  const { GITEA_FILES } = await import('../src/forge/gitea/runner.js');
  const { BOT_TOKEN } = await import('./p3/gitea-world.js');
  await withWorld({}, async (gw) => {
    const tokenFile = join(gw.home, 'bot.token');
    writeFileSync(tokenFile, `${BOT_TOKEN}\n`);
    const pem = join(gw.home, 'server.pem');
    writeFileSync(pem, publicPem(p256().privateKey));
    const dir = join(gw.home, 'gate');
    const out = [];
    const made = initGiteaDir({ giteaDir: dir, server: 'https://gitea.test', repo: 'o/r', tokenFile, tlsKey: pem, listen: '127.0.0.1:8452', now: gw.now, out: (t) => out.push(t) });
    assert.equal(statSync(dir).mode & 0o777, 0o700);
    assert.equal(statSync(join(dir, GITEA_FILES.webhookSecret)).mode & 0o777, 0o600);
    const secret = readFileSync(join(dir, GITEA_FILES.webhookSecret), 'utf8').trim();
    assert.equal(out.join('').includes(secret), false, 'the secret is not printed');
    assert.equal(made.config.token_file, tokenFile);
    for (const f of made.written) assert.equal(readFileSync(join(dir, f), 'utf8').includes(BOT_TOKEN), false, f);
    assert.throws(() => initGiteaDir({ giteaDir: dir, server: 'https://gitea.test', repo: 'o/r', tokenFile, tlsKey: pem, listen: '127.0.0.1:8452', now: gw.now, out: () => {} }), (e) => e instanceof GiteaInitError && /exists: init does not write over a gate directory/.test(e.message));
    const check = async () => { const lines = []; const r = await runGiteaCheck({ giteaDir: dir, live: true, transport: gw.mock.transport(), out: (t) => lines.push(t) }); return { ...r, text: lines.join('') }; };
    let c = await check();
    assert.match(c.text, /^FAIL \(f\) webhook: no active webhook sends to http:\/\/127\.0\.0\.1:8452\/riftseal\/gitea \(see docs\/gitea-gate\.md#the-gitea-side\)$/m);
    await gw.client.call('POST', '/repos/o/r/hooks', { body: { type: 'gitea', config: { url: 'http://127.0.0.1:8452/riftseal/gitea', content_type: 'json' }, events: ['pull_request', 'push'], active: true } });
    c = await check();
    for (const s of ['(a) config', '(b) tls', '(c) token: the token is the user riftseal-bot', '(d) repo: Repository.id 4242', '(e) protect', '(f) webhook', '(g) inventory: 0 writer(s)']) assert.match(c.text, new RegExp(`^PASS ${s.replace(/[()]/g, '\\$&')}`, 'm'), c.text);
    assert.match(c.text, /^SKIP \(h\) live: no pull request is opened by the check in this release$/m);
    assert.equal(c.exitCode, 0);
    gw.mock.protections.set('main', { ...gw.mock.protections.get('main'), block_admin_merge_override: false });
    gw.mock.faults.push({ path: /\/keys$/, status: 500 });
    c = await check();
    assert.match(c.text, /^FAIL \(e\) protect: block_admin_merge_override is false: the repository admins merge without the status, and the receipts carry no INVENTORY_CLEAN \(see docs\/gitea-gate\.md#the-gitea-side\)$/m);
    assert.match(c.text, /^FAIL \(g\) inventory: the inventory cannot be read \(the deploy keys: GET \/repos\/o\/r\/keys: HTTP 500: injected\): unknown$/m);
    assert.equal(c.exitCode, 1);
  });
});
