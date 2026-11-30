// Covers: no new CONF row; audit-3-provision (the audit of aaaff18, H10, M10, H3, and H12 from the audit-2 report):
// H10: the enrollment request file is no offline oracle of the pairing code (the full six-digit space tried on the file finds
// nothing), and the approving side refuses for good after the attempt limit and after the invitation's expiry;
// M10: the environment file is read by a strict KEY=value grammar, never sourced; a value with a shell-meaningful character is E_ENV
// with the line number and without the value;
// H3: a multipart (or binary) http-api body with fields outside the parts is not rendered partially: the fields are unrendered, the
// render is not approvable (the approver refuses with E_NOT_APPROVABLE), and the display_digest covers the full render;
// H12: a transient read failure of a Permit chain blob is no taint: the inventory is unknown (not read), the next clean read clears it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readEnvFile } from '../src/selftest/selftest.js';
import { renderBinding, displayDigest } from '../src/xlt/render.js';
import { approverRequest } from '../src/approver/approval.js';
import { MATERIALS, SCHEMAS, SCHEMA_PINS, testRegistry, translatorDigests, vectorPackage } from '../src/fixtures/render-cases.js';
import { githubWorld, openPr, deliverPr, CHAIN, SCOPE } from './p3/github-world.js';
import * as serviceModule from '../src/executor/github-hook/service.js';
import { machine, provision, enroll } from './p5/provisioned.js';
import { M } from './p2a/world.js';

// ---- H10 ----

/** The Grok method (grok-audit-verify.md, H10): every six-digit code as the HMAC key over the request's signed fields, against every 64-hex value of the file. */
function codesMatchingFile(request) {
  const signed = Buffer.from([request.format, request.spiffe_id, request.public_key_pem, request.nonce_hex].join('\n'), 'utf8');
  const hexes = new Set(Object.values(request).filter((v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)));
  const found = [];
  for (let c = 0; c < 1_000_000; c += 1) {
    const code = String(c).padStart(6, '0');
    if (hexes.has(createHmac('sha256', code).update(signed).digest('hex'))) found.push(code);
  }
  return found;
}

test('audit-3 H10 the enrollment request file is no offline oracle of the pairing code: the full six-digit code space tried on the file (the HMAC of the reproduction) matches no value of it', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const e = await enroll(m);
    const request = JSON.parse(readFileSync(e.request, 'utf8'));
    const found = codesMatchingFile(request);
    // the message never names a code
    assert.equal(found.length, 0, `${found.length} code(s) of the space match the request file (the printed code among them: ${found.includes(e.pairing)})`);
    // the files that travel carry no private key; the owner's and the agent's commands print the same invitation key fingerprint
    for (const f of [e.request, e.invite]) assert.equal(/PRIVATE KEY/.test(readFileSync(f, 'utf8')), false, f);
    assert.ok(e.fingerprints.owner, 'the invite command prints the invitation key');
    assert.equal(e.fingerprints.agent, e.fingerprints.owner);
  } finally { m.cleanup(); await gw.close(); }
});

test('audit-3 H10 the approving side checks the code online with an attempt limit: after three wrong codes the invitation is refused for good (the right code too, E_PAIRING_CODE), no certificate', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const e = await enroll(m);
    const wrong = (k) => String((Number(e.pairing) + k) % 1_000_000).padStart(6, '0');
    for (const k of [1, 2, 3]) {
      const bad = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', wrong(k), '--out', m.agentHome]);
      assert.equal(bad.code, 1);
      assert.match(bad.err, /^E_PAIRING_CODE: /);
    }
    const late = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(late.code, 1, 'after three wrong codes the right one is refused');
    assert.match(late.err, /^E_PAIRING_CODE: .*refused for good/m);
    assert.equal(readFileSync(join(m.agentHome, 'enroll-request.json'), 'utf8').length > 0, true);
    assert.throws(() => readFileSync(join(m.agentHome, 'agent.cert.pem')), /ENOENT/, 'no certificate');
  } finally { m.cleanup(); await gw.close(); }
});

test('audit-3 H10 the invitation expires: the right code after the invitation\'s lifetime is refused for good (E_PAIRING_CODE), no certificate', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const e = await enroll(m);
    gw.clock.t += 3600 + 1;
    const late = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(late.code, 1, 'after the invitation\'s lifetime the right code is refused');
    assert.match(late.err, /^E_PAIRING_CODE: .*expired/m);
    assert.throws(() => readFileSync(join(m.agentHome, 'agent.cert.pem')), /ENOENT/);
  } finally { m.cleanup(); await gw.close(); }
});

// ---- M10 ----

test('audit-3 M10 the environment file is read by a strict KEY=value grammar: a value with a command substitution or a shell separator is E_ENV with the line number and without the value', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-env-'));
  try {
    const file = join(dir, 'riftseal.env');
    for (const [line, at] of [['RIFTSEAL_GITHUB_PUBLIC_URL=https://hook.example/$(touch pwned)', 3], ['RIFTSEAL_GITHUB_PUBLIC_URL=https://hook.example/a;pwd', 3], ['RIFTSEAL_X=https://hook.example/a|tee>out', 3], ['RIFTSEAL_X=`id`', 3], ['not a line', 3]]) {
      writeFileSync(file, `# header\nRIFTSEAL_RUNTIME_PROFILE=solo\n${line}\n`);
      let got;
      try { got = readEnvFile(file); } catch (e) { got = e; }
      assert.ok(got instanceof Error, `the line is read as a value: ${JSON.stringify(Object.keys(got ?? {}))}`);
      assert.match(got.message, new RegExp(`E_ENV: .*line ${at}\\b`));
      assert.equal(got.message.includes(line.slice(line.indexOf('=') + 1)), false, 'the value is not in the message');
    }
    writeFileSync(file, '# header\nRIFTSEAL_RUNTIME_PROFILE=solo\nRIFTSEAL_GITHUB_PUBLIC_URL=https://hook.example:8443/webhook\n');
    assert.deepEqual(readEnvFile(file), { RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_GITHUB_PUBLIC_URL: 'https://hook.example:8443/webhook' });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- H3 ----

const b64 = (t) => Buffer.from(t).toString('base64');
const sha = (t) => createHash('sha256').update(Buffer.from(t)).digest('hex');

const hidden = (body) => ({ ...MATERIALS.multipart_match, body: { ...MATERIALS.multipart_match.body, request: { ...MATERIALS.multipart_match.body.request, body } } });

test('audit-3 H3 (MIP-XLT-3, MIP-XLT-10) a multipart body whose fields outside the parts carry the effect (role, delete_all) is not rendered partially: the fields are unrendered, the render is not approvable, the display_digest covers the full render', () => {
  const material = hidden({ multipart: [{ name: 'a.txt', data: b64('hello'), rendered_sha256: sha('hello') }], role: 'admin', delete_all: true });
  const p = vectorPackage(material);
  const r = renderBinding({ pkg: p.pkg, bindingIndex: 0, material, registry: testRegistry(), schemas: SCHEMAS });
  const shown = [...r.render.sections, ...r.render.unrendered].join('\n');
  assert.equal(r.approvable, false, `the render is approvable (${r.level}, unrendered ${JSON.stringify(r.render.unrendered)}), and its text names role: ${shown.includes('role')}, delete_all: ${shown.includes('delete_all')}`);
  assert.ok(r.render.unrendered.some((x) => x.includes('role')) && r.render.unrendered.some((x) => x.includes('delete_all')), JSON.stringify(r.render.unrendered));
  assert.deepEqual(r.displayDigest, displayDigest(r.render), 'the display_digest is of the full render (its unrendered list included)');
  // a part with a field beside name, data and rendered_sha256 is not rendered partially either; the binary body the same
  const part = hidden({ multipart: [{ name: 'a.txt', data: b64('hello'), rendered_sha256: sha('hello'), content_type: 'application/x-sh' }] });
  assert.equal(renderBinding({ pkg: vectorPackage(part).pkg, bindingIndex: 0, material: part, registry: testRegistry(), schemas: SCHEMAS }).approvable, false);
  const binary = hidden({ binary: b64('PDF'), rendered_sha256: sha('PDF'), role: 'admin' });
  assert.equal(renderBinding({ pkg: vectorPackage(binary).pkg, bindingIndex: 0, material: binary, registry: testRegistry(), schemas: SCHEMAS }).approvable, false);
  // the multipart body without other fields is rendered as before (the golden case)
  assert.equal(renderBinding({ pkg: vectorPackage(MATERIALS.multipart_match).pkg, bindingIndex: 0, material: MATERIALS.multipart_match, registry: testRegistry(), schemas: SCHEMAS }).approvable, true);
});

test('audit-3 H3 the approver\'s http-api path (approverRequest, the owner-pinned registry): the multipart body with role and delete_all outside the parts is refused with E_NOT_APPROVABLE, no approval request', () => {
  const material = hidden({ multipart: [{ name: 'a.txt', data: b64('hello'), rendered_sha256: sha('hello') }], role: 'admin', delete_all: true });
  const p = vectorPackage(material);
  const policy = M([['translator_digests', translatorDigests()]]);
  let got;
  try { got = approverRequest({ pkg: p.pkg, bindingIndex: 0, material, policy, mandate: M([]), nonce: new Uint8Array(16).fill(7), schemaPins: SCHEMA_PINS, schemas: SCHEMAS }); } catch (e) { got = e; }
  assert.equal(got?.code, 'E_NOT_APPROVABLE', got instanceof Error ? got.message : `an approval request: ${got?.text}`);
});

// ---- H12 ----

test('audit-3 H12 (MIP-GIT-7, MIP-GIT-28) a transient read failure (HTTP 503) of a Permit chain blob is no taint: the inventory is unknown (the chain was not read), and the next read, clean, clears it without reattestation', async () => {
  const gw = await githubWorld();
  try {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200); // the Permit is published on the chain
    let refused = 0;
    const chainBlob = new RegExp(`^/repos/${CHAIN.owner}/${CHAIN.repo}/git/blobs/`);
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && chainBlob.test(e.path) && refused++ < 1 ? 503 : null) };
    const inv = gw.integ.inventory;
    await inv.refresh();
    assert.equal(refused, 1, 'the chain blob read answered 503 once');
    assert.notEqual(inv.current(), 'tainted', `a 503 is no taint: ${inv.tainted?.reason}`);
    assert.equal(inv.current(), 'unknown');
    assert.match(inv.reason, /chain/);
    await inv.refresh();
    assert.equal(inv.current(), 'clean', `the next read clears it: ${inv.reason}`);
  } finally { await gw.close(); }
});

// ---- audit-3 F1 (H6b) ----

const otherRepoPush = (id) => ({ ref: SCOPE.ref, before: 'a'.repeat(40), after: 'c'.repeat(40), repository: { id, full_name: 'o/r' } });

test('audit-3 F1 H6b (MIP-GIT-17, U-211) a scope without a repository id observes no push by its name alone: a push of o/r with another id is no transition (ignored, logged)', async () => {
  const gw = await githubWorld();
  try {
    const obs = gw.hook.observer;
    obs.scope = { ...SCOPE, repositoryId: undefined };
    const logs = []; obs.log = (l) => logs.push(l);
    await obs.onPush(otherRepoPush(999999));
    assert.equal(obs.lastPushAfter, null, `a push matched by the name alone is a transition: ${obs.lastPushAfter}`);
    assert.ok(logs.some((l) => /ignored$/.test(l)), JSON.stringify(logs));
  } finally { await gw.close(); }
});

test('audit-3 F1 H6b (MIP-GIT-29) the integration\'s push branch checks the repository as the observer does: a push of o/r with another id starts no reconciliation (no read of the protected ref)', async () => {
  const gw = await githubWorld();
  try {
    let refReads = 0;
    gw.mock.faults = { refuse: (e) => { if (e.method === 'GET' && /^\/repos\/o\/r\/git\/ref\//.test(e.path)) refReads += 1; return null; } };
    const r = await gw.integ.onEvent('push', otherRepoPush(999999));
    assert.equal(refReads, 0, `a push of another repository started a reconciliation (${refReads} ref read(s))`);
    assert.equal(r, null);
    // the work repository's own push still reconciles
    await gw.integ.onEvent('push', otherRepoPush(SCOPE.repositoryId));
    assert.ok(refReads > 0, 'the work repository\'s push reconciles');
  } finally { await gw.close(); }
});

test('audit-3 F1 H6b the hosted service reads the work repository\'s id at its start (GET /repos/{owner}/{repo} with the check App): a scope without one gets it, a configured id that is not the repository\'s and a read that does not answer stop the start (E_ENV)', async () => {
  const gw = await githubWorld();
  try {
    assert.equal(typeof serviceModule.workScope, 'function', 'the service has no start-time read of the repository id');
    let reads = 0;
    gw.mock.faults = { refuse: (e) => { if (e.method === 'GET' && e.path === '/repos/o/r') reads += 1; return null; } };
    const s = await serviceModule.workScope({ ...SCOPE, repositoryId: undefined }, gw.gh.check);
    assert.equal(s.repositoryId, SCOPE.repositoryId);
    assert.equal(reads, 1, 'read once, with the check App');
    await assert.rejects(serviceModule.workScope({ ...SCOPE, repositoryId: 7 }, gw.gh.check), /^GithubConfigError: E_ENV: RIFTSEAL_GITHUB_REPOSITORY_ID 7 is not the id of o\/r \(424242\)/);
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && e.path === '/repos/o/r' ? 503 : null) };
    await assert.rejects(serviceModule.workScope({ ...SCOPE }, gw.gh.check), /E_ENV: the work repository o\/r cannot be read with the check App \(HTTP 503\)/);
  } finally { await gw.close(); }
});
