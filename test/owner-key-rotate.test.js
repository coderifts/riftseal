// Covers: MIP-CONF-871, MIP-CONF-873, MIP-CONF-878 (schema-4, MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): the producer of the owner
// key change, `riftseal-provision owner-key rotate`. Against the P3 mock deployment: a planned key change signed with the current owner
// key, a second one bound to the first by its 2.2 input digest, the owner objects signed again with the new key (the policy payload
// and its digest unchanged, the mandate's next version and a history element pointing to the old one), the journal entry; a compromise
// key change signed with the recovery key from the seed the keys step printed; no compromise key change without the pinned recovery
// key (a deployment whose keys step predates 1.2at), nor with another seed. The verifier side reads what the producer wrote.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode, encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { coseKeyFromKeyObject, thumbprint } from '../src/thumbprint.js';
import { githubWorld } from './p3/github-world.js';
import { machine, provision, enroll } from './p5/provisioned.js';
import { RUNTIME_FILES } from '../src/issuer/github/runtime.js';
import { keyChain, bindHistory } from '../src/verifier/key-change.js';
import { keyEntry, pinnedKeys } from '../src/verifier/keys.js';
import { createState } from '../src/verifier/inputs.js';
import { OWNER_ROOT_PUBLIC, RECOVERY_PIN, keyChangeFile } from '../src/issuer/github/owner-chain.js';
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');
const payloadOf = (bytes) => decode(decode(bytes)[2]);
const kidOf = (bytes) => hex(decode(decode(bytes)[0]).get(4));
const pemKey = (path) => { const c = coseKeyFromKeyObject(createPublicKey(readFileSync(path))); return { kid: thumbprint(c), coseKey: c, key: keyEntry(c).key }; };

/** A provisioned deployment (keys, apps, credentials, sign, …) and its keys step output (the recovery seed line). */
async function deployed(fn) {
  const gw = await githubWorld();
  const m = await machine(gw, { webhook: false });
  try {
    const keys = await provision(gw, m, ['keys', '--owner-key', m.ownerKey]);
    assert.equal(keys.code, 0, keys.err);
    const seed = /write it down offline\):\n {2}([0-9a-f]{64})\n/.exec(keys.out)[1];
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    const state = join(mkdtempSync(join(tmpdir(), 'rs-rotate-auth-')), 'auth.json');
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', state])).code, 0);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    return await fn({ gw, m, seed, rotate: (reason, out, answers = {}) => provision(gw, m, ['owner-key', 'rotate', '--reason', reason, '--out', out], { answers }) });
  } finally { m.cleanup(); await gw.close(); }
}

const at = (m, f) => join(m.runtimeDir, f);
const read = (m, f) => new Uint8Array(readFileSync(at(m, f)));

test('MIP-CONF-871 owner-key rotate --reason planned (twice): the key change signed with the current owner key, the second bound to the first; the policy payload unchanged, the next mandate version with its history element; the journal entry; the verifier reads the chain', async () => {
  await deployed(async ({ m, rotate }) => {
    const policyBefore = payloadOf(read(m, RUNTIME_FILES.policy));
    const mandateBefore = payloadOf(read(m, RUNTIME_FILES.mandate));
    const root = pemKey(at(m, RUNTIME_FILES.ownerKey));
    const out1 = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    const out2 = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    try {
      const r1 = await rotate('planned', out1);
      assert.equal(r1.code, 0, r1.err);
      assert.match(r1.out, /^owner key change 0 \(planned\): signed with the outgoing owner key [0-9a-f]{64}; the new owner signing key \S+owner-signing\.key\.pem \(0600\), fingerprint [0-9a-f]{64}; input digest [0-9a-f]{64} \(key-change\.0\.cose\)$/m);
      assert.equal(statSync(join(out1, 'owner-signing.key.pem')).mode & 0o777, 0o600);
      assert.doesNotMatch(r1.out, /PRIVATE KEY|seed/i, 'no secret printed');
      const kc0 = read(m, keyChangeFile(0));
      assert.equal(kidOf(kc0), hex(root.kid), 'signed with the root owner key');
      const p0 = payloadOf(kc0);
      assert.deepEqual([p0.get('generation'), p0.get('previous_change_digest'), p0.get('reason')], [0, null, 'planned']);
      assert.equal(hex(p0.get('mandate_history_head')), hex(digest('mandate-digest', encode(mandateBefore))), 'the head: the mandate signed before the key change');
      assert.ok(existsSync(at(m, OWNER_ROOT_PUBLIC)) && hex(pemKey(at(m, OWNER_ROOT_PUBLIC)).kid) === hex(root.kid), 'the root kept');
      const next = pemKey(at(m, RUNTIME_FILES.ownerKey));
      assert.equal(hex(next.kid), hex(thumbprint(p0.get('successor_public_key'))), 'the runtime owner key is the successor');
      // the owner objects signed again with the new key: the policy payload (and digest) unchanged, the mandate's next version
      assert.equal(kidOf(read(m, RUNTIME_FILES.policy)), hex(next.kid));
      assert.deepEqual(payloadOf(read(m, RUNTIME_FILES.policy)), policyBefore);
      const mandate = payloadOf(read(m, RUNTIME_FILES.mandate));
      assert.equal(kidOf(read(m, RUNTIME_FILES.mandate)), hex(next.kid));
      assert.equal(mandate.get('mandate_version'), mandateBefore.get('mandate_version') + 1);
      assert.deepEqual(mandate.get('policy_digest'), mandateBefore.get('policy_digest'));
      const history = payloadOf(read(m, RUNTIME_FILES.mandateHistory));
      assert.equal(kidOf(read(m, RUNTIME_FILES.mandateHistory)), hex(next.kid));
      assert.equal(hex(history.get('previous_mandate_digest')), hex(p0.get('mandate_history_head')));
      assert.equal(kidOf(read(m, RUNTIME_FILES.reattestation)), hex(next.kid));
      // the second planned key change: signed with the first successor, previous_change_digest the input digest of the first
      const r2 = await rotate('planned', out2);
      assert.equal(r2.code, 0, r2.err);
      const kc1 = read(m, keyChangeFile(1));
      assert.equal(kidOf(kc1), hex(next.kid));
      assert.equal(hex(payloadOf(kc1).get('previous_change_digest')), hex(digest('input', kc0)));
      const journal = JSON.parse(readFileSync(at(m, 'provision-journal.json'), 'utf8'));
      assert.deepEqual(journal.owner_key_rotations.map((e) => [e.generation, e.reason, e.key_change_digest]), [[0, 'planned', hex(digest('input', kc0))], [1, 'planned', hex(digest('input', kc1))]]);
      assert.equal(journal.owner_key_rotations[1].owner_key_path, join(out2, 'owner-signing.key.pem'));
      // the verifier reads the producer's chain from the pinned root: no issue, the end is the runtime's current owner key
      const chain = keyChain(createState({ value: 0, source: 'nts' }), [kc0, kc1], { owners: [root], recovery: [], issuerKeys: [] });
      assert.deepEqual(chain.issues, []);
      assert.equal(hex(chain.end[0].kid), hex(pemKey(at(m, RUNTIME_FILES.ownerKey)).kid));
    } finally { for (const d of [out1, out2]) rmSync(d, { recursive: true, force: true }); }
  });
});

test('MIP-CONF-873 owner-key rotate --reason compromise: signed with the recovery key alone, from the seed the keys step printed (asked for, never written); another seed is refused', async () => {
  await deployed(async ({ m, seed, rotate }) => {
    const pin = JSON.parse(readFileSync(at(m, RECOVERY_PIN), 'utf8'));
    const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    try {
      const wrong = await rotate('compromise', out, { 'Recovery key': '11'.repeat(32) });
      assert.equal(wrong.code, 1);
      assert.match(wrong.err, /^E_RECOVERY_KEY: the given recovery key is not the pinned one \(recovery-pin\.json, kid [0-9a-f]{64}\)$/m);
      assert.ok(!existsSync(at(m, keyChangeFile(0))), 'nothing written');
      const r = await rotate('compromise', out, { 'Recovery key': seed });
      assert.equal(r.code, 0, r.err);
      assert.match(r.out, /^owner key change 0 \(compromise\): signed with the recovery key; /m);
      const kc0 = read(m, keyChangeFile(0));
      assert.equal(kidOf(kc0), pin.kid, 'signed with the recovery key');
      assert.equal(payloadOf(kc0).get('reason'), 'compromise');
      for (const f of [RUNTIME_FILES.policy, RUNTIME_FILES.mandate, RUNTIME_FILES.mandateHistory, 'provision-journal.json', keyChangeFile(0)]) {
        assert.ok(!readFileSync(at(m, f)).includes(Buffer.from(seed)), `${f}: the seed is not written`);
      }
      const recovery = pinnedKeys([pin], 'recovery_keys');
      const root = pemKey(at(m, OWNER_ROOT_PUBLIC));
      const chain = keyChain(createState({ value: 0, source: 'nts' }), [kc0], { owners: [root], recovery, issuerKeys: [] });
      assert.deepEqual(chain.issues, []);
      // the old owner key cannot sign the same compromise change (MIP-DEF-22): the verifier refuses it
      assert.equal(keyChain(createState({ value: 0, source: 'nts' }), [kc0], { owners: [root], recovery: [], issuerKeys: [] }).issues[0].code, 'E_KEY_CHANGE_RECOVERY_MISSING');
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

test('MIP-CONF-878 owner-key rotate --reason compromise on a deployment whose keys step predates 1.2at (no pinned recovery key: its seed was printed in the clear): refused, nothing written; a --out inside the runtime directory is refused', async () => {
  await deployed(async ({ m, seed, rotate }) => {
    rmSync(at(m, RECOVERY_PIN));
    const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    try {
      const r = await rotate('compromise', out, { 'Recovery key': seed });
      assert.equal(r.code, 1);
      assert.match(r.err, /^E_RECOVERY_NOT_PINNED: recovery-pin\.json is missing: this deployment's recovery key comes from a keys step before MIP 1\.2at/m);
      assert.ok(!existsSync(at(m, keyChangeFile(0))) && !existsSync(join(out, 'owner-signing.key.pem')));
      const inside = await rotate('planned', join(m.runtimeDir, 'next'));
      assert.equal(inside.code, 1);
      assert.match(inside.err, /^E_KEY_PLACEMENT: the new owner signing key is not kept in the runtime directory/m);
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

test('MIP-CONF-879 schema-4b: a mandate history that starts after a key change\'s head (the pin holds the newest element only) does not reach the head: E_KEY_CHANGE_HEAD; with the earlier element the head is on the chain and the newest element is the successor key\'s', () => {
  const eras = [{ keys: [{ kid: new Uint8Array(32).fill(1) }], head: 'aa' }, { keys: [{ kid: new Uint8Array(32).fill(2) }], head: null }];
  const tail = [{ id: 'bb', previous: 'aa', own: true, kid: new Uint8Array(32).fill(2) }];
  assert.ok(bindHistory(tail, eras).issues.some((i) => i.code === 'E_KEY_CHANGE_HEAD'));
  const full = [{ id: 'aa', previous: null, own: true, kid: new Uint8Array(32).fill(1) }, ...tail];
  const r = bindHistory(full, eras);
  assert.deepEqual(r.issues, []);
  assert.equal(r.keysOf('bb'), eras[1].keys);
  assert.equal(r.keysOf('aa'), eras[0].keys);
  // the newest element signed with the outgoing key: out of place
  assert.equal(bindHistory([full[0], { ...tail[0], kid: new Uint8Array(32).fill(1) }], eras).issues[0].code, 'E_KEY_CHANGE_ERA');
});

test('schema-4b owner-key rotate keeps the earlier mandate history element (mandate-history-archive.<n>.cose), so that the runtime bundle pin carries the history up to the head', async () => {
  await deployed(async ({ m, rotate }) => {
    const before = read(m, RUNTIME_FILES.mandateHistory);
    const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    try {
      assert.equal((await rotate('planned', out)).code, 0);
      assert.deepEqual(read(m, 'mandate-history-archive.0.cose'), before);
      assert.equal(hex(payloadOf(read(m, keyChangeFile(0))).get('mandate_history_head')), hex(payloadOf(before).get('mandate_digest')));
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

test('schema-4b owner-key rotate: the placement is measured before the key is written (inside an agent working directory: refused, no key file); a placement failure after the write removes the key file and says so', async () => {
  await deployed(async ({ m, rotate }) => {
    const work = m.env.RIFTSEAL_GITHUB_AGENT_WORKDIRS;
    const r = await rotate('planned', join(work, 'owner-next'));
    assert.equal(r.code, 1);
    assert.match(r.err, /^E_KEY_PLACEMENT: the new owner signing key is not kept inside the agent or executor working directory /m);
    assert.ok(!existsSync(join(work, 'owner-next', 'owner-signing.key.pem')));
    // after the write: the file's owner uid is not the one the step runs as (the measured placement), so the file is removed
    const { Journal } = await import('../src/provision/journal.js');
    const { ownerSigner } = await import('../src/provision/steps.js');
    const { ownerKeyRotate } = await import('../src/provision/rotate.js');
    const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
    try {
      const ctx = { journal: new Journal(m.runtimeDir), runtimeDir: m.runtimeDir, baseDir: m.baseDir, env: {}, ask: async () => '', now: () => 1794355200, out: () => {}, uid: process.getuid() + 1 };
      await assert.rejects(ownerKeyRotate(ctx, { reason: 'planned', outDir: out, currentSigner: () => ownerSigner(ctx) }),
        (e) => e.code === 'E_KEY_PLACEMENT' && /owner uid .*; the new owner signing key file .*owner-signing\.key\.pem was removed, nothing else was written$/.test(e.message));
      assert.ok(!existsSync(join(out, 'owner-signing.key.pem')));
      assert.ok(!existsSync(at(m, keyChangeFile(0))) && !existsSync(at(m, 'mandate-history-archive.0.cose')));
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
