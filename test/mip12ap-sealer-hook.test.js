// Covers: MIP-CONF-843.
// MIP 1.2ap, the sealer and hook side of the decision table: the two new golden vectors bound to the code (seal-request.v1 → the
// sealer's preSeal, U-85; hook-config.v1 → the hook's mode change, U-105), the E_SEAL_REJECTED code (U-82), the work-repo install
// condition (U-114, MIP-GIT-13), the hook holding the owner-signed policy and measuring `mandate_max_validity` (U-110), and the
// `request_rejected` audit reason for the issuer's bodiless HTTP 400 (U-75, MIP-OBJ-42), and the 1.2ap fix of MIP-WIRE-2: a
// non-integer number in the sealing input is MIP-SEAL-7 (E_SEAL_REJECTED), the JCS library's E_NUMBER does not leave the sealer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sealRequestFromCbor, preSeal, SEAL_REQUEST_FIELDS } from '../src/sealer/index.js';
import { PRE_SEAL_CODE, PreSealError } from '../src/sealer/errors.js';
import { mcpBinding } from '../src/executor/package.js';
import { canonicalize, JcsError } from '../src/jcs.js';
import { CODES } from '../src/issuer/rejection.js';
import { applyModeChange, ModeError } from '../src/git-hook/mode.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { decode } from '../src/cbor.js';
import { makeWorld, seal, issue, consume, consumptionPoint, signAs } from './p2a/world.js';
import { hookWorld, preparePush, push, git, gitAsync, REF } from './p7/hook-world.js';

const vec = (name) => JSON.parse(readFileSync(new URL(`../conformance/vectors/${name}`, import.meta.url), 'utf8'));
const bytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const POLICY = new Map([['classification_labels', ['public', 'internal']], ['split_threshold_hunks', 50], ['split_threshold_files', 20]]);

test('MIP 1.2ap U-82: the code of the sealer pre-seal rejection is E_SEAL_REJECTED (on the closed PROTO-8 code list), with the `rule` field', () => {
  assert.equal(PRE_SEAL_CODE, 'E_SEAL_REJECTED');
  assert.ok(CODES.includes('E_SEAL_REJECTED'));
});

test('MIP 1.2ap U-85: the seal-request.v1 golden file: the valid SealRequest (the eight 2.1 fields) is SEALED, the invalid cases come with the fixed code, rule and field path', () => {
  const v = vec('seal-request.v1.json');
  assert.equal(v.source.mip, 'spec/mip/riftseal-mip-v1.2ap.md');
  assert.deepEqual([...decode(bytes(v.valid.hex)).keys()].sort(), [...SEAL_REQUEST_FIELDS].sort(), 'the eight 2.1 fields (the CBOR key order is deterministic)');
  const r = preSeal(sealRequestFromCbor(bytes(v.valid.hex)), { policy: POLICY });
  assert.equal(r.digest.length, 32);
  for (const c of v.invalid) {
    assert.throws(() => preSeal(sealRequestFromCbor(bytes(c.hex)), { policy: POLICY }), (e) => e.code === c.expect.code && e.rule === c.expect.rule && e.fieldPath === c.expect.field_path, c.name);
  }
});

test('MIP 1.2ap U-105: the hook-config.v1 golden file: the owner-signed mode change is accepted; the executor-signed, unsigned, unknown-mode, other-ref and non-increasing-version variants are rejected', () => {
  const v = vec('hook-config.v1.json');
  const K = loadKeys();
  const ctx = { ownerKeys: [K.owner.publicKey], current: { mode: 'observe', configVersion: v.context.current_config_version }, ref: v.context.ref };
  assert.deepEqual(applyModeChange(bytes(v.valid.hex), ctx), { mode: 'enforce', configVersion: 1 });
  for (const c of v.invalid) {
    assert.throws(() => applyModeChange(bytes(c.hex), ctx), (e) => e instanceof ModeError && e.message.includes(c.expect.reason), c.name);
  }
});

test('MIP-CONF-843: self-hosted work repo without `receive.denyNonFastForwards` and `receive.denyDeletes`: the hook installation is rejected; when set, force push and deletion fail at git level', async () => {
  const missing = await hookWorld({ receiveDenies: false });
  try {
    const p = preparePush(missing);
    const r = await push(missing, p);
    assert.notEqual(r.code, 0);
    assert.match(r.stderr, /hook installation rejected: missing on the work repo: receive\.denyNonFastForwards, receive\.denyDeletes/);
    assert.equal(missing.service.audit.at(-1).reason, 'check_rejected');
  } finally { await missing.close(); }
  const hw = await hookWorld({});
  try {
    assert.equal(git(hw, ['config', '--get', 'receive.denyNonFastForwards'], { cwd: hw.work }), 'true');
    assert.equal(git(hw, ['config', '--get', 'receive.denyDeletes'], { cwd: hw.work }), 'true');
    // on the unprotected ref (the hook does not check it): force push and deletion fail at git level
    const base = git(hw, ['rev-parse', 'origin/main']);
    const tree = git(hw, ['rev-parse', `${base}^{tree}`]);
    const a = git(hw, ['commit-tree', tree, '-p', base, '-m', 'a']);
    assert.equal((await gitAsync(hw, ['push', '--porcelain', 'origin', `${a}:refs/heads/scratch`])).code, 0);
    const b = git(hw, ['commit-tree', tree, '-p', base, '-m', 'b']);
    const force = await gitAsync(hw, ['push', '--porcelain', 'origin', `+${b}:refs/heads/scratch`]);
    assert.notEqual(force.code, 0);
    assert.match(force.stdout + force.stderr, /non-fast-forward|denying non-fast-forward/i);
    const del = await gitAsync(hw, ['push', '--porcelain', 'origin', ':refs/heads/scratch']);
    assert.notEqual(del.code, 0);
    assert.match(del.stdout + del.stderr, /deletion prohibited|denying ref deletion/i);
    assert.equal(git(hw, ['rev-parse', 'refs/heads/scratch'], { cwd: hw.work }), a);
    assert.ok(REF);
  } finally { await hw.close(); }
});

test('MIP 1.2ap U-110: the hook holds the owner-signed policy and also measures the mandate against the `mandate_max_validity` of the policy; a policy with a foreign signature cannot be installed', async () => {
  const hw = await hookWorld({});
  try {
    assert.ok(hw.service.policy.payload instanceof Map);
    assert.throws(() => hw.service.installPolicy(signAs(hw.K.rogueOwner, 'policy', hw.service.policy.payload)), (e) => e.code === 'E_POLICY_SIGNATURE');
    const max = hw.service.policy.payload.get('mandate_max_validity');
    const m = new Map(hw.iss.mandate.payload);
    m.set('mandate_version', m.get('mandate_version') + 1);
    m.set(4, m.get(5) + max + 1);
    assert.throws(() => hw.service.installMandate(signAs(hw.K.owner, 'mandate', m)), (e) => e.code === 'E_MANDATE_VALIDITY');
    m.set(4, m.get(5) + max);
    assert.equal(hw.service.installMandate(signAs(hw.K.owner, 'mandate', m)).payload.get('mandate_version'), m.get('mandate_version'));
  } finally { await hw.close(); }
});

test('MIP 1.2ap U-75: the bodiless HTTP 400 response of the issuer is `request_rejected` at the consumption point (`retry: none`), not `issuer_unreachable`; HTTP 503 stays `issuer_unreachable`', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.activate = async () => ({ status: 400, body: null });
  const r = (await consume(w, p, { cp })).result;
  assert.deepEqual([r.activated, r.reason, r.retry], [false, 'request_rejected', 'none']);
  assert.equal(cp.audit.at(-1).reason, 'request_rejected');
  cp.activate = async () => ({ status: 503, body: null });
  assert.equal((await consume(w, p, { cp })).result.reason, 'issuer_unreachable');
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
});

test('MIP 1.2ap fix (MIP-WIRE-2): a non-integer number in the action_digest preimage of the MCP binding at sealing is MIP-SEAL-7 (E_SEAL_REJECTED, `rule: MIP-SEAL-7`), not E_NUMBER; with an integer the binding is built', () => {
  const call = (args) => ({ method: 'tools/call', name: 'create_issue', arguments: args });
  for (const n of [4.5, 9007199254740992]) {
    assert.throws(() => mcpBinding({ call: call({ n }), domain: 'github:o/r' }), (e) => e instanceof PreSealError && e.code === 'E_SEAL_REJECTED' && e.rule === 'MIP-SEAL-7' && e.fieldPath === '$.arguments', String(n));
  }
  assert.equal(mcpBinding({ call: call({ n: 4 }), domain: 'github:o/r' }).get('action_digest').length, 32);
  // the own code of the JCS library is unchanged (RFC 8785 layer, measured by the golden JCS vectors)
  assert.throws(() => canonicalize(4.5), (e) => e instanceof JcsError && e.code === 'E_NUMBER');
});
