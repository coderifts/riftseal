// P2a, issuer: the CAID projection (MIP-OBJ-30–32), the Cedar loader (MIP-SEAL-30), the canary configuration and list
// (MIP-PROTO-15–18) and the key register (MIP-PROTO-25, -26). The test names are the 12.2 CONF ids.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume } from './p2a/world.js';
import { caidProjection, actionDigest, CaidError } from '../src/issuer/caid.js';
import { loadPolicySet, PolicyLoadError } from '../src/issuer/policy-loader.js';
import { validateAdapterConfig, ConfigError } from '../src/store/soft/config.js';
import { KeyRegister, RegisterError } from '../src/issuer/key-register.js';
import { IssuerError } from '../src/issuer/issuer.js';

const FRAME = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'create_issue', arguments: { repo: 'o/r', title: 'x' } } };
const PROFILE = { actionType: 'issue.create', target: 'github:o/r', targetSource: 'governing_profile' };

test('MIP-CONF-105: CAID projection with the fixed mapping profile: tool, args, action_type, target, the method in omitted_source_fields; the action_digest is byte-identical', () => {
  const before = actionDigest(FRAME);
  const { projection, actionDigest: after } = caidProjection(FRAME, PROFILE);
  assert.equal(projection.tool, 'create_issue');
  assert.deepEqual(projection.args, FRAME.params.arguments);
  assert.equal(projection.action_type, 'issue.create');
  assert.equal(projection.target, 'github:o/r');
  assert.deepEqual(projection.omitted_source_fields.map((f) => f.path), ['/method']);
  assert.ok(projection.omitted_source_fields[0].reason.length > 0);
  assert.deepEqual(after, before);
});

test('MIP-CONF-135: building the CAID projection changes its own action_digest: error', () => {
  const frame = structuredClone(FRAME);
  const mutating = (f) => { f.params.arguments.title = 'changed'; return {}; };
  assert.throws(() => caidProjection(frame, PROFILE, mutating), (e) => e instanceof CaidError && e.code === 'E_ACTION_DIGEST_CHANGED');
});

test('MIP-CONF-136: the target derived from routing metadata: the projection is rejected', () => {
  for (const src of ['routing_metadata', 'host', '_meta']) {
    assert.throws(() => caidProjection(FRAME, { ...PROFILE, targetSource: src }), (e) => e.code === 'E_TARGET_ROUTING');
  }
});

test('MIP-CONF-197: policy with a time field from the closed list of MIP-SEAL-30 (a): the loader rejects it on the JSON AST', () => {
  for (const f of ['time', 'now', 'timestamp', 'current_time', 'request_time']) {
    assert.throws(() => loadPolicySet(`permit(principal, action, resource) when { context.${f} > 0 };`), (e) => e instanceof PolicyLoadError && e.code === 'E_SEAL30_NONDETERMINISTIC', f);
  }
  assert.throws(() => loadPolicySet('permit(principal, action, resource) when { context has time };'), (e) => e.code === 'E_SEAL30_NONDETERMINISTIC');
  // the text does not decide: "context.time" in a comment or a string literal is not forbidden
  assert.ok(loadPolicySet('// context.time\npermit(principal, action, resource) when { context.size < 10 && context.note == "context.time" };'));
});

test('MIP-CONF-371: policy with an entity reference outside the request entity list, or with a template slot: the loader rejects it on the JSON AST', () => {
  assert.throws(() => loadPolicySet('permit(principal == User::"alice", action, resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal, action, resource) when { resource in Org::"x" };'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal == ?principal, action, resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal, action, resource in ?resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.ok(loadPolicySet('permit(principal == Workload::"spiffe://riftseal.test/workload/wl-test-1", action, resource in Target::"github:o/r");'));
});

test('MIP-CONF-372: policy-set level reference to another policy or to itself (template, template link): the loader rejects it', () => {
  const tpl = 'permit(principal == ?principal, action, resource);';
  assert.throws(() => loadPolicySet({ staticPolicies: 'permit(principal, action, resource);', templates: { t0: tpl }, templateLinks: [] }), (e) => e.code === 'E_SEAL30_REFERENCE');
  assert.throws(() => loadPolicySet({ staticPolicies: '', templates: { t0: tpl }, templateLinks: [{ templateId: 't0', newId: 'l0', values: { '?principal': { type: 'Workload', id: 'w' } } }] }), (e) => e.code === 'E_SEAL30_REFERENCE');
  assert.ok(loadPolicySet({ staticPolicies: 'permit(principal, action, resource);' }));
});

test('MIP-CONF-373: policy with a permit that allows the same scope as a forbid: the loader rejects it as an intent error', () => {
  const scope = '(principal, action == Action::"MUTATE", resource in Target::"github:o/r")';
  assert.throws(() => loadPolicySet(`forbid${scope};\npermit${scope};`), (e) => e.code === 'E_SEAL30_PERMIT_OVERRIDE');
  assert.ok(loadPolicySet(`forbid${scope};\npermit(principal, action == Action::"READ", resource in Target::"github:o/r");`));
});

test('MIP-CONF-157: the canary hash reaches the consumer in a separate list or with a marker: the configuration is rejected', () => {
  const stores = [{ id: 's1', invariant: 'jti', writable: true, backend: 'soft', mode: 'observe' }];
  assert.equal(validateAdapterConfig({ adapter: 'broker', stores, consumptionPoint: { targetScope: {} } }), true);
  for (const k of ['canary_list', 'canary_marker', 'hmac_key', 'blocklist']) {
    assert.throws(() => validateAdapterConfig({ adapter: 'broker', stores, consumptionPoint: { nested: { [k]: ['x'] } } }), (e) => e instanceof ConfigError && e.code === 'E_CANARY_CONFIG', k);
  }
});

test('MIP-CONF-158: canary blocklist with an already consumed jti: rejected', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  const r = await consume(w, p);
  assert.equal(r.result.state, 'COMMITTED');
  assert.throws(() => w.iss.updateCanary([s.digest]), (e) => e instanceof IssuerError && e.code === 'E_CANARY_CONSUMED');
  const unused = seal(w, { domain: 'github:o/decoy' });
  const out = w.iss.updateCanary([unused.digest]);
  assert.equal(out.listHash.length, 32);
});

test('MIP-CONF-164: compromised key closed with retire instead of revoke: the key register check rejects it', () => {
  const reg = new KeyRegister();
  const kid = new Uint8Array(32).fill(1);
  reg.add(kid, new Map());
  assert.throws(() => reg.apply({ op: 'retire', kid, reason: 'compromise', at: 10 }), (e) => e instanceof RegisterError && e.code === 'E_RETIRE_COMPROMISED');
  assert.throws(() => reg.apply({ op: 'revoke', kid, reason: 'rotation', at: 10 }), (e) => e.code === 'E_REVOKE_NOT_COMPROMISE');
  reg.apply({ op: 'revoke', kid, reason: 'compromise', at: 10 });
  assert.equal(reg.entries()[0].get('compromised_at'), 10);
});
