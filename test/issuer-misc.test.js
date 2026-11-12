// P2a, kibocsátó: a CAID-vetület (MIP-OBJ-30–32), a Cedar-betöltő (MIP-SEAL-30), a kanári-konfiguráció és -lista
// (MIP-PROTO-15–18) és a kulcsregiszter (MIP-PROTO-25, -26). A tesztnevek a 12.2 CONF-azonosítói.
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

test('MIP-CONF-105: CAID-vetület a rögzített mapping profile-lal: tool, args, action_type, target, a method az omitted_source_fields-ben; az action_digest bájtra változatlan', () => {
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

test('MIP-CONF-135: a CAID-vetület képzése megváltoztatja a saját action_digestet: hiba', () => {
  const frame = structuredClone(FRAME);
  const mutating = (f) => { f.params.arguments.title = 'changed'; return {}; };
  assert.throws(() => caidProjection(frame, PROFILE, mutating), (e) => e instanceof CaidError && e.code === 'E_ACTION_DIGEST_CHANGED');
});

test('MIP-CONF-136: a target az útválasztási metaadatból származtatva: a vetület elutasítva', () => {
  for (const src of ['routing_metadata', 'host', '_meta']) {
    assert.throws(() => caidProjection(FRAME, { ...PROFILE, targetSource: src }), (e) => e.code === 'E_TARGET_ROUTING');
  }
});

test('MIP-CONF-197: policy a MIP-SEAL-30 (a) zárt listájának időmezőjével: a betöltő a JSON-AST-on elutasítja', () => {
  for (const f of ['time', 'now', 'timestamp', 'current_time', 'request_time']) {
    assert.throws(() => loadPolicySet(`permit(principal, action, resource) when { context.${f} > 0 };`), (e) => e instanceof PolicyLoadError && e.code === 'E_SEAL30_NONDETERMINISTIC', f);
  }
  assert.throws(() => loadPolicySet('permit(principal, action, resource) when { context has time };'), (e) => e.code === 'E_SEAL30_NONDETERMINISTIC');
  // a szöveg nem dönt: a kommentben vagy szövegliterálban álló „context.time” nem tiltott
  assert.ok(loadPolicySet('// context.time\npermit(principal, action, resource) when { context.size < 10 && context.note == "context.time" };'));
});

test('MIP-CONF-371: policy a kérés entity-listáján kívüli entity-hivatkozással, illetve template slottal: a betöltő a JSON-AST-on elutasítja', () => {
  assert.throws(() => loadPolicySet('permit(principal == User::"alice", action, resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal, action, resource) when { resource in Org::"x" };'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal == ?principal, action, resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.throws(() => loadPolicySet('permit(principal, action, resource in ?resource);'), (e) => e.code === 'E_SEAL30_EXTERNAL_ENTITY');
  assert.ok(loadPolicySet('permit(principal == Workload::"spiffe://riftseal.test/workload/wl-test-1", action, resource in Target::"github:o/r");'));
});

test('MIP-CONF-372: policy-set szintű hivatkozás más policyra vagy önmagára (template, template-link): a betöltő elutasítja', () => {
  const tpl = 'permit(principal == ?principal, action, resource);';
  assert.throws(() => loadPolicySet({ staticPolicies: 'permit(principal, action, resource);', templates: { t0: tpl }, templateLinks: [] }), (e) => e.code === 'E_SEAL30_REFERENCE');
  assert.throws(() => loadPolicySet({ staticPolicies: '', templates: { t0: tpl }, templateLinks: [{ templateId: 't0', newId: 'l0', values: { '?principal': { type: 'Workload', id: 'w' } } }] }), (e) => e.code === 'E_SEAL30_REFERENCE');
  assert.ok(loadPolicySet({ staticPolicies: 'permit(principal, action, resource);' }));
});

test('MIP-CONF-373: policy permit-tel, amely egy forbid-dal azonos hatókört enged: a betöltő szándék-hibaként elutasítja', () => {
  const scope = '(principal, action == Action::"MUTATE", resource in Target::"github:o/r")';
  assert.throws(() => loadPolicySet(`forbid${scope};\npermit${scope};`), (e) => e.code === 'E_SEAL30_PERMIT_OVERRIDE');
  assert.ok(loadPolicySet(`forbid${scope};\npermit(principal, action == Action::"READ", resource in Target::"github:o/r");`));
});

test('MIP-CONF-157: a kanári-hash a fogyasztónál külön listában vagy jelöléssel érkezik: a konfiguráció elutasítva', () => {
  const stores = [{ id: 's1', invariant: 'jti', writable: true, backend: 'soft', mode: 'observe' }];
  assert.equal(validateAdapterConfig({ adapter: 'broker', stores, consumptionPoint: { targetScope: {} } }), true);
  for (const k of ['canary_list', 'canary_marker', 'hmac_key', 'blocklist']) {
    assert.throws(() => validateAdapterConfig({ adapter: 'broker', stores, consumptionPoint: { nested: { [k]: ['x'] } } }), (e) => e instanceof ConfigError && e.code === 'E_CANARY_CONFIG', k);
  }
});

test('MIP-CONF-158: kanári-blokklista már elfogyasztott jti-vel: elutasítva', async () => {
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

test('MIP-CONF-164: kompromittált kulcs retire-rel lezárva revoke helyett: a kulcsregiszter-ellenőrzés elutasítja', () => {
  const reg = new KeyRegister();
  const kid = new Uint8Array(32).fill(1);
  reg.add(kid, new Map());
  assert.throws(() => reg.apply({ op: 'retire', kid, reason: 'compromise', at: 10 }), (e) => e instanceof RegisterError && e.code === 'E_RETIRE_COMPROMISED');
  assert.throws(() => reg.apply({ op: 'revoke', kid, reason: 'rotation', at: 10 }), (e) => e.code === 'E_REVOKE_NOT_COMPROMISE');
  reg.apply({ op: 'revoke', kid, reason: 'compromise', at: 10 });
  assert.equal(reg.entries()[0].get('compromised_at'), 10);
});
