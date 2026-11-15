// Covers: MIP-CONF-128, MIP-CONF-184, MIP-CONF-374, MIP-CONF-375, MIP-CONF-376, MIP-CONF-414.
// P11: the disjointness of the three policy classification tables (MIP-SEAL-18) at the policy loader and in the broker, the broker
// classifying from the disjoint tables (MIP-MCP-4), and the issuer refusing a Permit for an `effect_class: UNKNOWN` binding before
// the Cedar decision (MIP-OBJ-11). The 156 bundles' policy bytes are untouched: the fixture policy has empty tables.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, signAs, M } from './p2a/world.js';
import { PolicyLoadError } from '../src/issuer/policy-loader.js';
import { seal18Issues } from '../src/issuer/policy-tables.js';
import { Broker, BrokerError } from '../src/broker/broker.js';
import { classify } from '../src/broker/egress.js';
import { httpBinding } from '../src/executor/package.js';

const read = (host, route) => M([['host', host], ['method', 'GET'], ['route_template', route], ['params', M([])]]);
const inference = (host, route) => M([['host', host], ['provider', 'p'], ['region', 'eu'], ['model', 'm'], ['method', 'POST'], ['route_template', route], ['max_bytes', 1000]]);
const interactive = (host, route) => M([['name', `ix-${host}${route}`], ['count_limit', 3], ['task_seconds', 600], ['host', host], ['method', 'POST'], ['route_template', route]]);
const tables = (o) => (p) => { const c = new Map(p); for (const [k, v] of Object.entries(o)) c.set(k, v); return c; };

/** Loading the policy with the owner signature: PolicyLoadError E_POLICY_TABLES, and the broker does not accept it either. */
function rejects(o, cls) {
  const w = makeWorld();
  const policy = tables(o)(w.iss.policy.payload);
  assert.ok(seal18Issues(policy).some((x) => x.cls === cls), JSON.stringify(seal18Issues(policy)));
  assert.throws(() => w.iss.loadPolicy(signAs(w.K.owner, 'policy', policy)), (e) => e instanceof PolicyLoadError && e.code === 'E_POLICY_TABLES' && /MIP-SEAL-18/.test(e.message));
  assert.throws(() => new Broker({ policy }), (e) => e instanceof BrokerError && e.code === 'E_POLICY_TABLES');
  assert.equal(w.iss.policy.payload.get('read_operations').length, 0, 'the previous policy stays loaded');
}

test('MIP-CONF-184: one (host, route template) in both the `read_operations` and the `inference_allowlist` table; the loader rejects it', () => {
  rejects({ read_operations: [read('api.example', '/v1/x')], inference_allowlist: [inference('api.example', '/v1/x')] }, 'read_inference');
});

test('MIP-CONF-374: one (host, route template) in both the `read_operations` and the interactive patterns table; rejected', () => {
  rejects({ read_operations: [read('api.github.com', '/repos/{owner}/{repo}/issues')], interactive_patterns: [interactive('api.github.com', '/repos/{owner}/{repo}/issues')] }, 'read_interactive');
});

test('MIP-CONF-375: one (host, route template) in both the `inference_allowlist` and the interactive patterns table; rejected', () => {
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], interactive_patterns: [interactive('llm.example', '/v1/chat')] }, 'inference_interactive');
});

test('MIP-CONF-376: the model provider host in the interactive patterns table; rejected', () => {
  // with another route template too: the provider host may only be in the inference_allowlist
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], interactive_patterns: [interactive('llm.example', '/v1/files')] }, 'provider_host_interactive');
});

test('MIP-CONF-414: the model provider host only in the `read_operations` table; rejected', () => {
  // MIP 1.2aq U-159: the provider host also from the `model_provider_hosts` list of the policy (without an inference_allowlist entry)
  rejects({ model_provider_hosts: ['LLM.example'], read_operations: [read('llm.example', '/v1/models')] }, 'provider_host_read');
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], read_operations: [read('llm.example', '/v1/models')] }, 'provider_host_read');
  // control: next to another host of the list the read_operations row stays
  const w = makeWorld();
  const ok = tables({ model_provider_hosts: ['llm.example'], read_operations: [read('api.github.com', '/repos/{owner}/{repo}')] })(w.iss.policy.payload);
  assert.deepEqual(seal18Issues(ok), []);
  w.iss.loadPolicy(signAs(w.K.owner, 'policy', ok));
  assert.deepEqual(w.iss.policy.payload.get('model_provider_hosts'), ['llm.example']);
});

test('P11 (MIP-SEAL-18, MIP-MCP-4): with disjoint tables the policy loads, and the broker classifies from the three tables', () => {
  const w = makeWorld();
  const policy = tables({
    read_operations: [read('api.github.com', '/repos/{owner}/{repo}')], inference_allowlist: [inference('llm.example', '/v1/chat')],
    interactive_patterns: [interactive('api.github.com', '/repos/{owner}/{repo}/issues')],
  })(w.iss.policy.payload);
  assert.deepEqual(seal18Issues(policy), []);
  w.iss.loadPolicy(signAs(w.K.owner, 'policy', policy));
  assert.equal(w.iss.policy.payload.get('read_operations').length, 1);
  const b = new Broker({ policy });
  assert.deepEqual([
    classify(b.policy, { host: 'api.github.com', method: 'GET', path: '/repos/o/r' }),
    classify(b.policy, { host: 'llm.example', method: 'POST', path: '/v1/chat' }),
    classify(b.policy, { host: 'api.github.com', method: 'POST', path: '/repos/o/r/issues' }),
    classify(b.policy, { host: 'api.github.com', method: 'DELETE', path: '/repos/o/r' }),
  ], ['read', 'inference', 'interactive', null]);
});

test('MIP-CONF-128: `effect_class: UNKNOWN` binding; no Permit can be issued', () => {
  const w = makeWorld();
  // the fixture Cedar policy allows everything (permit(principal, action, resource)): the rejection comes before the decision, independent of it
  assert.match(w.iss.policy.cedarText, /permit\(principal, action, resource\)/);
  const unknown = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r', effectClass: 'UNKNOWN' });
  const r = issue(w, seal(w, { bindings: [unknown] }));
  assert.ok(r.rejection, 'no Permit');
  assert.deepEqual([r.rejection.code, r.rejection.fieldPath], ['E_POLICY_DENIED', 'package.bindings[0].effect_class']);
  assert.match(r.rejection.hint, /MIP-OBJ-11/);
  assert.ok(issue(w, seal(w)).bytes, 'a MUTATE binding can be issued in the same setup');
});
