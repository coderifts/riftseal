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

/** A policy betöltése a tulajdonos aláírásával: PolicyLoadError E_POLICY_TABLES, és a broker sem fogadja el. */
function rejects(o, cls) {
  const w = makeWorld();
  const policy = tables(o)(w.iss.policy.payload);
  assert.ok(seal18Issues(policy).some((x) => x.cls === cls), JSON.stringify(seal18Issues(policy)));
  assert.throws(() => w.iss.loadPolicy(signAs(w.K.owner, 'policy', policy)), (e) => e instanceof PolicyLoadError && e.code === 'E_POLICY_TABLES' && /MIP-SEAL-18/.test(e.message));
  assert.throws(() => new Broker({ policy }), (e) => e instanceof BrokerError && e.code === 'E_POLICY_TABLES');
  assert.equal(w.iss.policy.payload.get('read_operations').length, 0, 'az előző policy marad betöltve');
}

test('MIP-CONF-184: egy (host, útvonal-sablon) a `read_operations` és az `inference_allowlist` táblában is; a betöltő elutasítja', () => {
  rejects({ read_operations: [read('api.example', '/v1/x')], inference_allowlist: [inference('api.example', '/v1/x')] }, 'read_inference');
});

test('MIP-CONF-374: egy (host, útvonal-sablon) a `read_operations` és az interaktív minták táblájában is; elutasítva', () => {
  rejects({ read_operations: [read('api.github.com', '/repos/{owner}/{repo}/issues')], interactive_patterns: [interactive('api.github.com', '/repos/{owner}/{repo}/issues')] }, 'read_interactive');
});

test('MIP-CONF-375: egy (host, útvonal-sablon) az `inference_allowlist` és az interaktív minták táblájában is; elutasítva', () => {
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], interactive_patterns: [interactive('llm.example', '/v1/chat')] }, 'inference_interactive');
});

test('MIP-CONF-376: a modell-szolgáltató hosztja az interaktív minták táblájában; elutasítva', () => {
  // más útvonal-sablonnal is: a szolgáltató hosztja csak az inference_allowlist-ben állhat
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], interactive_patterns: [interactive('llm.example', '/v1/files')] }, 'provider_host_interactive');
});

test('MIP-CONF-414: A modell-szolgáltató hosztja csak a `read_operations` táblában; elutasítva', () => {
  // MIP 1.2aq U-159: a szolgáltató hosztja a policy `model_provider_hosts` listájából is (inference_allowlist-bejegyzés nélkül)
  rejects({ model_provider_hosts: ['LLM.example'], read_operations: [read('llm.example', '/v1/models')] }, 'provider_host_read');
  rejects({ inference_allowlist: [inference('llm.example', '/v1/chat')], read_operations: [read('llm.example', '/v1/models')] }, 'provider_host_read');
  // kontroll: a lista más hosztja mellett a read_operations sora megmarad
  const w = makeWorld();
  const ok = tables({ model_provider_hosts: ['llm.example'], read_operations: [read('api.github.com', '/repos/{owner}/{repo}')] })(w.iss.policy.payload);
  assert.deepEqual(seal18Issues(ok), []);
  w.iss.loadPolicy(signAs(w.K.owner, 'policy', ok));
  assert.deepEqual(w.iss.policy.payload.get('model_provider_hosts'), ['llm.example']);
});

test('P11 (MIP-SEAL-18, MIP-MCP-4): diszjunkt táblákkal a policy betöltődik, és a broker a besorolást a három táblából végzi', () => {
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

test('MIP-CONF-128: `effect_class: UNKNOWN` kötés; Permit nem adható', () => {
  const w = makeWorld();
  // a fixture Cedar-policy mindent enged (permit(principal, action, resource)): az elutasítás a döntés előtt, tőle függetlenül
  assert.match(w.iss.policy.cedarText, /permit\(principal, action, resource\)/);
  const unknown = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r', effectClass: 'UNKNOWN' });
  const r = issue(w, seal(w, { bindings: [unknown] }));
  assert.ok(r.rejection, 'nincs Permit');
  assert.deepEqual([r.rejection.code, r.rejection.fieldPath], ['E_POLICY_DENIED', 'package.bindings[0].effect_class']);
  assert.match(r.rejection.hint, /MIP-OBJ-11/);
  assert.ok(issue(w, seal(w)).bytes, 'a MUTATE kötésre ugyanitt kiadható');
});
