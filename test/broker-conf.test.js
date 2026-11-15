// P5a: conformance/broker-conf.v1.json (component: broker, mcp) is derivable from MIP 1.2ao 12.9, every id has a test whose
// name starts with the 12.2 id (or a verifier bundle), plus the 12.5 interop vector (MIP-CONF-308).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { brokerConf, brokerConfText } from '../src/fixtures/broker-conf.js';
import { canonicalBytes } from '../src/jcs.js';
import { mcpActionDigest } from '../src/broker/canonical.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');

test('conformance/broker-conf.v1.json is derivable from MIP 1.2ao 12.9 by rule area (21 broker, 28 mcp, 1 interop)', () => {
  assert.equal(read('conformance/broker-conf.v1.json'), brokerConfText());
  assert.deepEqual(brokerConf().counts, { broker: 21, mcp: 28, interop: 1, verifier_bundle: 2 });
});

test('every broker-conf id has a test whose name starts with the 12.2 id, or the verifier bundle measures it', () => {
  const names = new Set();
  for (const f of readdirSync(new URL('test/', ROOT)).filter((x) => x.endsWith('.test.js'))) {
    for (const m of read(`test/${f}`).matchAll(/test\('(MIP-CONF-\d+)/g)) names.add(m[1]);
  }
  const verifier = new Set(JSON.parse(read('conformance/verifier-conf.v1.json')).ids);
  const d = brokerConf();
  const all = [...d.broker, ...d.mcp, ...d.interop];
  assert.deepEqual(all.filter((e) => !names.has(e.id) && !(e.verifier_bundle && verifier.has(e.id))).map((e) => e.id), []);
});

test('MIP-CONF-308: interop vector labelled "not CAID": the sha256(JCS(...)) digest of the {tool, args} material for the 6 inputs; the own action_digest is independent of it', () => {
  const v = JSON.parse(read('conformance/external/emilia-tool-call-binding.v1.json'));
  assert.equal(v['@version'], 'EP-TOOL-CALL-BINDING-v1');
  assert.deepEqual(v.vectors.map((x) => x.id), ['simple-payment', 'empty-args', 'nested-object', 'unicode-and-key-order', 'numeric-forms', 'null-and-bool']);
  const sha = createHash('sha256').update(read('conformance/external/emilia-tool-call-binding.v1.json')).digest('hex');
  assert.equal(sha, 'b9a8d70431a348e1a2e147719c48268430bfc8f083d8a11cc2f3a722bdef50ce', 'the vendored file is the bytes of commit 00fa00a7');
  for (const x of v.vectors) {
    const got = createHash('sha256').update(canonicalBytes({ tool: x.tool, args: x.args }, { integersOnly: false })).digest('hex');
    assert.equal(`${x.base_action}:sha256:${got}`, x.expected_caid, x.id);
    if (Object.values(x.args).every((a) => typeof a !== 'number' || Number.isSafeInteger(a))) {
      const own = Buffer.from(mcpActionDigest({ method: 'tools/call', name: x.tool, arguments: x.args })).toString('hex');
      assert.notEqual(own, got, `${x.id}: the own action_digest (JCS({method, name, arguments}) + 2.2 prefix) is independent`);
    }
  }
});
