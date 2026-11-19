// Covers: MIP-CONF-407 (MIP-VER-12, MIP 1.2as U-182, consumption point); the outcome of the consume record is the executor's
// observation (MIP-OBJ-39): REQUEST_DISPATCHED only after the send began, an approved request that was not sent is
// APPROVED_REQUEST, and a result without an observed outcome is UNCERTAIN (RECONCILING, the MIP-WIRE-8 otherwise branch).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume } from './p2a/world.js';

/** One consumption with `effect`; returns the consume result and the stored record. */
async function run(effect, domain) {
  const w = makeWorld();
  const p = issue(w, seal(w, { domain }));
  assert.ok(p.payload, p.rejection?.message);
  const r = (await consume(w, p, { effect })).result;
  return { r, rec: w.store.recordOf(p.payload.get(7)) };
}

test('MIP-CONF-407: an approved request the executor did not send is never REQUEST_DISPATCHED: rejected before the send it is APPROVED_REQUEST, and a result without an observed outcome is UNCERTAIN (RECONCILING), not taken from the decision', async () => {
  // control: the send began and the executor observed it
  const sent = await run(async () => ({ outcome: 'REQUEST_DISPATCHED' }), 'github:o/r#sent');
  assert.equal(sent.r.state, 'COMMITTED');
  assert.equal(sent.rec.get('outcome'), 'REQUEST_DISPATCHED');
  // rejected before the send (not dispatched): APPROVED_REQUEST
  const notSent = await run(async () => ({ rejected: true, reason: 'diff_mismatch' }), 'github:o/r#not-sent');
  assert.equal(notSent.r.state, 'REJECTED');
  assert.equal(notSent.rec.get('outcome'), 'APPROVED_REQUEST');
  // the effect reports no outcome: before U-182 this was COMMITTED with the store default REQUEST_DISPATCHED
  for (const [label, out] of [['empty result', {}], ['APPROVED_REQUEST on a success path', { outcome: 'APPROVED_REQUEST' }], ['unknown outcome', { outcome: 'SENT' }]]) {
    const x = await run(async () => out, `github:o/r#${label.replace(/\W+/g, '-')}`);
    assert.equal(x.r.state, 'RECONCILING', label);
    assert.equal(x.r.outcome, 'UNCERTAIN', label);
    assert.equal(x.r.reason, 'no_observed_outcome', label);
    assert.equal(x.rec.get('state'), 'RECONCILING', label);
    assert.equal(x.rec.get('outcome'), 'UNCERTAIN', label);
    assert.notEqual(x.rec.get('outcome'), 'REQUEST_DISPATCHED', label);
  }
});
