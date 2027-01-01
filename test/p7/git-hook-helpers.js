// The helpers that test/git-hook.test.js, test/git-hook-2.test.js and test/git-hook-3.test.js share
// (the self-hosted git server hook path); release-085-prep: moved from the one file when it was split.
import assert from 'node:assert/strict';
import { hookWorld, refOf } from './hook-world.js';

export const hex = (b) => Buffer.from(b).toString('hex');
export const states = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti).map((r) => r.get('state'));
export const recordsOf = (hw, jti) => hw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === jti);
export const lastAudit = (hw) => hw.service.audit.at(-1);

export async function withWorld(o, fn) {
  const hw = await hookWorld(o);
  try { return await fn(hw); } finally { await hw.close(); }
}

/** Measures a rejected push: nonzero exit, the ref unchanged, and no store record for the jti. */
export async function rejectedWithoutConsumption(hw, p, r, kind) {
  assert.notEqual(r.code, 0, `the push is rejected: ${r.stderr}`);
  assert.equal(refOf(hw), p.parent, 'the ref is unchanged');
  assert.deepEqual(states(hw, p.jti), [], 'the jti was not consumed (no store record)');
  if (kind) assert.equal(lastAudit(hw).reason, kind);
  assert.match(r.stderr, /riftseal: push rejected/);
}
