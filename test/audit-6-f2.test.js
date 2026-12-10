// Covers: no new CONF row; audit-6-durability follow-up 2 (MIP 1.2at U-216, MIP-PROTO-33; the Grok review of audit-6, E and K): the
// retry count of the issued-Permit book never goes down (a smaller count is not written; a restart from an empty memory reads the
// larger one), and lease_queue_max (seconds, a field of the policy) bounds a lease's wait in the queue after the veto window: a
// lease not served by then leaves the queue and its package is refused by name (MIP-PROTO-1, MIP-PROTO-33).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PermitBook, restoreIssuedPermits } from '../src/issuer/permit-book.js';
import { openPermit } from '../src/issuer/activation.js';
import { LEEWAY } from '../src/issuer/constants.js';
import { makeWorld, seal, issue } from './p2a/world.js';

const withDir = (f) => { const dir = mkdtempSync(join(tmpdir(), 'rs-audit6f2-')); try { return f(dir); } finally { rmSync(dir, { recursive: true, force: true }); } };
const bookOf = (w, file) => new PermitBook({ file, openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY });

test('audit-6 follow-up 2 (U-216, MIP-PROTO-32) the retry count in the issued-Permit book never goes down: recordAttempt 3, then 2, keeps 3 in the book; a restart from an empty memory reads 3', () => withDir((dir) => {
  const file = join(dir, 'issued-permits.json');
  const w = makeWorld();
  const book = bookOf(w, file);
  book.save();
  book.recordAttempt('task-down', 3);
  book.recordAttempt('task-down', 2);
  const restarted = makeWorld();
  const reread = bookOf(restarted, file);
  const memoryBefore = restarted.iss.attempts.get('task-down') ?? null;
  restoreIssuedPermits(restarted.iss, reread, { recordOf: () => null, storeId: 'exec-store-1' });
  assert.deepEqual({ inMemory: book.counters.attempts.get('task-down'), inBook: reread.counters.attempts.get('task-down'), memoryBefore, restored: restarted.iss.attempts.get('task-down') },
    { inMemory: 3, inBook: 3, memoryBefore: null, restored: 3 });
}));

test('audit-6 follow-up 2 (MIP-PROTO-1, MIP-PROTO-33, U-216) lease_queue_max 60 s: a package behind a Permit that is not activated waits (E_HUMAN_PENDING) up to 60 s after the veto window; at 61 s its lease leaves the queue, the request is refused naming the wait (E_PRECONDITION_FAILED, reseal), and the audit names the lease by that reason; a package sealed after the first Permit\'s window is served', () => {
  const w = makeWorld();
  const c = w.iss.config;
  assert.deepEqual([c.vetoWindow, c.leaseQueueMax], [0, 60]);
  const p1 = issue(w, seal(w, { domain: 'queue:one' }));
  assert.ok(p1.payload, p1.rejection?.message);
  const s2 = seal(w, { domain: 'queue:one' });
  const t0 = w.clock.t;
  const at = (dt) => { w.clock.t = t0 + dt; const r = issue(w, s2).rejection; return r ? [r.code, r.hint ?? r.message] : ['issued']; };
  const got = { decided: at(0)[0], at60: at(60)[0] };
  const [code61, hint61] = at(61);
  got.at61 = [code61, /lease_queue_max \(60 s\)/.test(hint61)];
  got.afterWindow = at(p1.payload.get(4) + LEEWAY + 1 - t0)[0];
  got.audit = w.iss.audit.filter((a) => a.kind === 'lease_expired').map((a) => a.reason ?? 'permit_window');
  const s3 = seal(w, { domain: 'queue:one' });
  got.sealedAfter = issue(w, s3).rejection?.code ?? 'issued';
  assert.deepEqual(got, {
    decided: 'E_HUMAN_PENDING', at60: 'E_HUMAN_PENDING', at61: ['E_PRECONDITION_FAILED', true], afterWindow: 'E_PRECONDITION_FAILED',
    audit: ['lease_queue_max', 'permit_window'], sealedAfter: 'issued',
  });
});
