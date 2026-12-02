// Covers: no CONF row; mip-window-1b (MIP 1.2at U-207, U-208, the Grok review of mip-window-1): the issued-Permit book
// (src/issuer/permit-book.js) carries what the issuer's single-use guard and the MIP-UI-2 count budget need across a restart: the
// activated bit and, for an interactive Permit, its task and pattern. The restart is a second issuer (a new world with the same
// fixture keys) restored from the same book file, the way the hosted runtime restores it (restoreIssuedPermits).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { xltWorld, sealMaterials, renderOf, PATTERN } from './p5b/xlt-world.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';
import { issue, M } from './p2a/world.js';
import { PermitBook, restoreIssuedPermits } from '../src/issuer/permit-book.js';
import { openPermit } from '../src/issuer/activation.js';
import { LEEWAY } from '../src/issuer/constants.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** A world whose issuer writes the book at `file` (restored from it first, as after a restart). */
function bookWorld(file, o) {
  const w = xltWorld(o);
  const book = new PermitBook({ file, openPermit: (b) => openPermit(w.iss, b), signer: w.iss.signer, now: w.now, leeway: LEEWAY });
  book.save();
  w.iss.config = { ...w.iss.config, permitBook: book };
  restoreIssuedPermits(w.iss, book, { recordOf: () => null, storeId: 'exec-store-1' });
  return { w, book };
}

test('mip-window-1b (Grok 2, U-207) the MIP-UI-2 count budget survives a restart with the issued-Permit book: count_limit 1 reached, the issuer restored from the book refuses the next request of the same task and pattern (E_BUDGET); another task is not counted', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-permit-book-'));
  try {
    const file = join(dir, 'issued-permits.json');
    const patterns = [new Map([...PATTERN, ['count_limit', 1]])];
    const it = M([['pattern', 'ui-confirm'], ['kind', 'dialog']]);
    const a = bookWorld(file, { patterns });
    const mk = (w, i) => sealMaterials(w, [MATERIALS.transfer], { domain: `book:${i}`, reversibility: 'exact' });
    const s1 = mk(a.w, 1);
    const p1 = issue(a.w, s1, { displayDigest: renderOf(a.w, s1).displayDigest, approvals: [], interactive: it, taskId: 'task-book' });
    assert.ok(p1.payload, p1.rejection?.message);
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).entries[hex(p1.payload.get(7))].interactive, { task_id: 'task-book', pattern: 'ui-confirm' });
    // the restart: a second issuer from the same book
    const b = bookWorld(file, { patterns });
    assert.equal(b.w.iss.permits.size, 1, 'the Permit is kept');
    const s2 = mk(b.w, 2);
    const r2 = issue(b.w, s2, { displayDigest: renderOf(b.w, s2).displayDigest, approvals: [], interactive: it, taskId: 'task-book' });
    assert.equal(r2.rejection?.code, 'E_BUDGET', r2.rejection?.message ?? 'issued');
    const s3 = mk(b.w, 3);
    assert.ok(issue(b.w, s3, { displayDigest: renderOf(b.w, s3).displayDigest, approvals: [], interactive: it, taskId: 'task-other' }).payload, 'another task has its own count');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('mip-window-1b (Grok 1, U-208) the book\'s activated bit: markActivated writes it; the restored Permit is activated by the bit alone (no store record), and by a store record alone (an earlier book without the bit)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-permit-book-'));
  try {
    const file = join(dir, 'issued-permits.json');
    const it = M([['pattern', 'ui-confirm'], ['kind', 'dialog']]);
    const a = bookWorld(file, { patterns: [PATTERN] });
    const s1 = sealMaterials(a.w, [MATERIALS.transfer], { domain: 'act:1', reversibility: 'exact' });
    const p1 = issue(a.w, s1, { displayDigest: renderOf(a.w, s1).displayDigest, approvals: [], interactive: it, taskId: 'task-act' });
    assert.ok(p1.payload, p1.rejection?.message);
    const jti = hex(p1.payload.get(7));
    assert.equal(JSON.parse(readFileSync(file, 'utf8')).entries[jti].activated, false);
    a.w.iss.markActivated(jti, { storeId: 'exec-store-1', writerEpoch: 1 });
    assert.equal(JSON.parse(readFileSync(file, 'utf8')).entries[jti].activated, true, 'written by markActivated');
    const b = bookWorld(file, { patterns: [PATTERN] });
    assert.equal(b.w.iss.permits.get(jti).activated, true, 'the bit alone');
    // an entry without the bit (as the book of mip-window-1 wrote it): a store record activates it
    const c = xltWorld({ patterns: [PATTERN] });
    const book = new PermitBook({ file, openPermit: (x) => openPermit(c.iss, x), signer: c.iss.signer, now: c.now, leeway: LEEWAY });
    restoreIssuedPermits(c.iss, { restored: () => book.restored().map((r) => ({ ...r, activated: false })) }, { recordOf: (j) => (hex(j) === jti ? new Map([['writer_epoch', 2]]) : null), storeId: 'exec-store-1' });
    assert.equal(c.iss.permits.get(jti).activated, true, 'the store record alone');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
