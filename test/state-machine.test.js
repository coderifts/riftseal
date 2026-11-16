// Covers: MIP-CONF-137, MIP-CONF-152, MIP-CONF-399, MIP-CONF-400, MIP-CONF-422, MIP-CONF-470, MIP-CONF-691, MIP-CONF-725.
// P5c 2.1: every row of src/issuer/state-table.js (package MIP-OBJ-33, binding MIP-PROTO-13, consume record MIP-OBJ-26/34) is
// driven through the issuer and the soft store; a forbidden row must fail with the code the table names. MIP 1.2ap fix: the MIP-OBJ-45
// transition–code table in the MIP is measured against the code (identity). Since 1.2as the condition texts of the code are the
// English ones of the 1.2ar/1.2as table; the Hungarian 1.2ap/1.2aq table is generated from the frozen copy
// spec/mip/generator/frozen/state-table-1.2aq.js, which is measured against the 1.2ap table and against the code (same rows).
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { MIP_NEXT_FILE, MIP_AS_FILE } from '../src/fixtures/mip-pin.js';
import assert from 'node:assert/strict';
import { TRANSITIONS, BACKWARD } from '../src/issuer/state-table.js';
import { TRANSITIONS as FROZEN_12AQ } from '../spec/mip/generator/frozen/state-table-1.2aq.js';
import { makeWorld, makeStore, seal, issue, consume, anchor, approvals, signAs, M } from './p2a/world.js';
import { jti, pkg, attempt } from './p2a/store-helpers.js';
import { writeReceipt } from '../src/executor/stub.js';
import { bindingKey, bindingState } from '../src/issuer/bindings.js';

const hex = (b) => Buffer.from(b).toString('hex');
const receipt = (w, p) => writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: w.K.executor.privateKey, decision: 'approve' }).bytes;
const grace = (w) => w.iss.policy.payload.get('anchor_grace');
const statement = (w, d, iat) => signAs(w.K.def18, 'server-statement', M([[1, 'def18-test'], [6, iat], ['package_digest', d], ['binding_index', 0], ['transition_observed', false]]));
const packageState = (w, s) => w.iss.packages.get(hex(s.digest))?.state ?? [...w.iss.packages.values()].at(-1)?.state;
const codeOf = (fn) => { try { fn(); return null; } catch (e) { return e.code; } };

/** The binding of `s` rejected for `reason` and anchored; returns the Permit. */
async function rejected(w, s, reason, evidence = null) {
  const p = issue(w, s);
  assert.ok(p.payload, p.rejection?.message);
  const r = await consume(w, p, { effect: async () => ({ rejected: true, reason, evidence }) });
  assert.equal(r.result.state, 'REJECTED');
  assert.equal(anchor(w, w.store, { evidence: evidence ? [evidence] : [] }).accepted, true);
  return p;
}

/** One driver per table row: { code, to } as observed. */
const DRIVERS = {
  P1: async () => { const w = makeWorld(); const s = seal(w); const p = issue(w, s); return { code: p.rejection?.code ?? null, to: packageState(w, s) }; },
  P2: async () => {
    const w = makeWorld(); const p = issue(w, seal(w)); const r = await consume(w, p);
    return { code: r.result.activated ? null : r.result.reason, to: w.iss.permits.get(hex(p.payload.get(7))).activated ? 'PREPARED' : null };
  },
  P3: async () => {
    const w = makeWorld(); const s = seal(w); const p = issue(w, s); await consume(w, p);
    anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
    return { code: null, to: bindingState(w.iss, bindingKey(s.digest, 0)).committed ? 'COMMITTED' : null };
  },
  P4: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 }); const p = issue(w, s); await consume(w, p);
    anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
    w.clock.t = p.payload.get(4) + grace(w) + 1;
    return { code: issue(w, s).rejection?.code ?? null, to: null };
  },
  P5: async () => {
    const w = makeWorld(); const s = seal(w);
    const r = issue(w, s, { approvals: approvals(w, s.digest, { creds: ['approver1'], decision: 'veto' }) });
    return { code: null, to: packageState(w, s), rejection: r.rejection?.code };
  },
  P6: async () => {
    const w = makeWorld(); const s = seal(w);
    issue(w, s, { approvals: approvals(w, s.digest, { creds: ['approver1'], decision: 'veto' }) });
    return { code: issue(w, s).rejection?.code ?? null, to: null };
  },
  P7: async () => { const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 60 }); return { code: issue(w, s).rejection?.code ?? null, to: null }; },
  P10: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 3600 });
    assert.equal(issue(w, s, { approvals: [] }).rejection?.code, 'E_HUMAN_PENDING'); // the package is registered as SEALED
    w.clock.t = s.pkg.get('expires_at') - 10;
    const r = issue(w, s);
    return { code: r.rejection?.code ?? null, to: packageState(w, s) };
  },
  P8: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 });
    const st = statement(w, s.digest, w.now() + 60);
    await rejected(w, s, 'wire_mismatch', st);
    const again = issue(w, s);
    return { code: again.rejection?.code ?? null, to: again.payload ? 'SEALED' : null };
  },
  P9: async () => {
    const codes = [];
    for (const reason of ['cas_conflict', 'other']) {
      const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 });
      await rejected(w, s, reason);
      codes.push(issue(w, s).rejection?.code ?? null);
    }
    return { code: codes.every((c) => c === codes[0]) ? codes[0] : codes.join(','), to: null };
  },
  B1: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 }); await rejected(w, s, 'diff_mismatch');
    const storeLevel = attempt(w, { jti: jti(9), pkg: s.digest });
    return { code: issue(w, s).rejection?.code ?? null, to: null, storeLevel: storeLevel.reason };
  },
  B2: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 }); const p = await rejected(w, s, 'diff_mismatch');
    w.clock.t = p.payload.get(4) + grace(w) + 1;
    const again = issue(w, s);
    return { code: again.rejection?.code ?? null, to: again.payload ? 'ISSUED' : null };
  },
  B3: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 }); const p = issue(w, s);
    await consume(w, p, { effect: async () => ({ reconciling: true, reason: 'response_lost' }) });
    anchor(w, w.store);
    w.clock.t = p.payload.get(4) + grace(w) + 1;
    return { code: issue(w, s).rejection?.code ?? null, to: null };
  },
  B4: async () => {
    const w = makeWorld();
    attempt(w, { jti: jti(1), pkg: pkg(4), heldUntil: w.now() + 600 });
    const r = attempt(w, { jti: jti(2), pkg: pkg(4) });
    return { code: r.reason ?? null, to: `${r.state} ${r.reason}` };
  },
  B5: async () => {
    const w = makeWorld(); const s = seal(w); const p1 = issue(w, s);
    await consume(w, p1, { effect: async () => ({ reconciling: true }) });
    const p2 = issue(w, seal(w, { domain: 'github:o/r2' }));
    // jti2 on jti1's binding, at the store: REJECTED store_conflict, then anchoring revokes jti2
    attempt(w, { jti: p2.payload.get(7), pkg: s.digest });
    anchor(w, w.store);
    return { code: null, to: w.iss.revokedJtis.has(hex(p2.payload.get(7))) ? 'jti2 revoked' : null };
  },
  B6: async () => {
    const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 }); const p = issue(w, s); await consume(w, p);
    anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
    const fresh = makeStore(w, 'exec-store-2', 2);
    assert.equal(fresh.store.records.length, 0);
    w.clock.t = p.payload.get(4) + grace(w) + 3600;
    return { code: issue(w, s).rejection?.code ?? null, to: null };
  },
  R1: async () => { const w = makeWorld(); attempt(w); w.store.commit(jti(1), {}, w.lease); return { code: null, to: w.store.lastStateOf(jti(1)) }; },
  R2: async () => { const w = makeWorld(); attempt(w); w.store.reject(jti(1), { reason: 'diff_mismatch' }, w.lease); return { code: null, to: w.store.lastStateOf(jti(1)) }; },
  R3: async () => { const w = makeWorld(); attempt(w); w.store.reconcile(jti(1), w.lease); return { code: null, to: w.store.lastStateOf(jti(1)) }; },
  R4: async () => { const w = makeWorld(); attempt(w); w.store.commit(jti(1), {}, w.lease); return { code: codeOf(() => w.store.reject(jti(1), { reason: 'diff_mismatch' }, w.lease)), to: null }; },
  R5: async () => { const w = makeWorld(); attempt(w); w.store.reject(jti(1), { reason: 'diff_mismatch' }, w.lease); return { code: codeOf(() => w.store.commit(jti(1), {}, w.lease)), to: null }; },
  R6: async () => { const w = makeWorld(); attempt(w); w.store.reconcile(jti(1), w.lease); return { code: codeOf(() => w.store.resolveReconciling(jti(1), { humanResolution: false, committed: true }, w.lease)), to: null }; },
  R7: async () => {
    const w = makeWorld(); attempt(w); w.store.reconcile(jti(1), w.lease);
    w.store.resolveReconciling(jti(1), { humanResolution: true, committed: true }, w.lease);
    return { code: null, to: w.store.lastStateOf(jti(1)) };
  },
  R8: async () => { const w = makeWorld(); attempt(w); return { code: codeOf(() => attempt(w)), to: null }; },
};

async function run(id) {
  const t = TRANSITIONS.find((x) => x.id === id);
  const got = await DRIVERS[id]();
  if (t.allowed) {
    assert.equal(got.code, null, `${id} allowed, got ${got.code}`);
    assert.equal(got.to, t.to, `${id} reaches ${t.to}`);
  } else {
    assert.equal(got.code, t.code, `${id} forbidden with ${t.code}`);
    if (t.to) assert.equal(got.to, t.to, `${id} ends in ${t.to}`);
  }
  return got;
}

test('MIP-CONF-137: every forbidden transition of the state table rejected with its MIP code; the only backward transition is PREPARED → SEALED in the MIP-WIRE-8 case; a COMMITTED package cannot be activated again', async () => {
  assert.deepEqual(Object.keys(DRIVERS).sort(), TRANSITIONS.map((t) => t.id).sort(), 'every row has a driver');
  for (const t of TRANSITIONS) await run(t.id);
  assert.deepEqual(BACKWARD.map((t) => t.id), ['P8']);
  assert.ok(TRANSITIONS.filter((t) => !t.allowed).every((t) => ['E_BINDING_HELD', 'E_PRECONDITION_FAILED', 'E_EXPIRED', 'E_STATE', 'E_HUMAN_REQUIRED', 'E_REPLAY', 'store_conflict'].includes(t.code)));
});

test('MIP-CONF-152: after a veto the package is VETOED, and a Permit request creates no Permit (E_PRECONDITION_FAILED)', async () => {
  const v = await run('P5');
  assert.equal(v.rejection, 'E_PRECONDITION_FAILED');
  await run('P6');
});

test('MIP-CONF-399: after a proven MIP-WIRE-8 step back (wire_mismatch) a new Permit for the same package can be issued even before not_after + anchor_grace', async () => {
  await run('P8');
});

test('MIP-CONF-400: after a REJECTED record with another reason, no activation for the same package_digest before not_after + anchor_grace (no new Permit; the store-level attempt is store_conflict)', async () => {
  const r = await run('B1');
  assert.equal(r.storeLevel, 'store_conflict');
});

test('MIP-CONF-422: PREPARED → SEALED step back with another reason (cas_conflict, manual): rejected', async () => {
  await run('P9');
});

test('MIP-CONF-470: REJECTED record with another reason and no evidence, after not_after + anchor_grace with a new Permit (new jti) for the same package_digest: accepted', async () => {
  await run('B2');
});

test('MIP-CONF-691: jti2 fails with store_conflict, the issuer revokes it at anchoring, and a new Permit for the binding can be issued only after the holding jti is closed', async () => {
  await run('B4');
  await run('B5');
  const w = makeWorld(); const s = seal(w, { expiresAt: w.now() + 7200 });
  const p1 = issue(w, s);
  assert.equal(issue(w, s).rejection?.code, 'E_BINDING_HELD', 'a live holder blocks a second Permit');
  await consume(w, p1, { effect: async () => ({ rejected: true, reason: 'diff_mismatch' }) });
  anchor(w, w.store);
  w.clock.t = p1.payload.get(4) + grace(w) + 1;
  assert.ok(issue(w, s).payload, 'after the holder is closed and expired');
});

test('MIP-CONF-725: lost store, expired Permit, anchored COMMITTED binding: the issuer COMMITTED register decides the new Permit request, rejected', async () => {
  await run('B6');
});

const obj45 = (file, heading, machine, yes) => {
  const mip = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8').split('\n');
  const start = mip.findIndex((l) => l.startsWith(heading));
  assert.ok(start > 0, `${file} has the MIP-OBJ-45 table`);
  const rows = mip.slice(start + 4).filter((l, i, a) => a.slice(0, i + 1).every((x) => x.startsWith('| '))).map((l) => l.slice(2, -2).split(' | '));
  return rows.map(([id, m, from, event, to, allowed, code, rules]) => ({
    id, machine: machine[m], from, event, to: to === '—' ? null : to, allowed: allowed === yes, code: code === '—' ? null : code.replace(/^`|`$/g, ''), rules: rules.split(', '),
  }));
};
const plain = (table) => table.map((t) => ({ ...t, rules: [...t.rules] }));
const without = (table, keys) => table.map((t) => Object.fromEntries(Object.entries(t).filter(([k]) => !keys.includes(k))));

test('MIP 1.2ap fix (MIP-OBJ-45): the transition–code table of the MIP 1.2ap (24 rows) is identical row by row to the frozen Hungarian copy of the TRANSITIONS table (state, condition, new state, allowed, code, rules)', () => {
  const fromMip = obj45(MIP_NEXT_FILE, '**MIP-OBJ-45 átmenet–kód tábla**', { 'csomag (MIP-OBJ-33)': 'package', 'kötés (MIP-PROTO-13)': 'binding', 'fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34)': 'record' }, 'igen');
  assert.equal(fromMip.length, 24);
  assert.deepEqual(fromMip, plain(FROZEN_12AQ));
});

test('MIP 1.2as (MIP-OBJ-45): the English transition–code table of the MIP 1.2as (24 rows) is identical row by row to the TRANSITIONS table of the code; the frozen copy differs only in the condition texts', () => {
  const fromMip = obj45(MIP_AS_FILE, '**MIP-OBJ-45 transition–code table**', { 'package (MIP-OBJ-33)': 'package', 'binding (MIP-PROTO-13)': 'binding', 'consume record (MIP-OBJ-26, MIP-OBJ-34)': 'record' }, 'yes');
  assert.equal(fromMip.length, 24);
  assert.deepEqual(fromMip, plain(TRANSITIONS));
  const texts = ['from', 'event', 'to'];
  assert.deepEqual(without(plain(FROZEN_12AQ), texts), without(plain(TRANSITIONS), texts), 'id, machine, allowed, code and rules are unchanged');
  assert.deepEqual(FROZEN_12AQ.map((t) => t.to === null), TRANSITIONS.map((t) => t.to === null));
});
