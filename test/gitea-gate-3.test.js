// Covers: MIP-CONF-1046…MIP-CONF-1048 (tool-gate-1, MIP 1.2be, MIP-FORGE-4, MIP-FORGE-7, review-070): the Gitea gate's pending status
// sent again until its 201, the combined status read over its pages, and a record whose store record is COMMITTED after a stop, on the
// Gitea mock (test/p3/gitea-mock.js) and its world (test/p3/gitea-world.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { giteaDomain } from '../src/forge/gitea/service.js';
import { giteaWorld } from './p3/gitea-world.js';

const DOMAIN = (sha, n = 7) => giteaDomain({ host: 'gitea.test', owner: 'o', repo: 'r' }, n, sha);
const statesOf = (gw, sha) => (gw.mock.statuses.get(sha) ?? []).map((s) => s.status);
const kinds = (g) => g.alerts.map((a) => a.kind);

async function withWorld(o, fn) {
  const gw = giteaWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}
/** The mock answers 500 to a status POST of `state` while on() is true. */
function failing(gw, state, on) {
  const handle = gw.mock.handle.bind(gw.mock);
  const tried = { n: 0 };
  gw.mock.handle = (req) => { if (req.method === 'POST' && JSON.parse(req.body ?? '{}').state === state) { tried.n += 1; if (on()) return { status: 500, headers: {}, text: '{"message":"down"}' }; } return handle(req); };
  return tried;
}

test('MIP-CONF-1046 a pending status Gitea did not take is sent again at every tick until its 201, also while the approvers decide, and not after it; it is never sent once the record is decided, so no pending lands after a success or a failure (MIP-FORGE-4)', async () => {
  let ready = false;
  const approverApi = (inner) => ({ submit: (b) => inner().submit(b), take: async (id) => (ready ? inner().take(id) : { status: 200, json: { state: 'pending' } }) });
  const { fakeApprover } = await import('./p9/hook-world.js');
  let api = null;
  await withWorld({ approverApi: approverApi(() => api) }, async (gw) => {
    api = fakeApprover(gw);
    try {
      let down = true;
      const tried = failing(gw, 'pending', () => down);
      const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'p.txt': 'p\n' });
      // the decision's wait gives way to the tick
      gw.gate.sleep = () => new Promise((r) => { setTimeout(r, 1); });
      await gw.gate.webhook({ event: 'pull_request', payload: gw.mock.pullEvent(7, 'opened') });
      const until = async (fn) => { for (let i = 0; i < 2000 && !fn(); i += 1) await new Promise((r) => { setTimeout(r, 1); }); assert.ok(fn(), gw.lines.join('\n')); };
      await until(() => gw.gate.record(DOMAIN(head))?.package_digest && tried.n === 1);
      assert.equal(gw.gate.record(DOMAIN(head)).status_pending, undefined);
      const ticks = [];
      ticks.push(gw.gate.tick());
      await until(() => tried.n === 2);
      assert.deepEqual(statesOf(gw, head), []);
      down = false;
      ticks.push(gw.gate.tick());
      await until(() => statesOf(gw, head).length === 1);
      assert.ok(Number.isSafeInteger(gw.gate.record(DOMAIN(head)).status_pending));
      assert.equal(gw.gate.record(DOMAIN(head)).state, 'pending', 'sent while the approvers decide');
      ticks.push(gw.gate.tick());
      ready = true;
      await gw.gate.settled();
      await Promise.all(ticks);
      await gw.gate.tick();
      assert.equal(tried.n, 3);
      assert.deepEqual(statesOf(gw, head), ['pending', 'success']);
    } finally { ready = true; } // the wait for the decision ends, also when an assertion failed
  });
  // never taken before the decision: no pending after the success
  await withWorld({}, async (gw) => {
    let down = true;
    const tried = failing(gw, 'pending', () => down);
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'q.txt': 'q\n' });
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    assert.equal(gw.gate.record(DOMAIN(head)).state, 'dispatched', gw.lines.join('\n'));
    down = false;
    const n = tried.n;
    await gw.gate.tick();
    assert.equal(tried.n, n);
    assert.deepEqual(statesOf(gw, head), ['success']);
  });
});

test('MIP-CONF-1047 the combined status is read over its pages: a foreign creator of the context on a later page is found; a read that ends below the server\'s total_count is named on the record and in the log with what it read (MIP-FORGE-7, U-230)', async () => {
  const filled = async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 'r.txt': 'r\n' });
    for (let i = 0; i < 4; i += 1) gw.mock.foreignStatus(head, 'ci', `ci/${i}`);
    gw.mock.foreignStatus(head, 'dev');
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    return { head, rec: gw.gate.record(DOMAIN(head)) };
  };
  await withWorld({ mock: { statusPage: 2 } }, async (gw) => {
    const { rec } = await filled(gw);
    assert.equal(rec.state, 'dispatched');
    assert.equal(rec.status_creator, 'dev');
    assert.equal(rec.status_truncated, undefined);
    assert.deepEqual(kinds(gw.gate), ['gitea_context_foreign']);
  });
  await withWorld({ mock: { statusPage: 2, samePage: true } }, async (gw) => {
    const { head, rec } = await filled(gw);
    assert.equal(rec.state, 'dispatched');
    assert.equal(rec.status_truncated, '2 of total_count 7');
    assert.ok(gw.lines.some((l) => l.includes(`the combined status of ${head} was not read whole (2 of total_count 7)`)), gw.lines.join('\n'));
  });
});

test('MIP-CONF-1048 a stop after the store\'s COMMITTED and before the record\'s: the record is finished by the store\'s record: it goes on to the merge without a second status, without the status failure and without an alert, and its receipt is written after the merge; docs/gitea-gate.md says it (MIP-FORGE-4)', async () => {
  await withWorld({}, async (gw) => {
    const head = gw.mock.openPull(7, { 'README.md': 'hello\n', 's.txt': 's\n' });
    const store = gw.gate.store;
    const put = store.put.bind(store);
    let dead = false;
    store.put = (r) => { if (dead || r.state === 'dispatched') { dead = true; return r; } return put(r); };
    await gw.event('pull_request', gw.mock.pullEvent(7, 'opened'));
    const g = gw.restart();
    const rec = g.record(DOMAIN(head));
    assert.ok(['consuming', 'attempted'].includes(rec.state), rec.state);
    assert.equal(gw.cp.store.lastStateOf(new Uint8Array(Buffer.from(rec.jti, 'hex'))), 'COMMITTED');
    await g.tick();
    assert.equal(g.record(DOMAIN(head)).state, 'dispatched');
    assert.deepEqual(statesOf(gw, head), ['pending', 'success']);
    gw.mock.merge(7);
    await g.tick();
    assert.equal(g.record(DOMAIN(head)).state, 'receipted');
    assert.deepEqual(statesOf(gw, head), ['pending', 'success']);
    assert.deepEqual(kinds(g), []);
  });
  const doc = readFileSync(new URL('../docs/gitea-gate.md', import.meta.url), 'utf8').replace(/\s*\n\s*/g, ' ');
  assert.ok(doc.includes('a record whose store record is COMMITTED is finished: it goes on to the merge without a second status and without a `failure`'));
});
