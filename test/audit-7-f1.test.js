// audit-7-f1 (MIP 1.2at U-217): the git OID conversions without a length, each behind the one 40-hex gate (src/git-oid.js): the
// submodule OID of the tree encoding, the git material's parent_oid, the agent's parent and tree OIDs, and the observer's group head
// (the receipt's new tip), at its entry, at the observations file's read and at the receipt. Another form than 40 lowercase hex
// characters (a SHA-256 repository's 64) is refused before it is turned into bytes, with the code the branch gives.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OID_HEX, OID_REASON, isOid, oidBytes } from '../src/git-oid.js';
import { OID } from '../src/git-hook/git.js';
import { fetchTree, treeSha256, TreeError } from '../src/executor/github-hook/tree.js';
import { materialDigest, bindingFor } from '../src/xlt/material.js';
import { XltError } from '../src/xlt/registry.js';
import { TransitionObserver } from '../src/executor/github-hook/observer.js';
import { readObservations } from '../src/executor/github-hook/observer-state.js';
import { HostedReceiptError } from '../src/executor/github-hook/receipt.js';
import { githubWorld, writeHostedReceipt, SCOPE } from './p3/github-world.js';
import { deployment, treeDir, inProcessRequest } from './p5/agent-deployment.js';
import { boundedAfter } from './bounded-after.js';

const OID64 = 'ab'.repeat(32); // a SHA-256 repository's OID: 64 hex characters
const OID40 = 'cd'.repeat(20);
const code = (fn) => { try { fn(); } catch (e) { return [e.constructor.name, e.code ?? null, e.message.includes(OID_REASON)]; } return null; };

test('audit-7-f1 (U-217) the one gate: src/git-oid.js is the 40-hex regex of audit-7 (the hook\'s OID is the same object), 40 lowercase hex is 20 bytes, every other form (64 hex, 40 upper case, 39, a non-string) is null', () => {
  assert.equal(OID, OID_HEX);
  assert.deepEqual(OID_HEX.source, '^[0-9a-f]{40}$');
  assert.equal(oidBytes(OID40).length, 20);
  assert.deepEqual([OID64, OID40.toUpperCase(), OID40.slice(1), 40, null].map((h) => [isOid(h), oidBytes(h)]), Array(5).fill([false, null]));
});

test('audit-7-f1 (U-217, MIP-GIT-9) tree.js: a submodule entry whose sha is 64 hex is no encodable tree: TreeError, not transient (the hosted check\'s tree read and the issuer\'s give no Permit and no SEALED tree), before the bytes; a 40-hex one is the 20-byte value', async () => {
  const app = (sha) => ({ call: async (method, path) => (path.includes('/git/trees/') ? { status: 200, body: { truncated: false, tree: [{ path: 'lib', mode: '160000', type: 'commit', sha }] } } : { status: 404, body: null }) });
  let e = null;
  try { await fetchTree(app(OID64), { owner: 'o', repo: 'r' }, OID40); } catch (x) { e = x; }
  assert.deepEqual([e instanceof TreeError, e?.transient, e?.message.includes(OID_REASON), e?.message.startsWith('submodule lib: ')], [true, false, true, true]);
  const ok = await fetchTree(app(OID40), { owner: 'o', repo: 'r' }, OID40);
  assert.deepEqual([ok[0].oid.length, Buffer.from(ok[0].oid).toString('hex')], [20, OID40]);
  assert.equal(treeSha256(ok).length, 32);
});

test('audit-7-f1 (U-217, MIP-XLT-10) material.js: a git material whose parent_oid is 64 hex is E_MATERIAL_MISMATCH (the render\'s code for a material that is no preimage of the action_digest), in materialDigest and in bindingFor; 40 hex gives the digest', () => {
  const m = (parent) => ({ repository_id: 42, ref: 'refs/heads/main', parent_oid: parent, tree_sha256: 'ef'.repeat(32), changes: [] });
  assert.deepEqual(code(() => materialDigest('git', m(OID64))), ['XltError', 'E_MATERIAL_MISMATCH', true]);
  assert.deepEqual(code(() => bindingFor('git', m(OID64), { form: 'request', domain: 'github:o/r' })), ['XltError', 'E_MATERIAL_MISMATCH', true]);
  assert.ok(new XltError('E_MATERIAL_MISMATCH', 'x') instanceof Error);
  assert.equal(materialDigest('git', m(OID40)).length, 32);
});

test('audit-7-f1 (U-217, MIP-OBJ-23) observer.js: an entry with a 64-hex group head writes no observation (E_NEW_TIP_OID, the hosted receipt\'s code for the new tip); the observations file\'s read takes no entry whose head is not 40 hex (its jti named, the line in the log); a 40-hex head is taken', async () => {
  const gw = await githubWorld();
  const dir = mkdtempSync(join(tmpdir(), 'rs-a7f1-obs-'));
  try {
    const file = join(dir, 'observations.json');
    const log = [];
    const obs = new TransitionObserver({ app: gw.gh.check, scope: SCOPE, cp: gw.cp, writeReceipt: (x) => writeHostedReceipt(gw, x), now: gw.now, windowS: 600, file, log: (l) => log.push(l) });
    const entry = { jti: '11'.repeat(16), head: OID64, base: OID40, permitBytes: new Uint8Array([0xa0]), prCount: 1, inventory: 'clean', checkRunId: 1, startedAt: gw.now() };
    let e = null;
    try { obs.add(entry); } catch (x) { e = x; }
    assert.deepEqual([e instanceof HostedReceiptError, e?.code, e?.message.includes(OID_REASON)], [true, 'E_NEW_TIP_OID', true]);
    assert.deepEqual([obs.byHead(OID64), existsSync(file)], [null, false], 'no observation, no file');
    // the file's read: a hand-made file with one entry of each form
    const good = { jti: '22'.repeat(16), head: OID40, base: OID40, permit: 'a0', phase: 'observing' };
    writeFileSync(file, JSON.stringify([{ ...good, jti: entry.jti, head: OID64 }, good]));
    const f = readObservations(file);
    assert.deepEqual([f.state, f.list.map((x) => x.jti), f.dropped], ['ok', [good.jti], [entry.jti]]);
    assert.equal(readFileSync(file, 'utf8').includes(OID64), true, 'the read writes nothing');
    new TransitionObserver({ app: gw.gh.check, scope: SCOPE, cp: gw.cp, writeReceipt: () => null, now: gw.now, windowS: 600, file, log: (l) => log.push(l) }).load();
    assert.ok(log.some((l) => l.includes(`E_NEW_TIP_OID: the entry of ${entry.jti}`) && l.includes(OID_REASON)), log.join('\n'));
    assert.equal(readFileSync(file, 'utf8').includes(OID64), false, 'the load saves the pending observations, without the entry it did not take');
  } finally { rmSync(dir, { recursive: true, force: true }); await gw.close(); }
});

test('audit-7-f1 (U-217) agent/request.js: a protected ref whose OID GitHub answers as 64 hex, and a tree GitHub creates with a 64-hex OID, are refused (AgentError, exit 1, the OID named) before the package is sealed, before the approval request and before the Permit request and the prepare (the conversions of request.js 400, 433 and 443)', async () => {
  const got = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const out = {};
    const main = gw.mock.ref('refs/heads/main');
    // (1) the parent: the protected ref read
    gw.mock.setRef('refs/heads/main', OID64);
    const a = await inProcessRequest(gw, m, { tree, statePath });
    gw.mock.setRef('refs/heads/main', main);
    out.parent = [a.ok, a.error?.name, a.error?.exit, /^the protected ref: a git OID is not 40 lowercase hex/.test(a.error?.message ?? ''), /^approval request /m.test(a.out), /^permit: /m.test(a.out)];
    // (2) the tree OID GitHub answers for the created tree
    const createTree = gw.mock.createTree;
    gw.mock.createTree = (x) => { const [status] = createTree.call(gw.mock, x); return [status, { sha: OID64 }]; };
    const b = await inProcessRequest(gw, m, { tree, statePath });
    gw.mock.createTree = createTree;
    out.tree = [b.ok, b.error?.name, b.error?.exit, /^the tree GitHub created: a git OID is not 40 lowercase hex/.test(b.error?.message ?? ''), /^approval request /m.test(b.out), /^permit: /m.test(b.out)];
    rmSync(tree, { recursive: true, force: true });
    return out;
  });
  const refused = [false, 'AgentError', 1, true, false, false];
  assert.deepEqual({ parent: got.parent, tree: got.tree }, { parent: refused, tree: refused });
});

// the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
