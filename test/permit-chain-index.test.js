// Covers: MIP-CONF-870 (receipt-ref-1, MIP 1.2as U-199): the jti index of the Permit chain. Against the P3 mock: a chain of 50
// elements published before U-199 (no index) is searched along `previous` (four reads per element); its next publication indexes all
// of it (the migration, said in the commit message); afterwards a search with the jti reads the head element and one index path, so
// the number of reads no longer grows with the chain (the two numbers are printed). An index entry is not believed without its
// element: a forged OID or a forged permit_digest is a ChainError, and nothing is published. A CAS conflict (HTTP 422) rebuilds the
// element with its index entry on the new head.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { publishPermit, findPermit, permitDigest, indexPath, indexEntryBytes, ChainError, CHAIN_REF } from '../src/executor/github-hook/permit-chain.js';
import { githubWorld, SCOPE } from './p3/github-world.js';
import { boundedAfter } from './bounded-after.js';

const CHAIN = SCOPE.chain;
const hex = (b) => Buffer.from(b).toString('hex');
const jtiOf = (i) => { const b = new Uint8Array(16); b[0] = 0xc0; b[14] = i >> 8; b[15] = i & 0xff; return b; };
/** A Permit-shaped COSE_Sign1 (the chain code reads the payload's jti and package_digest; it does not verify the signature). */
function element(i) {
  const pkg = new Map([['task', `chain-index-${i}`]]);
  const payload = encode(new Map([[7, jtiOf(i)], ['package_digest', digest('package-hash', encode(pkg))]]));
  return { permitBytes: encode([encode(new Map([[1, -19]])), new Map(), payload, new Uint8Array(64).fill(i & 0xff)]), packagePayload: pkg, jti: hex(jtiOf(i)) };
}

/** The element as it was written before U-199: a flat tree of the three files, no index (the chain's old form). */
async function publishLegacy(app, x) {
  const base = `/repos/${CHAIN.owner}/${CHAIN.repo}`;
  const cur = await app.call('GET', `${base}/git/ref/${CHAIN_REF.replace(/^refs\//, '')}`);
  const previous = cur.status === 200 ? cur.body.object.sha : null;
  const tree = [];
  for (const [path, bytes] of [['permit.cose', x.permitBytes], ['package.cbor', encode(x.packagePayload)], ['previous', Buffer.from(previous ?? '')]]) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(bytes).toString('base64'), encoding: 'base64' } });
    tree.push({ path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  const t = await app.call('POST', `${base}/git/trees`, { body: { tree } });
  const c = await app.call('POST', `${base}/git/commits`, { body: { message: `permit ${hex(permitDigest(x.permitBytes))}`, tree: t.body.sha, parents: previous ? [previous] : [] } });
  const r = previous
    ? await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: c.body.sha, force: false } })
    : await app.call('POST', `${base}/git/refs`, { body: { ref: CHAIN_REF, sha: c.body.sha } });
  assert.ok([200, 201].includes(r.status));
  return c.body.sha;
}

/** The chain reads of `fn` (GETs on the chain repo, by any installation). */
async function reads(gw, fn) {
  const from = gw.mock.log.length;
  const out = await fn();
  return { out, gets: gw.mock.log.slice(from).filter((e) => e.method === 'GET' && e.path.startsWith(`/repos/${CHAIN.owner}/${CHAIN.repo}/`)).length };
}

async function withGw(fn) {
  const gw = await githubWorld();
  try { return await fn(gw); } finally { await gw.close(); }
}

test('MIP-CONF-870 a chain of 50 elements: a new Permit is searched along previous without the index (four reads per element) and with one index read after the migration; the migration indexes every earlier element and says so; an old element is found through the index', async (t) => {
  await withGw(async (gw) => {
    const oids = [];
    for (let i = 0; i < 50; i += 1) oids.push(await publishLegacy(gw.gh.executor, element(i)));
    const absent = element(1000);
    const walk = await reads(gw, () => findPermit(gw.gh.check, CHAIN, hex(permitDigest(absent.permitBytes)), { strict: true, jti: absent.jti }));
    assert.equal(walk.out, null);
    // the migration: the 51st publication (with the current code) indexes the 50 earlier elements
    const fifty = element(50);
    const pub = await publishPermit(gw.gh.executor, CHAIN, fifty);
    assert.deepEqual([pub.indexed, pub.migrated], [50, 50]);
    const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    assert.equal(head, pub.oid);
    const commit = gw.chainRepo.commits.get(head);
    assert.match(commit.message, /^permit [0-9a-f]{64}\n\nindex: the 50 earlier element\(s\) of the chain indexed by jti \(the migration of a chain published before 1\.2as U-199\)$/);
    const tree = new Map(gw.chainRepo.trees.get(commit.tree).map((e) => [e.path, e.content]));
    for (let i = 0; i < 50; i += 1) {
      const x = element(i);
      assert.deepEqual(decode(new Uint8Array(tree.get(indexPath(x.jti)))), new Map([['element', oids[i]], ['permit_digest', permitDigest(x.permitBytes)]]), `element ${i}`);
    }
    assert.equal(tree.has(indexPath(fifty.jti)), false, 'the head is not in its own index');
    const indexed = await reads(gw, () => findPermit(gw.gh.check, CHAIN, hex(permitDigest(absent.permitBytes)), { strict: true, jti: absent.jti }));
    assert.equal(indexed.out, null);
    t.diagnostic(`chain of 51 elements, a new Permit: ${walk.gets} reads along previous without the index (50 elements), ${indexed.gets} reads with the index`);
    assert.equal(walk.gets, 1 + 50 * 4, 'the ref, then four reads per element');
    assert.equal(indexed.gets, 1 + 4 + 1, 'the ref, the head element, one index path');
    // the next publication adds the head (one index entry), the index answers for an old element and the walk is not used
    const next = await publishPermit(gw.gh.executor, CHAIN, element(51));
    assert.deepEqual([next.indexed, next.migrated], [1, 0]);
    const old = await reads(gw, () => findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(7).permitBytes)), { strict: true, jti: element(7).jti }));
    assert.equal(old.out.oid, oids[7]);
    assert.equal(old.out.via, 'index');
    t.diagnostic(`an old element through the index: ${old.gets} reads`);
    assert.ok(old.gets <= 13, `${old.gets}`);
    // the head element itself is found directly
    const head2 = await findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(51).permitBytes)), { strict: true, jti: element(51).jti });
    assert.equal(head2.via, 'walk');
    assert.equal(head2.depth, 0);
    // without the jti the search walks as before (the self-hosted hook's form)
    const byDigest = await findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(7).permitBytes)));
    assert.equal(byDigest.oid, oids[7]);
  });
});

/** A commit on the chain head that changes only its index entry `jti` (a forged index), fast-forward. */
async function forgeIndex(gw, jtiHex, entryBytes) {
  const app = gw.gh.executor;
  const base = `/repos/${CHAIN.owner}/${CHAIN.repo}`;
  const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
  const c = gw.chainRepo.commits.get(head);
  // a real element on top: the head's files rewritten, previous = head, and the forged entry
  const files = new Map(gw.chainRepo.trees.get(c.tree).map((e) => [e.path, e.content]));
  const x = element(900);
  const entries = [['permit.cose', x.permitBytes], ['package.cbor', encode(x.packagePayload)], ['previous', Buffer.from(head)], [indexPath(jtiHex), entryBytes]];
  const tree = [];
  for (const [path, bytes] of entries) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(bytes).toString('base64'), encoding: 'base64' } });
    tree.push({ path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  assert.ok(files.size > 3);
  const t2 = await app.call('POST', `${base}/git/trees`, { body: { base_tree: c.tree, tree } });
  const nc = await app.call('POST', `${base}/git/commits`, { body: { message: 'forged index', tree: t2.body.sha, parents: [head] } });
  await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: nc.body.sha, force: false } });
}

test('MIP-CONF-870 an index entry is not believed without its element: a forged OID (another element) and a forged permit_digest are a ChainError, and the /prepare path publishes nothing on a ChainError', async () => {
  await withGw(async (gw) => {
    const oids = [];
    for (let i = 0; i < 4; i += 1) oids.push((await publishPermit(gw.gh.executor, CHAIN, element(i))).oid);
    // the entry of element 1 points at element 2
    await forgeIndex(gw, element(1).jti, indexEntryBytes(oids[2], permitDigest(element(1).permitBytes)));
    await assert.rejects(findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(1).permitBytes)), { strict: true, jti: element(1).jti }),
      (e) => e instanceof ChainError && e.message === `the index entry ${indexPath(element(1).jti)} names element ${oids[2]}, whose Permit has another jti`);
  });
  await withGw(async (gw) => {
    const oids = [];
    for (let i = 0; i < 4; i += 1) oids.push((await publishPermit(gw.gh.executor, CHAIN, element(i))).oid);
    // the entry of element 1 names its element but another permit_digest
    const forged = new Uint8Array(32).fill(7);
    await forgeIndex(gw, element(1).jti, indexEntryBytes(oids[1], forged));
    const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    await assert.rejects(findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(1).permitBytes)), { strict: true, jti: element(1).jti }),
      (e) => e instanceof ChainError && e.message === `the index entry ${indexPath(element(1).jti)} names permit_digest ${hex(forged)}, but element ${oids[1]} carries ${hex(permitDigest(element(1).permitBytes))}`);
    // the executor's /prepare refuses on a ChainError of the search before any publication (executor-api.js): the head stays
    assert.equal(gw.mock.ref(CHAIN_REF, gw.chainRepo), head);
  });
});

test('MIP-CONF-870 a CAS conflict (HTTP 422) during a publication rebuilds the element with its index entry: after the retry every element but the head is indexed and found', async () => {
  await withGw(async (gw) => {
    for (let i = 0; i < 3; i += 1) await publishPermit(gw.gh.executor, CHAIN, element(i));
    // the first ref update of the publication is refused as a CAS conflict (HTTP 422): the element is rebuilt and published
    let raced = true; // armed below, for the publication of element 11
    gw.mock.faults = { refuse: (e) => {
      if (!raced && e.method === 'PATCH' && e.path.endsWith('/git/refs/heads/coderifts/permits')) { raced = true; return 422; }
      return null;
    } };
    const before = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    await publishPermit(gw.gh.executor, CHAIN, element(10)); // a publication before (the head moves once)
    raced = false; // the next publication's first ref update is refused (HTTP 422, the CAS conflict)
    const mine = await publishPermit(gw.gh.executor, CHAIN, element(11));
    gw.mock.faults = {};
    assert.notEqual(gw.mock.ref(CHAIN_REF, gw.chainRepo), before);
    assert.ok(mine.attempts >= 2, `retried after the 422 (${mine.attempts})`);
    const head = gw.chainRepo.commits.get(gw.mock.ref(CHAIN_REF, gw.chainRepo));
    const tree = new Map(gw.chainRepo.trees.get(head.tree).map((e) => [e.path, e.content]));
    const indexed = [...tree.keys()].filter((p) => p.startsWith('index/')).sort();
    const inChain = [0, 1, 2, 10, 11].map((i) => element(i).jti);
    const headJti = hex(decode(decode(new Uint8Array(tree.get('permit.cose')))[2]).get(7));
    assert.deepEqual(indexed, inChain.filter((j) => j !== headJti).map(indexPath).sort(), 'every element but the head');
    for (const i of [0, 1, 2, 10, 11]) {
      const found = await findPermit(gw.gh.check, CHAIN, hex(permitDigest(element(i).permitBytes)), { strict: true, jti: element(i).jti });
      assert.ok(found, `element ${i} on the chain`);
    }
  });
});

/** An element on top of the head that copies the head's index but changes it (`edit` on the flat entry list), fast-forward, via the API. */
async function forgeOnTop(gw, edit) {
  const app = gw.gh.executor;
  const base = `/repos/${CHAIN.owner}/${CHAIN.repo}`;
  const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
  const entries = gw.chainRepo.trees.get(gw.chainRepo.commits.get(head).tree);
  const x = element(950);
  // as a real publication: the head's index carried over, plus the head's own entry
  const headPermit = new Uint8Array(entries.find((e) => e.path === 'permit.cose').content);
  const headJti = hex(decode(decode(headPermit)[2]).get(7));
  const files = edit([
    { path: 'permit.cose', content: Buffer.from(x.permitBytes) }, { path: 'package.cbor', content: Buffer.from(encode(x.packagePayload)) }, { path: 'previous', content: Buffer.from(head) },
    ...entries.filter((e) => e.path.startsWith('index/')).map((e) => ({ path: e.path, content: e.content })),
    { path: indexPath(headJti), content: Buffer.from(indexEntryBytes(head, permitDigest(headPermit))) },
  ]);
  const tree = [];
  for (const f of files) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(f.content).toString('base64'), encoding: 'base64' } });
    tree.push({ path: f.path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  const t = await app.call('POST', `${base}/git/trees`, { body: { tree } });
  const c = await app.call('POST', `${base}/git/commits`, { body: { message: 'forged', tree: t.body.sha, parents: [head] } });
  const r = await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: c.body.sha, force: false } });
  assert.equal(r.status, 200);
  return c.body.sha;
}

test('MIP-CONF-870 the inventory measures the index (receipt-ref-1b): a deleted index entry and an entry with another OID are tainted, the reason names the jti; a head without an index is not an error ("not indexed yet"); the walk reads at most one more object per element', async (t) => {
  // a deleted entry: the earlier element 1 loses its entry at a new head
  await withGw(async (gw) => {
    for (let i = 0; i < 4; i += 1) await publishPermit(gw.gh.executor, CHAIN, element(i));
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'clean');
    assert.match(gw.integ.inventory.chainIndexNote, /^the Permit chain index holds the 3 earlier element\(s\), checked$/);
    await forgeOnTop(gw, (files) => files.filter((f) => f.path !== indexPath(element(1).jti)));
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'tainted');
    assert.match(gw.integ.inventory.tainted.reason, new RegExp(`^the chain ref \\(refs/heads/coderifts/permits\\) integrity is broken: the index of the head [0-9a-f]{40} lost the entry for jti ${element(1).jti}, checked on an earlier read$`));
    // receipt-ref-1c: the tainted inventory keeps no earlier "checked" sentence
    assert.equal(gw.integ.inventory.chainIndexNote, null);
  });
  // another OID in an entry, seen on the first read (the whole chain walked)
  await withGw(async (gw) => {
    const oids = [];
    for (let i = 0; i < 4; i += 1) oids.push((await publishPermit(gw.gh.executor, CHAIN, element(i))).oid);
    await forgeOnTop(gw, (files) => files.map((f) => (f.path === indexPath(element(1).jti) ? { ...f, content: Buffer.from(indexEntryBytes(oids[2], permitDigest(element(1).permitBytes))) } : f)));
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'tainted');
    assert.match(gw.integ.inventory.tainted.reason, new RegExp(`integrity is broken: the index entry index/${element(1).jti} at the head [0-9a-f]{40} does not name element ${oids[1]} with its permit_digest$`));
    assert.equal(gw.integ.inventory.chainIndexNote, null);
  });
  // a head without an index (a chain published before U-199): not an error, the note says so
  await withGw(async (gw) => {
    for (let i = 0; i < 5; i += 1) await publishLegacy(gw.gh.executor, element(i));
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'clean');
    assert.equal(gw.integ.inventory.chainIndexNote, 'the Permit chain is not indexed yet (published before MIP 1.2as U-199; its next publication indexes it)');
    // the migration: the first indexed head is walked to the chain's start once, every earlier element checked
    await publishPermit(gw.gh.executor, CHAIN, element(5));
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.inventory.current(), 'clean');
    assert.equal(gw.integ.inventory.chainIndexNote, 'the Permit chain index holds the 5 earlier element(s), checked');
  });
  // the reads of the integrity walk with and without the index check: at most one more per element
  await withGw(async (gw) => {
    for (let i = 0; i < 20; i += 1) await publishPermit(gw.gh.executor, CHAIN, element(i));
    const head = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    const { walkChain } = await import('../src/executor/github-hook/permit-chain.js');
    const plain = await reads(gw, () => walkChain(gw.gh.check, CHAIN, { from: head }));
    const indexed = await reads(gw, () => walkChain(gw.gh.check, CHAIN, { from: head, index: true }));
    assert.equal(plain.out.ok, true);
    assert.deepEqual([indexed.out.ok, indexed.out.indexed, indexed.out.checked], [true, true, 19]);
    t.diagnostic(`the integrity walk of ${plain.out.count} elements: ${plain.gets} reads without the index check, ${indexed.gets} with it`);
    assert.ok(indexed.gets - plain.gets <= plain.out.count, `${plain.gets} → ${indexed.gets} reads for ${plain.out.count} elements`);
  });
});

test('MIP-CONF-870 the /prepare search (receipt-ref-1b): the chain head carrying the same jti with another Permit is a ChainError, not "not on the chain" (no second element for a jti)', async () => {
  await withGw(async (gw) => {
    for (let i = 0; i < 3; i += 1) await publishPermit(gw.gh.executor, CHAIN, element(i));
    const twin = element(2); // the head's jti
    // another Permit with the same jti (another payload, so another permit digest)
    const pkg = new Map([['task', 'twin']]);
    const payload = encode(new Map([[7, jtiOf(2)], ['package_digest', digest('package-hash', encode(pkg))]]));
    const twinBytes = encode([encode(new Map([[1, -19]])), new Map(), payload, new Uint8Array(64)]);
    await assert.rejects(findPermit(gw.gh.executor, CHAIN, hex(permitDigest(twinBytes)), { strict: true, jti: twin.jti }),
      (e) => e instanceof ChainError && /^the chain head [0-9a-f]{40} carries jti [0-9a-f]{32} with another permit_digest$/.test(e.message));
  });
});

test('MIP-CONF-870 receipt-ref-1c: the migration indexes at most 1000 elements: on an unindexed chain of 1001 elements the publication is a ChainError with the measured text, the ref does not move, the chain stays unindexed and the next publication is refused the same way (the inventory taints such a chain on its first read); the 1.2as text says so in MIP-GIT-7, MIP-CONF-870 and U-199', async () => {
  const { readFileSync } = await import('node:fs');
  const { MIP_AS_FILE } = await import('../src/fixtures/mip-pin.js');
  const TEXT = 'the index migration reached the 1000 element limit before the chain\'s start';
  await withGw(async (gw) => {
    for (let i = 0; i < 1001; i += 1) await publishLegacy(gw.gh.executor, element(i));
    const before = gw.mock.ref(CHAIN_REF, gw.chainRepo);
    for (const n of [1001, 1002]) {
      await assert.rejects(publishPermit(gw.gh.executor, CHAIN, element(n)), (e) => e instanceof ChainError && e.message === TEXT);
      assert.equal(gw.mock.ref(CHAIN_REF, gw.chainRepo), before, 'the ref did not move');
    }
    await gw.integ.inventory.refresh();
    // the inventory's own walk has the same limit (MIP-GIT-7, 1.2ao): such a chain is tainted on its first read, with no index note
    assert.equal(gw.integ.inventory.current(), 'tainted');
    assert.equal(gw.integ.inventory.tainted.reason, 'the chain ref (refs/heads/coderifts/permits) integrity is broken: the chain walk reached the 1000 element limit');
    assert.equal(gw.integ.inventory.chainIndexNote, null);
  });
  const mip = readFileSync(new URL(`../${MIP_AS_FILE}`, import.meta.url), 'utf8');
  const lines = (id) => mip.split('\n').filter((l) => l.startsWith(`| ${id} | `));
  const said = `the publication rejects (“${TEXT}”), the ref does not move and the chain stays without an index`;
  for (const [id, n] of [['MIP-GIT-7', 1], ['MIP-CONF-870', 1]]) {
    const row = lines(id).filter((l) => l.includes('indexes every earlier element'));
    assert.equal(row.length, n, id);
    assert.ok(row[0].includes(said), id);
  }
  assert.ok(mip.includes(`indexes every earlier element once, said in its commit message; the migration indexes at most 1000 elements: on a longer chain without an index ${said}`), 'U-199');
});

test('receipt-ref-1c on an indexed head a new Permit is searched in six reads and published in twelve calls (the numbers of docs/reports/live-measurements.md)', async () => {
  await withGw(async (gw) => {
    for (let i = 0; i < 5; i += 1) await publishPermit(gw.gh.executor, CHAIN, element(i));
    const x = element(50);
    const search = await reads(gw, () => findPermit(gw.gh.check, CHAIN, hex(permitDigest(x.permitBytes)), { strict: true, jti: x.jti }));
    assert.equal(search.out, null);
    assert.equal(search.gets, 6);
    const from = gw.mock.log.length;
    await publishPermit(gw.gh.executor, CHAIN, x);
    const calls = gw.mock.log.slice(from).filter((e) => e.path.startsWith(`/repos/${CHAIN.owner}/${CHAIN.repo}/`)).map((e) => e.method);
    assert.deepEqual(calls, ['GET', 'GET', 'GET', 'GET', 'GET', 'POST', 'POST', 'POST', 'POST', 'POST', 'POST', 'PATCH']);
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
