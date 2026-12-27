// Covers: MIP-CONF-927…MIP-CONF-931 (t6b-sidecar, MIP 1.2ax MIP-PROTO-51, MIP-GIT-31): the evidence sidecar of the hosted receipt. In
// the hosted world (the P3 mock GitHub, the runtime from files through the command code): sidecar.cose in the receipt directory,
// verified under the executor key with the verifier's COSE reader (src/cose.js, unchanged), its payload against the receipt and
// evidence.json; its publication on the receipt ref beside the bundle, byte for byte, the summary line, and the consumer's reading path
// from the merge commit's second parent; once per jti; a failed publication (one sidecar_unpublished alert, the bundle path unchanged,
// the next poll publishes); and the takeover of a receipt directory, which publishes the sidecar written with it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, SCOPE } from './p3/github-world.js';
import { pem } from './p3/github-mock.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { decode } from '../src/cbor.js';
import { verify as coseVerify, CoseError } from '../src/cose.js';
import { digest } from '../src/digest.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { EVIDENCE_FILE } from '../src/issuer/github/runtime.js';
import { RECEIPT_REF, contentsBytes, publishSidecar, publishReceiptBundle, sidecarPath, sidecarUrl, receiptPath } from '../src/executor/github-hook/receipt-ref.js';
import { receiptRefLine, sidecarRefLine, SIDECAR_REF_MISSING } from '../src/executor/github-hook/observer.js';
import { EVIDENCE_FIELDS, SIDECAR_FILE, SIDECAR_FORMAT, SIDECAR_TYP, signSidecar } from '../src/executor/github-hook/sidecar.js';
import { permitTrailers } from '../src/executor/github-hook/trailers.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';

const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const STATUSES = { check: { statuses: 'read' } };
const CHAIN = SCOPE.chain;
const hex = (b) => Buffer.from(b).toString('hex');

const agent = (d) => issuerClient({ port: Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]), tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });

/** The Permit from the runtime's issuer, approved by the two approvers over the rendering (as t6a-evidence.test.js). */
async function permitPr(gw, d, svc, number) {
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
  const prep = preparePr(shim, { number, translators: [GIT] });
  const client = agent(d);
  const recs = []; let shown = null;
  for (const who of ['approver1', 'approver2']) {
    const r = await client.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    assert.equal(r.status, 200);
    const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce: r.body.get('nonce') });
    shown = a.displayDigest;
    recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce: r.body.get('nonce'), iat: gw.now() }));
  }
  prep.req.set('approvals', recs);
  prep.req.set('display_digest', shown);
  const res = await client.call('POST', '/v1/permit', prep.req);
  assert.equal(res.status, 200, `Permit: ${res.body?.get?.('code')} ${res.body?.get?.('hint')}`);
  return { shim, pr: finishPr(shim, prep, res.body.get('permit')) };
}

/** PR → the reading check → merge group → COMMITTED; the result, the PR and the merge group head. */
async function consume(gw, d, svc, number) {
  const { shim, pr } = await permitPr(gw, d, svc, number);
  assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true, 'the reading check');
  const head = mergeGroup(gw, pr);
  const merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body);
  return { result: merged.result, pr, head };
}

/** The deployment after its first start and the owner's re-attestation. */
async function ready(gw) {
  const d = await deployment(gw);
  const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
  assert.equal(first.code, 2, first.err);
  reattest(gw, d);
  return d;
}

const receiptDirs = (d) => readdirSync(d.receiptDir).filter((n) => /^[0-9]{8}-[0-9a-f]{64}$/.test(n)).sort();
const fileOf = (d, name, f) => new Uint8Array(readFileSync(join(d.receiptDir, name, f)));
const sidecarAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'sidecar_unpublished');
const chainRepo = (gw) => gw.mock.repos.get(`${CHAIN.owner}/${CHAIN.repo}`);
const refHead = (gw) => chainRepo(gw).refs.get(RECEIPT_REF) ?? null;
const commitsOnRef = (gw) => { const out = []; for (let c = refHead(gw); c; c = chainRepo(gw).commits.get(c).parents[0]) out.push(c); return out; };
const summaryOf = (gw, h) => [...gw.mock.repo.checkRuns.values()].find((r) => r.head_sha === h && r.name === 'riftseal');

/** A decoded CBOR value as JSON (a map as an object, a bstr as hex), to compare with evidence.json. */
const asJson = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, asJson(x)])) : Array.isArray(v) ? v.map(asJson) : v instanceof Uint8Array ? hex(v) : v);

/** The consumer's GET of a file on the receipt ref (the executor App's read of the Permit repository). */
async function readOnRef(gw, path) {
  const r = await gw.gh.executor.call('GET', `/repos/${CHAIN.owner}/${CHAIN.repo}/contents/${path}`, { query: { ref: RECEIPT_REF.replace(/^refs\/heads\//, '') } });
  assert.equal(r.status, 200, `${path}: HTTP ${r.status}`);
  return contentsBytes(r.body);
}

/** One consumption in a served runtime; `during({ svc, gw, d, got })` runs before the serve ends. */
async function served(o, during = async () => {}, faults = undefined) {
  const gw = await githubWorld({ policy: PINNED_POLICY, permissions: STATUSES });
  let d = null;
  try {
    d = await ready(gw);
    if (o.refuse) gw.mock.faults = { ...(gw.mock.faults ?? {}), refuse: o.refuse };
    let got = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      got = await consume(gw, d, svc, o.number);
      assert.equal(got.result.state, 'COMMITTED');
      await during({ svc, gw, d, got });
    }, faults);
    assert.equal(run.code, 0, run.err);
    return await o.then({ gw, d, got, run });
  } finally { d?.cleanup(); await gw.close(); }
}

test('MIP-CONF-927 the evidence sidecar: sidecar.cose in the receipt directory verifies under the executor key with the verifier\'s COSE reader (typ application/vnd.riftseal.sidecar.v1+cbor, protected {1, 4, 16}, no spec version); its payload is the receipt\'s jti, receipt-core digest and receipt_seq and the fields of evidence.json; the receipt and bundle.cbor do not name it', async () => {
  await served({ number: 71, then: async ({ gw, d }) => {
    const [name] = receiptDirs(d);
    const bytes = fileOf(d, name, SIDECAR_FILE);
    const executor = createPublicKey(gw.K.executor.privateKey);
    const v = coseVerify(bytes, executor, { expectedTyp: SIDECAR_TYP });
    const receiptCose = decode(fileOf(d, name, 'receipt.cose'));
    const receipt = decode(receiptCose[2]);
    const receiptHeader = decode(receiptCose[0]);
    assert.deepEqual([v.alg, v.typ, v.specVersion], [receiptHeader.get(1), SIDECAR_TYP, null], 'the receipt\'s alg, the sidecar typ, no spec version');
    assert.deepEqual([...decode(decode(bytes)[0]).keys()], [1, 4, 16]);
    assert.deepEqual(Buffer.from(v.kid), Buffer.from(receiptHeader.get(4)), 'the executor key that signed the receipt');
    assert.equal(decode(bytes)[1].size, 0, 'an empty unprotected header');
    const p = decode(v.payload);
    assert.deepEqual([...p.keys()].sort(), ['format', 'jti', 'receipt_core_digest', 'receipt_seq', ...EVIDENCE_FIELDS].sort());
    assert.equal(p.get('format'), SIDECAR_FORMAT);
    assert.deepEqual(Buffer.from(p.get('jti')), Buffer.from(receipt.get('permit_ref').get('jti')));
    const core = digest('receipt-core', receiptCose[2]);
    assert.deepEqual(Buffer.from(p.get('receipt_core_digest')), Buffer.from(core));
    const cs = decode(decode(fileOf(d, name, 'countersignature.cose'))[2]);
    assert.deepEqual(Buffer.from(p.get('receipt_core_digest')), Buffer.from(cs.get('receipt_core_digest')), 'the digest the countersignature covers');
    assert.equal(p.get('receipt_seq'), receipt.get('receipt_seq'));
    const ev = JSON.parse(readFileSync(join(d.receiptDir, name, EVIDENCE_FILE), 'utf8'));
    assert.deepEqual(Object.fromEntries(EVIDENCE_FIELDS.map((k) => [k, asJson(p.get(k))])), ev, 'every evidence field with its name and value');
    // the payload is deterministic CBOR: a fresh signature over the same evidence carries the same payload bytes
    const again = coseVerify(signSidecar({ jti: p.get('jti'), receiptPayloadBytes: receiptCose[2], receiptSeq: p.get('receipt_seq'), evidence: ev }, gw.K.executor.privateKey), executor, { expectedTyp: SIDECAR_TYP });
    assert.deepEqual(Buffer.from(again.payload), Buffer.from(v.payload));
    // another key does not verify it
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey;
    assert.throws(() => coseVerify(bytes, other, { expectedTyp: SIDECAR_TYP }), (e) => e instanceof CoseError && e.code === 'E_KID');
    // one way: the receipt and the one-file bundle do not name the sidecar
    assert.equal(JSON.stringify(asJson(receipt)).includes('sidecar'), false);
    const bundleNames = [...decode(fileOf(d, name, 'bundle.cbor')).keys()];
    assert.equal(bundleNames.some((n) => n.includes('sidecar')), false, bundleNames.join(', '));
    assert.deepEqual(sidecarAlerts(d), []);
  } });
});

test('MIP-CONF-928 the sidecar on the receipt ref: receipts/<jti>/sidecar.cose is byte for byte the receipt directory\'s, in the commit after the bundle\'s; the summary names its URL after the bundle\'s; the consumer reaches it from the CodeRifts-Permit trailer of the merge commit\'s second parent', async () => {
  await served({ number: 72, then: async ({ gw, d, got }) => {
    const [name] = receiptDirs(d);
    const jti = hex(decode(decode(fileOf(d, name, 'receipt.cose'))[2]).get('permit_ref').get('jti'));
    // the consumer's path: the merge commit's second parent (the PR head) and its trailer
    const merge = gw.mock.repo.commits.get(got.head);
    const prHead = gw.mock.repo.commits.get(merge.parents[1]);
    const t = permitTrailers(prHead.message);
    assert.equal(t.ok, true, t.reason);
    assert.equal(t.jti, jti);
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(t.jti))), Buffer.from(fileOf(d, name, SIDECAR_FILE)), 'the published sidecar');
    assert.deepEqual(Buffer.from(await readOnRef(gw, receiptPath(t.jti))), Buffer.from(fileOf(d, name, 'bundle.cbor')), 'the bundle beside it');
    // append-only: the sidecar's commit on top of the bundle's, a single parent; the tree keeps the bundle
    const [sideCommit, bundleCommit] = commitsOnRef(gw);
    assert.deepEqual(chainRepo(gw).commits.get(sideCommit).parents, [bundleCommit]);
    assert.equal(chainRepo(gw).commits.get(sideCommit).message, `sidecar ${jti}\n\nsidecar.cose sha256 ${createHash('sha256').update(fileOf(d, name, SIDECAR_FILE)).digest('hex')}`);
    assert.deepEqual(chainRepo(gw).trees.get(chainRepo(gw).commits.get(sideCommit).tree).map((e) => e.path).sort(), [receiptPath(jti), sidecarPath(jti)]);
    // the summary: the bundle's line, then the sidecar's
    const lines = summaryOf(gw, got.head).output.summary.split('\n');
    const at = lines.findIndex((l) => l.startsWith(`Receipt bundle on ${RECEIPT_REF}: `));
    assert.equal(lines[at], receiptRefLine(`https://github.com/${CHAIN.owner}/${CHAIN.repo}/blob/${bundleCommit}/${receiptPath(jti)}`));
    assert.equal(lines[at + 1], sidecarRefLine(sidecarUrl(CHAIN, sideCommit, jti)));
    assert.equal(summaryOf(gw, got.head).conclusion, 'success');
  } });
});

test('MIP-CONF-929 once per jti: the same sidecar bytes again add no commit and name the commit that carries them; other sidecar bytes for that jti add no commit, the published sidecar stands', async () => {
  const gw = await githubWorld({});
  try {
    const J = 'c3'.repeat(16);
    const X = new Uint8Array([0xa1, 0x01, 0x01]); const Y = new Uint8Array([0xa1, 0x01, 0x02]);
    const a = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: X });
    assert.deepEqual([a.existing, a.path, a.url], [false, sidecarPath(J), sidecarUrl(CHAIN, a.commit, J)]);
    const tip = refHead(gw);
    const again = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: X });
    assert.deepEqual([again.existing, again.commit, again.differs], [true, a.commit, undefined]);
    const other = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: Y });
    assert.deepEqual([other.existing, other.commit, other.differs], [true, a.commit, true]);
    assert.equal(refHead(gw), tip, 'no commit');
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(J))), Buffer.from(X), 'the published sidecar stands');
    // the bundle of the jti is its own entry: it appends, the sidecar stays
    const b = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: J, bytes: Y });
    assert.equal(b.existing, false);
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(J))), Buffer.from(X));
  } finally { await gw.close(); }
});

test('MIP-CONF-930 a failed publication of the sidecar: one sidecar_unpublished alert for the jti, the bundle published, the summary with the fixed sentence; the next poll publishes the same bytes, with no second receipt, bundle commit or alert', async () => {
  let refusals = 1;
  const refuse = (entry) => {
    if (refusals > 0 && entry.method === 'GET' && /\/contents\/receipts\/[0-9a-f]{32}\/sidecar\.cose$/.test(entry.path)) { refusals -= 1; return 502; }
    return null;
  };
  let first = null;
  await served({ number: 73, refuse, then: async ({ gw, d, got, run }) => {
    const [name] = receiptDirs(d);
    assert.equal(receiptDirs(d).length, 1, 'one receipt');
    const jti = hex(decode(decode(fileOf(d, name, 'receipt.cose'))[2]).get('permit_ref').get('jti'));
    // before the poll: the bundle published, the sidecar not (the fixed sentence beside the bundle's URL)
    assert.ok(first.includes(SIDECAR_REF_MISSING), first.join('\n'));
    assert.ok(first.some((l) => l.startsWith(`Receipt bundle on ${RECEIPT_REF}: `)));
    const alerts = sidecarAlerts(d);
    assert.equal(alerts.length, 1, 'one alert');
    assert.deepEqual([alerts[0].detail.jti, alerts[0].detail.cause], [jti, 'HTTP 502']);
    // after the poll: published, the same bytes; the bundle's commit is the one below it (no second bundle commit)
    const commits = commitsOnRef(gw);
    assert.equal(commits.length, 2, 'the bundle commit and the sidecar commit');
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(jti))), Buffer.from(fileOf(d, name, SIDECAR_FILE)));
    const lines = summaryOf(gw, got.head).output.summary.split('\n');
    assert.ok(lines.includes(sidecarRefLine(sidecarUrl(CHAIN, commits[0], jti))) && !lines.includes(SIDECAR_REF_MISSING));
    assert.match(run.err, /the evidence sidecar of [0-9a-f]{32} not published on refs\/heads\/coderifts\/receipts \(attempt 1\): .*HTTP 502.*; the bundle stands published, retried with the same bytes on the next poll/);
  } }, async ({ svc, gw, got }) => {
    first = summaryOf(gw, got.head).output.summary.split('\n');
    await svc.hook.observer.poll();
  });
});

test('MIP-CONF-931 the takeover: a failure after the receipt directory is written; the retry takes the directory over and publishes the sidecar written with it, signing no second one', async () => {
  let failed = false; let written = null;
  const faults = { at: (point) => { if (point === 'receipt:after-write' && !failed) { failed = true; throw new Error('injected: after the disk write'); } } };
  await served({ number: 74, then: async ({ gw, d, run }) => {
    assert.equal(failed, true);
    assert.match(run.err, /receipt [0-9]{8}-[0-9a-f]{64}: taken over \(written before for jti [0-9a-f]{32}, the same Permit bytes\); no second receipt/);
    assert.deepEqual(sidecarAlerts(d), [], 'published on the retry: no alert');
    const dirs = receiptDirs(d);
    assert.equal(dirs.length, 1, 'one receipt directory');
    const side = fileOf(d, dirs[0], SIDECAR_FILE);
    assert.deepEqual(Buffer.from(side), Buffer.from(written), 'the sidecar file as written before the failure');
    const jti = hex(decode(decode(fileOf(d, dirs[0], 'receipt.cose'))[2]).get('permit_ref').get('jti'));
    assert.deepEqual(Buffer.from(await readOnRef(gw, sidecarPath(jti))), Buffer.from(side), 'the published one is that file');
    assert.equal(commitsOnRef(gw).length, 2);
  } }, async ({ svc, d }) => {
    // the directory written by the failed attempt, before the retry
    const dirs = receiptDirs(d);
    assert.equal(dirs.length, 1);
    written = fileOf(d, dirs[0], SIDECAR_FILE);
    await svc.hook.observer.poll();
  }, faults);
});

test('MIP-CONF-941 the sidecar the hosted runtime wrote and published is read by the verifier beside the published bundle: status valid, its evidence is evidence.json; the exit code, the verdict and proves are those of the bundle without it', async () => {
  await served({ number: 75, then: async ({ gw, d }) => {
    const [name] = receiptDirs(d);
    const jti = hex(decode(decode(fileOf(d, name, 'receipt.cose'))[2]).get('permit_ref').get('jti'));
    const bundleBytes = await readOnRef(gw, receiptPath(jti));
    const sidecar = await readOnRef(gw, sidecarPath(jti));
    const without = verifyBundle(loadBundleFile(bundleBytes));
    const withIt = verifyBundle({ ...loadBundleFile(bundleBytes), sidecar });
    assert.equal(without.exitCode, 0, without.json);
    assert.equal(withIt.exitCode, without.exitCode);
    const s = withIt.output.sidecar;
    assert.deepEqual([s.status, s.code], ['valid', null], JSON.stringify(s));
    assert.deepEqual(s.evidence, JSON.parse(readFileSync(join(d.receiptDir, name, EVIDENCE_FILE), 'utf8')));
    const { sidecar: _s, inputs, ...rest } = withIt.output; const { inputs: before, ...restBefore } = without.output;
    assert.deepEqual(rest, restBefore, 'every other field is the bundle\'s');
    assert.deepEqual(inputs.slice(0, -1), before);
    assert.equal('sidecar' in without.output, false);
  } });
});

test('MIP-CONF-944 an evidence value JSON cannot carry (a bigint, by the receipt:evidence fault point): the receipt is written without evidence.json and sidecar.cose, its bundle published; the `not signed` sidecar_unpublished alert is one for the jti, also when a failed write is retried', async () => {
  let failed = false;
  const faults = { at: (point, data) => {
    if (point === 'receipt:evidence') return { ...data, pr_number: 2n ** 60n };
    if (point === 'receipt:in-write' && !failed) { failed = true; throw new Error('injected: inside the write'); }
    return undefined;
  } };
  await served({ number: 76, then: async ({ gw, d, run }) => {
    assert.equal(failed, true, 'the first write failed and was retried');
    const dirs = receiptDirs(d);
    assert.equal(dirs.length, 1, 'one receipt');
    assert.deepEqual([EVIDENCE_FILE, SIDECAR_FILE].map((f) => readdirSync(join(d.receiptDir, dirs[0])).includes(f)), [false, false]);
    const jti = hex(decode(decode(fileOf(d, dirs[0], 'receipt.cose'))[2]).get('permit_ref').get('jti'));
    const alerts = sidecarAlerts(d);
    assert.deepEqual(alerts.map((a) => [a.detail.jti, a.detail.cause]), [[jti, 'not signed']], 'one alert');
    assert.match(alerts[0].detail.message, /BigInt/);
    assert.equal((run.err.match(/no evidence sidecar \(/g) ?? []).length, 2, 'both attempts went without a sidecar');
    assert.equal(commitsOnRef(gw).length, 1, 'the bundle commit, no sidecar commit');
    const v = verifyBundle(loadBundleFile(await readOnRef(gw, receiptPath(jti))));
    assert.equal(v.exitCode, 0, v.json);
  } }, async ({ svc }) => {
    await svc.hook.observer.poll();
  }, faults);
});

test('MIP-CONF-945 once per jti over 1 MB: when the contents answer carries no bytes (encoding none, as for a file over 1 MB), the sidecar at the path is read from its blob: the same bytes are the published one (existing, no differs, no commit), other bytes add no commit with differs; a blob that cannot be read is a failure, not a difference', async () => {
  const gw = await githubWorld({});
  try {
    const J = 'c5'.repeat(16);
    const X = new Uint8Array([0xa1, 0x01, 0x05]); const Y = new Uint8Array([0xa1, 0x01, 0x06]);
    const a = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: X });
    const tip = refHead(gw);
    gw.mock.faults = { ...(gw.mock.faults ?? {}), contentsNone: (path) => path === sidecarPath(J) };
    const again = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: X });
    assert.deepEqual([again.existing, again.commit, again.differs], [true, a.commit, undefined]);
    const other = await publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: Y });
    assert.deepEqual([other.existing, other.commit, other.differs], [true, a.commit, true]);
    assert.equal(refHead(gw), tip, 'no commit');
    gw.mock.faults = { ...gw.mock.faults, refuse: (entry) => (entry.method === 'GET' && /\/git\/blobs\//.test(entry.path) ? 502 : null) };
    await assert.rejects(publishSidecar(gw.gh.executor, CHAIN, { jti: J, bytes: X }), (e) => e.final === false && /the blob [0-9a-f]{40} of receipts\/[0-9a-f]{32}\/sidecar\.cose on refs\/heads\/coderifts\/receipts cannot be read \(HTTP 502\)/.test(e.message));
    assert.equal(refHead(gw), tip);
  } finally { await gw.close(); }
});
