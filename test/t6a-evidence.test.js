// t6a-collect (backlog T6, the evidence sidecar): on the hosted path the observer collects, at every receipt write, the evidence of
// the consumption (src/executor/github-hook/evidence.js) into the `evidence` field of its observations entry and the runtime writes it
// as evidence.json into the receipt's directory; the receipt, its bundle and the receipt ref do not change. Measured here in the
// hosted world (the P3 mock GitHub, the runtime from files through the command code): the pull_request path (the PR from the reading
// check's payload) and the merge_group path (the PR from GET …/commits/{pr head}/pulls), the whole evidence with the other checks of
// both heads (GET check-runs and GET status of the mock), a check App without statuses: read (the status field null, its reason, one
// evidence_degraded alert per cause), the receipt and bundle bytes equal to the write without evidence, the preflight's WARN line, and
// the trusted clock's reading before the cut to whole seconds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, addPrApp } from './p3/github-world.js';
import { pem } from './p3/github-mock.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { decode } from '../src/cbor.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { OBSERVE_FILE } from '../src/executor/github-hook/observer-state.js';
import { EVIDENCE_FILE } from '../src/issuer/github/runtime.js';
import { RECEIPT_REF } from '../src/executor/github-hook/receipt-ref.js';
import { signP256, scalarFromJwk } from '../src/fixtures/ecdsa-p256.js';
import { TrustedClock, NTS_AUTH_EXTENSION } from '../src/time/nts.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';

const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const STATUSES = { check: { statuses: 'read' } };
const FOREIGN_APP = 777001;

const agent = (d) => issuerClient({ port: Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]), tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });

/** The Permit from the runtime's issuer, approved by the two approvers over the rendering (as github-runtime.test.js approvedPrep). */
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

/** A completed check run of another App on `sha` (the merge queue's other required checks). */
function foreignRun(gw, sha, name) {
  const r = gw.mock.repo;
  const id = r.checkRuns.size + 1;
  r.checkRuns.set(id, { id, name, head_sha: sha, status: 'completed', conclusion: 'success', output: null, app: { id: FOREIGN_APP }, html_url: `https://github.example/o/r/runs/${id}`, completed_at: '2026-12-25T10:00:00.000Z' });
  return id;
}

/** PR → (the reading check when `reading`) → merge group → COMMITTED; the result and the PR. */
async function consume(gw, d, svc, number, { reading = true, others = false } = {}) {
  const { shim, pr } = await permitPr(gw, d, svc, number);
  if (reading) assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true, 'the reading check');
  const head = mergeGroup(gw, pr);
  if (others) { foreignRun(gw, head, 'ci/build'); foreignRun(gw, pr.prHead, 'ci/lint'); }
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
const evidenceOf = (d, name) => JSON.parse(readFileSync(join(d.receiptDir, name, EVIDENCE_FILE), 'utf8'));
const evidenceAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'evidence_degraded');

/** Around the runtime's writeReceipt: the observations entry as it stands at the write, and the arguments. */
function watchWrites(svc, d, seen) {
  const write = svc.hook.writeReceipt;
  svc.hook.writeReceipt = async (args) => {
    const entries = JSON.parse(readFileSync(join(d.storeDir, OBSERVE_FILE), 'utf8'));
    seen.push({ args, entry: entries.find((e) => e.jti === args.observation?.jti) ?? null });
    return write(args);
  };
}

test('t6a-collect pull_request path: evidence.json beside the receipt and the observations entry carry the PR of the reading check\'s payload, the check run, the four OIDs, the other checks of both heads (check runs without our own, the combined status), the writer keys and the trusted reading in ms', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, permissions: STATUSES });
  let d = null;
  try {
    d = await ready(gw);
    gw.mock.faults = { ...(gw.mock.faults ?? {}), statuses: (sha) => [{ context: `ci/status-${sha.slice(0, 4)}`, state: 'success' }] };
    const seen = []; let got = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      watchWrites(svc, d, seen);
      got = await consume(gw, d, svc, 61, { others: true });
      assert.equal(got.result.state, 'COMMITTED');
    });
    assert.equal(run.code, 0, run.err);
    const [name] = receiptDirs(d);
    const ev = evidenceOf(d, name);
    const receipt = decode(decode(readFileSync(join(d.receiptDir, name, 'receipt.cose')))[2]);
    const own = gw.mock.repo.checkRuns.get(ev.check_run_id);
    assert.deepEqual([own.name, own.head_sha, own.app.id, own.conclusion], ['riftseal', got.head, gw.apps.check.appId, 'success'], 'check_run_id is our consuming check run');
    const foreign = (sha, n) => [{ name: n, app_id: FOREIGN_APP, status: 'completed', conclusion: 'success', completed_at: '2026-12-25T10:00:00.000Z', html_url: [...gw.mock.repo.checkRuns.values()].find((x) => x.name === n && x.head_sha === sha).html_url }];
    assert.deepEqual(ev, {
      pr_number: 61, pr_url: 'https://github.example/o/r/pull/61', pr_source: 'pull_request', pr_reason: null,
      check_run_id: ev.check_run_id, head_oid: got.head, pr_head_oid: got.pr.prHead, parent_oid: got.pr.parent, tree_oid: got.pr.treeOid,
      other_checks: {
        head: { check_runs: foreign(got.head, 'ci/build'), check_runs_reason: null, status: { state: 'success', contexts: [{ context: `ci/status-${got.head.slice(0, 4)}`, state: 'success' }] }, status_reason: null },
        pr_head: { check_runs: foreign(got.pr.prHead, 'ci/lint'), check_runs_reason: null, status: { state: 'success', contexts: [{ context: `ci/status-${got.pr.prHead.slice(0, 4)}`, state: 'success' }] }, status_reason: null },
      },
      writer_keys: [],
      observed_at_ms: receipt.get(6) * 1000, time_error_bound: receipt.get('time_error_bound'),
    });
    assert.equal(ev.time_error_bound, 120, 'the stub clock\'s bound, the receipt\'s');
    assert.ok(Number.isSafeInteger(receipt.get(6)), 'the receipt iat stays a whole second');
    // the observations entry at the write: the same evidence without the trusted reading (the runtime adds it)
    assert.equal(seen.length, 1);
    const { observed_at_ms: _ms, time_error_bound: _b, ...github } = ev;
    assert.deepEqual(seen[0].args.evidence, github);
    assert.deepEqual(seen[0].entry.evidence, github);
    assert.equal(JSON.stringify(receipt).includes('evidence'), false);
    assert.deepEqual(evidenceAlerts(d), [], 'every call answered: no evidence_degraded alert');
  } finally { d?.cleanup(); await gw.close(); }
});

test('t6a-collect merge_group path: without the reading check\'s payload the PR comes from GET /repos/{o}/{r}/commits/{pr head}/pulls with the check App (pr_source commit_pulls)', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, permissions: STATUSES });
  let d = null;
  try {
    d = await ready(gw);
    let got = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      got = await consume(gw, d, svc, 62, { reading: false });
      assert.equal(got.result.state, 'COMMITTED');
    });
    assert.equal(run.code, 0, run.err);
    const ev = evidenceOf(d, receiptDirs(d)[0]);
    assert.deepEqual([ev.pr_number, ev.pr_url, ev.pr_source, ev.pr_reason], [62, 'https://github.example/o/r/pull/62', 'commit_pulls', null]);
    const pulls = gw.mock.log.filter((e) => e.method === 'GET' && e.path === `/repos/o/r/commits/${got.pr.prHead}/pulls`);
    assert.equal(pulls.length, 1, 'one pulls query');
    assert.equal(pulls[0].installationId, gw.apps.check.installationId, 'with the check App');
    // the merge group head carries only our own run: an empty list, not null; the empty combined status is pending
    assert.deepEqual(ev.other_checks.head.check_runs, []);
    assert.deepEqual(ev.other_checks.head.status, { state: 'pending', contexts: [] });
  } finally { d?.cleanup(); await gw.close(); }
});

test('t6a-collect 403: a check App without statuses: read writes the receipt as before; both status fields are null with the HTTP 403 reason, and evidence_degraded is one alerts.jsonl line for the cause over two receipts', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await ready(gw);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      for (const n of [63, 64]) assert.equal((await consume(gw, d, svc, n)).result.state, 'COMMITTED');
    });
    assert.equal(run.code, 0, run.err);
    const dirs = receiptDirs(d);
    assert.equal(dirs.length, 2);
    for (const name of dirs) {
      const out = JSON.parse(readFileSync(join(d.receiptDir, name, 'verifier-output.json'), 'utf8'));
      assert.equal(out.exit_code ?? 0, 0);
      const ev = evidenceOf(d, name);
      for (const at of ['head', 'pr_head']) {
        const sha = at === 'head' ? ev.head_oid : ev.pr_head_oid;
        assert.equal(ev.other_checks[at].status, null);
        assert.equal(ev.other_checks[at].status_reason, `GET /repos/o/r/commits/${sha}/status answered HTTP 403`);
        assert.deepEqual(ev.other_checks[at].check_runs, [], 'the check runs still read (checks: write)');
      }
      assert.equal(ev.pr_source, 'pull_request');
    }
    const alerts = evidenceAlerts(d);
    assert.equal(alerts.length, 1, 'one alert per cause');
    assert.equal(alerts[0].detail.cause, 'status HTTP 403');
    assert.match(alerts[0].detail.message, /^GET \/repos\/o\/r\/commits\/[0-9a-f]{40}\/status answered HTTP 403$/);
    assert.match(run.err, /evidence: [0-9a-f]{32}: GET \/repos\/o\/r\/commits\/[0-9a-f]{40}\/status answered HTTP 403/);
  } finally { d?.cleanup(); await gw.close(); }
});

/** ESP256 signatures made deterministic (RFC 6979, src/fixtures/ecdsa-p256.js) while `fn` runs, so that two writes can be compared. */
async function deterministicEcdsa(fn) {
  const real = crypto.sign;
  crypto.sign = (alg, data, key) => {
    const k = key?.key ?? key;
    if (alg === 'sha256' && key?.dsaEncoding === 'ieee-p1363' && k?.asymmetricKeyType === 'ec' && k.asymmetricKeyDetails?.namedCurve === 'prime256v1') {
      return Buffer.from(signP256(scalarFromJwk(k.export({ format: 'jwk' })), data));
    }
    return real(alg, data, key);
  };
  syncBuiltinESMExports();
  try { return await fn(); } finally { crypto.sign = real; syncBuiltinESMExports(); }
}

test('t6a-collect bytes: the receipt and the bundle (the receipt directory\'s and the receipt ref\'s) are byte for byte those of the same write without evidence', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY, permissions: STATUSES });
  let d = null;
  const STOP = new Error('stop before the disk write');
  let armed = false; let bare = null; let withEvidence = null;
  const faults = { at: (point, data) => { if (armed && point === 'receipt:before-write') { bare = data; throw STOP; } } };
  try {
    d = await ready(gw);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const write = svc.hook.writeReceipt;
      svc.hook.writeReceipt = (args) => deterministicEcdsa(async () => {
        assert.ok(args.evidence, 'the observer gives the evidence');
        const { evidence: _e, ...without } = args;
        armed = true;
        await assert.rejects(write(without), (e) => e === STOP);
        armed = false;
        withEvidence = await write(args);
        return withEvidence;
      });
      assert.equal((await consume(gw, d, svc, 65)).result.state, 'COMMITTED');
    }, faults);
    assert.equal(run.code, 0, run.err);
    assert.ok(bare && withEvidence);
    const [name] = receiptDirs(d);
    const files = readdirSync(join(d.receiptDir, name)).sort();
    assert.ok(files.includes(EVIDENCE_FILE));
    assert.deepEqual(Buffer.from(withEvidence.bytes), Buffer.from(bare.bytes), 'the receipt');
    assert.deepEqual(Buffer.from(withEvidence.bundleBytes), Buffer.from(bare.bundleBytes), 'the bundle');
    assert.deepEqual(readFileSync(join(d.receiptDir, name, 'receipt.cose')), Buffer.from(bare.bytes));
    assert.deepEqual(readFileSync(join(d.receiptDir, name, 'bundle.cbor')), Buffer.from(bare.bundleBytes));
    // the receipt ref of the Permit repository: published, and a blob of that repository is these bundle bytes
    const chainRepo = gw.mock.repos.get('o/r-permits');
    assert.ok(chainRepo.refs.get(RECEIPT_REF), 'the receipt ref is published');
    assert.ok([...chainRepo.blobs.values()].some((b) => Buffer.compare(Buffer.from(b), Buffer.from(bare.bundleBytes)) === 0), 'the published bundle');
  } finally { d?.cleanup(); await gw.close(); }
});

test('t6a-collect preflight: a check App without the optional statuses: read is one WARN line after the permissions line, which stays PASS (exit 0, twelve PASS); with it there is no WARN line', async () => {
  for (const [permissions, warned] of [[undefined, true], [STATUSES, false]]) {
    const gw = await githubWorld({ policy: PINNED_POLICY, permissions });
    addPrApp(gw); // the preflight's pr-app line fails without it
    let d = null;
    try {
      d = await deployment(gw);
      const pf = await cli(gw, d, ['preflight']);
      assert.equal(pf.code, 0, pf.out);
      const lines = pf.out.trim().split('\n');
      assert.equal(lines.filter((l) => l.startsWith('PASS ')).length, 12);
      const at = lines.findIndex((l) => l.startsWith('PASS permissions: '));
      assert.equal(lines[at], 'PASS permissions: every App token carries exactly the required permissions, and every App is subscribed to its required events');
      const warns = lines.filter((l) => l.startsWith('WARN '));
      if (!warned) { assert.deepEqual(warns, []); continue; }
      assert.equal(warns.length, 1);
      assert.equal(lines[at + 1], warns[0], 'right after the permissions line');
      assert.match(warns[0], /^WARN permissions: check lacks the optional statuses: read \(has none\): the evidence beside each receipt carries no commit status of the other checks \(null with its reason, an evidence_degraded alert\); T6c makes it required; fix: in the settings of the App riftseal-check \(https:\/\/github\.com\/organizations\/o\/settings\/apps\/riftseal-check\/permissions\) set Repository permissions, Commit statuses: Read-only, then accept the new permissions on the installation/);
    } finally { d?.cleanup(); await gw.close(); }
  }
});

test('t6a-collect clock: the trusted reading gives the median before the cut to whole seconds as nowMs (the evidence\'s observed_at_ms); now stays the whole second', () => {
  const policy = new Map([['nts_sources', ['nts1.example', 'nts2.example']], ['max_time_error_bound', 1000]]);
  const sources = [{ name: 'nts1.example', operator: 'op-a', asn: 64501 }, { name: 'nts2.example', operator: 'op-b', asn: 64502 }];
  const local = 1767225600.25;
  const sample = { rootDelay: 10, rootDispersion: 5, delta: 20, epsilon: 1, psi: 1, theta: 0, sampledAt: local, extension: NTS_AUTH_EXTENSION };
  const t = new TrustedClock({ policy, sources, sampler: () => sample, localNow: () => local }).read();
  assert.deepEqual([t.now, t.nowMs], [1767225600, 1767225600250]);
  assert.ok(Number.isSafeInteger(t.timeErrorBound));
});
