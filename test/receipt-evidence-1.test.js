// Covers: no new CONF row; receipt-evidence-1 (the value fixes of the hosted receipt, no schema change, the 2.1 table closed):
// (1) the translator_digests of a receipt the hosted runtime writes is the registry digest (src/xlt/registry.js translatorDigest) of
// the translator that rendered the binding at the Permit's issuance, not the stub's fixed `translator-f1` value; (3) a break-glass
// Permit consumed on the hosted path stops before the receipt with E_DISPLAY_DIGEST, and the message names the break-glass content
// shape instead of an automatic Permit (the behaviour is unchanged: COMMITTED stands, no receipt directory); (1b) a Permit whose
// package state this process drops before the receipt (the issuer packages entry removed after issuance, at the receipt writer)
// keeps the fixed translator-f1 digest and the log line, and the other receipt fields and the verifier SIGNATURE_VALID stay; (2) the
// stub writeReceipt keeps that fixed digest. receipt-evidence-1-f2 (the writer-baseline content of 98025fc restored): with an
// owner-signed writer baseline in the runtime directory the hosted bundle carries writer-baseline.cose (MIP-GIT-18), 11 elements, the
// bytes the runtime loaded, and the verifier checks the receipt's writer_baseline_digest with the owner's signature and the payload
// digest; a payload field changed without a new signature is E_WRITER_BASELINE_SIGNATURE, as is a baseline another key signed, and
// another owner-signed baseline is E_WRITER_BASELINE_DIGEST; without a baseline the bundle keeps its 10 elements; the takeover's
// re-read (earlierReceipt) matches the receipt with the larger bundle.cbor. The world is the P3
// mock world with the hosted runtime's command code (test/p3/hosted-runtime-world.js); nothing calls the real GitHub.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, SCOPE } from './p3/github-world.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { signerOf, earlierReceipt } from '../src/issuer/github/runtime.js';
import { WRITER_BASELINE_FILE } from '../src/issuer/github/writer-baseline.js';
import { signObject } from '../src/provision/objects.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { pem } from './p3/github-mock.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { verify as coseVerify } from '../src/cose.js';
import { decode, encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { writeReceipt } from '../src/executor/stub.js';
import { makeWorld, seal, issue, signAs, M } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';

const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const FIXED = digest('input', new TextEncoder().encode('translator-f1'));
const SUBSTITUTE = '211618318b59d9fb058030a0182d7b5ec60b83f6d85631dc1bb5f2a90ec9bff1';
const hex = (b) => Buffer.from(b).toString('hex');

const agent = (d) => {
  const port = Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]);
  return issuerClient({ port, tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });
};
const nonceOf = async (d) => (await agent(d).call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]))).body.get('nonce');

/** The binding's render on the approver side (the owner-pinned registry, the same as the runtime issuer's). */
const rendered = (shim, prep, nonce) => approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce });

/** The Permit request → the reading check → the merge group; returns the merge group result. */
async function consume(gw, d, shim, prep) {
  const res = await agent(d).call('POST', '/v1/permit', prep.req);
  assert.equal(res.status, 200, `Permit from the runtime issuer: ${res.body?.get?.('code')} ${res.body?.get?.('hint')}`);
  const pr = finishPr(shim, prep, res.body.get('permit'));
  assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true, 'the reading check');
  return { permit: res.body.get('permit'), merged: JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body).result };
}

/** Approvals of the two approvers, rendered by the owner-pinned git translator; returns that translator. */
async function approve(gw, d, shim, prep) {
  const recs = []; let used = null;
  for (const who of ['approver1', 'approver2']) {
    const nonce = await nonceOf(d);
    const a = rendered(shim, prep, nonce);
    used = a.translator;
    recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce, iat: gw.now() }));
  }
  prep.req.set('approvals', recs);
  prep.req.set('display_digest', rendered(shim, prep, await nonceOf(d)).displayDigest);
  return used;
}

/** One approved PR (the two approvers, the git translator) → merge group → COMMITTED in a running serve. */
async function approvedRun(gw, d, svc) {
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
  const prep = preparePr(shim, { number: 1, translators: [GIT] });
  await approve(gw, d, shim, prep);
  assert.equal((await consume(gw, d, shim, prep)).merged.state, 'COMMITTED');
}

/** A writer baseline of the world's two repositories (the MIP-GIT-18 payload, no installation named), signed with `privateKey`. */
const writerBaseline = (privateKey, iat) => signObject(signerOf(privateKey), 'writer-baseline', M([[6, iat], ['work_repository_id', SCOPE.repositoryId], ['chain_repository_id', SCOPE.chain.repositoryId], ['installations', []]]));

/** The bundle elements of a hosted receipt without a writer baseline (the order bundle.cbor writes them in). */
const BASE_ELEMENTS = ['pin.json', 'as-of.json', 'permit.cbor', 'policy.cbor', 'mandate.cbor', 'receipt.cbor', 'key-register.cbor', 'countersignature.cbor', 'revocation-snapshot.cbor', 'key-status-snapshot.1.cbor'];

/** The first start provisions the store; the owner re-attests it. */
async function provisioned(gw, d) {
  const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
  assert.equal(first.code, 2, first.err);
  reattest(gw, d);
}

test('receipt-evidence-1 (1): the hosted receipt\'s translator_digests is the registry digest of the translator that rendered the binding (the git translator the approver rendered with), not the fixed translator-f1 value; the bundle carries the same receipt and the verifier output is unchanged', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await provisioned(gw, d);
    let used = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const prep = preparePr(shim, { number: 1, translators: [GIT] });
      const recs = [];
      for (const who of ['approver1', 'approver2']) {
        const nonce = await nonceOf(d);
        const a = rendered(shim, prep, nonce);
        used = a.translator;
        recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce, iat: gw.now() }));
      }
      prep.req.set('approvals', recs);
      prep.req.set('display_digest', rendered(shim, prep, await nonceOf(d)).displayDigest);
      assert.equal((await consume(gw, d, shim, prep)).merged.state, 'COMMITTED');
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(used.kind, 'git');
    const [dir] = readdirSync(d.receiptDir);
    const receipt = readFileSync(join(d.receiptDir, dir, 'receipt.cose'));
    const payload = decode(coseVerify(receipt, gw.K.executor.publicKey).payload);
    assert.deepEqual(payload.get('translator_digests').map(hex), [hex(used.digest)], 'the registry digest of the rendering translator');
    assert.notEqual(hex(payload.get('translator_digests')[0]), hex(FIXED), 'not the fixed translator-f1 value');
    const bundle = decode(readFileSync(join(d.receiptDir, dir, 'bundle.cbor')));
    assert.equal(hex(bundle.get('receipt.cbor')), hex(receipt), 'the bundle carries the same receipt bytes');
    const out = JSON.parse(readFileSync(join(d.receiptDir, dir, 'verifier-output.json'), 'utf8'));
    assert.deepEqual([out.signers.executor, out.proves], ['SIGNATURE_VALID', 'decision']);
    assert.doesNotMatch(run.err, /holds no render of the package/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('receipt-evidence-1 (3): a break-glass Permit on the hosted path (team profile, two owner assertions, content [break_glass, package_digest, incident]) is COMMITTED and stops before the receipt with E_DISPLAY_DIGEST; the message names the break-glass content, not an automatic Permit; no receipt directory', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    // the mandate of the break-glass (MIP-PROTO-35): approver2 is a second owner credential, so M-of-N is 1 of 1 (as test/audit-1-issuer.test.js)
    const m = new Map(gw.iss.mandate.payload);
    m.set('mandate_version', m.get('mandate_version') + 1);
    m.set('credentials', m.get('credentials').map((c) => (hex(c.get('credential_id')) === gw.K.approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c)));
    m.set('m_of_n', M([['m', 1], ['n', 1]]));
    gw.mandateBytes = signAs(gw.K.owner, 'mandate', m);
    gw.iss.installMandate(gw.mandateBytes);
    d = await deployment(gw);
    d.env.RIFTSEAL_RUNTIME_PROFILE = 'team';
    await provisioned(gw, d);
    let merged = null;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const prep = preparePr(shim, { number: 1, translators: [GIT] });
      const assertions = ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(gw.K[c], ['break_glass', prep.sealed.digest, 'incident'], { nonce: svc.integ.iss.nonces.issue('break_glass'), iat: gw.now() }));
      prep.req.set('approvals', []);
      prep.req.set('display_digest', rendered(shim, prep, await nonceOf(d)).displayDigest);
      prep.req.set('break_glass', M([['reason_code', 'incident'], ['duration', 600], ['assertions', assertions]]));
      const r = await consume(gw, d, shim, prep);
      const contents = decode(decode(r.permit)[2]).get('approvals').map((a) => a.get('content'));
      assert.deepEqual(contents.map((c) => [c[0], c[2]]), [['break_glass', 'incident'], ['break_glass', 'incident']], 'the Permit carries the break-glass content');
      merged = r.merged;
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(merged.state, 'COMMITTED', 'COMMITTED stands');
    assert.match(run.err, /E_DISPLAY_DIGEST: the Permit carries no approval whose content\[2\] is a 32-byte display_digest; a break-glass content is \[break_glass, package_digest, reason_code\], and this runtime writes no receipt/);
    assert.doesNotMatch(run.err, /automatic Permit/);
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.ok(steps.includes('transition.receipt_stopped') && !steps.includes('transition.receipt_written'), steps.join(' '));
    assert.deepEqual(readdirSync(d.receiptDir).filter((n) => !n.startsWith('.')), [], 'no receipt directory');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('receipt-evidence-1 (1b): a Permit whose package state this process does not hold (the issuer packages entry removed after issuance, at the receipt writer) keeps the fixed translator-f1 digest and logs it; the other fields and the verifier SIGNATURE_VALID stay', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await provisioned(gw, d);
    let keptTranslator = null; let expectDigest = null; let drop = false;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
      const write = svc.hook.observer.writeReceipt;
      svc.hook.observer.writeReceipt = (x) => {
        if (drop) {
          const key = hex(x.permit.payload.get('package_digest'));
          const st = svc.integ.iss.packages.get(key);
          assert.ok(st?.render?.translator?.digest, 'the issuance kept the render until the receipt');
          assert.equal(hex(st.render.translator.digest), hex(expectDigest), 'the removed render is the approver translator');
          svc.integ.iss.packages.delete(key);
          drop = false;
        }
        return write(x);
      };
      const kept = preparePr(shim, { number: 1, translators: [GIT] });
      keptTranslator = await approve(gw, d, shim, kept);
      assert.equal((await consume(gw, d, shim, kept)).merged.state, 'COMMITTED');
      const droppedPrep = preparePr(shim, { number: 2, translators: [GIT] });
      expectDigest = (await approve(gw, d, shim, droppedPrep)).digest;
      drop = true;
      assert.equal((await consume(gw, d, shim, droppedPrep)).merged.state, 'COMMITTED');
      assert.equal(drop, false, 'the receipt writer ran and dropped the package state');
    });
    assert.equal(run.code, 0, run.err);
    assert.equal(hex(FIXED), SUBSTITUTE);
    const dirs = readdirSync(d.receiptDir).filter((n) => !n.startsWith('.')).sort();
    assert.equal(dirs.length, 2, dirs.join(' '));
    const payloadOf = (dir) => {
      const receipt = readFileSync(join(d.receiptDir, dir, 'receipt.cose'));
      const bundle = decode(readFileSync(join(d.receiptDir, dir, 'bundle.cbor')));
      assert.equal(hex(bundle.get('receipt.cbor')), hex(receipt), 'the bundle carries the same receipt bytes');
      const out = JSON.parse(readFileSync(join(d.receiptDir, dir, 'verifier-output.json'), 'utf8'));
      assert.deepEqual([out.signers.executor, out.proves], ['SIGNATURE_VALID', 'decision']);
      return decode(coseVerify(receipt, gw.K.executor.publicKey).payload);
    };
    const [kept, dropped] = dirs.map(payloadOf);
    assert.deepEqual(kept.get('translator_digests').map(hex), [hex(keptTranslator.digest)], 'the registry digest when the render is held');
    assert.deepEqual(dropped.get('translator_digests').map(hex), [SUBSTITUTE]);
    assert.notEqual(hex(keptTranslator.digest), SUBSTITUTE);
    assert.deepEqual([kept.get('receipt_seq'), dropped.get('receipt_seq')], [0, 1]);
    assert.deepEqual([...dropped.keys()], [...kept.keys()]);
    // per Permit, or the receipt chain: the render branch does not write them. Every other field is the held-render receipt's.
    const vary = new Set(['translator_digests', 'package_digest', 'display_digest', 'permit_ref', 'observed_tip_oid', 'receipt_seq', 'previous_receipt_core_digest', 'solo']);
    for (const k of kept.keys()) {
      if (!vary.has(k)) assert.deepEqual(dropped.get(k), kept.get(k), `field ${String(k)}`);
    }
    const jti = hex(dropped.get('permit_ref').get('jti'));
    const line = `receipt for jti ${jti}: this process holds no render of the package (issued before the start), so translator_digests keeps the fixed value`;
    assert.equal(run.err.split(line).length - 1, 1, run.err);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('receipt-evidence-1 (2): the stub writeReceipt writes the fixed translator-f1 digest', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  assert.ok(p.payload, p.rejection?.message);
  const rc = writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: w.K.executor.privateKey, decision: 'approve' });
  const signed = decode(coseVerify(rc.bytes, w.K.executor.publicKey).payload);
  assert.equal(hex(FIXED), SUBSTITUTE);
  assert.deepEqual(signed.get('translator_digests').map(hex), [SUBSTITUTE]);
  assert.deepEqual(rc.payload.get('translator_digests').map(hex), [SUBSTITUTE]);
});

test('receipt-evidence-1-f2: with an owner-signed writer baseline in the runtime directory the hosted bundle carries writer-baseline.cose (11 elements, the loaded bytes) and the verifier checks writer_baseline_digest: SIGNATURE_VALID; on copies, a payload field changed without a new signature and a baseline another key signed are MALFORMED (E_WRITER_BASELINE_SIGNATURE), another owner-signed baseline is MALFORMED (E_WRITER_BASELINE_DIGEST); the takeover re-read matches the receipt with the larger bundle.cbor', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    const baselineBytes = writerBaseline(gw.K.owner.privateKey, gw.now());
    writeFileSync(join(d.dir, WRITER_BASELINE_FILE), baselineBytes);
    await provisioned(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await approvedRun(gw, d, svc); });
    assert.equal(run.code, 0, run.err);
    assert.match(run.err, /runtime: writer baseline: signed by the owner, 0 installation\(s\), digest [0-9a-f]{64}/);
    const [dir] = readdirSync(d.receiptDir);
    const at = (f) => new Uint8Array(readFileSync(join(d.receiptDir, dir, f)));
    const receipt = at('receipt.cose');
    const payload = decode(coseVerify(receipt, gw.K.executor.publicKey).payload);
    const map = decode(at('bundle.cbor'));
    assert.equal(map.size, 11, `the bundle file list: ${[...map.keys()].join(', ')}`);
    assert.deepEqual([...map.keys()].sort(), [...BASE_ELEMENTS, WRITER_BASELINE_FILE].sort());
    assert.equal(hex(map.get(WRITER_BASELINE_FILE)), hex(baselineBytes), 'the bytes the runtime loaded');
    assert.equal(hex(map.get('receipt.cbor')), hex(receipt), 'the bundle carries the same receipt bytes');
    assert.equal(hex(payload.get('writer_baseline_digest')), hex(digest('input', decode(baselineBytes)[2])), 'the receipt names the baseline digest');
    const out = JSON.parse(readFileSync(join(d.receiptDir, dir, 'verifier-output.json'), 'utf8'));
    assert.deepEqual([out.signers.executor, out.receipt_verdict, out.proves], ['SIGNATURE_VALID', 'SIGNATURE_VALID', 'decision']);
    const bundle = loadBundleFile(at('bundle.cbor'));
    assert.equal(hex(bundle.writerBaseline), hex(baselineBytes));
    const v = verifyBundle(bundle);
    assert.deepEqual([v.exitCode, v.output.signers.executor, v.detail.reasons], [0, 'SIGNATURE_VALID', []]);
    const codes = (r) => [r.output.receipt_verdict, r.output.signers.executor, r.detail.reasons.map((x) => x.code)];

    // a copy: a payload field changed, the owner's signature kept (no new signature)
    const cose = decode(baselineBytes);
    const changed = new Map(decode(cose[2])); changed.set(6, changed.get(6) + 1);
    const tampered = encode([cose[0], cose[1], encode(changed), cose[3]]);
    assert.deepEqual(codes(verifyBundle({ ...bundle, writerBaseline: tampered })), ['MALFORMED', 'MALFORMED', ['E_WRITER_BASELINE_SIGNATURE']]);
    // a copy: the same payload signed by a key that is not a pinned owner key
    assert.deepEqual(codes(verifyBundle({ ...bundle, writerBaseline: writerBaseline(gw.K.approver1.privateKey, decode(cose[2]).get(6)) })), ['MALFORMED', 'MALFORMED', ['E_WRITER_BASELINE_SIGNATURE']]);
    // a copy: another baseline the owner signed (another iat): the signature holds, the digest is not the receipt's
    assert.deepEqual(codes(verifyBundle({ ...bundle, writerBaseline: writerBaseline(gw.K.owner.privateKey, gw.now() + 1) })), ['MALFORMED', 'MALFORMED', ['E_WRITER_BASELINE_DIGEST']]);

    // the takeover's re-read (sweep-1): the larger bundle.cbor carries the receipt.cose, and the stored verifier output is current
    const permitBytes = at('permit.cose');
    const earlier = earlierReceipt(d.receiptDir, { bytes: permitBytes, payload: decode(decode(permitBytes)[2]) });
    assert.equal(earlier.name, dir);
    assert.equal(hex(earlier.result.bytes), hex(receipt), 'the re-read receipt is receipt.cose');
    assert.deepEqual([earlier.result.takenOver, earlier.result.verifier.exitCode, hex(earlier.result.bundleBytes)], [true, 0, hex(at('bundle.cbor'))]);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('receipt-evidence-1-f2: without a writer baseline the hosted bundle is unchanged: the 10 elements, no writer-baseline.cose, writer_baseline_digest null, the verifier SIGNATURE_VALID', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    await provisioned(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { await approvedRun(gw, d, svc); });
    assert.equal(run.code, 0, run.err);
    assert.match(run.err, /runtime: writer baseline: none/);
    const [dir] = readdirSync(d.receiptDir);
    const at = (f) => new Uint8Array(readFileSync(join(d.receiptDir, dir, f)));
    const payload = decode(coseVerify(at('receipt.cose'), gw.K.executor.publicKey).payload);
    assert.equal(payload.get('writer_baseline_digest'), null);
    const map = decode(at('bundle.cbor'));
    assert.deepEqual([...map.keys()], BASE_ELEMENTS);
    assert.equal(map.has(WRITER_BASELINE_FILE), false);
    const out = JSON.parse(readFileSync(join(d.receiptDir, dir, 'verifier-output.json'), 'utf8'));
    assert.deepEqual([out.signers.executor, out.receipt_verdict, out.proves], ['SIGNATURE_VALID', 'SIGNATURE_VALID', 'decision']);
    const v = verifyBundle(loadBundleFile(at('bundle.cbor')));
    assert.deepEqual([v.exitCode, v.detail.reasons], [0, []]);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

boundedAfter();
