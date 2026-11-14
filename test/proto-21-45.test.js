// Covers: MIP-CONF-161, MIP-CONF-162, MIP-CONF-771.
// P5c 2.2: the full case lists of MIP-PROTO-21 (snapshot age at the consumption point, with the MIP-PROTO-20 single-check cases
// next to it) and MIP-PROTO-45 (the package mandate/policy digests against the current ones at issuance, reseal).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, consumptionPoint, signAs, M } from './p2a/world.js';
import { sealPackage, httpBinding } from '../src/executor/package.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** A consumption point with a local revocation snapshot source; `snapshot` returns the bytes the CP fetches. */
function snapshotCp(w, snapshot) {
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.revocation = { fetch: snapshot, issuerKey: w.K.issuer.publicKey };
  return cp;
}

async function consumeWith(w, cp, p) {
  return (await consume(w, p, { cp })).result;
}

const ttl = (p) => p.payload.get(4) - p.payload.get(5);

test('MIP-CONF-162: a Permit TTL-jénél régebbi visszavonási pillanatkép: nincs élesítés; a MIP-PROTO-21 teljes esetlistája a fogyasztási ponton', async () => {
  // (1) fresh snapshot: activation and consumption
  let w = makeWorld();
  let p = issue(w, seal(w));
  let snap = w.iss.revocationSnapshot();
  assert.equal((await consumeWith(w, snapshotCp(w, () => snap), p)).state, 'COMMITTED');
  // (2) exactly the Permit TTL old: still allowed ("at most the Permit TTL"); the snapshot is taken before the Permit is issued
  w = makeWorld();
  snap = w.iss.revocationSnapshot();
  const snapIat = decode(coseVerify(snap, w.K.issuer.publicKey).payload).get(6);
  w.clock.t += 10;
  p = issue(w, seal(w));
  w.clock.t = snapIat + ttl(p);
  assert.equal((await consumeWith(w, snapshotCp(w, () => snap), p)).state, 'COMMITTED', 'age == TTL is allowed');
  // (3) one second older than the TTL: no activation, no store record, no request to the issuer
  w = makeWorld();
  snap = w.iss.revocationSnapshot();
  w.clock.t += 10;
  p = issue(w, seal(w));
  const iat = decode(coseVerify(snap, w.K.issuer.publicKey).payload).get(6);
  w.clock.t = iat + ttl(p) + 1;
  const r = await consumeWith(w, snapshotCp(w, () => snap), p);
  assert.deepEqual([r.activated, r.reason, r.detail], [false, 'activation_denied', 'E_SNAPSHOT_STALE']);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
  // (4) a snapshot not signed by the issuer: no activation
  w = makeWorld();
  p = issue(w, seal(w));
  const forged = signAs(w.K.owner, 'revocation-snapshot', decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload));
  assert.equal((await consumeWith(w, snapshotCp(w, () => forged), p)).detail, 'E_SIGNER_UNKNOWN');
  // (5) the snapshot lists the jti, or the store's writer epoch (MIP-PROTO-20: the snapshot is the single check)
  w = makeWorld();
  p = issue(w, seal(w));
  w.iss.revoke(hex(p.payload.get(7)));
  assert.equal((await consumeWith(w, snapshotCp(w, () => w.iss.revocationSnapshot()), p)).detail, 'E_REVOKED_JTI');
  w = makeWorld();
  p = issue(w, seal(w));
  w.iss.revokedWriterEpochs.push({ store_id: w.store.storeId, writer_epoch: w.lease.epoch });
  assert.equal((await consumeWith(w, snapshotCp(w, () => w.iss.revocationSnapshot()), p)).detail, 'E_REVOKED_WRITER_EPOCH');
  // (6) without a snapshot source the consumption point is unchanged (the issuer checks at activation)
  w = makeWorld();
  p = issue(w, seal(w));
  assert.equal((await consume(w, p)).result.state, 'COMMITTED');
});

test('MIP-CONF-161: elavult policy- vagy mandátum-epoch: a kibocsátói aktiválás és a fogyasztási pont pillanatképe is elutasítja', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  const p2 = issue(w, seal(w, { domain: 'github:o/r2' })); // a second Permit from the same (old) epoch, not activated
  const cp = consumptionPoint(w, w.store, () => w.lease);
  const oldSnapshot = w.iss.revocationSnapshot();
  // a new mandate version: mandate_epoch + 1 (MIP-PROTO-36)
  const m = new Map(w.iss.mandate.payload);
  m.set('mandate_version', m.get('mandate_version') + 1);
  w.iss.installMandate(signAs(w.K.owner, 'mandate', m));
  assert.equal(p.payload.get('mandate_epoch') < w.iss.mandateEpoch, true);
  // the issuer: activation of the Permit from the old epoch is denied (the request goes straight to the issuer)
  const tsh = targetScopeHash(cp.targetScope);
  const ev = activationEvidence({ jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: p.payload.get('package_digest'), consumptionPointId: cp.id, targetScopeHash: tsh, nonce: new Uint8Array(16).fill(5) }, w.K.executor.privateKey);
  const a = w.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', ev], ['package_digest', p.payload.get('package_digest')], ['store_id', w.store.storeId], ['writer_epoch', w.lease.epoch], ['check', 'consume'], ['run_id', null], ['git', null]]));
  assert.equal(a.get('activated'), false);
  assert.equal(a.get('reason'), 'activation_denied');
  assert.match(w.iss.audit.at(-1)?.detail ?? '', /epoch/);
  // the consumption point with the new snapshot (mandate_epoch newer than the Permit's): E_REVOKED_EPOCH
  const cp2 = snapshotCp(w, () => w.iss.revocationSnapshot());
  cp2.mandateDigest = p2.payload.get('mandate_digest'); // the executor still holds the old installed mandate (only the epoch decides)
  const r = (await consume(w, p2, { cp: cp2 })).result;
  assert.equal(r.detail, 'E_REVOKED_EPOCH');
  // control: the old snapshot does not name the newer epoch
  assert.equal(decode(coseVerify(oldSnapshot, w.K.issuer.publicKey).payload).get('mandate_epoch'), p.payload.get('mandate_epoch'));
});

test('MIP-CONF-771: a credential-lista módosítása után a régi mandátummal lezárt csomagra a kiadás elutasítva (E_DIGEST_MISMATCH, reseal); a MIP-PROTO-45 teljes esetlistája', () => {
  const w = makeWorld();
  const old = seal(w);
  // the owner changes the credential list (here: the order of the entries) and installs the new mandate version
  const m = new Map(w.iss.mandate.payload);
  m.set('mandate_version', m.get('mandate_version') + 1);
  m.set('credentials', [...m.get('credentials')].reverse());
  w.iss.installMandate(signAs(w.K.owner, 'mandate', m));
  // (1) the mandate digest of the package is not the current one
  const r1 = issue(w, old).rejection;
  assert.deepEqual([r1.code, r1.nextAction, r1.fieldPath], ['E_DIGEST_MISMATCH', 'reseal', 'package']);
  // (2) the policy digest of the package is not the current one
  const wrongPolicy = sealPackage({
    bindings: [httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r2' })],
    policyDigest: new Uint8Array(32).fill(7), mandateDigest: w.iss.mandate.digest, workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1',
    expiresAt: w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }],
  });
  assert.equal(issue(w, wrongPolicy).rejection.code, 'E_DIGEST_MISMATCH');
  // (3) both stale
  const both = sealPackage({ ...{ bindings: wrongPolicy.pkg.get('bindings') }, policyDigest: new Uint8Array(32).fill(7), mandateDigest: old.pkg.get('mandate_digest'), workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1', expiresAt: w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }] });
  assert.equal(issue(w, both).rejection.code, 'E_DIGEST_MISMATCH');
  // (4) resealed with the current mandate and policy: issued
  const resealed = seal(w, { domain: 'github:o/r3' });
  assert.ok(issue(w, resealed).payload);
});
