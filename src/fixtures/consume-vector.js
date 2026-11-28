// Full-record golden leaf vector (conformance/vectors/consume-record.v1.leaves.json) from the real issuer record: the issuer
// issues a Permit, the consumption point activates and consumes in the software store (ATTEMPTED, COMMITTED; on a second binding
// wire_mismatch REJECTED with the `wire_evidence_hash` of the DEF-18 statement), plus the canary import leaf. Every input is fixed
// (time, jti, salt, HMAC key, host seed), so the records, leaves, roots and head chain are byte-identical.
// The vector is the full-record golden vector of the MIP 2.1 consume record row (MIP-CONF-799); its `source` names the row of the
// English MIP 1.2as (the second item of the pre-publication golden reset, conformance/RESET-2026-11-15.md). `node src/fixtures/consume-vector.js`.
// The file name does not end in `.v1.json` because the JS and Python tests that walk the COSE object vectors (test/fixtures.test.js,
// python/tests/test_vectors.py) read every `*.v1.json` as a COSE vector; test/conformance-p2a.test.js measures this vector.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { encode } from '../cbor.js';
import { signWith } from '../cose.js';
import { loadKeys } from './keys.js';
import { T0, M, policyPayload, mandatePayload, fixtureRecord, RENDER } from './build.js';
import { diag } from './diag.js';
import { MIP_AT_FILE, MIP_AT_SHA256 } from './mip-pin.js';
import { Issuer } from '../issuer/issuer.js';
import { TYP } from '../issuer/constants.js';
import { CanaryList } from '../issuer/canary.js';
import { SoftTpm } from '../store/soft/soft-tpm.js';
import { SoftStore } from '../store/soft/store.js';
import { Controller } from '../store/soft/controller.js';
import { EMPTY_ROOT, mth } from '../store/soft/merkle.js';
import { leafOf, recordBytes } from '../store/soft/record.js';
import { ConsumptionPoint } from '../executor/consumption-point.js';
import { sealPackage, httpBinding } from '../executor/package.js';
import { permitRequest, consumeWithEvidence, displayDigestOf } from '../executor/stub.js';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');
const label = (s, n) => new Uint8Array(createHash('sha256').update(`riftseal-fixture/consume-vector/${s}`).digest()).subarray(0, n);
const SPIFFE = 'spiffe://riftseal.test/workload/wl-test-1';
const SCOPE = M([['provider', 'github'], ['host', 'api.github.com'], ['route_template', '/repos/{owner}/{repo}/git/refs/{ref}']]);

const signAs = (k, slug, payload) => signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: TYP[slug], payload: encode(payload), spec: null }, k.signRaw);

function world() {
  const K = loadKeys();
  const now = () => T0;
  let n = 0;
  const iss = new Issuer({
    signer: { alg: -19, kid: K.issuer.kid, signRaw: K.issuer.signRaw, publicKey: K.issuer.publicKey, coseKey: K.issuer.coseKey },
    ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now, config: { newJti: () => label(`jti-${++n}`, 16), enforcement: 'observe', inventory: () => 'clean' }, // issuer-sweep-1 (3): named, no default
  });
  iss.canary = new CanaryList({ hmacKey: label('hmac-key', 32) });
  iss.loadPolicy(signAs(K.owner, 'policy', policyPayload(K)));
  iss.installMandate(signAs(K.owner, 'mandate', mandatePayload(K, iss.policy.digest, { validFrom: T0 - 86400, exp: T0 + 30 * 86400 })));
  const tpm = new SoftTpm(label('host-seed', 32));
  const store = new SoftStore({ storeId: 'exec-store-1', tpm, signingKey: K.executor.privateKey, now, verifyReattestation: (b) => Boolean(iss.openReattestation(b)), evidenceVerifier: (x) => iss.verifyEvidence(x) });
  const ids = store.provision();
  const lease = new Controller({ now, leaseSeconds: 3600 }).acquire('exec-store-1', 'writer-1', { store });
  iss.registerStore({ storeId: 'exec-store-1', reattestation: signAs(K.owner, 'owner-reattestation', M([[6, T0], ['counter_id', ids.counterId], ['chain_id', ids.chainId], ['predecessor_chain_id', null]])), epoch: lease.epoch });
  iss.setInitialAnchor('exec-store-1', { size: 0, root: EMPTY_ROOT, counter: store.lastHead.counter, chain: store.lastHead.chain });
  const cp = new ConsumptionPoint({
    id: 'cp-broker-1', store, lease: () => lease, now, timeErrorBound: 120, anchorGrace: 300, mandateDigest: iss.mandate.digest, mandate: iss.mandate.payload, targetScope: SCOPE,
    activate: async (m) => ({ status: 200, body: iss.activate(m) }),
  });
  return { K, iss, store, cp, now, tpm };
}

function permit(w, sealed, bindingIndex) {
  const approvals = ['approver1', 'approver2'].map((c) => fixtureRecord(w.K[c], ['approve', sealed.digest, displayDigestOf(RENDER)], { nonce: w.iss.nonces.issue('approval'), iat: T0 }));
  const bytes = w.iss.requestPermit(permitRequest({ pkg: sealed.pkg, bindingIndex, aud: 'executor:exec-test-1', executorKid: w.K.executor.kid, targetScope: SCOPE, approvals, displayDigest: displayDigestOf(RENDER), taskId: `task-${bindingIndex}` }), { workloadId: SPIFFE });
  return { bytes, payload: decode(coseVerify(bytes, w.K.issuer.publicKey).payload) };
}

export async function consumeVector() {
  const w = world();
  const bindings = [0, 1].map((i) => httpBinding({ host: 'api.github.com', method: 'PATCH', path: `/repos/o/r/git/refs/heads/b${i}`, body: `{"sha":"${i}"}`, domain: 'github:o/r' }));
  const sealed = sealPackage({ bindings, policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, workloadId: SPIFFE, executorId: 'exec-test-1', expiresAt: T0 + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], salt: (i) => label(`salt-${i}`, 16) });
  const opt = { executorKey: w.K.executor.privateKey, now: w.now };
  const p0 = permit(w, sealed, 0);
  await consumeWithEvidence(w.cp, p0, { ...opt, nonce: label('nonce-0', 16), effect: async () => ({ outcome: 'REQUEST_DISPATCHED' }) });
  const p1 = permit(w, sealed, 1);
  const statement = signAs(w.K.def18, 'server-statement', M([[1, 'def18-test'], [6, T0 + 60], ['package_digest', sealed.digest], ['binding_index', 1], ['transition_observed', false]]));
  await consumeWithEvidence(w.cp, p1, { ...opt, nonce: label('nonce-1', 16), effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: statement }) });
  const { listHash } = w.iss.updateCanary([label('decoy-package', 32)]);
  w.store.importCanary(listHash, w.cp.lease());
  const data = w.store.records.map(recordBytes);
  return {
    vector: 'consume-record', version: 1, source: { mip: MIP_AT_FILE, sha256: MIP_AT_SHA256, row: '2.1 Consume record and store leaf (CBOR)' },
    note: 'the real issuer record: issuer → consumption point → software store (store_backend: soft); leaf = SHA-256(0x00 ‖ CBOR(record)), store_root is the RFC 6962 MTH of append in sequence order, the head chain from E_0 with d_k = SHA-256(store_root_k ‖ writer_epoch)',
    package_digest: hex(sealed.digest), writer_epoch: w.cp.lease().epoch, wire_evidence_preimage_hex: hex(statement),
    records: w.store.records.map((r, i) => ({ seq: i + 1, state: r.get('state'), cbor_hex: hex(data[i]), diag: diag(r), leaf: hex(leafOf(r)), store_root_after: hex(mth(data.slice(0, i + 1))) })),
    store_root: hex(mth(data)),
    head_chain: w.store.disk.heads.map((h) => ({ counter: h.counter, chain: hex(h.chain), store_root: hex(h.storeRoot), size: h.size })),
  };
}

export const consumeVectorText = async () => JSON.stringify(await consumeVector(), null, 2) + '\n';

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('conformance/vectors/consume-record.v1.leaves.json', ROOT), await consumeVectorText());
  console.log('conformance/vectors/consume-record.v1.leaves.json written');
}
