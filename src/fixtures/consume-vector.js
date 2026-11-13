// Teljes rekordú arany levél-vektor (conformance/vectors/consume-record.v1.leaves.json) a valódi kibocsátói rekordból: a kibocsátó
// Permitet ad, a fogyasztási pont aktivál és a szoftveres tárban fogyaszt (ATTEMPTED, COMMITTED; egy második kötésen
// wire_mismatch REJECTED a DEF-18 állítás `wire_evidence_hash`-ével), és a kanári-import levele. Minden bemenet rögzített
// (idő, jti, só, HMAC-kulcs, hoszt-seed), így a rekordok, a levelek, a gyökerek és a fejlánc bájtra azonosak.
// A vektor a MIP 1.2ao 2.1 consume-rekord sorának teljes rekordú arany vektora (MIP-CONF-799). `node src/fixtures/consume-vector.js`.
// A fájlnév nem `.v1.json` végű, mert a COSE-objektumok vektorait bejáró JS- és Python-tesztek (test/fixtures.test.js,
// python/tests/test_vectors.py) minden `*.v1.json`-t COSE-vektorként olvasnak; a vektort a test/conformance-p2a.test.js méri.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { encode } from '../cbor.js';
import { signWith } from '../cose.js';
import { loadKeys } from './keys.js';
import { T0, M, policyPayload, mandatePayload, assertionRecord, RENDER } from './build.js';
import { diag } from './diag.js';
import { MIP_FILE, MIP_SHA256 } from './mip-pin.js';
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

const signAs = (k, slug, payload) => signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: TYP[slug], payload: encode(payload) }, k.signRaw);

function world() {
  const K = loadKeys();
  const now = () => T0;
  let n = 0;
  const iss = new Issuer({
    signer: { alg: -19, kid: K.issuer.kid, signRaw: K.issuer.signRaw, publicKey: K.issuer.publicKey, coseKey: K.issuer.coseKey },
    ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now, config: { newJti: () => label(`jti-${++n}`, 16) },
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
  const approvals = ['approver1', 'approver2'].map((c) => assertionRecord(w.K[c], ['approve', sealed.digest, displayDigestOf(RENDER)], { nonce: w.iss.nonces.issue('approval'), iat: T0 }));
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
    vector: 'consume-record', version: 1, source: { mip: MIP_FILE, sha256: MIP_SHA256, row: '2.1 Consume-rekord és tár-levél (CBOR)' },
    note: 'a valódi kibocsátói rekord: kibocsátó → fogyasztási pont → szoftveres tár (store_backend: soft); levél = SHA-256(0x00 ‖ CBOR(rekord)), a store_root a sorszám szerinti hozzáfűzés RFC 6962 MTH-ja, a fejlánc E_0-tól d_k = SHA-256(store_root_k ‖ writer_epoch)',
    package_digest: hex(sealed.digest), writer_epoch: w.cp.lease().epoch, wire_evidence_preimage_hex: hex(statement),
    records: w.store.records.map((r, i) => ({ seq: i + 1, state: r.get('state'), cbor_hex: hex(data[i]), diag: diag(r), leaf: hex(leafOf(r)), store_root_after: hex(mth(data.slice(0, i + 1))) })),
    store_root: hex(mth(data)),
    head_chain: w.store.disk.heads.map((h) => ({ counter: h.counter, chain: hex(h.chain), store_root: hex(h.storeRoot), size: h.size })),
  };
}

export const consumeVectorText = async () => JSON.stringify(await consumeVector(), null, 2) + '\n';

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('conformance/vectors/consume-record.v1.leaves.json', ROOT), await consumeVectorText());
  console.log('conformance/vectors/consume-record.v1.leaves.json írva');
}
