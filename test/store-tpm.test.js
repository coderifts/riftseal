// P2b, TPM store (src/store/tpm/, swtpm): the MIP-PROTO-19 NV indexes, the two TPM2_NV_Certify certificates of the head, the
// attesting registration (EK certificate, AK, ActivateCredential), the 20 P2b CONF ids, the CONF-662 head chain vector from the real
// NV index, and soft–TPM parity. Skipped without swtpm (test/p2a/tpm-world.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode } from '../src/cbor.js';
import { swtpmCleanup, SKIP, tpmWorld, tpmBackend, registerTpm } from './p2a/tpm-world.js';

swtpmCleanup(); // live-6: the swtpm children of this file stop in its after hook
import { makeWorld, makeStore, seal, issue, consume, anchor, M } from './p2a/world.js';
import { jti, pkg, attempt } from './p2a/store-helpers.js';
import { seqBytes } from '../src/store/soft/record.js';
import { mth } from '../src/store/soft/merkle.js';
import { chainInput, PROVISIONING_CONSTANT } from '../src/store/soft/soft-tpm.js';
import { qualifyingData } from '../src/store/soft/head.js';
import { RH, NV, NT, OBJ, ALG, SU, withNt } from '../src/store/tpm/marshal.js';
import { COUNTER_ATTRS, CHAIN_ATTRS, AK_ATTRS, akTemplate, INDEX } from '../src/store/tpm/backend.js';
import { nvPublic } from '../src/store/tpm/tpm2.js';
import { CTRL } from '../src/store/tpm/sync-transport.js';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { digest } from '../src/digest.js';
import { enforcedReceiptPayload, signReceipt } from '../src/executor/receipt.js';
import { assembleBundle } from '../src/executor/stub.js';
import { anchorReceipt } from '../src/issuer/anchor-tsa.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { verifyBundle } from '../src/verifier/index.js';
import { DISPLAY, SPIFFE } from './p2a/world.js';

const hex = (b) => Buffer.from(b).toString('hex');
const T = { skip: SKIP };
const tpmAttempt = (tw, o = {}) => attempt(tw, { store: tw.tpmStore, lease: tw.tpmLease, ...o });
const rejectsRegistration = (fn, code) => assert.throws(fn, (e) => (code ? e.code === code : true));

async function withWorld(o, fn) {
  const tw = await tpmWorld(o);
  try { await fn(tw); } finally { await tw.close(); }
}

/** TPM reset (control port CMD_INIT, then Startup(CLEAR)); the primary keys again (identical from the seed). */
function tpmReset(tw, { orderly = false } = {}) {
  if (orderly) tw.backend.tpm.shutdown(SU.STATE);
  assert.equal(tw.transport.control(CTRL.INIT, new Uint8Array(4)), 0);
  tw.backend.tpm.startup(SU.CLEAR);
  tw.backend.loadKeys();
}

test('MIP-CONF-812: the head chain vector P, E_0 and E_1–E_3 byte for byte from the swtpm TPM_NT_EXTEND index', T, async () => {
  const t = await tpmBackend();
  try {
    t.backend.tpm.nvIncrement(INDEX.counter);
    t.backend.tpm.nvExtend(INDEX.chain, PROVISIONING_CONSTANT);
    assert.equal(hex(t.backend.read().chain), '373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5');
    const L = [
      M([['id', ['jti-a', 'ATTEMPTED', seqBytes(1)]], ['state', 'ATTEMPTED']]),
      M([['id', ['jti-b', 'REJECTED', seqBytes(2)]], ['state', 'REJECTED'], ['reason', 'cas_conflict']]),
      M([['id', [null, 'CANARY_IMPORT', seqBytes(3)]], ['state', 'COMMITTED'], ['list_hash', new Uint8Array(32).fill(0xab)]]),
    ].map(encode);
    const out = [];
    for (let k = 1; k <= 3; k++) { t.backend.extend(chainInput(mth(L.slice(0, k)), 1)); out.push(hex(t.backend.read().chain)); }
    assert.deepEqual(out, ['6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c', 'f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960', 'fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90']);
  } finally { await t.close(); }
});

test('MIP-CONF-811: the soft and the TPM store give the same store_root and head chain for the same record sequence', T, async () => {
  await withWorld({}, async (tw) => {
    const soft = makeWorld();
    for (const [w, store, lease] of [[soft, soft.store, soft.lease], [tw, tw.tpmStore, tw.tpmLease]]) {
      attempt(w, { store, lease, jti: jti(1), at: 1000 }); store.commit(jti(1), {}, lease);
      attempt(w, { store, lease, jti: jti(2), pkg: pkg(2), at: 1000 }); store.reject(jti(2), { reason: 'cas_conflict' }, lease);
      store.importCanary(new Uint8Array(32).fill(0xab), lease);
    }
    assert.equal(hex(soft.store.root), hex(tw.tpmStore.root));
    assert.deepEqual(soft.store.disk.heads.map((h) => hex(h.chain)), tw.tpmStore.disk.heads.map((h) => hex(h.chain)));
    assert.equal(tw.tpmStore.lastHead.attestation, 'tpm');
  });
});

test('MIP-CONF-707: fresh store after provisioning (C_0, the provisioning extend, both indexes certified, the ids registered), the first mutation can be consumed, no false compromise', T, async () => {
  await withWorld({}, async (tw) => {
    const st = tw.iss.stores.get('tpm-store-1');
    assert.equal(st.attesting, true);
    assert.equal(tpmAttempt(tw).state, 'ATTEMPTED');
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, true, r.reason);
    assert.equal(st.compromised, false);
    assert.ok(r.tsa?.time, 'the head got an RFC 3161 anchor');
  });
});

test('MIP-CONF-496: the NV index redefined on the same handle (other attribute, the NV Name changes): RECONCILING, no consumption', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    tw.backend.tpm.nvUndefine(INDEX.chain);
    tw.backend.tpm.nvDefine(nvPublic({ index: INDEX.chain, attributes: CHAIN_ATTRS | NV.OWNERREAD, size: 32 }));
    tw.backend.tpm.nvExtend(INDEX.chain, PROVISIONING_CONSTANT);
    assert.throws(() => tpmAttempt(tw, { jti: jti(2), pkg: pkg(2) }), (e) => e.code === 'E_RECONCILING');
    assert.equal(tw.tpmStore.records.length, 1);
  });
});

test('MIP-CONF-527: the registered counter_id is computed from the NV Name before the first provisioning step: the first consumption is a provisioning error, not RECONCILING', T, async () => {
  await withWorld({}, async (tw) => {
    tw.tpmStore.disk.registered = tw.backend.idsBeforeWritten();
    assert.throws(() => tpmAttempt(tw), (e) => e.code === 'E_PROVISIONING');
    assert.equal(tw.tpmStore.status, 'OK');
    assert.equal(tw.tpmStore.records.length, 0);
  });
});

test('MIP-CONF-658: TPM Reset and TPM Restart with CLEAR_STCLEAR = CLEAR, ORDERLY = CLEAR on the head chain index: WRITTEN stays SET, the chain continues from the previous E', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    const before = tw.backend.read();
    tpmReset(tw); // TPM Reset
    assert.deepEqual(tw.backend.read().chain, before.chain);
    assert.ok(tw.backend.nvPublics().chain.parsed.attributes & NV.WRITTEN);
    tpmReset(tw, { orderly: true }); // TPM Restart: Startup(CLEAR) after Shutdown(STATE)
    assert.deepEqual(tw.backend.read().chain, before.chain);
    assert.equal(tpmAttempt(tw, { jti: jti(2), pkg: pkg(2) }).state, 'ATTEMPTED'); // the chain continues, the store consumes
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
  });
});

test('MIP-CONF-659: the head chain index with CLEAR_STCLEAR or ORDERLY SET, not of type TPM_NT_EXTEND, without SHA-256 nameAlg or with a dataSize other than 32: the store is not acceptable', T, async () => {
  const cases = [
    ['CLEAR_STCLEAR', { chainAttrs: CHAIN_ATTRS | NV.CLEAR_STCLEAR }],
    ['ORDERLY', { chainAttrs: CHAIN_ATTRS | NV.ORDERLY }],
    ['not EXTEND', { chainAttrs: withNt(CHAIN_ATTRS, NT.ORDINARY) }],
    ['SHA-1 nameAlg', { chainNameAlg: 0x0004, chainSize: 20 }],
  ];
  for (const [label, define] of cases) {
    let tw;
    try {
      tw = await tpmWorld({ define, register: false });
      rejectsRegistration(() => registerTpm(tw));
      assert.equal(tw.iss.stores.has('tpm-store-1'), false, label);
    } catch (e) {
      assert.ok(e.name === 'TpmError', `${label}: ${e.message}`); // the TPM itself rejects the definition
    } finally { await tw?.close(); }
  }
  // the TPM itself does not extend a non-EXTEND head chain; the issuer also rejects it from the publicArea
  const tw = await tpmWorld({ register: false });
  try {
    const id = tw.backend.identity();
    tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: id.ekPublic, ekCert: tw.vendor.issueEkCert(id.ekPoint).der, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
    const pending = tw.iss.tpmPending.get('tpm-store-1');
    const pubs = tw.backend.nvPublics();
    const ordinary = nvPublic({ index: INDEX.chain, attributes: withNt(CHAIN_ATTRS, NT.ORDINARY) | NV.WRITTEN, size: 32 });
    rejectsRegistration(() => tw.iss.registerTpmStore({ storeId: 'tpm-store-1', reattestation: null, epoch: 1, credential: pending.credential, counterPublic: pubs.counter.public, chainPublic: ordinary, certify: tw.backend.attest(pending.nonce) }), 'E_NV_CHAIN');
  } finally { await tw.close(); }
  const t = await tpmBackend({ define: null }); // a dataSize other than 32 for a SHA-256 EXTEND index: the TPM returns TPM_RC_SIZE
  try { assert.throws(() => t.backend.define({ chainSize: 16 }), (e) => e.name === 'TpmError'); } finally { await t.close(); }
});

test('MIP-CONF-660: the head attestation is signed by a key that is not restricted, not fixedTPM or not bound to the EK: not acceptable', T, async () => {
  for (const attributes of [AK_ATTRS & ~OBJ.restricted, (AK_ATTRS & ~(OBJ.fixedTPM | OBJ.fixedParent))]) {
    const tw = await tpmWorld({ register: false, akTemplate: akTemplate({ attributes }) });
    try { rejectsRegistration(() => registerTpm(tw), 'E_AK_ATTRIBUTES'); } finally { await tw.close(); }
  }
  const tw = await tpmWorld({ register: false });
  try { rejectsRegistration(() => registerTpm(tw, { skipActivation: true }), 'E_AK_BINDING'); } finally { await tw.close(); }
});

test('MIP-CONF-677: E_k−1 is missing from the qualifyingData of the mutation head attestation: the head is not acceptable', T, async () => {
  await withWorld({}, async (tw) => {
    tw.tpmStore.faults.qualify = (o) => (o.nonce ? qualifyingData(o) : qualifyingData({ ...o, prevChain: new Uint8Array(0) }));
    tpmAttempt(tw);
    tw.tpmStore.faults.qualify = undefined;
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, false);
    assert.match(r.reason, /extraData/);
  });
});

test('MIP-CONF-683: E_k−1 is missing from the qualifyingData of the anchored head: not acceptable', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    tw.tpmStore.faults.qualify = (o) => (o.nonce ? qualifyingData({ ...o, prevChain: new Uint8Array(0) }) : qualifyingData(o));
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, false);
    assert.match(r.reason, /extraData/);
  });
});

test('MIP-CONF-694: the extraData of the certificate is empty or not the qualifyingData of the formula: not acceptable', T, async () => {
  await withWorld({}, async (tw) => {
    tw.tpmStore.faults.qualify = () => new Uint8Array(32).fill(7);
    tpmAttempt(tw);
    tw.tpmStore.faults.qualify = undefined;
    assert.match(anchor(tw, tw.tpmStore).reason, /extraData/);
  });
  const tw = await tpmWorld({ register: false });
  try {
    const id = tw.backend.identity();
    tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: id.ekPublic, ekCert: tw.vendor.issueEkCert(id.ekPoint).der, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
    const ch = tw.iss.tpmPending.get('tpm-store-1');
    const credential = ch.credential; // the binding is not the condition under test here
    const certify = tw.backend.attest(new Uint8Array(0)); // empty qualifyingData → empty extraData
    const pubs = tw.backend.nvPublics();
    rejectsRegistration(() => tw.iss.registerTpmStore({ storeId: 'tpm-store-1', reattestation: null, epoch: 1, credential, counterPublic: pubs.counter.public, chainPublic: pubs.chain.public, certify }), 'E_CERTIFY');
  } finally { await tw.close(); }
});

test('MIP-CONF-679: store registered with a software TPM (without an EK certificate) or with a revoked EK certificate: not acceptable', T, async () => {
  for (const [ekCert, code] of [['none', 'E_EK_CERT'], ['revoked', 'E_EK_REVOKED']]) {
    // the serial number of the first EK certificate of the vendor is 100 (0x64): the policy tpm_ek_revoked_serials (MIP 1.2ao, PROTO-19)
    const tw = await tpmWorld({ register: false, revokedEkSerials: ekCert === 'revoked' ? [new Uint8Array([0x64])] : undefined });
    try { rejectsRegistration(() => registerTpm(tw, { ekCert }), code); } finally { await tw.close(); }
  }
});

test('MIP-CONF-680: the AK without a TPM2_MakeCredential / TPM2_ActivateCredential binding, or not bound to the certified EK: not acceptable', T, async () => {
  const tw = await tpmWorld({ register: false });
  const other = await tpmBackend();
  try {
    rejectsRegistration(() => registerTpm(tw, { skipActivation: true }), 'E_AK_BINDING');
    // MakeCredential for the EK of another TPM: the TPM of the AK cannot activate it
    const id = tw.backend.identity(); const oid = other.backend.identity();
    const ch = tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: oid.ekPublic, ekCert: tw.vendor.issueEkCert(oid.ekPoint).der, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
    assert.throws(() => tw.backend.activate(ch), (e) => e.name === 'TpmError');
  } finally { await other.close(); await tw.close(); }
});

test('MIP-CONF-681: the certificate of a second index pair with the same attributes in the head assertion: the id recomputed from the indexName is not the registered one, not acceptable', T, async () => {
  await withWorld({}, async (tw) => {
    const second = { counter: 0x01510011, chain: 0x01510012 };
    tw.backend.tpm.nvDefine(nvPublic({ index: second.chain, attributes: CHAIN_ATTRS, size: 32 }));
    tw.backend.tpm.nvExtend(second.chain, PROVISIONING_CONSTANT);
    tpmAttempt(tw);
    const r = anchor(tw, tw.tpmStore, { mutate: (sub) => {
      const qd = qualifyingData({ storeRoot: sub.head.storeRoot, counter: sub.head.counter, writerEpoch: sub.head.writerEpoch, prevChain: sub.head.prevChain, nonce: sub.head.nonce });
      const forged = tw.backend.tpm.nvCertify(tw.backend.ak.handle, second.chain, qd, 32);
      return { ...sub, head: { ...sub.head, tpm: { ...sub.head.tpm, chain: forged } } };
    } });
    assert.equal(r.accepted, false);
    assert.match(r.reason, /chain_id|nvContents/);
  });
});

test('MIP-CONF-682: the counter index defined with TPMA_NV_ORDERLY SET (hybrid counter): checked from the Name, the store is not acceptable', T, async () => {
  const tw = await tpmWorld({ register: false, define: { counterAttrs: COUNTER_ATTRS | NV.ORDERLY } });
  try { rejectsRegistration(() => registerTpm(tw), 'E_NV_ORDERLY'); } finally { await tw.close(); }
});

test('MIP-CONF-684: the store rebuilt with indexes redefined with the same publicArea: the counter restarts, E starts from the provisioning value, the recomputation at anchoring yields a compromise', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
    const before = tw.backend.read();
    tw.backend.tpm.nvUndefine(INDEX.counter); tw.backend.tpm.nvUndefine(INDEX.chain);
    tw.backend.define();
    tw.backend.provision();
    const after = tw.backend.read();
    assert.deepEqual(after.chainId, before.chainId); // the same Name
    assert.notDeepEqual(after.chain, before.chain);
    // the "rebuilt" store: a fresh disk on the same index pair, and one mutation
    const rebuilt = new (tw.tpmStore.constructor)({ storeId: 'tpm-store-1', tpm: tw.backend, signingKey: tw.K.executor.privateKey, now: tw.now, anchorInterval: 3600 });
    rebuilt.disk.registered = { counterId: after.counterId, chainId: after.chainId };
    const t0 = tw.backend.read();
    rebuilt.disk.heads.push(tw.tpmStore.lastHead); rebuilt.disk.lastAnchor = { ...tw.tpmStore.disk.lastAnchor };
    rebuilt.disk.records = [...tw.tpmStore.records]; rebuilt.disk.nextSeq = tw.tpmStore.disk.nextSeq; rebuilt.disk.lastSeenCounter = t0.counter;
    rebuilt.disk.epoch = tw.tpmLease.epoch; rebuilt.faults.skipCheck = true;
    attempt(tw, { store: rebuilt, lease: tw.tpmLease, jti: jti(5), pkg: pkg(5) });
    const r = anchor(tw, rebuilt);
    assert.equal(r.accepted, false);
    assert.equal(r.compromised, true, r.reason);
  });
});

test('MIP-CONF-685: head after TPM2_Clear (resetCount = 0): a new store, not acceptable without owner reattestation', T, async () => {
  await withWorld({}, async (tw) => {
    tpmReset(tw); // resetCount 1
    tpmAttempt(tw);
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
    tw.backend.tpm.clear();
    tw.backend.loadKeys();
    tw.backend.define(); tw.backend.provision();
    tw.tpmStore.faults.skipCheck = true;
    tw.tpmStore.disk.lastSeenCounter = 0;
    tpmAttempt(tw, { jti: jti(2), pkg: pkg(2) });
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, false);
    assert.match(r.reason, /resetCount/);
  });
});

test('MIP-CONF-686: between two certified heads the resetCount decreases, or the clock decreases without a resetCount increase: the store is not acceptable', T, async () => {
  for (const tamper of [(c) => ({ ...c, resetCount: c.resetCount + 5 }), (c) => ({ ...c, clock: c.clock + 10n ** 12n })]) {
    await withWorld({}, async (tw) => {
      const st = tw.iss.stores.get('tpm-store-1');
      st.lastClock = tamper(st.lastClock); // the value of the previous certified head was greater
      tpmAttempt(tw);
      const r = anchor(tw, tw.tpmStore);
      assert.equal(r.accepted, false);
      assert.match(r.reason, /resetCount|clock/);
    });
  }
});

test('MIP-CONF-692: the AK of the head attestation is in the Storage hierarchy (per the qualifiedSigner): not acceptable', T, async () => {
  const tw = await tpmWorld({ register: false, akHierarchy: RH.OWNER });
  try { rejectsRegistration(() => registerTpm(tw), 'E_AK_HIERARCHY'); } finally { await tw.close(); }
});

test('MIP-CONF-693: head certified with an ECDAA-scheme AK (the extraData and the qualifiedSigner are Empty Buffer): not acceptable', T, async () => {
  // the TPM accepts the ECDAA template but gives no NV_Certify without TPM2_Commit; the issuer rejects it at the challenge
  const tw = await tpmWorld({ register: false, provision: false, akTemplate: akTemplate({ scheme: { alg: ALG.ECDAA, count: 0 } }) });
  try {
    rejectsRegistration(() => registerTpm(tw), 'E_AK_ECDAA');
    assert.throws(() => tw.backend.attest(new Uint8Array(32)), (e) => e.name === 'TpmError');
  } finally { await tw.close(); }
});

test('MIP-CONF-708: store without the provisioning step (TPMA_NV_WRITTEN CLEAR on the counter before the first mutation): not acceptable', T, async () => {
  const tw = await tpmWorld({ register: false, provision: false });
  try {
    tw.backend.provision({ skipIncrement: true });
    assert.throws(() => registerTpm(tw)); // a TPMA_NV_WRITTEN CLEAR index cannot be certified (TPM_RC_NV_UNINITIALIZED)
    assert.equal(tw.iss.stores.has('tpm-store-1'), false);
  } finally { await tw.close(); }
});

test('MIP-CONF-714: the head chain without the provisioning extend (TPMA_NV_WRITTEN CLEAR, cannot be certified, the chain_id cannot be registered): the store is not acceptable', T, async () => {
  const tw = await tpmWorld({ register: false, provision: false });
  try {
    tw.backend.provision({ skipExtend: true });
    assert.throws(() => registerTpm(tw));
    assert.equal(tw.iss.stores.has('tpm-store-1'), false);
  } finally { await tw.close(); }
});

test('MIP-CONF-810: the first anchored receipt from a TPM store (RFC 3161 on the receipt signature field, anchored countersignature): the verifier exits 0, proves and proves_ceiling per 5.1', T, async () => {
  await withWorld({}, async (tw) => {
    const p = issue(tw, seal(tw));
    assert.equal(p.payload.get('enforcement'), 'broker');
    const r = await consume(tw, p, { cp: Object.assign(tw.tpmCp, { id: 'cp-tpm-1' }) });
    assert.equal(r.result.state, 'COMMITTED');
    const a = anchor(tw, tw.tpmStore);
    assert.equal(a.accepted, true, a.reason);
    const kss = tw.iss.latestKeyStatus();
    const kssId = decode(coseVerify(kss, tw.K.issuer.publicKey).payload).get('snapshot_id');
    const head = tw.tpmStore.lastHead;
    const payload = enforcedReceiptPayload({
      permit: p.payload, outcome: 'REQUEST_DISPATCHED', iat: tw.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: kssId,
      storeId: 'tpm-store-1', writerEpoch: tw.tpmLease.epoch, timeErrorBound: 120, maxTimeErrorBound: 250, inventoryAtConsumption: 'clean',
      receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest: digest('input', head.tpm.chain.attest),
    });
    tw.clock.t += 60;
    const anchored = anchorReceipt(tw.tsa, signReceipt(payload, tw.K.executor.privateKey), tw.now());
    tw.clock.t += 10;
    const cs = tw.iss.countersign(M([['mip_version', 'riftseal-mip/1.0'], ['receipt', anchored.bytes]]));
    const m = tw.iss.mandate.payload;
    const hist = signObject(tw.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', tw.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
    const bundle = assembleBundle({ receipt: anchored.bytes, permit: p.bytes, mandateBytes: tw.mandateBytes, policyBytes: tw.policyBytes, register: tw.iss.keyRegisterObject(), revocation: tw.iss.revocationSnapshot(), keyStatus: [kss], countersignature: cs, owner: tw.K.owner, issuer: tw.K.issuer, mandateHistory: [hist], asOf: { value: tw.now() - 10, source: 'anchored' } });
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons));
    assert.equal(v.output.countersign, 'valid');
    assert.equal(v.output.proves, 'request');
    assert.equal(v.output.proves_ceiling, 'request_row');
    assert.ok(payload.get('claims').includes('ENFORCE_ACTIVE'));
  });
});

export { makeStore, seal, issue, consume };
