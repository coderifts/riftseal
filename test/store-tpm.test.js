// P2b, TPM-tár (src/store/tpm/, swtpm): a MIP-PROTO-19 NV-indexei, a fej két TPM2_NV_Certify-tanúsítványa, az attesztáló
// regisztráció (EK-tanúsítvány, AK, ActivateCredential), a 20 P2b-s CONF-azonosító, a CONF-662 fejlánc-vektor a valódi
// NV-indexből, és a soft–TPM paritás. A swtpm hiányában skip (test/p2a/tpm-world.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode } from '../src/cbor.js';
import { SKIP, tpmWorld, tpmBackend, registerTpm } from './p2a/tpm-world.js';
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

/** TPM-reset (vezérlőport CMD_INIT, majd Startup(CLEAR)); a primary kulcsok újra (a seedből azonosak). */
function tpmReset(tw, { orderly = false } = {}) {
  if (orderly) tw.backend.tpm.shutdown(SU.STATE);
  assert.equal(tw.transport.control(CTRL.INIT, new Uint8Array(4)), 0);
  tw.backend.tpm.startup(SU.CLEAR);
  tw.backend.loadKeys();
}

test('MIP-CONF-812: a fejlánc-vektor P, E_0 és E_1–E_3 bájtra a swtpm TPM_NT_EXTEND indexéből', T, async () => {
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

test('MIP-CONF-811: a soft és a TPM tár ugyanarra a rekordsorra ugyanazt a store_root-ot és fejláncot adja', T, async () => {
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

test('MIP-CONF-707: friss tár a provisioning után (C_0, a provisioning-extend, mindkét index tanúsítva, az azonosítók regisztrálva), az első mutáció fogyasztható, nincs téves kompromittálás', T, async () => {
  await withWorld({}, async (tw) => {
    const st = tw.iss.stores.get('tpm-store-1');
    assert.equal(st.attesting, true);
    assert.equal(tpmAttempt(tw).state, 'ATTEMPTED');
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, true, r.reason);
    assert.equal(st.compromised, false);
    assert.ok(r.tsa?.time, 'a fej RFC 3161 horgonyt kapott');
  });
});

test('MIP-CONF-496: az NV-index ugyanazon a handle-ön újradefiniálva (más attribútum, az NV Name változik): RECONCILING, fogyasztás nincs', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    tw.backend.tpm.nvUndefine(INDEX.chain);
    tw.backend.tpm.nvDefine(nvPublic({ index: INDEX.chain, attributes: CHAIN_ATTRS | NV.OWNERREAD, size: 32 }));
    tw.backend.tpm.nvExtend(INDEX.chain, PROVISIONING_CONSTANT);
    assert.throws(() => tpmAttempt(tw, { jti: jti(2), pkg: pkg(2) }), (e) => e.code === 'E_RECONCILING');
    assert.equal(tw.tpmStore.records.length, 1);
  });
});

test('MIP-CONF-527: a regisztrált counter_id a provisioning első léptetése előtti NV Name-ből számolt: az első fogyasztás provisioning-hiba, nem RECONCILING', T, async () => {
  await withWorld({}, async (tw) => {
    tw.tpmStore.disk.registered = tw.backend.idsBeforeWritten();
    assert.throws(() => tpmAttempt(tw), (e) => e.code === 'E_PROVISIONING');
    assert.equal(tw.tpmStore.status, 'OK');
    assert.equal(tw.tpmStore.records.length, 0);
  });
});

test('MIP-CONF-658: TPM Reset és TPM Restart a fejlánc indexen CLEAR_STCLEAR = CLEAR, ORDERLY = CLEAR mellett: a WRITTEN SET marad, a lánc a korábbi E-ről folytatódik', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    const before = tw.backend.read();
    tpmReset(tw); // TPM Reset
    assert.deepEqual(tw.backend.read().chain, before.chain);
    assert.ok(tw.backend.nvPublics().chain.parsed.attributes & NV.WRITTEN);
    tpmReset(tw, { orderly: true }); // TPM Restart: Shutdown(STATE) után Startup(CLEAR)
    assert.deepEqual(tw.backend.read().chain, before.chain);
    assert.equal(tpmAttempt(tw, { jti: jti(2), pkg: pkg(2) }).state, 'ATTEMPTED'); // a lánc folytatódik, a tár fogyaszt
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
  });
});

test('MIP-CONF-659: a fejlánc index CLEAR_STCLEAR vagy ORDERLY SET-tel, nem TPM_NT_EXTEND típussal, nem SHA-256 nameAlg-gal vagy 32-től eltérő dataSize-zal: a tár nem fogadható', T, async () => {
  const cases = [
    ['CLEAR_STCLEAR', { chainAttrs: CHAIN_ATTRS | NV.CLEAR_STCLEAR }],
    ['ORDERLY', { chainAttrs: CHAIN_ATTRS | NV.ORDERLY }],
    ['nem EXTEND', { chainAttrs: withNt(CHAIN_ATTRS, NT.ORDINARY) }],
    ['SHA-1 nameAlg', { chainNameAlg: 0x0004, chainSize: 20 }],
  ];
  for (const [label, define] of cases) {
    let tw;
    try {
      tw = await tpmWorld({ define, register: false });
      rejectsRegistration(() => registerTpm(tw));
      assert.equal(tw.iss.stores.has('tpm-store-1'), false, label);
    } catch (e) {
      assert.ok(e.name === 'TpmError', `${label}: ${e.message}`); // a TPM maga elutasítja a definíciót
    } finally { await tw?.close(); }
  }
  // a nem-EXTEND fejláncot a TPM maga sem extendeli; a kibocsátó a publicArea-ból is elutasítja
  const tw = await tpmWorld({ register: false });
  try {
    const id = tw.backend.identity();
    tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: id.ekPublic, ekCert: tw.vendor.issueEkCert(id.ekPoint).der, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
    const pending = tw.iss.tpmPending.get('tpm-store-1');
    const pubs = tw.backend.nvPublics();
    const ordinary = nvPublic({ index: INDEX.chain, attributes: withNt(CHAIN_ATTRS, NT.ORDINARY) | NV.WRITTEN, size: 32 });
    rejectsRegistration(() => tw.iss.registerTpmStore({ storeId: 'tpm-store-1', reattestation: null, epoch: 1, credential: pending.credential, counterPublic: pubs.counter.public, chainPublic: ordinary, certify: tw.backend.attest(pending.nonce) }), 'E_NV_CHAIN');
  } finally { await tw.close(); }
  const t = await tpmBackend({ define: null }); // 32-től eltérő dataSize SHA-256 EXTEND indexre: a TPM TPM_RC_SIZE-t ad
  try { assert.throws(() => t.backend.define({ chainSize: 16 }), (e) => e.name === 'TpmError'); } finally { await t.close(); }
});

test('MIP-CONF-660: a fej-attesztációt nem restricted, nem fixedTPM vagy az EK-hoz nem kötött kulcs írja alá: nem fogadható', T, async () => {
  for (const attributes of [AK_ATTRS & ~OBJ.restricted, (AK_ATTRS & ~(OBJ.fixedTPM | OBJ.fixedParent))]) {
    const tw = await tpmWorld({ register: false, akTemplate: akTemplate({ attributes }) });
    try { rejectsRegistration(() => registerTpm(tw), 'E_AK_ATTRIBUTES'); } finally { await tw.close(); }
  }
  const tw = await tpmWorld({ register: false });
  try { rejectsRegistration(() => registerTpm(tw, { skipActivation: true }), 'E_AK_BINDING'); } finally { await tw.close(); }
});

test('MIP-CONF-677: a mutáció fej-attesztációjának qualifyingData-jából hiányzik az E_k−1: a fej nem fogadható', T, async () => {
  await withWorld({}, async (tw) => {
    tw.tpmStore.faults.qualify = (o) => (o.nonce ? qualifyingData(o) : qualifyingData({ ...o, prevChain: new Uint8Array(0) }));
    tpmAttempt(tw);
    tw.tpmStore.faults.qualify = undefined;
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, false);
    assert.match(r.reason, /extraData/);
  });
});

test('MIP-CONF-683: a horgonyzott fej qualifyingData-jából hiányzik az E_k−1: nem fogadható', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    tw.tpmStore.faults.qualify = (o) => (o.nonce ? qualifyingData({ ...o, prevChain: new Uint8Array(0) }) : qualifyingData(o));
    const r = anchor(tw, tw.tpmStore);
    assert.equal(r.accepted, false);
    assert.match(r.reason, /extraData/);
  });
});

test('MIP-CONF-694: a tanúsítvány extraData-ja üres vagy nem a képlet szerinti qualifyingData: nem fogadható', T, async () => {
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
    const credential = ch.credential; // a kötés itt nem a vizsgált feltétel
    const certify = tw.backend.attest(new Uint8Array(0)); // üres qualifyingData → üres extraData
    const pubs = tw.backend.nvPublics();
    rejectsRegistration(() => tw.iss.registerTpmStore({ storeId: 'tpm-store-1', reattestation: null, epoch: 1, credential, counterPublic: pubs.counter.public, chainPublic: pubs.chain.public, certify }), 'E_CERTIFY');
  } finally { await tw.close(); }
});

test('MIP-CONF-679: szoftveres (EK-tanúsítvány nélküli) vagy visszavont EK-tanúsítványú TPM-mel regisztrált tár: nem fogadható', T, async () => {
  for (const [ekCert, code] of [['none', 'E_EK_CERT'], ['revoked', 'E_EK_REVOKED']]) {
    // a gyártó első EK-tanúsítványának sorozatszáma 100 (0x64): a policy tpm_ek_revoked_serials-e (MIP 1.2ao, PROTO-19)
    const tw = await tpmWorld({ register: false, revokedEkSerials: ekCert === 'revoked' ? [new Uint8Array([0x64])] : undefined });
    try { rejectsRegistration(() => registerTpm(tw, { ekCert }), code); } finally { await tw.close(); }
  }
});

test('MIP-CONF-680: az AK TPM2_MakeCredential / TPM2_ActivateCredential kötés nélkül, vagy nem a tanúsított EK-hoz kötve: nem fogadható', T, async () => {
  const tw = await tpmWorld({ register: false });
  const other = await tpmBackend();
  try {
    rejectsRegistration(() => registerTpm(tw, { skipActivation: true }), 'E_AK_BINDING');
    // a másik TPM EK-jára adott MakeCredential: az AK TPM-je nem tudja aktiválni
    const id = tw.backend.identity(); const oid = other.backend.identity();
    const ch = tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: oid.ekPublic, ekCert: tw.vendor.issueEkCert(oid.ekPoint).der, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
    assert.throws(() => tw.backend.activate(ch), (e) => e.name === 'TpmError');
  } finally { await other.close(); await tw.close(); }
});

test('MIP-CONF-681: egy második, azonos attribútumú index-pár tanúsítványa a fej-assertionban: az indexName-ből újraszámolt azonosító nem a regisztrált, nem fogadható', T, async () => {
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

test('MIP-CONF-682: a számláló index TPMA_NV_ORDERLY SET-tel definiálva (hibrid számláló): a Name-ből ellenőrizve, a tár nem fogadható', T, async () => {
  const tw = await tpmWorld({ register: false, define: { counterAttrs: COUNTER_ATTRS | NV.ORDERLY } });
  try { rejectsRegistration(() => registerTpm(tw), 'E_NV_ORDERLY'); } finally { await tw.close(); }
});

test('MIP-CONF-684: a tár azonos publicArea-val újradefiniált indexekkel újraépítve: a számláló újraindul, az E a provisioning-értékről indul, a horgonyzáskori újraszámolás kompromittálást ad', T, async () => {
  await withWorld({}, async (tw) => {
    tpmAttempt(tw);
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
    const before = tw.backend.read();
    tw.backend.tpm.nvUndefine(INDEX.counter); tw.backend.tpm.nvUndefine(INDEX.chain);
    tw.backend.define();
    tw.backend.provision();
    const after = tw.backend.read();
    assert.deepEqual(after.chainId, before.chainId); // azonos Name
    assert.notDeepEqual(after.chain, before.chain);
    // a „újraépített” tár: friss lemez ugyanazon az indexpáron, és egy mutáció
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

test('MIP-CONF-685: TPM2_Clear utáni fej (resetCount = 0): új tár, tulajdonosi újraattesztálás nélkül nem fogadható', T, async () => {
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

test('MIP-CONF-686: két tanúsított fej között a resetCount csökken, vagy a clock csökken a resetCount növekedése nélkül: a tár nem fogadható', T, async () => {
  for (const tamper of [(c) => ({ ...c, resetCount: c.resetCount + 5 }), (c) => ({ ...c, clock: c.clock + 10n ** 12n })]) {
    await withWorld({}, async (tw) => {
      const st = tw.iss.stores.get('tpm-store-1');
      st.lastClock = tamper(st.lastClock); // az előző tanúsított fej értéke nagyobb volt
      tpmAttempt(tw);
      const r = anchor(tw, tw.tpmStore);
      assert.equal(r.accepted, false);
      assert.match(r.reason, /resetCount|clock/);
    });
  }
});

test('MIP-CONF-692: a fej-attesztáció AK-ja a Storage hierarchiában (a qualifiedSigner szerint): nem fogadható', T, async () => {
  const tw = await tpmWorld({ register: false, akHierarchy: RH.OWNER });
  try { rejectsRegistration(() => registerTpm(tw), 'E_AK_HIERARCHY'); } finally { await tw.close(); }
});

test('MIP-CONF-693: ECDAA-sémájú AK-val tanúsított fej (az extraData és a qualifiedSigner Empty Buffer): nem fogadható', T, async () => {
  // a TPM az ECDAA-sablont elfogadja, de TPM2_Commit nélkül NV_Certify-t nem ad; a kibocsátó a kihívásnál elutasítja
  const tw = await tpmWorld({ register: false, provision: false, akTemplate: akTemplate({ scheme: { alg: ALG.ECDAA, count: 0 } }) });
  try {
    rejectsRegistration(() => registerTpm(tw), 'E_AK_ECDAA');
    assert.throws(() => tw.backend.attest(new Uint8Array(32)), (e) => e.name === 'TpmError');
  } finally { await tw.close(); }
});

test('MIP-CONF-708: provisioning-léptetés nélküli tár (az első mutáció előtt TPMA_NV_WRITTEN CLEAR a számlálón): nem fogadható', T, async () => {
  const tw = await tpmWorld({ register: false, provision: false });
  try {
    tw.backend.provision({ skipIncrement: true });
    assert.throws(() => registerTpm(tw)); // a TPMA_NV_WRITTEN CLEAR index nem tanúsítható (TPM_RC_NV_UNINITIALIZED)
    assert.equal(tw.iss.stores.has('tpm-store-1'), false);
  } finally { await tw.close(); }
});

test('MIP-CONF-714: a fejlánc provisioning-extend nélkül (a TPMA_NV_WRITTEN CLEAR, nem tanúsítható, a chain_id nem regisztrálható): a tár nem fogadható', T, async () => {
  const tw = await tpmWorld({ register: false, provision: false });
  try {
    tw.backend.provision({ skipExtend: true });
    assert.throws(() => registerTpm(tw));
    assert.equal(tw.iss.stores.has('tpm-store-1'), false);
  } finally { await tw.close(); }
});

test('MIP-CONF-810: az első horgonyzott receipt TPM-tárból (RFC 3161 a receipt signature-mezőjén, anchored ellenjegyzés): a verifier exit 0, a proves és a proves_ceiling az 5.1 szerint', T, async () => {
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
