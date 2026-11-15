// A végrehajtó-stub (P2a): EffectPackage-et zár, Permitet kér (mTLS, CBOR), aktiválási bizonyítékot ad, a szoftveres tárban
// fogyaszt, megfigyelő módú receiptet ír, ellenjegyzést kér, és a meglévő verifier bundle-jét állítja össze.
import { randomBytes } from 'node:crypto';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { targetScopeHash } from '../issuer/activation.js';
import { activationEvidence, observeReceiptPayload, signReceipt } from './receipt.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** A Permit-kérés törzse (a P2a alakja, az 1.2an rögzíti). */
export function permitRequest({ pkg, bindingIndex = 0, aud, executorKid, targetScope, approvals, displayDigest, taskId, interactive = null, breakGlass = null, mipVersion = 'riftseal-mip/1.0' }) {
  return new Map([
    ['mip_version', mipVersion], ['package', pkg], ['binding_index', bindingIndex], ['aud', aud], ['cnf', new Map([[3, executorKid]])],
    ['target_scope', targetScope], ['secret_ref', new Map([['secret_id', 'gh-token'], ['secret_version', '3']])],
    ['broker_transform', new Map([['transform_id', 'bt-github-rest'], ['transform_version', '1']])],
    ['approvals', approvals], ['display_digest', displayDigest], ['task_id', taskId], ['interactive', interactive], ['break_glass', breakGlass],
  ]);
}

export async function requestPermitOverTls(client, req, issuerPublicKey) {
  const r = await client.call('POST', '/v1/permit', req);
  if (r.status !== 200) return { ok: false, status: r.status, rejection: r.body };
  const bytes = r.body.get('permit');
  const payload = decode(coseVerify(bytes, issuerPublicKey).payload);
  // MIP 1.2aq U-164 (MIP-SOLO-8): a válasz informatív `solo` leírója (az aláírt Permiten kívül); a végrehajtó a receiptbe másolja
  return { ok: true, bytes, payload, mipVersion: r.body.get('mip_version'), solo: r.body.get('solo') ?? null };
}

/** Aktiválás és fogyasztás a fogyasztási ponton; a hatás az `effect` (a stubban szimulált kiküldés). */
export async function consumeWithEvidence(cp, permit, { executorKey, now, effect, nonce = new Uint8Array(randomBytes(16)), check = 'consume', runId = null, git = null, crashAt, commitCrashAt }) {
  const tsh = targetScopeHash(cp.targetScope);
  const evidence = activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: cp.id, targetScopeHash: tsh, nonce,
  }, executorKey);
  const result = await cp.consume({ permitBytes: permit.bytes, permit: permit.payload, evidence, targetScopeHash: tsh, effect, check, runId, git, crashAt, commitCrashAt });
  return { evidence, result };
}

/** Megfigyelő módú receipt a fogyasztás kimenetéből (MIP-OBJ-23, MIP-PROTO-19). */
export function writeReceipt({ permit, outcome, now, displayDigest, workloadId, keyStatusSnapshotId, store, lease, timeErrorBound, maxTimeErrorBound, executorKey, decision, solo = null }) {
  const payload = observeReceiptPayload({
    permit: permit.payload, outcome, iat: now(), displayDigest, workloadId, keyStatusSnapshotId, storeId: store.storeId,
    writerEpoch: lease.epoch, timeErrorBound, maxTimeErrorBound, inventoryAtConsumption: permit.payload.get('inventory_state'),
    receiptSeq: 0, previousCoreDigest: null, decision, solo,
  });
  return { payload, bytes: signReceipt(payload, executorKey) };
}

const pinKey = (coseKey, kid) => ({ kid: hex(kid), cose_key: hex(encode(coseKey)) });

/**
 * A verifier bundle-je (src/verifier/bundle.js nevei) a kibocsátó pillanatképeiből és a tulajdonos pin-anyagából.
 * @param o { receipt, permit, mandateBytes, policyBytes, register, revocation, keyStatus: [], countersignature,
 *   owner: { coseKey, kid }, issuer: { coseKey, kid }, mandateHistory: [COSE], asOf }
 */
export function assembleBundle(o) {
  return {
    receipt: o.receipt, permit: o.permit, mandate: o.mandateBytes, policy: o.policyBytes, keyRegister: o.register,
    revocationSnapshot: o.revocation, countersignature: o.countersignature, keyStatusSnapshots: o.keyStatus, serverStatements: [],
    mandateHistory: [],
    pin: {
      owner_keys: [pinKey(o.owner.coseKey, o.owner.kid)], issuer_keys: [pinKey(o.issuer.coseKey, o.issuer.kid)],
      mandate_history: o.mandateHistory.map(hex), key_status_snapshots: [],
    },
    asOf: o.asOf,
  };
}

export const displayDigestOf = (render) => digest('display-digest', encode(render));
