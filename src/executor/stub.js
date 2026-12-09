// The executor stub (P2a): seals an EffectPackage, requests a Permit (mTLS, CBOR), provides activation evidence, consumes in the
// software store, writes an observe-mode receipt, requests a countersignature, and assembles the bundle for the existing verifier.
import { randomBytes } from 'node:crypto';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { targetScopeHash } from '../issuer/activation.js';
import { activationEvidence, observeReceiptPayload, signReceipt } from './receipt.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** The Permit request body (the P2a shape, fixed by 1.2an). */
export function permitRequest({ pkg, bindingIndex = 0, aud, executorKid, targetScope, approvals, displayDigest, taskId, interactive = null, breakGlass = null, mipVersion = 'riftseal-mip/1.0', gitTreeOid = null }) {
  const req = new Map([
    ['mip_version', mipVersion], ['package', pkg], ['binding_index', bindingIndex], ['aud', aud], ['cnf', new Map([[3, executorKid]])],
    ['target_scope', targetScope], ['secret_ref', new Map([['secret_id', 'gh-token'], ['secret_version', '3']])],
    ['broker_transform', new Map([['transform_id', 'bt-github-rest'], ['transform_version', '1']])],
    ['approvals', approvals], ['display_digest', displayDigest], ['task_id', taskId], ['interactive', interactive], ['break_glass', breakGlass],
  ]);
  // MIP 1.2as U-180: the hosted git path names the candidate tree the issuer fetches itself (absent elsewhere)
  if (gitTreeOid) req.set('git_tree_oid', gitTreeOid);
  return req;
}

export async function requestPermitOverTls(client, req, issuerPublicKey) {
  const r = await client.call('POST', '/v1/permit', req);
  if (r.status !== 200) return { ok: false, status: r.status, rejection: r.body };
  const bytes = r.body.get('permit');
  const payload = decode(coseVerify(bytes, issuerPublicKey).payload);
  // MIP 1.2aq U-164 (MIP-SOLO-8): the informative `solo` descriptor of the response (outside the signed Permit); the executor copies it into the receipt
  return { ok: true, bytes, payload, mipVersion: r.body.get('mip_version'), solo: r.body.get('solo') ?? null };
}

/** Activation and consumption at the consumption point; the effect is `effect` (a simulated dispatch in the stub). */
export async function consumeWithEvidence(cp, permit, { executorKey, now, effect, nonce = new Uint8Array(randomBytes(16)), check = 'consume', runId = null, git = null, crashAt, commitCrashAt }) {
  const tsh = targetScopeHash(cp.targetScope);
  const evidence = activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: cp.id, targetScopeHash: tsh, nonce,
  }, executorKey);
  const result = await cp.consume({ permitBytes: permit.bytes, permit: permit.payload, evidence, targetScopeHash: tsh, effect, check, runId, git, crashAt, commitCrashAt });
  return { evidence, result };
}

/** Observe-mode receipt from the consumption outcome (MIP-OBJ-23, MIP-PROTO-19). */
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
 * The verifier bundle (names from src/verifier/bundle.js) from the issuer snapshots and the owner pin material.
 * @param o { receipt, permit, mandateBytes, policyBytes, register, revocation, keyStatus: [], countersignature,
 *   owner: { coseKey, kid } (the root of the owner key chain), issuer: { coseKey, kid }, mandateHistory: [COSE], asOf,
 *   keyChanges: [COSE] (schema-4, 1.2at U-200: the owner key changes from the root), recovery: { kid, cose_key } (the pinned recovery
 *   key; with it the pin is of bundle format 1.2at), writerBaseline (receipt-evidence-1-f1: the owner-signed writer baseline's COSE
 *   bytes the runtime loaded, the optional writer-baseline.cose element of MIP-GIT-18; without it the bundle has no such key) }
 */
export function assembleBundle(o) {
  return {
    receipt: o.receipt, permit: o.permit, mandate: o.mandateBytes, policy: o.policyBytes, keyRegister: o.register,
    revocationSnapshot: o.revocation, countersignature: o.countersignature, keyStatusSnapshots: o.keyStatus, serverStatements: [],
    mandateHistory: [], keyChanges: o.keyChanges ?? [],
    ...(o.writerBaseline ? { writerBaseline: o.writerBaseline } : {}),
    pin: deploymentPin(o),
    asOf: o.asOf,
  };
}

/**
 * The deployment's pin (pin.json form) from its owner chain root, issuer key, mandate history and recovery key: the bundle's pin.json,
 * and (recovery-pin-1b, U-203) the pin the self-test configures for its own receipts (--pin), built from the runtime directory itself.
 * @param o { owner: { coseKey, kid }, issuer: { coseKey, kid }, mandateHistory: [COSE], recovery: { kid, cose_key } | null }
 */
export function deploymentPin(o) {
  return {
    owner_keys: [pinKey(o.owner.coseKey, o.owner.kid)], issuer_keys: [pinKey(o.issuer.coseKey, o.issuer.kid)],
    mandate_history: o.mandateHistory.map(hex), key_status_snapshots: [],
    ...(o.recovery ? { spec_version: '1.2at', recovery_keys: [o.recovery] } : {}),
  };
}

export const displayDigestOf = (render) => digest('display-digest', encode(render));
