// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-1…MIP-FORGE-8): the platform-independent core of a forge gate, an internal interface (not a
// public API): what a gate on a forge's required status check needs whatever the forge is, taken out of the patterns of the
// deployment gate (src/executor/github-hook/deploy-gate.js) and the hook gate (src/hook/service.js), which stay as they are:
//   PendingRecords      the gate's records in one JSON file next to the store (src/owed-records.js: a write that fails is owed to the
//                       tick); a file that cannot be read stops the gate (E_STORE_FILE); a held set keeps a tick off a record a call
//                       is working on
//   sealForge           the package over the git binding (MIP-GIT-9: ['git', repository_id, ref, parent_oid, tree_sha256]) with the
//                       git/3 translator's descriptor and the record's atomicity domain
//   decide              the approvals (the approver service's agent API) and the Permit of the in-process issuer within the window
//   consumeForge        the activation evidence (a fresh nonce) and the consumption at the gate's point (targetKind git by default)
//   storeStateOf        the store's record of a jti (the resume after a stop goes by it)
//   writeForgeReceipt   the observe receipt, its bundle, the sidecar and the gate's unsigned file in one receipt directory, the
//                       chain kept from the receipt directories (src/hook/receipt.js)
// tool-gate-1 (MIP 1.2be): the MCP tool gate (src/tool/service.js) uses PendingRecords, decide, consumeForge, storeStateOf and
// writeForgeReceipt too: decide takes a `label` (the log's and the task id's prefix, default forge) and an `aborted` () → a reason or
// null (a call its client cancelled: the wait ends and a Permit that comes is dropped), consumeForge a `targetKind` (default git).
// A forge's own part (its REST client, its webhook, its status, its inventory) is an adapter beside this module (src/forge/gitea/).
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { syncDir, writeSynced } from '../durable-file.js';
import { gitBinding, sealPackage } from '../executor/package.js';
import { activationEvidence, observeReceiptPayload, signReceipt } from '../executor/receipt.js';
import { assembleBundle, permitRequest } from '../executor/stub.js';
import { signSidecar, SIDECAR_FILE } from '../executor/github-hook/sidecar.js';
import { targetScopeHash } from '../issuer/activation.js';
import { Rejection } from '../issuer/rejection.js';
import { OwedRecords } from '../owed-records.js';
import { verifyBundle } from '../verifier/index.js';
import { bundleFileBytes, bundleFiles, loadBundleFile, BUNDLE_FILE_NAME } from '../verifier/bundle-file.js';
import { descriptorOf, newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { chainOf, coreDigestOf, receiptDirsOf, receiptOfPermit, writeChain } from '../hook/receipt.js';

export const GIT_XLT = newestBuiltin('git');
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** The pending file cannot be read: the gate does not start (its consumed records would not go on). */
export class ForgeStateError extends Error {
  constructor(message) { super(message); this.name = 'ForgeStateError'; this.code = 'E_STORE_FILE'; }
}

/** The gate's records, keyed by their atomicity domain, in one JSON file written durably. */
export class PendingRecords extends OwedRecords {
  constructor(file, log = null) {
    super({ file, records: PendingRecords.#load(file), log });
    this.held = new Set();
  }

  static #load(file) {
    if (!file || !existsSync(file)) return {};
    let v;
    try { v = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { v = new Error(e.message); }
    if (v instanceof Error || !v || typeof v !== 'object' || Array.isArray(v)) {
      throw new ForgeStateError(`E_STORE_FILE: ${file} cannot be read as the gate's pending records (${v instanceof Error ? v.message : 'not a JSON object'}): the consumed records of the store would not go on; the gate does not start`);
    }
    return v;
  }

  /** `fn` with the record held; a record another call holds is not touched (null). */
  async hold(key, fn) {
    if (this.held.has(key)) return null;
    this.held.add(key);
    try { return await fn(); } finally { this.held.delete(key); }
  }
}

/** The blast radius of a git change: the changed paths as files (the consumer's own count, MIP-XLT-11). */
const blastOf = (changes) => ({ files: changes.length, hunks: changes.length, tables: 0, hosts: 0 });

/**
 * The package of one record: the git binding over the record's repository_id, ref, parent_oid and tree_sha256, the git/3 descriptor.
 * @param o { iss, workloadId, pointId, rec { domain, repository_id, ref, parent_oid, tree_sha256, head_sha, material } } @returns { pkg, digest }
 */
export function sealForge({ iss, workloadId, pointId, rec }) {
  return sealPackage({
    bindings: [gitBinding({ repositoryId: rec.repository_id, ref: rec.ref, parentOid: raw(rec.parent_oid), treeSha256: raw(rec.tree_sha256), domain: rec.domain })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId, executorId: pointId,
    expiresAt: iss.now() + iss.config.packageDeadline, commitments: [{ path: ['base_versions', rec.ref], value: rec.parent_oid }],
    translators: [descriptorOf(GIT_XLT)], blastRadius: blastOf(rec.material.body.changes),
  });
}

/** The registry digest of git/3 (the receipt's translator_digests). */
export const gitTranslatorDigest = () => hex(translatorDigest(GIT_XLT));

/**
 * The approvals and the Permit within the window. @param o { approver { submit, take }, iss, rec, sealed, targetScope, executorKid,
 *   workloadId, now, sleep (ms), pollS, waitS, log, label (default 'forge'), aborted () → reason or null }
 * @returns { bytes, payload, display } or { refused, cause }
 */
export async function decide(o) {
  const { rec, sealed } = o;
  const label = o.label ?? 'forge';
  const gone = () => { const why = o.aborted?.() ?? null; return why ? { refused: why, cause: 'cancelled' } : null; };
  let put;
  try { put = await o.approver.submit({ package_hex: hex(encode(sealed.pkg)), binding_index: 0, material: rec.material }); } catch (e) {
    return { refused: `the approver service does not answer (${e.message})`, cause: 'approver' };
  }
  if (put?.status !== 201 || typeof put.json?.id !== 'string') return { refused: `the approval request was not taken (HTTP ${put?.status}${put?.json?.error ? `: ${put.json.error}` : ''})`, cause: 'approver' };
  o.log?.(`${label}: ${rec.domain}: approval request ${put.json.id}, until ${rec.deadline}`);
  let records = null;
  while (!records) {
    if (gone()) return gone();
    if (o.now() >= rec.deadline) return { refused: `no decision within ${o.waitS} s`, cause: 'window' };
    let r;
    try { r = await o.approver.take(put.json.id); } catch (e) { r = { status: null, json: { error: e.message } }; }
    if (r?.status === 200 && r.json?.state === 'ready') records = r.json.records_hex.map((h) => decode(raw(h)));
    else if (r?.status !== 200) return { refused: `the approval records cannot be taken (HTTP ${r?.status}${r?.json?.error ? `: ${r.json.error}` : ''})`, cause: 'approver' };
    else await o.sleep(o.pollS * 1000);
  }
  const content = records[0]?.get?.('content');
  const display = Array.isArray(content) && content[2] instanceof Uint8Array ? content[2] : null;
  const req = permitRequest({ pkg: sealed.pkg, aud: o.iss.config.aud, executorKid: o.executorKid, targetScope: o.targetScope, approvals: records, displayDigest: display, taskId: `${label}-${rec.domain}` });
  for (;;) {
    if (gone()) return gone();
    if (o.now() >= rec.deadline) return { refused: `no Permit within ${o.waitS} s`, cause: 'window' };
    try {
      const bytes = o.iss.requestPermit(req, { workloadId: o.workloadId });
      return { bytes, payload: decode(coseVerify(bytes, o.iss.signer.publicKey).payload), display };
    } catch (e) {
      if (!(e instanceof Rejection)) return { refused: `the issuer did not answer (${e.message})`, cause: 'issuer' };
      // the veto window (MIP-PROTO-5) and the lease queue: wait within the window
      if (e.code === 'E_HUMAN_PENDING' && e.retryable && e.nextAction === 'retry_after') { await o.sleep(Math.max(1, e.extra?.retry_after ?? o.pollS) * 1000); continue; }
      return { refused: `no Permit: ${e.code}${e.fieldPath ? ` (${e.fieldPath})` : ''}: ${e.hint}`, cause: e.code === 'E_POLICY_DENIED' || e.code === 'E_HUMAN_PENDING' ? 'declined' : 'refused' };
    }
  }
}

/** The consumption at the gate's point: the evidence (a fresh nonce), then cp.consume with the effect. */
export async function consumeForge({ cp, permit, executorKey, pointId, ownTargetScope, now, effect, targetKind = 'git' }) {
  const tsh = targetScopeHash(ownTargetScope);
  const evidence = activationEvidence({ jti: permit.payload.get(7), aud: permit.payload.get(3), iat: now(), packageDigest: permit.payload.get('package_digest'), consumptionPointId: pointId, targetScopeHash: tsh, nonce: new Uint8Array(randomBytes(32)) }, executorKey);
  return cp.consume({ permitBytes: permit.bytes, permit: permit.payload, evidence, targetScopeHash: tsh, ownTargetScope, check: 'consume', runId: null, git: null, targetKind, effect });
}

/** A record's Permit (`permit`, hex): { bytes, payload }. */
export const permitOf = (rec) => { const bytes = raw(rec.permit); return { bytes, payload: decode(decode(bytes)[2]) }; };

/** The store's state of a jti (hex), or null without a record. */
export const storeStateOf = (cp, jtiHex) => (jtiHex ? cp.store.recordOf(raw(jtiHex))?.get?.('state') ?? null : null);

/** Whether the Permit has a receipt directory already (written before a stop, or before its mark on the record). */
export const receiptWritten = (receiptDir, permitBytes) => existsSync(receiptDir) && Boolean(receiptOfPermit(receiptDir, receiptDirsOf(receiptDir), permitBytes));

/**
 * One receipt directory receipts/<seq>-<sha256> under `receiptDir`: receipt.cose, permit.cose, countersignature.cose,
 * verifier-output.json, the bundle, sidecar.cose and the gate's unsigned file (`extra`: { name, json }), written under a temporary name
 * and renamed; a Permit whose directory is there gets no second one. @param o { iss, cp, executorKey, workloadId, owner, issuerKey,
 *   policyBytes, mandateBytes, mandateHistory, receiptDir, now, rec (display_digest, translator_digest), permit { bytes, payload },
 *   outcome, observedTipOid (hex or null), observedVia, inventoryAtConsumption, writers (count or null), evidence (the sidecar's), extra }
 * @returns { path, payload, bytes, verifier: { exitCode, output }, existing? }
 */
export function writeForgeReceipt(o) {
  const { iss, cp, rec, permit } = o;
  mkdirSync(o.receiptDir, { recursive: true, mode: 0o700 });
  const dirs = receiptDirsOf(o.receiptDir);
  const done = receiptOfPermit(o.receiptDir, dirs, permit.bytes);
  if (done) {
    const at = join(o.receiptDir, done.name);
    const chain = chainOf(o.receiptDir, dirs);
    if (chain.last) writeChain(o.receiptDir, chain);
    const bytes = new Uint8Array(readFileSync(join(at, 'receipt.cose')));
    const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(at, BUNDLE_FILE_NAME)))));
    return { path: at, payload: decode(decode(bytes)[2]), bytes, verifier: { exitCode: v.exitCode, output: v.output }, existing: true };
  }
  const chain = chainOf(o.receiptDir, dirs);
  const kss = iss.latestKeyStatus(permit.payload.get(4) - permit.payload.get(6));
  const kssId = decode(coseVerify(kss, o.issuerKey.publicKey).payload).get('snapshot_id');
  const payload = observeReceiptPayload({
    permit: permit.payload, outcome: o.outcome, iat: o.now(), displayDigest: raw(rec.display_digest), workloadId: o.workloadId,
    keyStatusSnapshotId: kssId, storeId: cp.store.storeId, writerEpoch: cp.lease().epoch, timeErrorBound: cp.timeErrorBound,
    maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'), inventoryAtConsumption: o.inventoryAtConsumption,
    receiptSeq: chain.seq, previousCoreDigest: chain.previous, decision: 'approve', writersOutsideExecutor: o.writers,
    observedTipOid: o.observedTipOid ? raw(o.observedTipOid) : null, observedVia: o.observedVia ?? null, translatorDigests: [raw(rec.translator_digest)],
  });
  const bytes = signReceipt(payload, o.executorKey);
  const cs = iss.countersign(new Map([['mip_version', payload.get('mip_version')], ['receipt', bytes]]), { issuerVerified: [] });
  const bundle = assembleBundle({
    receipt: bytes, permit: permit.bytes, mandateBytes: o.mandateBytes, policyBytes: o.policyBytes, register: iss.keyRegisterObject(),
    revocation: iss.revocationSnapshot(), keyStatus: iss.keyStatusSince(kss), countersignature: cs, owner: o.owner, issuer: o.issuerKey,
    mandateHistory: o.mandateHistory, asOf: { value: o.now(), source: 'nts' },
  });
  const v = verifyBundle(bundle);
  const sidecar = signSidecar({ jti: permit.payload.get(7), receiptPayloadBytes: decode(bytes)[2], receiptSeq: chain.seq, evidence: o.evidence }, o.executorKey);
  const name = `${String(chain.seq).padStart(8, '0')}-${createHash('sha256').update(bytes).digest('hex')}`;
  const out = join(o.receiptDir, name);
  const tmp = `${out}.tmp-${process.pid}`;
  rmSync(tmp, { recursive: true, force: true });
  try {
    mkdirSync(tmp, { mode: 0o700 });
    writeSynced(join(tmp, 'receipt.cose'), bytes);
    writeSynced(join(tmp, 'permit.cose'), permit.bytes);
    writeSynced(join(tmp, 'countersignature.cose'), cs);
    writeSynced(join(tmp, 'verifier-output.json'), `${JSON.stringify(v.output)}\n`);
    writeSynced(join(tmp, BUNDLE_FILE_NAME), bundleFileBytes(bundleFiles(bundle)));
    writeSynced(join(tmp, SIDECAR_FILE), sidecar);
    writeSynced(join(tmp, o.extra.name), `${JSON.stringify(o.extra.json)}\n`);
    syncDir(tmp);
    renameSync(tmp, out);
  } catch (e) {
    rmSync(tmp, { recursive: true, force: true });
    throw e;
  }
  syncDir(o.receiptDir);
  writeChain(o.receiptDir, { seq: chain.seq + 1, previous: coreDigestOf(bytes), last: name });
  return { path: out, payload, bytes, verifier: { exitCode: v.exitCode, output: v.output } };
}
