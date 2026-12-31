// hook-gate-1 (MIP 1.2bb, MIP-HOOK-4, MIP-HOOK-6, MIP-HOOK-7): the receipt of one gated tool call, written after the PostToolUse or
// PostToolUseFailure of its tool_use_id: the observe-mode receipt core (src/executor/receipt.js: `enforcement: observe`, `proves:
// decision`, OBSERVE_ONLY, `writers_outside_executor_at_consumption` null, so never INVENTORY_CLEAN), the issuer's countersignature,
// the bundle the verifier reads, and beside them, unsigned, hook.json (the call's data the 2.1 receipt has no field for, U-225), in one
// directory receipts/<seq>-<sha256 of the receipt> under the hook directory, written under a temporary name and renamed (the pattern
// of src/issuer/github/runtime.js). The chain of the receipts (receipt_seq, previous_receipt_core_digest) is kept in receipts/chain.json.
// fix-060 (MIP 1.2bc, review-060 Low 3): the receipt directories are the chain's record, chain.json follows them: the next receipt_seq
// is past the highest directory and its previous core digest is that directory's receipt, so a stop between a directory's rename and
// the chain.json write repeats no receipt_seq; a call whose receipt directory is there (its permit.cose) gets no second receipt.
// gitea-gate-1 (MIP 1.2bd): the chain helpers are exported; the Gitea gate's receipts (src/forge/core.js) keep their chain the same way.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { syncDir, writeDurable, writeSynced } from '../durable-file.js';
import { observeReceiptPayload, signReceipt } from '../executor/receipt.js';
import { assembleBundle } from '../executor/stub.js';
import { verifyBundle } from '../verifier/index.js';
import { bundleFileBytes, bundleFiles, loadBundleFile, BUNDLE_FILE_NAME } from '../verifier/bundle-file.js';
import { canonicalBytes } from '../jcs.js';

export const HOOK_FILE = 'hook.json';
export const HOOK_FORMAT = 'riftseal-hook/1';
export const CHAIN_FILE = 'chain.json';
export const OUTCOMES = Object.freeze(['ok', 'failed', 'unobserved']);

const hex = (b) => Buffer.from(b).toString('hex');

/** The 2.2 `input` digest of the JCS of a JSON value (a tool_response, or a failure's error text). */
export function responseDigest(v) {
  try { return hex(digest('input', canonicalBytes(v ?? null, { integersOnly: false }))); } catch { return null; }
}

/** The key classes of MIP-OBJ-19. */
export const KEY_CLASSES = Object.freeze(['A', 'B']);

/**
 * MIP-HOOK-7: the key class of the approvals of a Permit, from the mandate's credentials: the one class when they share it, `mixed`
 * otherwise, null without approvals. fix-060 (review-060 Note 6): null as well when an approval's credential is not in the mandate or
 * carries no class A or B: the gate does not state a class it did not read.
 */
export function keyClassOf(permitPayload, mandatePayload) {
  const creds = mandatePayload?.get('credentials') ?? [];
  const classes = new Set();
  for (const rec of permitPayload.get('approvals') ?? []) {
    const id = rec?.get?.('assertion')?.get?.('credential_id');
    const c = creds.find((x) => id instanceof Uint8Array && x.get('credential_id') instanceof Uint8Array && Buffer.compare(Buffer.from(x.get('credential_id')), Buffer.from(id)) === 0);
    const k = c?.get?.('key_class');
    if (!KEY_CLASSES.includes(k)) return null;
    classes.add(k);
  }
  if (classes.size === 0) return null;
  return classes.size === 1 ? [...classes][0] : 'mixed';
}

/** hook.json (MIP 1.2bb, U-225): the fields of riftseal-hook/1, unsigned. */
export function hookRecord(rec, { outcome, responseDigestHex, sameMachine, keyClass }) {
  if (!OUTCOMES.includes(outcome)) throw new Error(`hook.json outcome is one of ${OUTCOMES.join(', ')}`);
  return {
    format: HOOK_FORMAT, session_id: rec.session_id, tool_use_id: rec.tool_use_id, tool_name: rec.tool_name, cwd: rec.cwd,
    permission_mode: rec.permission_mode, outcome, tool_response_digest: responseDigestHex ?? null, same_machine: sameMachine === true,
    key_class: keyClass, hook_source: 'unknown',
  };
}

export function readChain(dir) {
  const f = join(dir, CHAIN_FILE);
  if (!existsSync(f)) return { seq: 0, previous: null };
  const c = JSON.parse(readFileSync(f, 'utf8'));
  return { seq: c.seq, previous: c.previous ? new Uint8Array(Buffer.from(c.previous, 'hex')) : null };
}

/** The receipt directories <seq>-<sha256> under `dir`, by their seq. */
export function receiptDirsOf(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((x) => /^\d{8}-[0-9a-f]{64}$/.test(x)).map((name) => ({ name, seq: Number(name.slice(0, 8)) })).sort((a, b) => a.seq - b.seq || (a.name < b.name ? -1 : 1));
}

export const coreDigestOf = (receiptBytes) => digest('receipt-core', decode(receiptBytes)[2]);

/**
 * fix-060: the chain's next entry: chain.json, or past the highest receipt directory when that one is not in it yet (a stop between
 * its rename and the chain.json write). @returns { seq, previous, last }
 */
export function chainOf(dir, dirs) {
  const chain = readChain(dir);
  const top = dirs.at(-1);
  if (!top || top.seq < chain.seq) return chain;
  return { seq: top.seq + 1, previous: coreDigestOf(new Uint8Array(readFileSync(join(dir, top.name, 'receipt.cose')))), last: top.name };
}

export const writeChain = (dir, { seq, previous, last }) => writeDurable(join(dir, CHAIN_FILE), `${JSON.stringify({ seq, previous: hex(previous), last })}\n`);

/** fix-060: the receipt directory of this Permit (its permit.cose), when one is there. */
export function receiptOfPermit(dir, dirs, permitBytes) {
  for (const d of dirs) {
    let b = null;
    try { b = readFileSync(join(dir, d.name, 'permit.cose')); } catch { b = null; }
    if (b && Buffer.compare(b, Buffer.from(permitBytes)) === 0) return d;
  }
  return null;
}

/**
 * @param o { iss (the in-process issuer), cp (the hook consumption point), executorKey, workloadId, owner { coseKey, kid },
 *   issuerKey { coseKey, kid }, policyBytes, mandateBytes, mandateHistory [COSE], receiptDir, now, inventory () → state,
 *   rec (the pending record), permit { bytes, payload }, hook (the hook.json object) }
 * @returns { path, payload, bytes, verifier: { exitCode, output }, hook }
 */
export function writeHookReceipt(o) {
  const { iss, cp, rec, permit } = o;
  mkdirSync(o.receiptDir, { recursive: true, mode: 0o700 });
  const dirs = receiptDirsOf(o.receiptDir);
  const done = receiptOfPermit(o.receiptDir, dirs, permit.bytes);
  if (done) {
    // the receipt of this call is on disk (a stop after its rename): no second receipt; the chain is finished past it
    const at = join(o.receiptDir, done.name);
    const chain = chainOf(o.receiptDir, dirs);
    if (chain.last) writeChain(o.receiptDir, chain);
    const bytes = new Uint8Array(readFileSync(join(at, 'receipt.cose')));
    const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(at, BUNDLE_FILE_NAME)))));
    return { path: at, payload: decode(decode(bytes)[2]), bytes, verifier: { exitCode: v.exitCode, output: v.output }, hook: JSON.parse(readFileSync(join(at, HOOK_FILE), 'utf8')), existing: true };
  }
  const chain = chainOf(o.receiptDir, dirs);
  const kss = iss.latestKeyStatus(permit.payload.get(4) - permit.payload.get(6));
  const kssId = decode(coseVerify(kss, o.issuerKey.publicKey).payload).get('snapshot_id');
  const payload = observeReceiptPayload({
    permit: permit.payload, outcome: 'REQUEST_DISPATCHED', iat: o.now(), displayDigest: new Uint8Array(Buffer.from(rec.display_digest, 'hex')),
    workloadId: o.workloadId, keyStatusSnapshotId: kssId, storeId: cp.store.storeId, writerEpoch: cp.lease().epoch, timeErrorBound: cp.timeErrorBound,
    maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'), inventoryAtConsumption: o.inventory?.() ?? 'unknown',
    receiptSeq: chain.seq, previousCoreDigest: chain.previous, decision: 'approve', writersOutsideExecutor: null,
    translatorDigests: [new Uint8Array(Buffer.from(rec.translator_digest, 'hex'))],
  });
  const bytes = signReceipt(payload, o.executorKey);
  const cs = iss.countersign(new Map([['mip_version', payload.get('mip_version')], ['receipt', bytes]]), { issuerVerified: [] });
  const bundle = assembleBundle({
    receipt: bytes, permit: permit.bytes, mandateBytes: o.mandateBytes, policyBytes: o.policyBytes, register: iss.keyRegisterObject(),
    revocation: iss.revocationSnapshot(), keyStatus: iss.keyStatusSince(kss), countersignature: cs, owner: o.owner, issuer: o.issuerKey,
    mandateHistory: o.mandateHistory, asOf: { value: o.now(), source: 'nts' },
  });
  const v = verifyBundle(bundle);
  const bundleBytes = bundleFileBytes(bundleFiles(bundle));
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
    writeSynced(join(tmp, BUNDLE_FILE_NAME), bundleBytes);
    writeSynced(join(tmp, HOOK_FILE), `${JSON.stringify(o.hook)}\n`);
    syncDir(tmp);
    renameSync(tmp, out);
  } catch (e) {
    rmSync(tmp, { recursive: true, force: true });
    throw e;
  }
  syncDir(o.receiptDir);
  writeChain(o.receiptDir, { seq: chain.seq + 1, previous: coreDigestOf(bytes), last: name });
  return { path: out, payload, bytes, verifier: { exitCode: v.exitCode, output: v.output }, hook: o.hook };
}
