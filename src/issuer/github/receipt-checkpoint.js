// semakor-a-4 (T4a, MIP-PROTO-49): the signed checkpoints of the hosted receipt chain. After every receipt the runtime appends one
// line to receipt-checkpoints.jsonl next to the store (append-only, each line fsynced, the event journal's pattern,
// src/issuer/event-journal.js): { format, receipt_count, chain_head, prev_checkpoint, issued_at, signature }. `receipt_count` is
// the number of receipts written (receipt-chain.json's `seq`, the next receipt's receipt_seq), `chain_head` the receipt-core digest
// of the last one (hex), `prev_checkpoint` the SHA-256 of the previous line's message (64 zeros for the first), `issued_at` the
// receipt's iat (one reading of the trusted clock), and `signature` the issuer key's raw signature over
// "riftseal receipt-chain checkpoint" ‖ 0x00 ‖ JSON([format, receipt_count, chain_head, prev_checkpoint, issued_at]) (the issued-Permit
// book's form, src/issuer/permit-book.js). The last line is the source of the pin's receipt_chain_head (MIP-VER-32):
// { receipt_seq: receipt_count − 1, receipt_digest: chain_head, as_of: issued_at }. What the signature does not cover: the whole file
// removed (the record then begins again at the current head, and the log says so) and whoever reads the issuer key file can sign a line.
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { appendJsonl } from '../event-journal.js';

export const RECEIPT_CHECKPOINTS_FILE = 'receipt-checkpoints.jsonl';
export const CHECKPOINT_FORMAT = 'riftseal-receipt-checkpoint/1';
export const E_RECEIPT_CHECKPOINT = 'E_RECEIPT_CHECKPOINT';
const DOMAIN = 'riftseal receipt-chain checkpoint\u0000';
const ZERO = '00'.repeat(32);
const DIGEST_RE = /^[0-9a-f]{64}$/;
const SIG_RE = /^([0-9a-f]{2})+$/;
const KEYS = ['chain_head', 'format', 'issued_at', 'prev_checkpoint', 'receipt_count', 'signature'];

export class CheckpointError extends Error {
  constructor(message) { super(`${E_RECEIPT_CHECKPOINT}: ${message}`); this.name = 'RuntimeError'; this.code = E_RECEIPT_CHECKPOINT; }
}

/** The signed message of a checkpoint. */
export const checkpointMessage = (c) => Buffer.from(`${DOMAIN}${JSON.stringify([c.format, c.receipt_count, c.chain_head, c.prev_checkpoint, c.issued_at])}`);
/** The digest the next checkpoint names as prev_checkpoint. */
export const checkpointDigest = (c) => createHash('sha256').update(checkpointMessage(c)).digest('hex');

function signatureOk(publicKey, message, sigHex) {
  const sig = Buffer.from(sigHex, 'hex');
  try {
    return publicKey.asymmetricKeyType === 'ed25519' ? cryptoVerify(null, message, publicKey, sig)
      : cryptoVerify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}

const uint = (v) => Number.isSafeInteger(v) && v >= 0;

/**
 * The checkpoints of `file`, each checked: its form, the chain of prev_checkpoint and the signature of one of `publicKeys`.
 * @returns the lines (empty without the file) @throws CheckpointError naming the line
 */
export function readCheckpoints(file, publicKeys) {
  if (!existsSync(file)) return [];
  const text = readFileSync(file, 'utf8');
  if (text.length && !text.endsWith('\n')) throw new CheckpointError(`${file}: the last line is not complete (no newline)`);
  const lines = text.split('\n').filter((l) => l.length > 0);
  let prev = ZERO;
  let count = null;
  return lines.map((l, i) => {
    const at = `${file}: line ${i + 1}`;
    let c;
    try { c = JSON.parse(l); } catch (e) { throw new CheckpointError(`${at} is not JSON (${e.message})`); }
    if (!c || typeof c !== 'object' || Array.isArray(c) || Object.keys(c).sort().join(',') !== KEYS.join(',')) throw new CheckpointError(`${at} is not a checkpoint { ${KEYS.join(', ')} }`);
    if (c.format !== CHECKPOINT_FORMAT) throw new CheckpointError(`${at}: format is not ${CHECKPOINT_FORMAT}`);
    if (!uint(c.receipt_count) || c.receipt_count < 1 || !uint(c.issued_at) || !DIGEST_RE.test(c.chain_head) || !DIGEST_RE.test(c.prev_checkpoint) || !SIG_RE.test(c.signature)) throw new CheckpointError(`${at}: a field is not of its form`);
    if (c.prev_checkpoint !== prev) throw new CheckpointError(`${at}: prev_checkpoint is not the digest of the line before (the record was changed)`);
    if (count !== null && c.receipt_count <= count) throw new CheckpointError(`${at}: receipt_count ${c.receipt_count} does not follow the line before (${count})`);
    if (!publicKeys.some((k) => signatureOk(k, checkpointMessage(c), c.signature))) throw new CheckpointError(`${at}: the signature is not the issuer's`);
    prev = checkpointDigest(c);
    count = c.receipt_count;
    return c;
  });
}

/** The pin's receipt_chain_head element of a checkpoint (MIP-VER-32). */
export const pinHeadOf = (c) => ({ receipt_seq: c.receipt_count - 1, receipt_digest: c.chain_head, as_of: c.issued_at });

/**
 * The checked last checkpoint for the pin, without writing: the record verified and its last line equal to the chain's head (no
 * continuation here: a record behind the chain is named, the next start continues it). @returns the line, or null for an empty chain
 */
export function checkedHead({ storeDir, publicKeys, chain }) {
  const file = join(storeDir, RECEIPT_CHECKPOINTS_FILE);
  const lines = readCheckpoints(file, publicKeys);
  const last = lines.at(-1) ?? null;
  if (!chain) throw new CheckpointError(`the receipt directory does not continue the receipt chain record: no head is read from ${file}`);
  if (chain.seq === 0 && !last) return null;
  if (!last || last.receipt_count !== chain.seq || last.chain_head !== chain.previousCoreDigest) {
    throw new CheckpointError(`${file} does not match the receipt chain (its last checkpoint: ${last ? `${last.receipt_count} receipt(s), head ${last.chain_head}` : 'none'}; the chain: ${chain.seq} receipt(s), head ${chain.previousCoreDigest}); serve continues a record one checkpoint behind at its start`);
  }
  return last;
}

/**
 * The record of a runtime: the lines checked, the head matched against the receipt chain record, and the append after a receipt.
 * The chain is { seq (the receipts written), previousCoreDigest (hex or null), lastIat (the last receipt's iat, null without one) }.
 * A record one checkpoint behind the chain (a stop between the chain record and the checkpoint) and a missing record over a chain
 * with receipts (a deployment from before this round) are continued with the checkpoint of the current head, from the last receipt's
 * iat, and the log says so; any other difference stops the start. release-021-1: such a continuation is also returned as `continued`
 * ({ kind: 'checkpoint_missing' (no record) | 'checkpoint_behind' (one line behind), receipt_count, chain_head }), the alert the runtime
 * writes into alerts.jsonl once per start; null when nothing was continued (an empty chain, a fresh deployment, is not one).
 * fix-050 (review-041): `beforeContinue(continued)` runs before the continued line is appended (the runtime writes its alert there, as
 * a durable line): when it throws, nothing is continued and the error goes to the caller, so a later start finds the record as it was
 * and alerts then.
 * @param o { storeDir, signer ({ signRaw, publicKey }), chain, log, beforeContinue } @returns { lines, append({ receiptCount, chainHead, issuedAt }), head(), continued }
 */
export function openReceiptCheckpoints({ storeDir, signer, chain, log = () => {}, beforeContinue = () => {} }) {
  const file = join(storeDir, RECEIPT_CHECKPOINTS_FILE);
  const existed = existsSync(file);
  const lines = readCheckpoints(file, [signer.publicKey]);
  const append = ({ receiptCount, chainHead, issuedAt }) => {
    const last = lines.at(-1);
    const c = { format: CHECKPOINT_FORMAT, receipt_count: receiptCount, chain_head: chainHead, prev_checkpoint: last ? checkpointDigest(last) : ZERO, issued_at: issuedAt };
    const line = { ...c, signature: Buffer.from(signer.signRaw(checkpointMessage(c))).toString('hex') };
    appendJsonl(file, line);
    lines.push(line);
    return line;
  };
  let continued = null;
  if (chain) {
    const last = lines.at(-1) ?? null;
    const atHead = (c) => c && c.receipt_count === chain.seq && c.chain_head === chain.previousCoreDigest;
    if (chain.seq === 0) {
      if (last) throw new CheckpointError(`${file} names ${last.receipt_count} receipt(s), the receipt chain none`);
    } else if (!atHead(last)) {
      // one behind: the last checkpoint (none: 0) is the receipt before the chain's head; a missing record begins at the head
      const behind = existed ? (last ? last.receipt_count : 0) === chain.seq - 1 : true;
      if (!behind || chain.lastIat === null) throw new CheckpointError(`${file} does not match the receipt chain (its last checkpoint: ${last ? `${last.receipt_count} receipt(s), head ${last.chain_head}` : 'none'}; the chain: ${chain.seq} receipt(s), head ${chain.previousCoreDigest})`);
      continued = { kind: existed ? 'checkpoint_behind' : 'checkpoint_missing', receipt_count: chain.seq, chain_head: chain.previousCoreDigest };
      beforeContinue(continued);
      append({ receiptCount: chain.seq, chainHead: chain.previousCoreDigest, issuedAt: chain.lastIat });
      log(existed ? `${file}: the checkpoint of receipt ${chain.seq - 1} was missing (a stop after the chain record); appended from the receipt's iat` : `${file}: no checkpoint record; it begins at the current head (receipt ${chain.seq - 1})`);
    }
  }
  return { file, lines, append, head: () => lines.at(-1) ?? null, continued };
}
