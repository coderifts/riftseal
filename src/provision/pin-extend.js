// provision-nts-1 (MIP-DEF-21): `riftseal-provision pin-extend <current pin.json> <new pin.json>`. A receipt bundle carries the mandate
// history only in its own pin, which a verifier with --pin does not read, so every new mandate (sign, nts-sources set, owner-key rotate)
// needs its history element in the pin the operator publishes. This step writes the published pin with the elements signed since: the
// mandate_history becomes the runtime directory's (the archived elements, then the current one), every other field stays as it is. The
// current pin's history has to be the beginning of that one, element by element, so a pin of another deployment is refused. No key is
// read, and an existing target is not overwritten.
// semakor-a-4 (T4a, MIP-PROTO-49): with --receipt-chain-head the pin also gets the receipt_chain_head element (MIP-VER-32) from the last
// signed checkpoint of the deployment's receipt chain (src/issuer/github/receipt-checkpoint.js), checked with the pin's own issuer keys
// and matched against the receipt chain record; the mandate history may then be the whole one already.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { readHistoryArchive } from '../issuer/github/owner-chain.js';
import { RUNTIME_FILES, RECEIPT_CHAIN_FILE, chainAtStart } from '../issuer/github/runtime.js';
import { checkedHead, pinHeadOf } from '../issuer/github/receipt-checkpoint.js';
import { pinnedKeys } from '../verifier/keys.js';
import { ProvisionError } from './journal.js';

const hex = (b) => Buffer.from(b).toString('hex');
const refuse = (why) => new ProvisionError(null, `pin-extend: ${why}; nothing was written`);

function readPin(path) {
  let pin;
  try { pin = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw refuse(`${path} is not a readable JSON file (${e.code ?? e.message})`); }
  if (!Array.isArray(pin?.mandate_history) || !pin.mandate_history.length) throw refuse(`${path} carries no mandate_history`);
  return pin;
}

/** The mandate history of the runtime directory, oldest first (hex, the pin.json form). */
function historyOf(runtimeDir) {
  try { return [...readHistoryArchive(runtimeDir), new Uint8Array(readFileSync(join(runtimeDir, RUNTIME_FILES.mandateHistory)))].map(hex); } catch (e) {
    throw refuse(`the mandate history of ${runtimeDir} cannot be read (${e.message})`);
  }
}

/**
 * fix-041: the public keys of the pin's issuer_keys, each entry read as the verifier reads the pin (pinnedKeys: an object, a HEX_BYTES
 * cose_key, a supported COSE_Key, its kid the RFC 9679 thumbprint); an entry that is not one stops the step by name instead of
 * dropping out of the list. @throws ProvisionError
 */
export function pinIssuerKeys(pin) {
  let keys;
  // fix-050 (review-041): an issuer_keys that is there but not an array stops the step by its own name (not as an empty list)
  if (pin.issuer_keys !== undefined && !Array.isArray(pin.issuer_keys)) {
    const v = pin.issuer_keys;
    throw refuse(`the current pin's issuer_keys is not an array (${v === null ? 'null' : typeof v === 'object' ? 'an object' : `a ${typeof v}`})`);
  }
  try { keys = Array.isArray(pin.issuer_keys) ? pinnedKeys(pin.issuer_keys, 'issuer_keys').map((e) => e.key) : []; } catch (e) {
    throw refuse(`the current pin's ${e.message.replace(/^pin: /, '')}`);
  }
  if (!keys.length) throw refuse('the current pin carries no readable issuer_keys to check the receipt-chain checkpoints with');
  return keys;
}

/** semakor-a-4: the pin's receipt_chain_head from the deployment's checkpoints, checked with the pin's issuer keys. */
function chainHeadOf(ctx, pin) {
  const keys = pinIssuerKeys(pin);
  const storeDir = join(ctx.runtimeDir, 'store');
  let last;
  try { last = checkedHead({ storeDir, publicKeys: keys, chain: chainAtStart(join(ctx.runtimeDir, 'receipts'), join(storeDir, RECEIPT_CHAIN_FILE)) }); } catch (e) {
    if (e?.name === 'RuntimeError') throw refuse(e.message);
    throw e;
  }
  if (!last) throw refuse('no receipt has been written yet: the receipt chain has no head to pin');
  return pinHeadOf(last);
}

/** @param o { from, to, receiptChainHead (semakor-a-4: also write the receipt_chain_head) } paths relative to the base directory @returns { before, after, sha256 } */
export function pinExtend(ctx, { from, to, receiptChainHead = false }) {
  const source = resolve(ctx.baseDir, from); const target = resolve(ctx.baseDir, to);
  const pin = readPin(source);
  const history = historyOf(ctx.runtimeDir);
  const before = pin.mandate_history.length;
  if (before > history.length || pin.mandate_history.some((h, i) => h !== history[i])) throw refuse(`the mandate_history of ${source} (${before} element(s)) is not the beginning of this deployment's (${history.length} element(s))`);
  if (before === history.length && !receiptChainHead) throw refuse(`${source} already carries this deployment's whole mandate history (${before} element(s))`);
  const head = receiptChainHead ? chainHeadOf(ctx, pin) : null;
  const text = `${JSON.stringify({ ...pin, mandate_history: history, ...(head ? { receipt_chain_head: head } : {}) }, null, 2)}\n`;
  try { writeFileSync(target, text, { flag: 'wx', mode: 0o644 }); } catch (e) {
    if (e.code === 'EEXIST') throw refuse(`${target} exists`);
    throw e;
  }
  const sha256 = createHash('sha256').update(text).digest('hex');
  ctx.out(`pin: ${target}: mandate_history ${before} -> ${history.length} element(s)${head ? `, receipt_chain_head receipt_seq ${head.receipt_seq} (${head.receipt_digest})` : ''}, every other field unchanged; sha256 ${sha256}\n`);
  return { before, after: history.length, sha256 };
}
