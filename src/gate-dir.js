// gate-provision-1 (MIP 1.2bj, U-245): the two unsigned files of a gate's directory (the hook gate's, src/hook/, and the tool gate's,
// src/tool/) that the owner's side reads, so that the gate is set up with the released commands:
//   store-ids.json  { format: riftseal-store-ids/1, iat, counter_id, chain_id, predecessor_chain_id: null }: the identity of the gate's
//                   store, which the owner signs with `riftseal-provision store-attest --dir <dir>` (MIP-PROTO-43). `init` provisions
//                   the store and writes it; a serve writes it when it is missing or names another store.
//   pin.json        the verifier's pin of the gate's receipts: `init` writes the issuer's key and no owner key (a verdict under it is
//                   not VALID), `riftseal-provision sign --dir <dir>` completes it with the owner's key, the recovery key and the
//                   mandate history, beside the owner's four objects.
// Neither holds a secret, and neither is trusted by the gate: the serve compares the signed re-attestation with the store itself, and
// reads no pin.
import { existsSync, readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { join } from 'node:path';
import { encode } from './cbor.js';
import { writeDurable } from './durable-file.js';
import { openFileStore } from './store/soft/file-store.js';
import { coseKeyFromKeyObject, thumbprint } from './thumbprint.js';

export const STORE_IDS_FILE = 'store-ids.json';
export const STORE_IDS_FORMAT = 'riftseal-store-ids/1';
export const GATE_PIN_FILE = 'pin.json';
const ID = /^(?:[0-9a-f]{2}){1,64}$/;
const hex = (b) => Buffer.from(b).toString('hex');

/** The text of a store-ids.json. */
const idsOf = ({ counterId, chainId }, iat) => ({ format: STORE_IDS_FORMAT, iat, counter_id: hex(counterId), chain_id: hex(chainId), predecessor_chain_id: null });

/** store-ids.json of `dir`, checked. @throws Error naming what is wrong (the caller gives it its code) */
export function readStoreIds(dir) {
  const file = join(dir, STORE_IDS_FILE);
  let text;
  try { text = readFileSync(file, 'utf8'); } catch (e) { throw new Error(`${file} ${e.code === 'ENOENT' ? 'is not there' : `cannot be read (${e.code})`}`, { cause: e }); }
  let d;
  try { d = JSON.parse(text); } catch { d = null; }
  const ok = d?.format === STORE_IDS_FORMAT && Number.isSafeInteger(d.iat) && d.iat >= 0 && ID.test(d.counter_id ?? '') && ID.test(d.chain_id ?? '') && d.predecessor_chain_id === null;
  if (!ok) throw new Error(`${file} is not a ${STORE_IDS_FORMAT} object with iat, counter_id, chain_id and predecessor_chain_id null`);
  return d;
}

/** Writes store-ids.json for the store's registered identity, unless the one there already names it. @returns whether it was written */
export function writeStoreIds(dir, registered, iat) {
  const next = idsOf(registered, iat);
  let have = null;
  try { have = readStoreIds(dir); } catch { have = null; }
  if (have && have.counter_id === next.counter_id && have.chain_id === next.chain_id) return false;
  writeDurable(join(dir, STORE_IDS_FILE), `${JSON.stringify(next, null, 2)}\n`, { mode: 0o644 });
  return true;
}

/** `init`: the gate's store, provisioned with the executor key of its directory, and its store-ids.json. */
export function provisionGateStore({ dir, storeId, executorKeyFile, now }) {
  const signingKey = createPrivateKey(readFileSync(join(dir, executorKeyFile)));
  const { store } = openFileStore({ dir: join(dir, 'store'), storeId, signingKey, now });
  writeStoreIds(dir, store.disk.registered, now());
  return store.disk.registered;
}

/** The pin entry of a public key, the form of pin.json. */
const entryOf = (publicKey) => { const c = coseKeyFromKeyObject(publicKey); return { kid: hex(thumbprint(c)), cose_key: hex(encode(c)) }; };

/** `init`, and a serve on a directory without one: pin.json with the gate's issuer key alone. @returns whether it was written */
export function writeIssuerPin(dir, issuerKeyFile) {
  const file = join(dir, GATE_PIN_FILE);
  if (existsSync(file)) return false;
  const issuer = createPublicKey(createPrivateKey(readFileSync(join(dir, issuerKeyFile))));
  writeDurable(file, `${JSON.stringify({ owner_keys: [], issuer_keys: [entryOf(issuer)], mandate_history: [], key_status_snapshots: [] }, null, 2)}\n`, { mode: 0o644 });
  return true;
}

/** The gate's pin.json, with one issuer key. @throws Error naming what is wrong */
export function readGatePin(dir) {
  const file = join(dir, GATE_PIN_FILE);
  let pin;
  try { pin = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new Error(`${file} ${e.code === 'ENOENT' ? 'is not there' : 'cannot be read as JSON'}`, { cause: e }); }
  if (!Array.isArray(pin?.issuer_keys) || pin.issuer_keys.length !== 1) throw new Error(`${file} does not name the gate's one issuer key`);
  return pin;
}

/**
 * The owner's part of the gate's pin.json: every other field stays as it is (the issuer key, snapshots the operator added).
 * A pin completed with another owner key (before an owner-key rotation) is kept beside it: the receipts of that time verify under it, and
 * a gate's bundle carries no key change that would lead the new pin to them.
 * @param o { ownerKey (the public key), recovery ({ kid, cose_key } | null), history ([COSE], oldest first) } @returns { kept (file name | null) }
 */
export function completeGatePin(dir, { ownerKey, recovery, history }) {
  const pin = readGatePin(dir);
  const owner = entryOf(ownerKey);
  const before = pin.owner_keys?.[0]?.kid;
  const kept = typeof before === 'string' && ID.test(before) && before !== owner.kid ? `pin.owner-${before.slice(0, 16)}.json` : null;
  if (kept) writeDurable(join(dir, kept), readFileSync(join(dir, GATE_PIN_FILE)), { mode: 0o644 });
  const next = { ...pin, owner_keys: [owner], mandate_history: history.map(hex), key_status_snapshots: pin.key_status_snapshots ?? [], ...(recovery ? { spec_version: '1.2at', recovery_keys: [recovery] } : {}) };
  writeDurable(join(dir, GATE_PIN_FILE), `${JSON.stringify(next, null, 2)}\n`, { mode: 0o644 });
  return { kept };
}
