// gate-provision-1 (MIP 1.2bj, U-245, MIP-PROTO-43): `riftseal-provision store-attest --dir <gate directory>`: the owner's signed
// re-attestation of a gate's store. The ids come from the gate's store-ids.json (src/gate-dir.js), which is not signed, so they are
// shown and signed after an explicit "yes"; the object has the fields of the store step's (src/provision/steps.js storeStep) and
// goes into store-reattestation.cose of the same directory. The owner key is the sign step's (ownerSigner, E_OWNER_KEY when it is not
// at its path). A command of its own, not a branch of `store`: that step opens the hosted runtime's store with the executor key, is one
// step of the journal and needs apps, writers and sign; this one opens no store, writes nothing into the journal, and its directory
// may be a copy of store-ids.json alone on the owner's machine. The gate's serve compares the signed ids with its store.
import { createPublicKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { RUNTIME_FILES } from '../issuer/github/runtime.js';
import { TYP } from '../issuer/constants.js';
import { readStoreIds } from '../gate-dir.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { ProvisionError } from './journal.js';
import { describe, signObject } from './objects.js';
import { E_NOT_CONFIRMED, ownerSigner, put } from './steps.js';

/** The gate's store-ids.json is missing or cannot be read. */
export const E_STORE_IDS = 'E_STORE_IDS';
const bytesOf = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const kidOf = (publicKey) => hex(thumbprint(coseKeyFromKeyObject(publicKey)));

/** The ids a re-attestation that is there already names, when this owner key signed it; else null. */
function attested(file, ownerKey) {
  if (!existsSync(file)) return null;
  try {
    const p = decode(coseVerify(new Uint8Array(readFileSync(file)), ownerKey, { expectedTyp: TYP['owner-reattestation'] }).payload);
    return { counter_id: hex(p.get('counter_id')), chain_id: hex(p.get('chain_id')) };
  } catch { return null; }
}

/** @param o { dir (relative to the base directory) } @returns { dir, counter_id, chain_id, signed } */
export async function storeAttest(ctx, { dir: target }) {
  const dir = resolve(ctx.baseDir, target);
  let ids;
  try { ids = readStoreIds(dir); } catch (e) {
    throw new ProvisionError(E_STORE_IDS, `${e.message}: riftseal-hook init and riftseal-tool init write it, and the gate's serve writes it when it stops with E_REATTESTATION_REQUIRED; nothing was signed`);
  }
  const named = { counter_id: ids.counter_id, chain_id: ids.chain_id };
  const owner = ownerSigner(ctx);
  const gateOwner = join(dir, RUNTIME_FILES.ownerKey);
  if (existsSync(gateOwner) && kidOf(createPublicKey(readFileSync(gateOwner))) !== kidOf(owner.publicKey)) {
    throw new ProvisionError('E_OWNER_KEY', `${gateOwner} is not the public key of this base's owner signing key: the gate's serve would not take the re-attestation; nothing was signed`);
  }
  const file = join(dir, RUNTIME_FILES.reattestation);
  const before = attested(file, owner.publicKey);
  if (before && before.counter_id === named.counter_id && before.chain_id === named.chain_id) {
    ctx.out(`store-attest: ${file} is over counter_id ${named.counter_id} and chain_id ${named.chain_id} already; nothing was signed\n`);
    return { dir, ...named, signed: false };
  }
  if (before) throw new ProvisionError('E_STORE_EXISTS', `${file} is the re-attestation of another store (counter_id ${before.counter_id}, chain_id ${before.chain_id}), and a store is not re-attested blindly (MIP-PROTO-43): move it away when the gate's store was made anew; nothing was signed`);
  const payload = new Map([[6, ctx.now()], ['counter_id', bytesOf(named.counter_id)], ['chain_id', bytesOf(named.chain_id)], ['predecessor_chain_id', null]]);
  ctx.out(['The owner signs this object (MIP-PROTO-43). Compare the two ids with the ones the gate\'s serve prints:', '', 'OWNER RE-ATTESTATION', ...describe(payload), ''].join('\n') + '\n');
  const yes = (await ctx.ask('Type "yes" to sign the re-attestation of the gate\'s store with the owner signing key: ')).trim();
  if (yes !== 'yes') throw new ProvisionError(E_NOT_CONFIRMED, 'not signed: the answer was not "yes"');
  put(file, signObject(owner, 'owner-reattestation', payload), 0o644);
  ctx.out(`store-attest: ${file} written over counter_id ${named.counter_id} and chain_id ${named.chain_id}\n`);
  return { dir, ...named, signed: true };
}
