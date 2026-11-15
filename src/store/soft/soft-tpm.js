// Software simulation of the counter and head chain indexes (MIP-PROTO-19 structure, without TPM and attestation;
// `store_backend: soft`). The "TPM" is an object independent of the store's disk state: a backup restore only restores the
// disk, the counter and the head chain do not go back. The software store does not attest (last sentence of MIP-PROTO-19).
import { createHash } from 'node:crypto';

const sha256 = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());
const utf8 = (s) => new TextEncoder().encode(s);

export const ZERO_DIGEST = new Uint8Array(32);
/** P = SHA-256(UTF-8 "MIP head-chain provisioning v1") (MIP-PROTO-19). */
export const PROVISIONING_CONSTANT = sha256(utf8('MIP head-chain provisioning v1'));

export function u64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return new Uint8Array(b);
}

/** d_k = SHA-256(store_root_k ‖ writer_epoch), without prefix (the 2.2 exception row). */
export const chainInput = (storeRoot, writerEpoch) => sha256(storeRoot, u64(writerEpoch));
/** E_k = SHA-256(E_k−1 ‖ d_k) (TPM2_NV_Extend, nameAlg SHA-256). */
export const extend = (prev, d) => sha256(prev, d);
export const E0 = extend(ZERO_DIGEST, PROVISIONING_CONSTANT);

/** The head chain recomputed from E_anchor over the (store_root, writer_epoch) pairs (MIP-PROTO-44). */
export function recomputeChain(start, pairs) {
  return pairs.reduce((e, p) => extend(e, chainInput(p.storeRoot, p.writerEpoch)), start);
}

export class SoftTpm {
  /** @param hostSeed 32 bytes: the host id that stands in for the "EK-pub" in software (new host = new seed = new counter_id). */
  constructor(hostSeed) {
    if (!(hostSeed instanceof Uint8Array) || hostSeed.length !== 32) throw new Error('hostSeed must be 32 bytes');
    this.hostSeed = hostSeed;
    this.counter = 0;
    this.chain = ZERO_DIGEST;
    this.written = { counter: false, chain: false };
  }

  /** NV Name together with the WRITTEN state (setting WRITTEN changes the Name, MIP-PROTO-19). */
  name(kind) {
    return sha256(utf8(`soft-nv/${kind}/${this.written[kind] ? 'written' : 'unwritten'}`), this.hostSeed);
  }

  get counterId() { return sha256(this.name('counter'), this.hostSeed); }
  get chainId() { return sha256(this.name('chain'), this.hostSeed); }

  provision() {
    if (this.written.counter || this.written.chain) throw new Error('the software index is already provisioned');
    this.increment();
    this.extend(PROVISIONING_CONSTANT);
  }

  increment() { this.counter += 1; this.written.counter = true; return this.counter; }
  extend(d) { this.chain = extend(this.chain, d); this.written.chain = true; return this.chain; }
  read() { return { counter: this.counter, chain: this.chain, counterId: this.counterId, chainId: this.chainId }; }
}
