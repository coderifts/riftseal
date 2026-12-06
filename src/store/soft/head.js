// The software head (software equivalent of step (4) of MIP-PROTO-19). `qualifyingData` with the 2.2 `head-assertion`
// prefix: SHA-256(prefix ‖ store_root_k ‖ C_k ‖ writer_epoch ‖ E_k−1 [‖ issuer nonce]). The executor software key signs the
// software head; it is a head without TPM2_NV_Certify, the issuer accepts it only for a non-attesting (soft) store, in
// observe mode (last sentence of MIP-PROTO-19, MIP-CONF-661).
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { lowS } from '../../cose.js';
import { digest } from '../../digest.js';
import { u64 } from './soft-tpm.js';

export const ATTESTATION_SOFT = 'soft';
export const ATTESTATION_TPM = 'tpm';

export function qualifyingData({ storeRoot, counter, writerEpoch, prevChain, nonce = null }) {
  const parts = [storeRoot, u64(counter), u64(writerEpoch), prevChain];
  if (nonce) parts.push(nonce);
  return digest('head-assertion', new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p)))));
}

/**
 * The head: the counter, the head chain, the root and the epoch, the id of the pending mutation, and the attestation: the two
 * TPM2_NV_Certify (`attester`) for the TPM backend, the executor software key's signature for the software store.
 */
export function makeHead({ ids, counter, chain, prevChain, storeRoot, size, writerEpoch, inFlight, nonce = null, signingKey, attester = null, qualify = qualifyingData }) {
  const qd = qualify({ storeRoot, counter, writerEpoch, prevChain, nonce });
  const tpm = attester ? attester(qd) : null;
  // audit-9-f1 (2): the software head signature in its low-S form (src/cose.js lowS); verifySoftHead is unchanged
  const sig = tpm ? null : lowS(new Uint8Array(cryptoSign('sha256', qd, { key: signingKey, dsaEncoding: 'ieee-p1363' })));
  return Object.freeze({
    counterId: ids.counterId, chainId: ids.chainId, counter, chain, prevChain, storeRoot, size, writerEpoch,
    inFlight, nonce, qualifyingData: qd, signature: sig, attestation: tpm ? ATTESTATION_TPM : ATTESTATION_SOFT, tpm,
  });
}

/** Checks the software head's signature and `qualifyingData` with the executor public key. */
export function verifySoftHead(head, publicKey) {
  const qd = qualifyingData({ storeRoot: head.storeRoot, counter: head.counter, writerEpoch: head.writerEpoch, prevChain: head.prevChain, nonce: head.nonce });
  if (Buffer.compare(Buffer.from(qd), Buffer.from(head.qualifyingData)) !== 0) return false;
  return cryptoVerify('sha256', qd, { key: publicKey, dsaEncoding: 'ieee-p1363' }, head.signature);
}
