// A szoftveres fej (MIP-PROTO-19 (4) lépésének szoftveres megfelelője). A `qualifyingData` a 2.2 `head-assertion`
// prefixével: SHA-256(prefix ‖ store_root_k ‖ C_k ‖ writer_epoch ‖ E_k−1 [‖ kibocsátói nonce]). A szoftveres fejet a
// végrehajtói szoftverkulcs írja alá; ez TPM2_NV_Certify nélküli fej, a kibocsátó csak nem-attesztáló (soft) tárnál
// fogadja, megfigyelő módban (MIP-PROTO-19 utolsó mondata, MIP-CONF-661).
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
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
 * A fej: a számláló, a fejlánc, a gyökér és az epoch, a függő mutáció azonosítója, és az attesztáció: TPM-backendnél a két
 * TPM2_NV_Certify (`attester`), szoftveres tárnál a végrehajtói szoftverkulcs aláírása.
 */
export function makeHead({ ids, counter, chain, prevChain, storeRoot, size, writerEpoch, inFlight, nonce = null, signingKey, attester = null, qualify = qualifyingData }) {
  const qd = qualify({ storeRoot, counter, writerEpoch, prevChain, nonce });
  const tpm = attester ? attester(qd) : null;
  const sig = tpm ? null : new Uint8Array(cryptoSign('sha256', qd, { key: signingKey, dsaEncoding: 'ieee-p1363' }));
  return Object.freeze({
    counterId: ids.counterId, chainId: ids.chainId, counter, chain, prevChain, storeRoot, size, writerEpoch,
    inFlight, nonce, qualifyingData: qd, signature: sig, attestation: tpm ? ATTESTATION_TPM : ATTESTATION_SOFT, tpm,
  });
}

/** A szoftveres fej aláírásának és `qualifyingData`-jának ellenőrzése a végrehajtói nyilvános kulccsal. */
export function verifySoftHead(head, publicKey) {
  const qd = qualifyingData({ storeRoot: head.storeRoot, counter: head.counter, writerEpoch: head.writerEpoch, prevChain: head.prevChain, nonce: head.nonce });
  if (Buffer.compare(Buffer.from(qd), Buffer.from(head.qualifyingData)) !== 0) return false;
  return cryptoVerify('sha256', qd, { key: publicKey, dsaEncoding: 'ieee-p1363' }, head.signature);
}
