// MIP 1.2av (semakor-a-2, MIP-VER-32): the receipt placed against the receipt chain head of the verifier's pin. The head is the
// optional pin element `receipt_chain_head` {receipt_seq, receipt_digest, as_of} (read by src/verifier/index.js chainHead); the
// receipt's receipt_seq and 2.2 `receipt-core` digest (the digest of its payload bytes) are compared with it. `as_of` is informational
// and not compared. The rule does not change log_completeness. python/riftseal_verifier/verifier/chain_head.py is the Python pair.
import { digest } from '../digest.js';

export const E_RECEIPT_CHAIN_HEAD = 'E_RECEIPT_CHAIN_HEAD';

const hex = (b) => Buffer.from(b).toString('hex');

/**
 * @param head the pin's head { receipt_seq, receipt_digest, as_of }
 * @param receipt the receipt payload (Map), its `receipt_seq` already checked as an unsigned integer
 * @param payloadBytes the receipt's payload bytes
 * @returns {{ field: { relation, membership } | null, issue: object | null }}
 */
export function chainHeadRelation(head, receipt, payloadBytes) {
  const seq = BigInt(receipt.get('receipt_seq'));
  const at = BigInt(head.receipt_seq);
  if (seq < at) return { field: { relation: 'below_head', membership: 'unproven' }, issue: null };
  if (seq > at) return { field: { relation: 'beyond_head', membership: 'unproven' }, issue: null };
  if (hex(digest('receipt-core', payloadBytes)) === head.receipt_digest) return { field: { relation: 'at_head', membership: 'proven' }, issue: null };
  return {
    field: null,
    issue: { object: 'receipt', code: E_RECEIPT_CHAIN_HEAD, message: 'the receipt carries the receipt_seq of the pinned receipt_chain_head, but its receipt-core digest is not the head\'s receipt_digest (MIP-VER-32)' },
  };
}
