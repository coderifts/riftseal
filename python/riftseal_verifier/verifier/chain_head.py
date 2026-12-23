"""MIP 1.2av (semakor-a-2, MIP-VER-32): the receipt placed against the receipt chain head of the verifier's pin (the JS
src/verifier/chain-head.js). The receipt's receipt_seq and 2.2 `receipt-core` digest (of its payload bytes) are compared with the
head; `as_of` is informational and not compared; log_completeness does not change."""
from ..digest import digest

E_RECEIPT_CHAIN_HEAD = "E_RECEIPT_CHAIN_HEAD"


def chain_head_relation(head, receipt, payload_bytes):
    """Returns (field, issue): the 5.1 field {relation, membership} or None, and the reason of a contradiction or None."""
    seq = receipt["receipt_seq"]
    at = head["receipt_seq"]
    if seq < at:
        return {"relation": "below_head", "membership": "unproven"}, None
    if seq > at:
        return {"relation": "beyond_head", "membership": "unproven"}, None
    if digest("receipt-core", payload_bytes).hex() == head["receipt_digest"]:
        return {"relation": "at_head", "membership": "proven"}, None
    return None, {"object": "receipt", "code": E_RECEIPT_CHAIN_HEAD,
                  "message": "the receipt carries the receipt_seq of the pinned receipt_chain_head, but its receipt-core digest is not the head's receipt_digest (MIP-VER-32)"}
