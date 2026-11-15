"""MIP 2.2 domain prefixes (MIP-WIRE-13): prefix = ASCII `riftseal-mip/1.0/<digest-kind>` + 0x00,
digest = SHA-256(prefix ‖ preimage)."""
import hashlib

WIRE_ID = "riftseal-mip/1.0"
DIGEST_KINDS = (
    "package-hash", "permit-digest", "receipt-core", "receipt-chain", "salted-commitment", "head-assertion",
    "idempotency-key", "mandate-digest", "policy-digest", "target-scope", "display-digest", "canary-list",
    "action-digest", "wire-digest", "tree", "input",
)


def prefix(kind):
    if kind not in DIGEST_KINDS:
        raise ValueError(f"unknown digest kind: {kind}")
    return f"{WIRE_ID}/{kind}".encode("ascii") + b"\x00"


def digest(kind, preimage):
    if not isinstance(preimage, (bytes, bytearray)):
        raise ValueError("preimage must be bytes")
    return hashlib.sha256(prefix(kind) + bytes(preimage)).digest()
