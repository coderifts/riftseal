// Domain prefixes of the MIP 2.2 table (MIP-WIRE-13): the prefix bytes are the ASCII string
// `riftseal-mip/1.0/<digest-kind>` followed by a single 0x00; digest = SHA-256(prefix ‖ preimage). Building the
// preimage (deterministic CBOR, or the raw bytes named in the table) is the caller's job. The 2.2 exception rows
// (provisioning constant, RFC 6962 nodes, d_k / E_k, counter_id / chain_id, WebAuthn challenge, kid,
// canary HMAC, git OID, anchors, interop vector) are not in this table.
import { createHash } from 'node:crypto';

export const WIRE_ID = 'riftseal-mip/1.0';

// In the order of the 2.2 table.
export const DIGEST_KINDS = Object.freeze([
  'package-hash', 'permit-digest', 'receipt-core', 'receipt-chain', 'salted-commitment', 'head-assertion',
  'idempotency-key', 'mandate-digest', 'policy-digest', 'target-scope', 'display-digest', 'canary-list',
  'action-digest', 'wire-digest', 'tree', 'input',
  // MIP 1.2aq U-123: the `dsn_hash` of the DB target (MIP-OBJ-40)
  'dsn',
]);

const ascii = new TextEncoder();

export function prefix(kind) {
  if (!DIGEST_KINDS.includes(kind)) throw new Error(`unknown digest kind: ${kind}`);
  const s = ascii.encode(`${WIRE_ID}/${kind}`);
  const out = new Uint8Array(s.length + 1);
  out.set(s, 0); // the last byte is 0x00
  return out;
}

export function digest(kind, preimage) {
  if (!(preimage instanceof Uint8Array)) throw new Error('preimage must be a Uint8Array');
  return new Uint8Array(createHash('sha256').update(prefix(kind)).update(preimage).digest());
}
