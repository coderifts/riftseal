// A MIP 2.2 tábla domén-prefixei (MIP-WIRE-13): a prefix bájtsora a `riftseal-mip/1.0/<digestfajta>`
// ASCII-karakterlánc és utána egyetlen 0x00; a digest = SHA-256(prefix ‖ preimage). A preimage előállítása
// (determinisztikus CBOR, vagy a táblában nevezett nyers bájtsor) a hívó dolga. A 2.2 kivétel-sorai
// (provisioning-konstans, RFC 6962 csomópontok, d_k / E_k, counter_id / chain_id, WebAuthn challenge, kid,
// kanári-HMAC, git OID, horgonyok, interop-vektor) nincsenek ebben a táblában.
import { createHash } from 'node:crypto';

export const WIRE_ID = 'riftseal-mip/1.0';

// A 2.2 tábla sorrendjében.
export const DIGEST_KINDS = Object.freeze([
  'package-hash', 'permit-digest', 'receipt-core', 'receipt-chain', 'salted-commitment', 'head-assertion',
  'idempotency-key', 'mandate-digest', 'policy-digest', 'target-scope', 'display-digest', 'canary-list',
  'action-digest', 'wire-digest', 'tree', 'input',
  // MIP 1.2aq U-123: a DB-cél `dsn_hash`-e (MIP-OBJ-40)
  'dsn',
]);

const ascii = new TextEncoder();

export function prefix(kind) {
  if (!DIGEST_KINDS.includes(kind)) throw new Error(`ismeretlen digestfajta: ${kind}`);
  const s = ascii.encode(`${WIRE_ID}/${kind}`);
  const out = new Uint8Array(s.length + 1);
  out.set(s, 0); // az utolsó bájt 0x00
  return out;
}

export function digest(kind, preimage) {
  if (!(preimage instanceof Uint8Array)) throw new Error('a preimage Uint8Array');
  return new Uint8Array(createHash('sha256').update(prefix(kind)).update(preimage).digest());
}
