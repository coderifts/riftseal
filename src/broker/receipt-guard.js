// The broker's receipt writer (MIP-WIRE-10, MIP-WIRE-12): `wire_digest` sits in the executor's signed receipt core, as the
// executor's claim; no secret value may enter the open receipt (every text and byte value of the receipt core is compared with
// the broker's secrets, and on a match or containment the write is rejected).
import { encode } from '../cbor.js';

export class ReceiptGuardError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ReceiptGuardError'; this.code = code; }
}

function* leaves(v) {
  if (v instanceof Map) for (const [k, x] of v) { yield k; yield* leaves(x); }
  else if (Array.isArray(v)) for (const x of v) yield* leaves(x);
  else yield v;
}

/** @param payload the receipt core (Map) @param secretValues the broker's secret values */
export function assertNoSecrets(payload, secretValues) {
  const bytes = Buffer.from(encode(payload));
  for (const s of secretValues.filter(Boolean)) {
    if (bytes.includes(Buffer.from(s, 'utf8'))) throw new ReceiptGuardError('E_SECRET_IN_RECEIPT', 'secret value in the open receipt (MIP-WIRE-12)');
  }
  for (const x of leaves(payload)) {
    if (typeof x === 'string' && secretValues.some((s) => s && x.includes(s))) throw new ReceiptGuardError('E_SECRET_IN_RECEIPT', 'secret value in the open receipt (MIP-WIRE-12)');
  }
  return payload;
}

/** The receipt core of a request binding: a 32-byte `wire_digest` among the executor's signed claims (MIP-WIRE-10). */
export function brokerReceiptPayload(base, { wireDigest, secretValues }) {
  if (!(wireDigest instanceof Uint8Array) || wireDigest.length !== 32) throw new ReceiptGuardError('E_WIRE_DIGEST', 'the request binding receipt carries the 32-byte wire_digest (MIP-WIRE-10)');
  return assertNoSecrets(new Map([...base, ['wire_digest', wireDigest]]), secretValues);
}
