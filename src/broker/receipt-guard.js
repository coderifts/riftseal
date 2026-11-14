// A broker receipt-írója (MIP-WIRE-10, MIP-WIRE-12): a `wire_digest` a végrehajtó aláírt receipt-magjában, a végrehajtó
// állításaként áll; a nyílt receiptbe titok-érték nem kerülhet (a receipt-mag minden szöveges és bájt-értéke a broker titkaival
// összevetve, és egyezés vagy tartalmazás esetén az írás elutasítva).
import { encode } from '../cbor.js';

export class ReceiptGuardError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ReceiptGuardError'; this.code = code; }
}

function* leaves(v) {
  if (v instanceof Map) for (const [k, x] of v) { yield k; yield* leaves(x); }
  else if (Array.isArray(v)) for (const x of v) yield* leaves(x);
  else yield v;
}

/** @param payload a receipt-mag (Map) @param secretValues a broker titok-értékei */
export function assertNoSecrets(payload, secretValues) {
  const bytes = Buffer.from(encode(payload));
  for (const s of secretValues.filter(Boolean)) {
    if (bytes.includes(Buffer.from(s, 'utf8'))) throw new ReceiptGuardError('E_SECRET_IN_RECEIPT', 'titok-érték a nyílt receiptben (MIP-WIRE-12)');
  }
  for (const x of leaves(payload)) {
    if (typeof x === 'string' && secretValues.some((s) => s && x.includes(s))) throw new ReceiptGuardError('E_SECRET_IN_RECEIPT', 'titok-érték a nyílt receiptben (MIP-WIRE-12)');
  }
  return payload;
}

/** A kérés-kötés receipt-magja: `wire_digest` 32 bájt a végrehajtó aláírt állításai közt (MIP-WIRE-10). */
export function brokerReceiptPayload(base, { wireDigest, secretValues }) {
  if (!(wireDigest instanceof Uint8Array) || wireDigest.length !== 32) throw new ReceiptGuardError('E_WIRE_DIGEST', 'a kérés-kötés receiptje a 32 bájtos wire_digest-et hordozza (MIP-WIRE-10)');
  return assertNoSecrets(new Map([...base, ['wire_digest', wireDigest]]), secretValues);
}
