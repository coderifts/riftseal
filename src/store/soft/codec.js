// CBOR form of the anchoring submission (MIP-PROTO-44) for the `POST /v1/anchor` body (deterministic CBOR map with text
// keys; a P2a decision, fixed by 1.2an). The head fields are the software equivalents of the MIP-PROTO-19 head assertion
// (instead of two TPMS_ATTEST: `qualifying_data` and the software signature, `attestation: soft`).

const HEAD = [['counterId', 'counter_id'], ['chainId', 'chain_id'], ['counter', 'counter'], ['chain', 'chain'], ['prevChain', 'prev_chain'],
  ['storeRoot', 'store_root'], ['size', 'size'], ['writerEpoch', 'writer_epoch'], ['inFlight', 'in_flight'], ['nonce', 'nonce'],
  ['qualifyingData', 'qualifying_data'], ['signature', 'signature'], ['attestation', 'attestation']];
const ANCHOR = [['size', 'size'], ['root', 'root'], ['counter', 'counter'], ['chain', 'chain'], ['time', 'time']];

const toMap = (o, spec) => new Map(spec.map(([js, w]) => [w, o[js] ?? null]));
const fromMap = (m, spec) => Object.fromEntries(spec.map(([js, w]) => [js, m.get(w)]));

export function headToWire(h) { return toMap(h, HEAD); }
export function headFromWire(m) { return fromMap(m, HEAD); }

export function submissionToWire(sub, { receipts = new Map(), evidence = [] } = {}) {
  return new Map([
    ['store_id', sub.storeId], ['counter_id', sub.counterId], ['chain_id', sub.chainId], ['previous', toMap(sub.previous, ANCHOR)],
    ['triples', sub.triples.map((t) => new Map([['counter', t.counter], ['store_root', t.storeRoot], ['writer_epoch', t.writerEpoch], ['chain', t.chain], ['size', t.size], ['head', headToWire(t.head)]]))],
    ['head', headToWire(sub.head)], ['size', sub.size], ['root', sub.root], ['consistency', sub.consistency], ['records', sub.records],
    ['receipts', [...receipts].map(([jti, r]) => [jti, r])], ['evidence', evidence],
  ]);
}

export function submissionFromWire(m) {
  return {
    storeId: m.get('store_id'), counterId: m.get('counter_id'), chainId: m.get('chain_id'), previous: fromMap(m.get('previous'), ANCHOR),
    triples: m.get('triples').map((t) => ({ counter: t.get('counter'), storeRoot: t.get('store_root'), writerEpoch: t.get('writer_epoch'), chain: t.get('chain'), size: t.get('size'), head: headFromWire(t.get('head')) })),
    head: headFromWire(m.get('head')), size: m.get('size'), root: m.get('root'), consistency: m.get('consistency'), records: m.get('records'),
    receipts: new Map(m.get('receipts')), evidence: m.get('evidence'),
  };
}
