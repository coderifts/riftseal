// verifier-sweep-1: the pin shape cases of test/pin-shape.test.js, with their E_PIN texts; python/tests/test_pin_shape.py has the
// same list (the three bad log_checkpoints pins of the bug hunt on log-consistency-bad-proof first).
const LOG = 'conformance/bundles/log-consistency-bad-proof';
const HIST = 'conformance/bundles/rotation-planned-1';
const HEAD = 'conformance/bundles/valid-request.v1'; // semakor-a-2 (MIP 1.2av, MIP-VER-32): the receipt_chain_head element
const HEAD_OK = { receipt_seq: 0, receipt_digest: '00'.repeat(32), as_of: 0 };
const withField = (field, value) => (own) => ({ ...own, [field]: typeof value === 'function' ? value(own) : value });

export const PIN_SHAPE_CASES = Object.freeze([
  { name: 'log_checkpoints [null]', bundle: LOG, pin: withField('log_checkpoints', [null]), message: 'pin: log_checkpoints[0] is not an object with log, tree_size and root' },
  { name: 'log_checkpoints root a number', bundle: LOG, pin: withField('log_checkpoints', [{ log: 'log-test', tree_size: 2, root: 5 }]), message: 'pin: log_checkpoints[0].root is not 64 hex digits' },
  { name: 'log_checkpoints an object', bundle: LOG, pin: withField('log_checkpoints', { a: 1 }), message: 'pin: log_checkpoints is not a list' },
  { name: 'log_checkpoints null', bundle: LOG, pin: withField('log_checkpoints', null), message: 'pin: log_checkpoints is not a list' },
  { name: 'log_checkpoints tree_size -1', bundle: LOG, pin: withField('log_checkpoints', [{ log: 'log-test', tree_size: -1, root: '00'.repeat(32) }]), message: 'pin: log_checkpoints[0].tree_size is not an integer from 0 to 2^53 − 1' },
  { name: 'log_checkpoints log a number', bundle: LOG, pin: withField('log_checkpoints', [{ log: 7, tree_size: 2, root: '00'.repeat(32) }]), message: 'pin: log_checkpoints[0].log is not a text' },
  { name: 'log_checkpoints an extra key', bundle: LOG, pin: withField('log_checkpoints', (own) => [{ ...own.log_checkpoints[0], extra: 1 }]), message: 'pin: log_checkpoints[0] is not an object with log, tree_size and root' },
  { name: 'mandate_history not hex', bundle: HIST, pin: withField('mandate_history', ['zz']), message: 'pin: mandate_history[0] is not a hex string of whole bytes' },
  { name: 'mandate_history an odd length', bundle: HIST, pin: withField('mandate_history', (own) => [own.mandate_history[0].slice(0, -1)]), message: 'pin: mandate_history[0] is not a hex string of whole bytes' },
  { name: 'mandate_history a string', bundle: HIST, pin: withField('mandate_history', 'abcd'), message: 'pin: mandate_history is not a list' },
  { name: 'mandate_history [5]', bundle: HIST, pin: withField('mandate_history', [5]), message: 'pin: mandate_history[0] is not a hex string of whole bytes' },
  { name: 'key_status_snapshots not hex', bundle: HIST, pin: withField('key_status_snapshots', ['zz']), message: 'pin: key_status_snapshots[0] is not a hex string of whole bytes' },
  { name: 'key_status_snapshots an object', bundle: HIST, pin: withField('key_status_snapshots', { a: 1 }), message: 'pin: key_status_snapshots is not a list' },
  { name: 'receipt_chain_head null', bundle: HEAD, pin: withField('receipt_chain_head', null), message: 'pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq' },
  { name: 'receipt_chain_head without as_of', bundle: HEAD, pin: withField('receipt_chain_head', { receipt_seq: 0, receipt_digest: '00'.repeat(32) }), message: 'pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq' },
  { name: 'receipt_chain_head an extra key', bundle: HEAD, pin: withField('receipt_chain_head', { ...HEAD_OK, extra: 1 }), message: 'pin: receipt_chain_head is not an object with as_of, receipt_digest and receipt_seq' },
  { name: 'receipt_chain_head receipt_seq 1.5', bundle: HEAD, pin: withField('receipt_chain_head', { ...HEAD_OK, receipt_seq: 1.5 }), message: 'pin: receipt_chain_head.receipt_seq is not an integer from 0 to 2^53 − 1' },
  { name: 'receipt_chain_head receipt_digest uppercase', bundle: HEAD, pin: withField('receipt_chain_head', { ...HEAD_OK, receipt_digest: 'AA'.repeat(32) }), message: 'pin: receipt_chain_head.receipt_digest is not 64 lowercase hex digits' },
  { name: 'receipt_chain_head as_of a text', bundle: HEAD, pin: withField('receipt_chain_head', { ...HEAD_OK, as_of: '0' }), message: 'pin: receipt_chain_head.as_of is not an integer from 0 to 2^53 − 1' },
]);
