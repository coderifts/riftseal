// MIP-VER-20: log completeness. `proven` if the root of the receipt RFC 9942 anchor can be derived with an RFC 6962 §2.1.2
// consistency proof from a previously anchored root held by the verifier (pin.json `log_checkpoints`);
// otherwise (no consistency proof, or an unknown previous root) `unproven`. The bundle `log-consistency.cbor`
// file: { "log": tstr, "previous_tree_size": uint, "previous_root": bstr 32, "consistency_path": [* bstr 32] }.
import { decode, CborError } from '../cbor.js';
import { verifyConsistency } from './merkle.js';
import { sameBytes } from './keys.js';

const KEYS = ['consistency_path', 'log', 'previous_root', 'previous_tree_size'];

/** @returns {{ value: 'proven'|'unproven', issue: object|null }} */
export function logCompleteness(logAnchor, consistencyBytes, checkpoints) {
  if (!consistencyBytes) return { value: 'unproven', issue: null };
  const bad = (message) => ({ value: 'unproven', issue: { object: 'log-consistency', code: 'E_LOG_CONSISTENCY', message } });
  if (!logAnchor) return bad('consistency proof without a valid RFC 9942 anchor');
  let c;
  try { c = decode(consistencyBytes); } catch (e) {
    if (e instanceof CborError) return bad(`CBOR: ${e.message}`);
    throw e;
  }
  if (!(c instanceof Map) || c.size !== KEYS.length || !KEYS.every((k) => c.has(k))) return bad('the log-consistency fields are: log, previous_tree_size, previous_root, consistency_path');
  if (c.get('log') !== logAnchor.source) return bad('the consistency proof is for a different log than the anchor');
  const pinned = (checkpoints ?? []).some((k) => k.log === c.get('log') && k.tree_size === c.get('previous_tree_size')
    && sameBytes(new Uint8Array(Buffer.from(k.root, 'hex')), c.get('previous_root')));
  if (!pinned) return bad('the previous root is not on the log_checkpoints list of the verifier pin material');
  if (!verifyConsistency(c.get('previous_tree_size'), logAnchor.treeSize, c.get('previous_root'), logAnchor.root, c.get('consistency_path'))) {
    return bad('invalid consistency proof (RFC 9162 §2.1.4.2)');
  }
  return { value: 'proven', issue: null };
}
