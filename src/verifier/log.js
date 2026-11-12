// MIP-VER-20: a napló teljessége. `proven`, ha a receipt RFC 9942 horgonyának gyökere RFC 6962 §2.1.2 consistency
// prooffal a verifier birtokában lévő, korábban horgonyzott gyökérből (pin.json `log_checkpoints`) levezethető;
// különben (consistency proof nélkül, vagy ismeretlen előző gyökérrel) `unproven`. A bundle `log-consistency.cbor`
// fájlja: { "log": tstr, "previous_tree_size": uint, "previous_root": bstr 32, "consistency_path": [* bstr 32] }.
import { decode, CborError } from '../cbor.js';
import { verifyConsistency } from './merkle.js';
import { sameBytes } from './keys.js';

const KEYS = ['consistency_path', 'log', 'previous_root', 'previous_tree_size'];

/** @returns {{ value: 'proven'|'unproven', issue: object|null }} */
export function logCompleteness(logAnchor, consistencyBytes, checkpoints) {
  if (!consistencyBytes) return { value: 'unproven', issue: null };
  const bad = (message) => ({ value: 'unproven', issue: { object: 'log-consistency', code: 'E_LOG_CONSISTENCY', message } });
  if (!logAnchor) return bad('consistency proof érvényes RFC 9942 horgony nélkül');
  let c;
  try { c = decode(consistencyBytes); } catch (e) {
    if (e instanceof CborError) return bad(`CBOR: ${e.message}`);
    throw e;
  }
  if (!(c instanceof Map) || c.size !== KEYS.length || !KEYS.every((k) => c.has(k))) return bad('a log-consistency mezői: log, previous_tree_size, previous_root, consistency_path');
  if (c.get('log') !== logAnchor.source) return bad('a consistency proof más naplóra szól, mint a horgony');
  const pinned = (checkpoints ?? []).some((k) => k.log === c.get('log') && k.tree_size === c.get('previous_tree_size')
    && sameBytes(new Uint8Array(Buffer.from(k.root, 'hex')), c.get('previous_root')));
  if (!pinned) return bad('az előző gyökér nincs a verifier pin-anyagának log_checkpoints listáján');
  if (!verifyConsistency(c.get('previous_tree_size'), logAnchor.treeSize, c.get('previous_root'), logAnchor.root, c.get('consistency_path'))) {
    return bad('érvénytelen consistency proof (RFC 9162 §2.1.4.2)');
  }
  return { value: 'proven', issue: null };
}
