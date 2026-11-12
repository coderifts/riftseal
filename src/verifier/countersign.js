// MIP-OBJ-21/22, MIP-VER-10: az ellenjegyzés-objektum érvényessége és a `countersign` állapot. Érvényes
// ellenjegyzés nélkül a határidőig `pending`, utána `lapsed`; a határidő a receipt iat-ja + a policy
// countersign_deadline-ja, horgonyzott ellenjegyzésnél a horgony ideje méri, horgonyozatlannál a kibocsátói iat.
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { accepting } from './status.js';
import { VDP } from './anchor.js';

/**
 * @param cs  az openSigned eredménye (vagy null, ha nincs objektum)
 * @returns {{ status: 'valid'|'pending'|'lapsed', issues: object[] }}
 */
export function countersignStatus({ cs, csVerdict, receipt, receiptPayloadBytes, anchor, policy, checkTime }) {
  const issues = [];
  const add = (code, message) => issues.push({ object: 'countersignature', code, message });
  const deadline = policy ? receipt.get(6) + policy.get('countersign_deadline') : null;
  if (cs && cs.payload && !cs.structural) {
    const p = cs.payload;
    if (!sameBytes(p.get('receipt_core_digest'), digest('receipt-core', receiptPayloadBytes))) add('E_COUNTERSIGN_DIGEST', 'az ellenjegyzés más receipt-core-digestre szól (MIP-OBJ-21)');
    const mode = p.get('countersign_time');
    const u = cs.unprotected instanceof Map ? cs.unprotected : new Map();
    if (mode === 'anchored') {
      if (!anchor) add('E_COUNTERSIGN_ANCHOR', 'anchored ellenjegyzés érvényes horgony nélkül (MIP-OBJ-21)');
      else if (!u.has(VDP) || !sameBytes(encode(u.get(VDP)), encode(anchor.vdp))) add('E_COUNTERSIGN_ANCHOR', 'az anchored ellenjegyzés unprotected fejlécéből hiányzik a horgony (MIP-OBJ-21)');
      else if (deadline === null || anchor.time > deadline) add('E_COUNTERSIGN_LATE', 'a horgony ideje a határidőn túl (MIP-VER-10)');
    } else if (mode === 'self_asserted') {
      if (anchor) add('E_COUNTERSIGN_TIME', 'horgonyzott receipt ellenjegyzése self_asserted (MIP-OBJ-21)');
      if (u.size) add('E_COUNTERSIGN_ANCHOR', 'self_asserted ellenjegyzés horgonyt hordoz (MIP-OBJ-21)');
      if (deadline === null || p.get(6) > deadline) add('E_COUNTERSIGN_LATE', 'a kibocsátói idő a határidőn túl (MIP-VER-10)');
    } else {
      add('E_COUNTERSIGN_TIME', `countersign_time ∉ {anchored, self_asserted} (${mode})`);
    }
    if (!accepting(csVerdict)) add('E_COUNTERSIGN_SIGNER', `az ellenjegyző aláírás sor-verdiktje ${csVerdict} (MIP-VER-10)`);
  } else if (cs) {
    add('E_COUNTERSIGN_INVALID', 'hibás ellenjegyzés-objektum (MIP-VER-10)');
  }
  if (cs && cs.payload && !cs.structural && issues.length === 0) return { status: 'valid', issues };
  return { status: deadline !== null && checkTime <= deadline ? 'pending' : 'lapsed', issues };
}
