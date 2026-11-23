// schema-3 (table version 1.2as, U-198): the optional writer-baseline bundle element (writer-baseline.cose), the owner-signed writer
// baseline of MIP-GIT-18. When present it is checked with the pinned owner keys, and the 2.2 `input` digest of its payload bytes must
// be the receipt's `writer_baseline_digest` (the digest the issuer used, src/issuer/github/writer-baseline.js); a mismatch, a null
// digest or a receipt without the field is a schema error. Without the element the receipt is judged as before.
import { verify as coseVerify, CoseError } from '../cose.js';
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { recordInputTyp } from './inputs.js';

export const WRITER_BASELINE_TYP = 'application/vnd.riftseal.writer-baseline.v1+cwt';
const issue = (code, message) => ({ object: 'writer-baseline', code, message });

/** The schema errors of the element (empty: it matches the receipt). @param owners the pinned owner key entries */
export function writerBaselineIssues(st, bytes, receipt, owners) {
  recordInputTyp(st, WRITER_BASELINE_TYP, bytes);
  let opened = null;
  for (const entry of owners) {
    try { opened = coseVerify(bytes, entry.key, { expectedTyp: WRITER_BASELINE_TYP }); break; } catch (e) {
      if (!(e instanceof CoseError)) throw e;
    }
  }
  if (!opened) return [issue('E_WRITER_BASELINE_SIGNATURE', 'the writer-baseline element is not signed by a pinned owner key (MIP-GIT-18)')];
  if (!sameBytes(receipt.get('writer_baseline_digest'), digest('input', opened.payload))) {
    return [issue('E_WRITER_BASELINE_DIGEST', 'the receipt writer_baseline_digest is not the 2.2 input digest of the writer-baseline element payload (MIP-GIT-18, MIP-OBJ-23)')];
  }
  return [];
}
