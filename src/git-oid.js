// audit-7-f1 (MIP 1.2at U-217; MIP-GIT-2, MIP-GIT-27, the 2.2 exceptions): the one gate of a git OID's text. The git OID is the
// 20-byte SHA-1 OID, written as 40 lowercase hex characters; only such a text is turned into bytes, and any other form (the 64
// characters of a SHA-256 repository among them) is refused before the conversion, by the caller, with the caller's own code.
// Not a translator module, and no translator module imports it, so no translator digest covers it (src/xlt/registry.js measures
// each translator's own module bytes).

/** The text of a git OID: 40 lowercase hex characters. */
export const OID_HEX = /^[0-9a-f]{40}$/;

/** Whether every argument is the text of a git OID. */
export const isOid = (...hs) => hs.every((h) => typeof h === 'string' && OID_HEX.test(h));

/** The reason of a refusal, for the callers that name it in a check run or a log line. */
export const OID_REASON = 'a git OID is not 40 lowercase hex characters (a 20-byte SHA-1 OID: MIP-GIT-27, the 2.2 exceptions)';

/** The 20 bytes of a git OID's text, or null for any other text (the caller refuses it with its own code). */
export function oidBytes(h) {
  return isOid(h) ? new Uint8Array(Buffer.from(h, 'hex')) : null;
}
