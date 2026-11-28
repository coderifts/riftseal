// schema-4 (MIP 1.2at U-200, MIP-OBJ-46): the owner key change chain in the runtime directory, shared by the provisioning (the
// writer, src/provision/rotate.js) and the runtime (the bundle pin): the key changes from the root (key-change.<generation>.cose),
// the root owner key kept by the first key change, and the pinned recovery key a keys step of 1.2at writes.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The pinned recovery key ({kid, cose_key} in hex, the pin form), written by a keys step since 1.2at U-200. */
export const RECOVERY_PIN = 'recovery-pin.json';
/** The root of the owner key change chain (the first owner key), kept by the first key change. */
export const OWNER_ROOT_PUBLIC = 'owner-root-public.pem';
export const keyChangeFile = (generation) => `key-change.${generation}.cose`;
const KEY_CHANGE_RE = /^key-change\.(\d+)\.cose$/;

/** The key changes of `dir` in generation order (bytes); a gap throws (the chain is only appended to). */
export function readKeyChanges(dir) {
  const found = (existsSync(dir) ? readdirSync(dir) : []).map((n) => KEY_CHANGE_RE.exec(n)).filter(Boolean).map((m) => Number(m[1])).sort((a, b) => a - b);
  found.forEach((g, i) => { if (g !== i) throw new Error(`the runtime directory holds key changes ${found.join(', ')}: not a chain from 0`); });
  return found.map((g) => new Uint8Array(readFileSync(join(dir, keyChangeFile(g)))));
}

/**
 * schema-4b (MIP-OBJ-46): the earlier mandate history elements a key change keeps (mandate-history-archive.<n>.cose), so that the
 * bundle pin carries the history up to the first key change's head; in order, before the current element.
 */
export const historyArchiveFile = (n) => `mandate-history-archive.${n}.cose`;
const ARCHIVE_RE = /^mandate-history-archive\.(\d+)\.cose$/;
export function readHistoryArchive(dir) {
  const found = (existsSync(dir) ? readdirSync(dir) : []).map((n) => ARCHIVE_RE.exec(n)).filter(Boolean).map((m) => Number(m[1])).sort((a, b) => a - b);
  // issuer-sweep-1 (13): a gap is an error, as for the key changes (the archive is only appended to)
  found.forEach((n, i) => { if (n !== i) throw new Error(`the runtime directory holds archived mandate history elements ${found.join(', ')}: not a run from 0`); });
  return found.map((n) => new Uint8Array(readFileSync(join(dir, historyArchiveFile(n)))));
}

/** The recovery pin entry of `dir`, or null. */
export function readRecoveryPin(dir) {
  const p = join(dir, RECOVERY_PIN);
  return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : null;
}
