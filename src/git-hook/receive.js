// A receive-pack hook-bemenete (githooks): a stdin soronként `<old-oid> SP <new-oid> SP <ref-name>`, a push optionök a
// GIT_PUSH_OPTION_COUNT és a GIT_PUSH_OPTION_<n> változóban (receive.advertisePushOptions = true mellett; a COUNT hiánya azt
// jelenti, hogy a kliens nem küldött push optiont, vagy a szerver nem hirdeti), a push-tanúsítvány állapota a
// GIT_PUSH_CERT_NONCE_STATUS-ban (MIP-GIT-2). A bizonyíték push optionje `permit-proof=<base64 COSE_Sign1>`: a MIP a kulcsnevet nem
// rögzíti (1.2ap), és a hook minden más push optiont elutasít.
import { OID } from './git.js';

export const PROOF_OPTION = 'permit-proof';
export const PROOF_MAX = 4096;
export const CERT_STATUSES = Object.freeze(['OK', 'UNSOLICITED', 'MISSING', 'BAD', 'SLOP']);

export class ReceiveError extends Error {
  constructor(message) { super(message); this.name = 'ReceiveError'; }
}

/** @returns [{ old, new, ref }] */
export function parseRefLines(stdin) {
  return String(stdin).split('\n').filter((l) => l.length).map((l) => {
    const m = /^([0-9a-f]{40}) ([0-9a-f]{40}) (refs\/\S+)$/.exec(l);
    if (!m || !OID.test(m[1]) || !OID.test(m[2])) throw new ReceiveError(`hibás ref-sor: ${JSON.stringify(l)}`);
    return { old: m[1], new: m[2], ref: m[3] };
  });
}

/** @returns null, ha a GIT_PUSH_OPTION_COUNT nincs beállítva; különben a push optionök listája. */
export function pushOptions(env) {
  if (env.GIT_PUSH_OPTION_COUNT === undefined) return null;
  const n = Number(env.GIT_PUSH_OPTION_COUNT);
  if (!Number.isSafeInteger(n) || n < 0 || String(n) !== env.GIT_PUSH_OPTION_COUNT) throw new ReceiveError('hibás GIT_PUSH_OPTION_COUNT');
  return Array.from({ length: n }, (_, i) => {
    const v = env[`GIT_PUSH_OPTION_${i}`];
    if (typeof v !== 'string') throw new ReceiveError(`hiányzó GIT_PUSH_OPTION_${i}`);
    return v;
  });
}

/**
 * A bizonyíték a push optionökből. @returns { proof } | { error, kind } — kind: `activation_denied` a hiányzó bizonyítékra
 * (MIP-GIT-2: a push option nélküli Permit az aktiválási szakasz bukása), `check_rejected` a hibás vagy ismeretlen optionre.
 */
export function proofFromOptions(options) {
  if (options === null || options.length === 0) return { error: 'az aktiválási bizonyíték nem push optionben érkezett (MIP-GIT-2)', kind: 'activation_denied' };
  const proofs = [];
  for (const o of options) {
    const eq = o.indexOf('=');
    const key = eq < 0 ? o : o.slice(0, eq);
    if (key !== PROOF_OPTION) return { error: `ismeretlen push option: ${JSON.stringify(key)}`, kind: 'check_rejected' };
    proofs.push(o.slice(eq + 1));
  }
  if (proofs.length !== 1) return { error: `pontosan egy ${PROOF_OPTION} push option kell (${proofs.length} érkezett)`, kind: 'check_rejected' };
  const b64 = proofs[0];
  if (b64.length > PROOF_MAX || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return { error: `hibás ${PROOF_OPTION} (base64, legfeljebb 4 KiB)`, kind: 'check_rejected' };
  return { proof: new Uint8Array(Buffer.from(b64, 'base64')) };
}
