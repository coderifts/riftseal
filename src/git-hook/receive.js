// The receive-pack hook input (githooks): stdin per line `<old-oid> SP <new-oid> SP <ref-name>`, push options in the
// GIT_PUSH_OPTION_COUNT and GIT_PUSH_OPTION_<n> variables (with receive.advertisePushOptions = true; a missing COUNT means the
// client sent no push option, or the server does not advertise them), the push certificate state in
// GIT_PUSH_CERT_NONCE_STATUS (MIP-GIT-2). The proof push option is `permit-proof=<base64 COSE_Sign1>`: the MIP does not fix the key
// name (1.2ap), and the hook rejects every other push option.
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
    if (!m || !OID.test(m[1]) || !OID.test(m[2])) throw new ReceiveError(`malformed ref line: ${JSON.stringify(l)}`);
    return { old: m[1], new: m[2], ref: m[3] };
  });
}

/** @returns null if GIT_PUSH_OPTION_COUNT is not set; otherwise the list of push options. */
export function pushOptions(env) {
  if (env.GIT_PUSH_OPTION_COUNT === undefined) return null;
  const n = Number(env.GIT_PUSH_OPTION_COUNT);
  if (!Number.isSafeInteger(n) || n < 0 || String(n) !== env.GIT_PUSH_OPTION_COUNT) throw new ReceiveError('malformed GIT_PUSH_OPTION_COUNT');
  return Array.from({ length: n }, (_, i) => {
    const v = env[`GIT_PUSH_OPTION_${i}`];
    if (typeof v !== 'string') throw new ReceiveError(`missing GIT_PUSH_OPTION_${i}`);
    return v;
  });
}

/**
 * The proof from the push options. @returns { proof } | { error, kind }; kind: `activation_denied` for a missing proof
 * (MIP-GIT-2: a Permit without push option fails the activation stage), `check_rejected` for a malformed or unknown option.
 */
export function proofFromOptions(options) {
  if (options === null || options.length === 0) return { error: 'the activation proof did not arrive in a push option (MIP-GIT-2)', kind: 'activation_denied' };
  const proofs = [];
  for (const o of options) {
    const eq = o.indexOf('=');
    const key = eq < 0 ? o : o.slice(0, eq);
    if (key !== PROOF_OPTION) return { error: `unknown push option: ${JSON.stringify(key)}`, kind: 'check_rejected' };
    proofs.push(o.slice(eq + 1));
  }
  if (proofs.length !== 1) return { error: `exactly one ${PROOF_OPTION} push option is required (${proofs.length} received)`, kind: 'check_rejected' };
  const b64 = proofs[0];
  if (b64.length > PROOF_MAX || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return { error: `malformed ${PROOF_OPTION} (base64, at most 4 KiB)`, kind: 'check_rejected' };
  return { proof: new Uint8Array(Buffer.from(b64, 'base64')) };
}
