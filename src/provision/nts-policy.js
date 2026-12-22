// provision-nts-1: what the signed policy and mandate of the runtime directory say about time, read without a key for the status and
// the sign step's warning: the policy's nts_sources (MIP-PROTO-41) and the mandate's expiry (MIP-DEF-21).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../cbor.js';
import { RUNTIME_FILES } from '../issuer/github/runtime.js';

/** The environment variable that names the deployment's own NTS source table (docs/operations.md); without it the built-in table. */
export const NTS_TABLE_VAR = 'RIFTSEAL_RUNTIME_NTS_SOURCES_FILE';

/** The warning while the signed policy names no time source (sign, status, nts-sources show). */
export const NTS_EMPTY = 'nts_sources is empty: the hosted path will not consume until riftseal-provision nts-sources set names two independent sources';

const DAY = 86400;
const iso = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');

/** The payload of an owner object in the runtime directory, not verified (a display), or null when it is missing or not readable. */
function payloadIn(runtimeDir, file) {
  try { return decode(decode(new Uint8Array(readFileSync(join(runtimeDir, file))))[2]); } catch { return null; }
}

/** The nts_sources of the signed policy, or null without a readable policy. */
export function signedNtsSources(runtimeDir) {
  const names = payloadIn(runtimeDir, RUNTIME_FILES.policy)?.get('nts_sources');
  return Array.isArray(names) ? names : null;
}

/** The status lines: the time sources of the policy (the warning when it names none) and the mandate's version and expiry. */
export function policyStatusLines(runtimeDir, now) {
  const names = signedNtsSources(runtimeDir);
  const mandate = payloadIn(runtimeDir, RUNTIME_FILES.mandate);
  const exp = mandate?.get(4);
  return [
    `nts_sources: ${names === null ? 'no signed policy (sign)' : names.join(', ') || 'none'}`,
    ...(names?.length === 0 ? [`warning: ${NTS_EMPTY}`] : []),
    Number.isSafeInteger(exp)
      ? `mandate: version ${mandate.get('mandate_version')}, ${now > exp ? `expired at ${iso(exp)}` : `valid until ${iso(exp)} (${Math.floor((exp - now) / DAY)} full day(s) left)`}`
      : 'mandate: no signed mandate (sign)',
  ];
}
