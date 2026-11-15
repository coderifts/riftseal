// The hook `observe` / `enforce` mode (MIP-GIT-14): switching is a signed configuration change, and the receipt marks it (`enforcement:
// observe` or `server_hook`). The object is a COSE_Sign1 with the owner key (after the hosted MIP-GIT-24 pattern; for the hook path the
// MIP names no signer, 1.2ap), its payload is { 6 (iat), `mode`, `ref`, `config_version` }; 2.1 knows no such object, the `typ` is
// P7's (1.2ap). An unsigned, non-owner-signed, other-ref or non-increasing-version change is rejected, and the mode does not switch.
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';

export const HOOK_CONFIG_TYP = 'application/vnd.riftseal.hook-config.v1+cwt';
export const MODES = Object.freeze(['observe', 'enforce']);

export class ModeError extends Error {
  constructor(message) { super(message); this.name = 'ModeError'; this.code = 'E_HOOK_CONFIG'; }
}

/**
 * @param bytes the COSE_Sign1 bytes of the configuration change; ownerKeys the owner public keys (the signer of the installed
 * mandate); current { mode, configVersion }; ref the protected ref. @returns { mode, configVersion }
 */
export function applyModeChange(bytes, { ownerKeys, current, ref }) {
  if (!(bytes instanceof Uint8Array)) throw new ModeError('a mode change is a signed object (COSE_Sign1), not a raw setting');
  let payload = null;
  for (const key of ownerKeys) {
    try { payload = decode(coseVerify(bytes, key, { expectedTyp: HOOK_CONFIG_TYP }).payload); break; } catch { /* the next owner key */ }
  }
  if (!(payload instanceof Map)) throw new ModeError('the mode change signature does not verify with an owner key (MIP-GIT-14)');
  const mode = payload.get('mode');
  const version = payload.get('config_version');
  if (!MODES.includes(mode)) throw new ModeError(`unknown mode: ${String(mode)}`);
  if (payload.get('ref') !== ref) throw new ModeError('the mode change is for another ref');
  if (!Number.isSafeInteger(version) || version <= current.configVersion) throw new ModeError('the config_version does not increase (replayed mode change)');
  return { mode, configVersion: version };
}
