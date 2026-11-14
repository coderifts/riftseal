// A hook `observe` / `enforce` módja (MIP-GIT-14): a váltás aláírt konfiguráció-változás, és a receipt jelöli (`enforcement:
// observe` vagy `server_hook`). Az objektum COSE_Sign1 a tulajdonos kulcsával (a MIP-GIT-24 hosztolt mintájára; a hook-útra a MIP az
// aláírót nem nevezi, 1.2ap), payloadja { 6 (iat), `mode`, `ref`, `config_version` }; a 2.1 ilyen objektumot nem ismer, a `typ` a
// P7-é (1.2ap). Aláíratlan, nem tulajdonosi aláírású, más refre szóló vagy nem növekvő verziójú változás elutasítva, és a mód nem vált.
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';

export const HOOK_CONFIG_TYP = 'application/vnd.riftseal.hook-config.v1+cwt';
export const MODES = Object.freeze(['observe', 'enforce']);

export class ModeError extends Error {
  constructor(message) { super(message); this.name = 'ModeError'; this.code = 'E_HOOK_CONFIG'; }
}

/**
 * @param bytes a konfiguráció-változás COSE_Sign1 bájtja; ownerKeys a tulajdonosi nyilvános kulcsok (a telepített mandátum
 * aláírója); current { mode, configVersion }; ref a védett ref. @returns { mode, configVersion }
 */
export function applyModeChange(bytes, { ownerKeys, current, ref }) {
  if (!(bytes instanceof Uint8Array)) throw new ModeError('a módváltás aláírt objektum (COSE_Sign1), nem nyers beállítás');
  let payload = null;
  for (const key of ownerKeys) {
    try { payload = decode(coseVerify(bytes, key, { expectedTyp: HOOK_CONFIG_TYP }).payload); break; } catch { /* a következő tulajdonosi kulcs */ }
  }
  if (!(payload instanceof Map)) throw new ModeError('a módváltás aláírása nem tulajdonosi kulccsal ellenőrizhető (MIP-GIT-14)');
  const mode = payload.get('mode');
  const version = payload.get('config_version');
  if (!MODES.includes(mode)) throw new ModeError(`ismeretlen mód: ${String(mode)}`);
  if (payload.get('ref') !== ref) throw new ModeError('a módváltás más refre szól');
  if (!Number.isSafeInteger(version) || version <= current.configVersion) throw new ModeError('a config_version nem nő (visszajátszott módváltás)');
  return { mode, configVersion: version };
}
