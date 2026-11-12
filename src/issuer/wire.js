// A végpont-törzsek sémája (MIP-WIRE-18; a még le nem írt törzsek alakja a P2a döntése, az 1.2an rögzíti). Hiányzó,
// többlet vagy rossz típusú mező: BadRequest (HTTP 400, PROTO-8 map nélkül).
import { BadRequest } from './rejection.js';

const T = {
  tstr: (v) => typeof v === 'string',
  uint: (v) => Number.isSafeInteger(v) && v >= 0,
  bool: (v) => typeof v === 'boolean',
  bstr: (v) => v instanceof Uint8Array,
  bstr16: (v) => v instanceof Uint8Array && v.length === 16,
  bstr32: (v) => v instanceof Uint8Array && v.length === 32,
  map: (v) => v instanceof Map,
  array: (v) => Array.isArray(v),
};

/**
 * @param spec { mező: 'típus' | 'típus?' (null is lehet) | ['típus', 'optional'] (hiányozhat) }
 */
export function checkBody(body, spec, label) {
  if (!(body instanceof Map)) throw new BadRequest(`${label}: a törzs CBOR map`);
  for (const k of body.keys()) if (!(k in spec)) throw new BadRequest(`${label}: ismeretlen mező: ${String(k)}`);
  for (const [k, s] of Object.entries(spec)) {
    const [type, mode] = Array.isArray(s) ? s : [s.replace('?', ''), s.endsWith('?') ? 'nullable' : 'required'];
    if (!body.has(k)) {
      if (mode === 'optional') continue;
      throw new BadRequest(`${label}: hiányzó mező: ${k}`);
    }
    const v = body.get(k);
    if (v === null && mode === 'nullable') continue;
    if (!T[type](v)) throw new BadRequest(`${label}: a(z) ${k} ${type}`);
  }
  return body;
}

/** Permit-kérés (POST /v1/permit). */
export const PERMIT_REQUEST = {
  mip_version: 'tstr', package: 'map', binding_index: 'uint', aud: 'tstr', cnf: 'map', target_scope: 'map',
  secret_ref: 'map', broker_transform: 'map', approvals: 'array', display_digest: 'bstr32', task_id: 'tstr',
  interactive: 'map?', break_glass: 'map?',
};

/** Aktiválási kérelem (POST /v1/activate). A `permit` és az `evidence` a változatlan COSE-bájt. */
export const ACTIVATE_REQUEST = {
  mip_version: 'tstr', permit: 'bstr', evidence: 'bstr', package_digest: 'bstr32', store_id: 'tstr', writer_epoch: 'uint',
  check: 'tstr', run_id: 'tstr?', git: 'map?',
};

/** Ellenjegyzési kérés (POST /v1/countersign): a végrehajtó által aláírt receipt változatlan COSE-bájtja. */
export const COUNTERSIGN_REQUEST = { mip_version: 'tstr', receipt: 'bstr' };

/** Fej-benyújtás (POST /v1/anchor): `kind: nonce` a friss kibocsátói nonce-ért, `kind: submit` a benyújtásért. */
export const ANCHOR_REQUEST = { mip_version: 'tstr', kind: 'tstr', store_id: 'tstr', submission: ['map', 'optional'] };

/** Tulajdonosi objektum (POST /v1/owner): `kind` ∈ {nonce, release_binding, delete_committed_entry}; a `record` a MIP-DEF-20 assertion-rekord. */
export const OWNER_REQUEST = { mip_version: 'tstr', kind: 'tstr', record: ['map', 'optional'], object: ['bstr', 'optional'] };
