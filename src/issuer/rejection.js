// A strukturált elutasítás (MIP-PROTO-8) CBOR-mapként (HTTP 422), és a hibás vagy nem-CBOR törzs (HTTP 400, PROTO-8 map
// nélkül, MIP-WIRE-18). Minden válasz, az elutasítás-map is, hordozza a `mip_version`-t (MIP 1.2ao 2.3).
import { MIP_VERSION } from './constants.js';

export const CODES = Object.freeze([
  'E_MANDATE_SCOPE', 'E_BUDGET', 'E_NO_TRANSLATOR', 'E_HUMAN_PENDING', 'E_CAS_CONFLICT', 'E_CANARY', 'E_EXPIRED',
  'E_AUDIENCE_MISMATCH', 'E_DIGEST_MISMATCH', 'E_REPLAY', 'E_PRECONDITION_FAILED', 'E_OVER_CEILING',
  // MIP 1.2an
  'E_UNSUPPORTED_VERSION', 'E_BINDING_HELD', 'E_POLICY_DENIED',
  // MIP 1.2ap U-82
  'E_SEAL_REJECTED',
]);
export const NEXT_ACTIONS = Object.freeze(['retry', 'retry_after', 'human', 'reseal', 'none']);

/** Elutasítás a végpont-szerződés szerint: a hívó ezt CBOR-mapként adja vissza (Permit helyett). */
export class Rejection extends Error {
  constructor(code, { fieldPath = '', hint = '', retryable = false, nextAction = 'none', extra = {} } = {}) {
    if (!CODES.includes(code)) throw new Error(`a MIP-PROTO-8 zárt listáján kívüli kód: ${code}`);
    if (!NEXT_ACTIONS.includes(nextAction)) throw new Error(`ismeretlen next_action: ${nextAction}`);
    super(`${code}: ${hint}`);
    this.name = 'Rejection';
    Object.assign(this, { code, fieldPath, hint, retryable, nextAction, extra });
  }

  toMap() {
    return new Map([
      ['code', this.code], ['field_path', this.fieldPath], ['hint', this.hint], ['retryable', this.retryable],
      ['next_action', this.nextAction], ['mip_version', MIP_VERSION], ...Object.entries(this.extra),
    ]);
  }
}

/** Hibás vagy nem-CBOR törzs, ismeretlen vagy hiányzó mező: HTTP 400, PROTO-8 map nélkül; jti és lease nem keletkezik. */
export class BadRequest extends Error {
  constructor(message) {
    super(message);
    this.name = 'BadRequest';
    this.status = 400;
  }
}

/** Nem talált végpont vagy objektum (HTTP 404). */
export class NotFound extends Error {
  constructor(message) {
    super(message);
    this.name = 'NotFound';
    this.status = 404;
  }
}
