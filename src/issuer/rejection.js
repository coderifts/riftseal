// The structured rejection (MIP-PROTO-8) as a CBOR map (HTTP 422), and a malformed or non-CBOR body (HTTP 400, without a PROTO-8
// map, MIP-WIRE-18). Every response, the rejection map included, carries `mip_version` (MIP 1.2ao 2.3).
import { MIP_VERSION } from './constants.js';

export const CODES = Object.freeze([
  'E_MANDATE_SCOPE', 'E_BUDGET', 'E_NO_TRANSLATOR', 'E_HUMAN_PENDING', 'E_CAS_CONFLICT', 'E_CANARY', 'E_EXPIRED',
  'E_AUDIENCE_MISMATCH', 'E_DIGEST_MISMATCH', 'E_REPLAY', 'E_PRECONDITION_FAILED', 'E_OVER_CEILING',
  // MIP 1.2an
  'E_UNSUPPORTED_VERSION', 'E_BINDING_HELD', 'E_POLICY_DENIED',
  // MIP 1.2ap U-82
  'E_SEAL_REJECTED',
  // MIP 1.2av (semakor-a-2): the time-error codes of MIP-PROTO-41 that the issuer's trusted clock throws on a Permit request
  // (src/time/nts.js TrustedClock.read); E_NTS_TABLE and E_NTS_CLOCK stop the start and never reach a request
  'E_NTS_SOURCES', 'E_NTS_INDEPENDENCE', 'E_NTS_UNREACHABLE', 'E_NTS_AUTH', 'E_TIME_ERROR_BOUND',
]);
export const NEXT_ACTIONS = Object.freeze(['retry', 'retry_after', 'human', 'reseal', 'none']);

/** Rejection per the endpoint contract: the caller returns it as a CBOR map (instead of a Permit). */
export class Rejection extends Error {
  constructor(code, { fieldPath = '', hint = '', retryable = false, nextAction = 'none', extra = {} } = {}) {
    if (!CODES.includes(code)) throw new Error(`code outside the MIP-PROTO-8 closed list: ${code}`);
    if (!NEXT_ACTIONS.includes(nextAction)) throw new Error(`unknown next_action: ${nextAction}`);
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

/** Malformed or non-CBOR body, unknown or missing field: HTTP 400, without a PROTO-8 map; no jti or lease is created. */
export class BadRequest extends Error {
  constructor(message) {
    super(message);
    this.name = 'BadRequest';
    this.status = 400;
  }
}

/** Endpoint or object not found (HTTP 404). */
export class NotFound extends Error {
  constructor(message) {
    super(message);
    this.name = 'NotFound';
    this.status = 404;
  }
}
