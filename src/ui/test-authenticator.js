// The test authenticator (MIP-XLT-10, MIP-OBJ-18, MIP-DEF-20; counterpart of the src/issuer/webauthn.js verifier; TEST ONLY): the device
// recomputes the display from the canonical material with the same translator and gives an assertion only on a match; the assertion
// is the synthetic WebAuthn assertion record (UP | UV, with the credential's test key).
import { assertionRecord } from '../fixtures/build.js';
import { renderBinding } from '../xlt/render.js';
import { sameBytes } from '../verifier/keys.js';
import { challengeOf } from './approval.js';

export class DeviceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'DeviceError'; this.code = code; }
}

export class TestAuthenticator {
  /**
   * @param o { cred (a test key with webauthn data: the conformance/keys material or a provisioned software authenticator), registry,
   *   schemas, now, rpId, origin (the deployment RP ID and approver origin; default the conformance test values) }
   */
  constructor(o) { Object.assign(this, o); }

  /** @param request the approval.js request; @param o { pkg, material } the canonical material */
  sign(request, { pkg, material }) {
    const r = renderBinding({ pkg, bindingIndex: request.get('binding_index'), material, registry: this.registry, schemas: this.schemas });
    if (!sameBytes(r.displayDigest, request.get('display_digest'))) throw new DeviceError('E_DISPLAY_MISMATCH', 'the hash of the device recomputed display differs from the display_digest; no assertion (MIP-XLT-10)');
    const content = request.get('content');
    if (!sameBytes(content[2], r.displayDigest) || !sameBytes(content[1], request.get('package_digest'))) throw new DeviceError('E_CONTENT', 'the content is not for the displayed package');
    if (challengeOf(request.get('nonce'), content) !== request.get('challenge')) throw new DeviceError('E_CHALLENGE', 'the challenge is not the hash of the nonce and the content (MIP-DEF-20)');
    return assertionRecord(this.cred, content, { nonce: request.get('nonce'), iat: this.now(), ...(this.rpId ? { rpId: this.rpId } : {}), ...(this.origin ? { origin: this.origin } : {}) });
  }
}
