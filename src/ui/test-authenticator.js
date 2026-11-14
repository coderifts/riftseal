// A teszt-autentikátor (MIP-XLT-10, MIP-OBJ-18, MIP-DEF-20; a src/issuer/webauthn.js ellenőrzőjének párja; TEST ONLY): a készülék
// ugyanazzal a fordítóval a kanonikus anyagból újraszámolja a megjelenítést, és csak egyezésnél ad assertiont; az assertion a
// szintetikus WebAuthn assertion-rekord (UP | UV, a credential tesztkulcsával).
import { assertionRecord } from '../fixtures/build.js';
import { renderBinding } from '../xlt/render.js';
import { sameBytes } from '../verifier/keys.js';
import { challengeOf } from './approval.js';

export class DeviceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'DeviceError'; this.code = code; }
}

export class TestAuthenticator {
  /** @param o { cred (a conformance/keys tesztkulcsa webauthn-adatokkal), registry, schemas, now } */
  constructor(o) { Object.assign(this, o); }

  /** @param request az approval.js kérése; @param o { pkg, material } a kanonikus anyag */
  sign(request, { pkg, material }) {
    const r = renderBinding({ pkg, bindingIndex: request.get('binding_index'), material, registry: this.registry, schemas: this.schemas });
    if (!sameBytes(r.displayDigest, request.get('display_digest'))) throw new DeviceError('E_DISPLAY_MISMATCH', 'a készülék újraszámolt megjelenítésének hashe eltér a display_digest-től; nincs assertion (MIP-XLT-10)');
    const content = request.get('content');
    if (!sameBytes(content[2], r.displayDigest) || !sameBytes(content[1], request.get('package_digest'))) throw new DeviceError('E_CONTENT', 'a content nem a megjelenített csomagra szól');
    if (challengeOf(request.get('nonce'), content) !== request.get('challenge')) throw new DeviceError('E_CHALLENGE', 'a challenge nem a nonce és a content hashe (MIP-DEF-20)');
    return assertionRecord(this.cred, content, { nonce: request.get('nonce'), iat: this.now() });
  }
}
