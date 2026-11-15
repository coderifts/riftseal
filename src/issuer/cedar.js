// The Cedar reference (`@cedar-policy/cedar-wasm` 4.14.0, exact pin): the issuer's only runtime dependency
// (MIP 1.2ao 2.3 note). The verifier does not load it (it has 0 runtime dependencies, MIP-VER-25).
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let cedar = null;

export function loadCedar() {
  cedar ??= require('@cedar-policy/cedar-wasm/nodejs');
  return cedar;
}

export const CEDAR_VERSION = '4.14.0';
