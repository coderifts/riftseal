// A Cedar-referencia (`@cedar-policy/cedar-wasm` 4.14.0, pontos pin): a kibocsátó egyetlen futásidejű függősége
// (MIP 1.2an 2.3 megjegyzése). A verifier nem tölti be (futásidejű függősége 0, MIP-VER-25).
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let cedar = null;

export function loadCedar() {
  cedar ??= require('@cedar-policy/cedar-wasm/nodejs');
  return cedar;
}

export const CEDAR_VERSION = '4.14.0';
