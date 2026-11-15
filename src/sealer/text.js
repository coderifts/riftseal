// MIP-SEAL-12: a bidi, zero-width or control character in a structured field is rejected. The character set is the hidden
// character class of the P5b XLT renderer (src/xlt/text.js: C0, DEL, C1, U+00AD, U+061C, U+180E, U+200B–200F, U+202A–202E,
// U+2060–2064, U+2066–206F, U+FEFF, U+FFF9–FFFB), except tab, line feed and carriage return (EMILIA wysiwys-hostile-text
// case z2: ordinary whitespace). The script (Arabic, Hebrew) is not forbidden, only the control code points. The traversal
// covers keys too (EMILIA case g: nesting is not a loophole).
import { hasHidden } from '../xlt/text.js';
import { PreSealError } from './errors.js';

const WHITESPACE = /[\t\n\r]/g;

export const isHostileText = (s) => hasHidden(String(s).replace(WHITESPACE, ''));

const at = (path, k) => `${path}${typeof k === 'number' ? `[${k}]` : `.${k}`}`;

/** Traverses strings, arrays, plain objects and Maps (key and value); throws at the first hit. */
export function checkStructuredText(value, path = '$') {
  if (typeof value === 'string') {
    if (isHostileText(value)) throw new PreSealError('MIP-SEAL-12', path, 'bidi, zero-width or control character in a structured field');
    return;
  }
  if (Array.isArray(value)) { value.forEach((v, i) => checkStructuredText(v, at(path, i))); return; }
  const entries = value instanceof Map ? [...value] : value && typeof value === 'object' && !(value instanceof Uint8Array) ? Object.entries(value) : [];
  for (const [k, v] of entries) {
    if (typeof k === 'string' && isHostileText(k)) throw new PreSealError('MIP-SEAL-12', at(path, k), 'bidi, zero-width or control character in a structured field key');
    checkStructuredText(v, at(path, k));
  }
}
