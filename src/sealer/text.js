// MIP-SEAL-12: bidi-, zero-width- vagy vezérlőkarakter strukturált mezőben elutasítás. A karakterkészlet a P5b XLT-renderelő
// rejtett-karakter osztálya (src/xlt/text.js: C0, DEL, C1, U+00AD, U+061C, U+180E, U+200B–200F, U+202A–202E, U+2060–2064,
// U+2066–206F, U+FEFF, U+FFF9–FFFB), a tab, a soremelés és a kocsivissza kivételével (az EMILIA wysiwys-hostile-text
// z2 esete: hétköznapi whitespace). Az írásrendszer (arab, héber) nem tiltott, csak a vezérlő kódpontok. A bejárás a
// kulcsokra is áll (EMILIA g eset: a beágyazás nem kiskapu).
import { hasHidden } from '../xlt/text.js';
import { PreSealError } from './errors.js';

const WHITESPACE = /[\t\n\r]/g;

export const isHostileText = (s) => hasHidden(String(s).replace(WHITESPACE, ''));

const at = (path, k) => `${path}${typeof k === 'number' ? `[${k}]` : `.${k}`}`;

/** Bejárja a stringeket, a tömböket, a sima objektumokat és a Map-eket (kulcs és érték); az első találatnál dob. */
export function checkStructuredText(value, path = '$') {
  if (typeof value === 'string') {
    if (isHostileText(value)) throw new PreSealError('MIP-SEAL-12', path, 'bidi-, zero-width- vagy vezérlőkarakter strukturált mezőben');
    return;
  }
  if (Array.isArray(value)) { value.forEach((v, i) => checkStructuredText(v, at(path, i))); return; }
  const entries = value instanceof Map ? [...value] : value && typeof value === 'object' && !(value instanceof Uint8Array) ? Object.entries(value) : [];
  for (const [k, v] of entries) {
    if (typeof k === 'string' && isHostileText(k)) throw new PreSealError('MIP-SEAL-12', at(path, k), 'bidi-, zero-width- vagy vezérlőkarakter strukturált mező kulcsában');
    checkStructuredText(v, at(path, k));
  }
}
