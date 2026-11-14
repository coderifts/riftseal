// A megjelenítés szöveg-szabályai (MIP-XLT-5, MIP-XLT-14): a vezérlőkarakterek és a rejtett Unicode (irány-vezérlők, nulla
// szélességű jelek, BOM) látható escape-pel (`\u{XXXX}`); és a CLI-mintájú szöveges megjelenítő: a render bájtra rögzített szöveges
// alakja (LF sorvég, záró LF), a render-vektor `text` mezője.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f­؜᠎​-‏‪-‮⁠-⁤⁦-⁯﻿￹-￻]/gu;

/** Minden vezérlő- és rejtett karakter `\u{XXXX}` alakban (a `\` maga `\\`). */
export function escapeVisible(s) {
  return String(s).replace(/\\/g, '\\\\').replace(HIDDEN, (c) => `\\u{${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}}`);
}

export const hasHidden = (s) => new RegExp(HIDDEN.source, 'u').test(String(s));

/** A render szöveges alakja (a megjelenítő ezt a bájtsort adja; a render-vektor `text`-je). */
export function renderText(r) {
  const lines = [r.summary, ...r.sections.map((x) => `  ${x}`), ...r.warnings.map((x) => `! ${x}`), ...r.unrendered.map((x) => `? nem renderelt: ${x}`)];
  return new TextEncoder().encode(`${lines.join('\n')}\n`);
}
