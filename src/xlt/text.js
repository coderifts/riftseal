// The text rules of the display (MIP-XLT-5, MIP-XLT-14): control characters and hidden Unicode (direction controls, zero-width
// marks, BOM) get a visible escape (`\u{XXXX}`); and the CLI-style text display: the byte-fixed text form of the render
// (LF line ends, trailing LF), the `text` field of the render vector.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f­؜᠎​-‏‪-‮⁠-⁤⁦-⁯﻿￹-￻]/gu;

/** Every control and hidden character in `\u{XXXX}` form (`\` itself as `\\`). */
export function escapeVisible(s) {
  return String(s).replace(/\\/g, '\\\\').replace(HIDDEN, (c) => `\\u{${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}}`);
}

export const hasHidden = (s) => new RegExp(HIDDEN.source, 'u').test(String(s));

/** The text form of the render (the display gives this byte sequence; the `text` of the render vector). */
export function renderText(r) {
  const lines = [r.summary, ...r.sections.map((x) => `  ${x}`), ...r.warnings.map((x) => `! ${x}`), ...r.unrendered.map((x) => `? unrendered: ${x}`)];
  return new TextEncoder().encode(`${lines.join('\n')}\n`);
}
