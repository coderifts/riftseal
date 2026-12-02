// The git translator, version 3 (F1, MIP-XLT-12, MIP-XLT-16; render-hardening-1, MIP 1.2at U-215). Version 2 (src/xlt/git.js)
// stays byte for byte, for the render.v1 vectors. Version 3 renders what version 2 does (the MIP-GIT-9 binding and the changed
// paths, the symmetric difference of the parent tree and the requested tree, sorted by the path's bytes) with two changes: the
// first line counts the bidi and invisible characters, which are `<U+XXXX>` in their place (the escape below, in this module), and every
// changed path is listed (version 2 listed the first 50 and the count of the rest, a partial render that U-212 does not allow).

/** The change kinds of a changed path (the list of src/xlt/git.js; audit-6 Folytatás 1: here, not imported, under this digest). */
const GIT_CHANGES = Object.freeze(['added', 'removed', 'modified', 'mode']);

// ---- the escape (render-hardening-1, MIP-XLT-5, MIP-XLT-14, MIP-XLT-16; audit-6 Folytatás 1, MIP 1.2at U-216: written out in this
// module, not imported, so that the translator digest, which covers this module's source (src/xlt/registry.js), covers the escape
// too; the same text stands in src/xlt/file-diff-2.js, src/xlt/git-3.js and src/xlt/sql-2.js, and the three are compared by a test) ----
// render-hardening-1 (MIP-XLT-5, MIP-XLT-14, MIP-XLT-16; Trojan Source, CVE-2021-42574): the escape of the version-2 file-diff, the
// version-3 git and the version-2 SQL translators. Every code point of the set below is shown as `<U+XXXX>` in its place, and a `<`
// that begins `U+` in the text is shown as `<U+003C>`, so an escape in the render is never the text's own. The set is fixed here,
// not taken from the runtime's Unicode tables (their version moves with Node, and the render must not): the union of
// General_Category Cc, Cf, Zl and Zp, Default_Ignorable_Code_Point and Bidi_Control of Unicode 16.0, measured with the regex
// property escapes of Node 24.12.0 (Unicode 16.0) and found the same under Node 20.20.2 (Unicode 17.0). The counted characters are
// the set without Cc: the bidi controls and the invisible ones (zero-width, joiners, fillers, variation selectors, tags); a C0 or C1
// control (a tab, a CR) is escaped too but not counted. Homoglyphs (a Cyrillic а for a Latin a) are not in the set.
/** The escaped ranges, inclusive; the first two are Cc (escaped, not counted). */
const ESCAPED_RANGES = Object.freeze([
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f], [0x0600, 0x0605], [0x061c, 0x061c], [0x06dd, 0x06dd],
  [0x070f, 0x070f], [0x0890, 0x0891], [0x08e2, 0x08e2], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f],
  [0x2028, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfffb],
  [0x110bd, 0x110bd], [0x110cd, 0x110cd], [0x13430, 0x1343f], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
].map(Object.freeze));

const CONTROL = (c) => c <= 0x1f || (c >= 0x7f && c <= 0x9f);

function escaped(c) {
  for (const [a, b] of ESCAPED_RANGES) { if (c < a) return false; if (c <= b) return true; }
  return false;
}
/** A counted character: escaped and not a C0 or C1 control. */
const counted = (c) => escaped(c) && !CONTROL(c);

const hex = (c) => c.toString(16).toUpperCase().padStart(4, '0');

/** @returns { text, n } the text with every escaped code point as `<U+XXXX>`, and the number of counted ones in it. */
function visible(s) {
  let text = '';
  let n = 0;
  const str = String(s);
  for (let i = 0; i < str.length;) {
    const c = str.codePointAt(i);
    const w = c > 0xffff ? 2 : 1;
    if (escaped(c) || (c >= 0xd800 && c <= 0xdfff)) { text += `<U+${hex(c)}>`; if (counted(c)) n += 1; } // a lone surrogate too
    else if (c === 0x3c && str.startsWith('U+', i + 1)) text += '<U+003C>';
    else text += String.fromCodePoint(c);
    i += w;
  }
  return { text, n };
}

const esc = (s) => visible(s).text;

/**
 * A counter of the render's lines: add(line source, file) escapes and counts; line() gives the head line
 * `bidi and invisible characters: N in M lines, files: a, b` (`none` when there is no file).
 */
function hiddenCounter() {
  let n = 0;
  let lines = 0;
  const files = [];
  return {
    add(s, file = null) {
      const v = visible(s);
      if (v.n) { n += v.n; lines += 1; if (file !== null && !files.includes(file)) files.push(file); }
      return v.text;
    },
    get total() { return n; },
    line() { return `bidi and invisible characters: ${n} in ${lines} line${lines === 1 ? '' : 's'}, files: ${files.length ? files.map(esc).join(', ') : 'none'}`; },
  };
}
// ---- end of the escape ----

const byPath = (a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path));

export function renderGit3(m) {
  const count = hiddenCounter();
  const ref = count.add(m.ref ?? '');
  const binding = [`git: repository ${esc(m.repository_id)}, ${ref}`, `parent ${esc(m.parent_oid)} → tree sha256 ${esc(m.tree_sha256)}`];
  const ok = Array.isArray(m.changes) && m.changes.every((c) => typeof c?.path === 'string' && GIT_CHANGES.includes(c.change));
  if (!ok) return { sections: [count.line(), ...binding, 'changed paths: not given'], warnings: [], unrendered: ['changes'], level: 'F1' };
  const paths = [...m.changes].sort(byPath).map((c) => `${c.change}: ${count.add(c.path, c.path)}`);
  return {
    sections: [count.line(), ...binding, `changed paths: ${paths.length}`, ...paths],
    warnings: m.force ? ['non-fast-forward ref update'] : [], unrendered: [], level: 'F1',
  };
}
