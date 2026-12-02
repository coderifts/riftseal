// The SQL translator, version 2 (F1, MIP-XLT-12, MIP-DB; render-hardening-1, MIP 1.2at U-215, audit M17). Version 1
// (src/xlt/others.js) read a single `statement`, which the DB adapter's material (src/db/adapter.js sqlMaterial) does not have, so a
// DB binding was never renderable; it stays byte for byte, for the render.v1 vectors. Version 2 renders the whole DB material:
// every statement with its parameters, the tables, the declared sequences, the logical intent, the row diff measured on the probe,
// the probe's session, the base state, the isolation and the transaction; any other field, and (audit-6 Folytatás 1) a missing one
// of these, is unrendered (U-212). Text is escaped
// (the escape below, in this module) and the first line counts the bidi and invisible characters. The warnings of version 1 stand per statement.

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

const FIELDS = ['kind', 'statements', 'tables', 'sequences', 'intent', 'diff', 'session', 'base', 'isolation', 'transactional'];
const TABLES = /\b(?:from|into|update|table|join)\s+([A-Za-z_][\w.]*)/gi;
const json = (v) => JSON.stringify(v ?? null);

export function renderSql2(m) {
  const count = hiddenCounter();
  const unrendered = Object.keys(m ?? {}).filter((k) => !FIELDS.includes(k)).sort().map((k) => `${esc(k)}: field outside the rendered SQL material, not shown`);
  if (m?.kind !== 'sql') unrendered.push(`kind: ${esc(json(m?.kind))} is not sql`);
  const statements = Array.isArray(m?.statements) && m.statements.every((s) => typeof s?.sql === 'string' && (s.params === undefined || Array.isArray(s.params))) ? m.statements : null;
  if (!statements) unrendered.push('statements: not a list of { sql, params }, not shown');
  const body = [];
  const warnings = [];
  (statements ?? []).forEach((s, i) => {
    unrendered.push(...Object.keys(s).filter((k) => !['sql', 'params'].includes(k)).sort().map((k) => `statements[${i}].${esc(k)}: field outside the rendered statement, not shown`));
    const tables = [...new Set([...s.sql.matchAll(TABLES)].map((x) => x[1]))];
    body.push(`statement ${i + 1}: ${count.add(s.sql)}`, `  statement ${i + 1} tables: ${tables.map(esc).join(', ') || 'none named'}`);
    (s.params ?? []).forEach((p, k) => body.push(`  statement ${i + 1} parameter $${k + 1} = ${count.add(json(p))}`));
    if (/\b(drop|truncate)\b/i.test(s.sql)) warnings.push(`statement ${i + 1}: DROP / TRUNCATE`);
    if (/\b(delete|update)\b/i.test(s.sql) && !/\bwhere\b/i.test(s.sql)) warnings.push(`statement ${i + 1}: DELETE / UPDATE without WHERE`);
  });
  // audit-6 Folytatás 1 (U-216): a known field the material does not have is unrendered (U-212: the whole material or no approval),
  // not a `null` line; a field given as null is shown as null
  unrendered.push(...FIELDS.filter((k) => !['kind', 'statements'].includes(k) && !Object.hasOwn(m ?? {}, k)).map((k) => `${k}: missing from the SQL material, not shown`));
  const list = (v) => (Array.isArray(v) ? v.map((x) => count.add(String(x))).join(', ') || 'none' : count.add(json(v)));
  // audit-6 Folytatás 1 (U-216): every field is escaped and counted first, the count line is made last and put first, so it counts
  // the tables, sequences, intent, diff, session, base, isolation and transactional lines too (it counted the statements only)
  const fields = [
    `tables: ${list(m?.tables)}`, `sequences (declared consumption): ${list(m?.sequences)}`,
    `intent: ${count.add(json(m?.intent))}`, `row diff (measured on the probe): ${count.add(typeof m?.diff === 'string' ? m.diff : json(m?.diff))}`,
    `session: ${count.add(json(m?.session))}`, `base: ${count.add(json(m?.base))}`,
    `isolation: ${count.add(json(m?.isolation))}`, `transactional: ${count.add(json(m?.transactional))}`,
  ];
  return {
    sections: [count.line(), `SQL statements: ${statements ? statements.length : 'not given'}`, ...body, ...fields],
    warnings, unrendered, level: 'F1',
  };
}
