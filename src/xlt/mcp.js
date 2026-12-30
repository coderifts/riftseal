// tool-gate-1 (MIP 1.2be, MIP-TOOL-3): the mcp translator, version 1 (F1, built in). It renders one MCP tools/call the tool gate holds
// back: the upstream server (the command's realpath, its arguments, its working directory: what the server_identity_hash covers), the
// protocol era of the request, the tool's name, every leaf of `arguments` as path = JSON, and on a retry of an input_required result every
// leaf of inputResponses and the requestState the same way. The tool's description and annotations are the server's own claims, which the
// gate does not check, and are left out. A call whose content the gate has seen before carries a warning (MIP-TOOL-2: a repeat is a new
// binding with its own decision). A field outside this list is unrendered, so the binding is not approvable (MIP-XLT-2). F1: the decision is
// human (MIP-UI-1). The escape of the version-3 git translator is written out below in this module, so that this translator's digest,
// which covers its source (src/xlt/registry.js), covers the escape too.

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

const plainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
/** A path step: a plain name as .name, any other key as its JSON in brackets, so that two different paths never read the same. */
const step = (k) => (/^[A-Za-z_][A-Za-z0-9_-]*$/.test(k) ? `.${k}` : `[${JSON.stringify(k)}]`);

/** Every leaf as path = JSON (an empty object or an array is a leaf). */
function flat(count, v, p, out) {
  if (plainObject(v) && Object.keys(v).length) {
    for (const k of Object.keys(v).sort(byBytes)) flat(count, v[k], `${p}${step(k)}`, out);
    return out;
  }
  out.push(`${count.add(p)} = ${count.add(JSON.stringify(v))}`);
  return out;
}

const FIELDS = Object.freeze(['tool_name', 'arguments', 'server', 'input_responses', 'request_state', 'era', 'repeat']);
const SERVER_FIELDS = Object.freeze(['command', 'args', 'cwd']);

/**
 * @param m { tool_name, arguments (a JSON object), server { command, args, cwd }, input_responses?, request_state?, era ('modern' |
 *   'legacy'), repeat? { count, last_at (seconds), last_state } } @returns { sections, warnings, unrendered, level: 'F1' }
 */
export function renderMcp(m) {
  const count = hiddenCounter();
  const s = plainObject(m?.server) ? m.server : {};
  const sections = [
    `server command: ${count.add(String(s.command ?? ''))}`, `server argv: ${count.add(JSON.stringify(s.args ?? []))}`, `server cwd: ${count.add(String(s.cwd ?? ''))}`,
    `protocol era: ${count.add(String(m?.era ?? 'unknown'))}`, `tool: ${count.add(String(m?.tool_name ?? ''))}`,
  ];
  const warnings = ['the server is named by its command line, not by its code (U-234); what the tool does is not measured (T22)'];
  const unrendered = Object.keys(m ?? {}).filter((k) => !FIELDS.includes(k)).sort().map((k) => `${esc(k)}: a field outside the mcp/1 render, not shown`);
  unrendered.push(...Object.keys(s).filter((k) => !SERVER_FIELDS.includes(k)).sort().map((k) => `server.${esc(k)}: a field outside the mcp/1 render, not shown`));
  if (plainObject(m?.arguments)) flat(count, m.arguments, 'arguments', sections);
  else unrendered.push('arguments: not a JSON object, not shown');
  if (m?.input_responses !== undefined || m?.request_state !== undefined) {
    sections.push('a retry with the answers to the server\'s questions (input_required):');
    if (m.input_responses !== undefined) flat(count, m.input_responses, 'inputResponses', sections);
    if (m.request_state !== undefined) sections.push(`requestState = ${count.add(JSON.stringify(m.request_state))}`);
  }
  if (plainObject(m?.repeat)) warnings.push(`the same content was asked for ${m.repeat.count} time${m.repeat.count === 1 ? '' : 's'} before at this gate, last at ${m.repeat.last_at} (Unix seconds, ${esc(String(m.repeat.last_state))}): this is a new call with its own decision`);
  return { sections: [count.line(), ...sections], warnings, unrendered, level: 'F1' };
}
