// hook-gate-1 (MIP 1.2bb, MIP-HOOK-3, U-225): the hook translator, version 1 (F1, built in). It renders one Claude Code tool call that a
// PreToolUse hook hands to the gate: the tool's name and the canonical working directory, then the fields of the tool's input this
// version knows (Bash: command, and the measured optional description, timeout and run_in_background; Edit: file_path, old_string,
// new_string, replace_all; Write: file_path, content; REPL: code; an mcp__ tool: every field of its input, path = JSON). Every other
// field, and a field of the wrong type, is unrendered, so the binding is not approvable (MIP-XLT-2); a tool this version does not know
// renders only its name and directory, and every field of its input is unrendered. F1: the decision is human, never automatic
// (MIP-UI-1). The escape of the version-3 git translator is written out below in this module, so that this translator's digest, which
// covers its source (src/xlt/registry.js), covers the escape too.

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

/** The fields this version renders per tool, with their JSON type (MIP-HOOK-3; Bash's optional three: hook-measure, measured). */
const FIELDS = Object.freeze({
  Bash: Object.freeze({ command: 'string', description: 'string', timeout: 'number', run_in_background: 'boolean' }),
  Edit: Object.freeze({ file_path: 'string', old_string: 'string', new_string: 'string', replace_all: 'boolean' }),
  Write: Object.freeze({ file_path: 'string', content: 'string' }),
  REPL: Object.freeze({ code: 'string' }),
});
/** The field a tool's render needs; without it the binding is not approvable. */
const REQUIRED = Object.freeze({ Bash: ['command'], Edit: ['file_path', 'old_string', 'new_string'], Write: ['file_path', 'content'], REPL: ['code'] });

const plainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const typeOk = (v, t) => (t === 'number' ? typeof v === 'number' && Number.isFinite(v) : typeof v === t);

/** The lines of a text field, each escaped and counted, under a head line. */
function textBlock(count, label, s, mark) {
  const lines = s.split('\n');
  return [`${label} (${lines.length} line${lines.length === 1 ? '' : 's'}, ${Buffer.byteLength(s, 'utf8')} bytes):`, ...lines.map((l) => `${mark}${count.add(l, label)}`)];
}

/** An mcp__ tool's input as path = JSON lines (the generic render), every leaf shown. */
function flat(count, v, p, out) {
  if (plainObject(v)) {
    const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    if (keys.length === 0) out.push(`${count.add(p)} = {}`);
    for (const k of keys) flat(count, v[k], `${p}.${k}`, out);
    return out;
  }
  out.push(`${count.add(p)} = ${count.add(JSON.stringify(v))}`);
  return out;
}

/** The known tool's fields: the rendered sections and the unrendered ones. */
function knownTool(count, name, input) {
  const want = FIELDS[name];
  const sections = [];
  const unrendered = [];
  for (const k of Object.keys(input).sort()) {
    if (!(k in want)) unrendered.push(`tool_input.${esc(k)}: a field outside the hook/1 render of ${name}, not shown`);
    else if (!typeOk(input[k], want[k])) unrendered.push(`tool_input.${esc(k)}: not a ${want[k]}, not shown`);
  }
  for (const k of REQUIRED[name]) if (!(k in input)) unrendered.push(`tool_input.${k}: missing`);
  const has = (k) => k in input && typeOk(input[k], want[k]);
  if (name === 'Bash') {
    if (has('command')) sections.push(...textBlock(count, 'command', input.command, '  '));
    if (has('description')) sections.push(`description (the agent's text): ${count.add(input.description)}`);
    if (has('timeout')) sections.push(`timeout: ${input.timeout} ms`);
    if (has('run_in_background')) sections.push(`run_in_background: ${input.run_in_background}`);
  } else if (name === 'Edit') {
    if (has('file_path')) sections.push(`edit: ${count.add(input.file_path, input.file_path)}${has('replace_all') ? `, replace_all: ${input.replace_all}` : ''}`);
    if (has('old_string')) sections.push(...textBlock(count, 'old_string', input.old_string, '- '));
    if (has('new_string')) sections.push(...textBlock(count, 'new_string', input.new_string, '+ '));
  } else if (name === 'Write') {
    if (has('file_path')) sections.push(`write: ${count.add(input.file_path, input.file_path)}`);
    if (has('content')) sections.push(...textBlock(count, 'content', input.content, '+ '));
  } else if (name === 'REPL') {
    if (has('code')) sections.push(...textBlock(count, 'code', input.code, '  '));
  }
  return { sections, unrendered };
}

/**
 * @param m { tool_name, tool_input (a JSON object), cwd (the canonical working directory) }
 * @returns { sections, warnings, unrendered, level: 'F1' }
 */
export function renderHook(m) {
  const count = hiddenCounter();
  const name = typeof m?.tool_name === 'string' ? m.tool_name : '';
  const input = plainObject(m?.tool_input) ? m.tool_input : null;
  const head = [`tool: ${count.add(name)}`, `cwd: ${count.add(String(m?.cwd ?? ''))}`];
  const warnings = ['the tool runs with the developer\'s rights, from the developer\'s settings file (MIP-HOOK-6)'];
  if (!input) return { sections: [count.line(), ...head], warnings, unrendered: ['tool_input: not a JSON object, not shown'], level: 'F1' };
  let body;
  if (Object.hasOwn(FIELDS, name)) body = knownTool(count, name, input);
  else if (name.startsWith('mcp__')) body = { sections: flat(count, input, 'tool_input', []), unrendered: [] };
  else body = { sections: [], unrendered: Object.keys(input).sort().map((k) => `tool_input.${esc(k)}: the hook/1 translator does not render the tool ${esc(name)}, not shown`) };
  if (name === 'REPL') warnings.push('the tool calls inside this code reach the gate one by one, each with its own tool_use_id (MIP-HOOK-8)');
  return { sections: [count.line(), ...head, ...body.sections], warnings, unrendered: body.unrendered, level: 'F1' };
}
