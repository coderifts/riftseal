// The http-api translator, version 2 (F2, MIP-XLT-1…6, MIP-XLT-8, MIP-XLT-17; semakor-1, MIP 1.2at U-218). Version 1
// (src/xlt/http-api.js) stays byte for byte, for the render.v1 vectors made with it. Version 2 renders what version 1 does (the
// request per the operation schema of the pinned schema registry, the same unrendered elements, the chosen oneOf branch marked) with
// the escape of the version-2 file-diff, the version-3 git and the version-2 SQL translators: every bidi, invisible and control code
// point is `<U+XXXX>` in its place, and the first line counts the bidi and invisible ones (the escape below, in this module: the fourth
// copy of the same text, compared with the other three by test/audit-6-f1.test.js). The render is F2 when that count is 0; with a
// counted character it is F1, so the binding is approved only by a human and gets no automatic Permit (MIP-XLT-2, MIP-UI-1,
// MIP-XLT-17). A binary body without a rendered hash match stays F0.
import { createHash } from 'node:crypto';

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

const sha256 = (b) => createHash('sha256').update(b).digest('hex');

function refTarget(schemas, ref) {
  return schemas.defs?.[ref.replace('#/$defs/', '')];
}

function walk(schema, value, path, ctx, stack) {
  if (!schema || typeof schema !== 'object') { ctx.unrendered.push(`${esc(path)}: no schema`); return; }
  if (schema.$ref) {
    if (stack.includes(schema.$ref)) { ctx.unrendered.push(`${esc(path)}: recursive schema (${esc(schema.$ref)})`); return; }
    walk(refTarget(ctx.schemas, schema.$ref), value, path, ctx, [...stack, schema.$ref]);
    return;
  }
  if (schema.oneOf) {
    const d = schema.discriminator;
    if (!d?.propertyName) { ctx.unrendered.push(`${esc(path)}: oneOf without discriminator`); return; }
    const tag = value?.[d.propertyName];
    const mapped = d.mapping?.[tag];
    const missing = schema.oneOf.filter((_, i) => !Object.values(d.mapping ?? {}).includes(i));
    if (missing.length || mapped === undefined) { ctx.unrendered.push(`${esc(path)}: incomplete discriminator mapping`); return; }
    ctx.sections.push(`${ctx.count.add(path)}: oneOf[branch: ${ctx.count.add(tag)}]`);
    walk(schema.oneOf[mapped], value, path, ctx, stack);
    return;
  }
  if (schema.type === 'object') {
    if (schema.additionalProperties !== false) { ctx.unrendered.push(`${esc(path)}: additionalProperties: true`); return; }
    const props = schema.properties ?? {};
    for (const k of Object.keys(value ?? {})) if (!(k in props)) ctx.unrendered.push(`${esc(`${path}.${k}`)}: field not in the schema`);
    for (const [k, s] of Object.entries(props)) {
      const types = [].concat(s.type ?? []);
      if (types.includes('null') && !(schema.required ?? []).includes(k)) { ctx.unrendered.push(`${esc(`${path}.${k}`)}: nullable and missing field cannot be told apart`); continue; }
      if (!(k in (value ?? {}))) continue;
      walk(s, value[k], `${path}.${k}`, ctx, stack);
    }
    return;
  }
  if (schema.type === 'string' && schema.contentEncoding === 'base64' && schema.contentMediaType === 'application/json') {
    ctx.unrendered.push(`${esc(path)}: base64-embedded JSON`); return;
  }
  ctx.sections.push(`${ctx.count.add(path)} = ${ctx.count.add(typeof value === 'string' ? value : JSON.stringify(value))}`);
}

/**
 * @param m { request: { method, host, path, query, contentType, body }, operation: the operation schema name }, ctx { schemas (pinned) }
 * @returns { sections (the count line first), warnings, unrendered, level: F2, or F1 with a counted character (or a matching binary or
 *   multipart body), F0 for a binary body without a rendered hash match }
 */
export function renderHttpApi2(m, { schemas }) {
  const count = hiddenCounter();
  const sections = [`request: ${count.add(m.request.method)} ${count.add(m.request.host)}${count.add(m.request.path)}`];
  const unrendered = [];
  const done = (level) => ({ sections: [count.line(), ...sections], warnings: [], unrendered, level: level === 'F2' && count.total > 0 ? 'F1' : level });
  const op = schemas.operations?.[m.operation];
  if (!op) { unrendered.push(`${esc(m.operation)}: no operation schema`); return done('F2'); }
  for (const [n, v] of m.request.query ?? []) sections.push(`query ${count.add(n)} = ${count.add(v)}`);
  const body = m.request.body;
  if (body && typeof body === 'object' && 'binary' in body) {
    const bytes = Buffer.from(body.binary, 'base64');
    if (!body.rendered_sha256 || body.rendered_sha256 !== sha256(bytes)) { unrendered.push('body: binary body without a rendered hash match'); return done('F0'); }
    sections.push(`body: binary, ${bytes.length} bytes, sha256 ${sha256(bytes)} (the rendered file hash matches)`);
    return done('F1');
  }
  if (body && typeof body === 'object' && Array.isArray(body.multipart)) {
    for (const [i, part] of body.multipart.entries()) {
      const bytes = Buffer.from(part.data, 'base64');
      if (part.rendered_sha256 !== sha256(bytes)) unrendered.push(`body.multipart[${i}]: part without a rendered hash match`);
      else sections.push(`body.multipart[${i}] ${count.add(part.name)}: ${bytes.length} bytes, sha256 ${sha256(bytes)}`);
    }
    return done(unrendered.length ? 'F2' : 'F1');
  }
  walk(op.body, body, 'body', { schemas, sections, unrendered, count }, []);
  return done('F2');
}
