// Schema-driven HTTP API translator (F2, MIP-XLT-1…6, MIP-XLT-8): the request per the operation schema of the pinned schema registry.
// `unrendered` (MIP-XLT-3): oneOf without discriminator, `additionalProperties: true`, incomplete mapping, recursive schema, telling
// nullable and missing fields apart, base64-embedded JSON, binary body without a rendered hash match, multipart body without a
// per-part hash match; the chosen oneOf branch is marked (MIP-XLT-4), the text is escaped (MIP-XLT-5).
import { createHash } from 'node:crypto';
import { escapeVisible } from './text.js';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const show = (v) => escapeVisible(typeof v === 'string' ? v : JSON.stringify(v));

function refTarget(schemas, ref) {
  return schemas.defs?.[ref.replace('#/$defs/', '')];
}

function walk(schema, value, path, ctx, stack) {
  if (!schema || typeof schema !== 'object') { ctx.unrendered.push(`${path}: no schema`); return; }
  if (schema.$ref) {
    if (stack.includes(schema.$ref)) { ctx.unrendered.push(`${path}: recursive schema (${schema.$ref})`); return; }
    walk(refTarget(ctx.schemas, schema.$ref), value, path, ctx, [...stack, schema.$ref]);
    return;
  }
  if (schema.oneOf) {
    const d = schema.discriminator;
    if (!d?.propertyName) { ctx.unrendered.push(`${path}: oneOf without discriminator`); return; }
    const tag = value?.[d.propertyName];
    const mapped = d.mapping?.[tag];
    const missing = schema.oneOf.filter((_, i) => !Object.values(d.mapping ?? {}).includes(i));
    if (missing.length || mapped === undefined) { ctx.unrendered.push(`${path}: incomplete discriminator mapping`); return; }
    ctx.sections.push(`${path}: oneOf[branch: ${escapeVisible(tag)}]`);
    walk(schema.oneOf[mapped], value, path, ctx, stack);
    return;
  }
  if (schema.type === 'object') {
    if (schema.additionalProperties !== false) { ctx.unrendered.push(`${path}: additionalProperties: true`); return; }
    const props = schema.properties ?? {};
    for (const k of Object.keys(value ?? {})) if (!(k in props)) ctx.unrendered.push(`${path}.${k}: field not in the schema`);
    for (const [k, s] of Object.entries(props)) {
      const types = [].concat(s.type ?? []);
      if (types.includes('null') && !(schema.required ?? []).includes(k)) { ctx.unrendered.push(`${path}.${k}: nullable and missing field cannot be told apart`); continue; }
      if (!(k in (value ?? {}))) continue;
      walk(s, value[k], `${path}.${k}`, ctx, stack);
    }
    return;
  }
  if (schema.type === 'string' && schema.contentEncoding === 'base64' && schema.contentMediaType === 'application/json') {
    ctx.unrendered.push(`${path}: base64-embedded JSON`); return;
  }
  ctx.sections.push(`${path} = ${show(value)}`);
}

/** @param m { request: { method, host, path, query, contentType, body }, operation: the operation schema name }, ctx { schemas (pinned) } */
export function renderHttpApi(m, { schemas }) {
  const op = schemas.operations?.[m.operation];
  const out = { sections: [`request: ${m.request.method} ${m.request.host}${escapeVisible(m.request.path)}`], warnings: [], unrendered: [], level: 'F2' };
  if (!op) return { ...out, unrendered: [`${m.operation}: no operation schema`] };
  for (const [n, v] of m.request.query ?? []) out.sections.push(`query ${escapeVisible(n)} = ${escapeVisible(v)}`);
  const body = m.request.body;
  if (body && typeof body === 'object' && 'binary' in body) {
    const bytes = Buffer.from(body.binary, 'base64');
    if (!body.rendered_sha256 || body.rendered_sha256 !== sha256(bytes)) return { ...out, level: 'F0', unrendered: ['body: binary body without a rendered hash match'] };
    out.sections.push(`body: binary, ${bytes.length} bytes, sha256 ${sha256(bytes)} (the rendered file hash matches)`);
    return { ...out, level: 'F1' };
  }
  if (body && typeof body === 'object' && Array.isArray(body.multipart)) {
    for (const [i, part] of body.multipart.entries()) {
      const bytes = Buffer.from(part.data, 'base64');
      if (part.rendered_sha256 !== sha256(bytes)) out.unrendered.push(`body.multipart[${i}]: part without a rendered hash match`);
      else out.sections.push(`body.multipart[${i}] ${escapeVisible(part.name)}: ${bytes.length} bytes, sha256 ${sha256(bytes)}`);
    }
    return { ...out, level: out.unrendered.length ? 'F2' : 'F1' };
  }
  const ctx = { schemas, sections: out.sections, unrendered: out.unrendered };
  walk(op.body, body, 'body', ctx, []);
  return out;
}
