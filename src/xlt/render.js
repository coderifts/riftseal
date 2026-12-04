// The translator core (MIP-XLT-1, MIP-XLT-2, MIP-XLT-10, MIP-XLT-11): `render(package_slice) → {summary, sections, warnings, unrendered}`
// from the package binding and the canonical material matched to the binding (action_digest). The first line (summary) is the blast
// radius computed by the TCB (the package `blast_radius` and the binding fields), never the agent's text; the TCB risk flags (EXPORT,
// irreversible, target without precondition) stand independently of the translator. F2 with a non-empty `unrendered` falls back to F1
// (the generic F1 display), with F1 and a non-empty `unrendered` the package is not approvable, F1 only with human approval, F0 cannot
// be signed. The `display_digest` is the 2.2 `display-digest` of the deterministic CBOR map of the render; the translator runs twice,
// and differing output is an error (pure function).
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { sameBytes } from '../verifier/keys.js';
import { materialDigest } from './material.js';
import { MATERIAL_MISMATCH, XltError, translatorDigest } from './registry.js';
import { escapeVisible } from './text.js';

/** The render in the 2.2 `display-digest` preimage form (the four fields, in this order; the encoding is deterministic). */
export const renderMap = (r) => new Map([['summary', r.summary], ['sections', r.sections], ['warnings', r.warnings], ['unrendered', r.unrendered]]);
export const displayDigest = (r) => digest('display-digest', encode(renderMap(r)));

/** A count with its English noun: `1 file`, `0 files`, `2 files` (the plural adds `s`; every noun used here is regular). */
export const counted = (n, noun) => `${n} ${noun}${n === 1 ? '' : 's'}`;

/** MIP-XLT-11: the blast radius computed by the TCB (the first line). */
export function blastRadiusLine(pkg, bindingIndex) {
  const b = pkg.get('blast_radius');
  const x = pkg.get('bindings')[bindingIndex];
  return `blast radius: ${counted(b.get('files'), 'file')}, ${counted(b.get('hunks'), 'hunk')}, ${counted(b.get('tables'), 'table')}, ${counted(b.get('hosts'), 'host')}; binding ${bindingIndex + 1}/${pkg.get('size')} ${x.get('form')} ${x.get('effect_class')}, ${x.get('reversibility')}, ${x.get('precondition')}`;
}

/** The TCB risk flags from the binding (the translator cannot remove them, MIP-XLT-9). */
export function tcbRiskFlags(binding) {
  const out = [];
  if (binding.get('effect_class') === 'EXPORT') out.push('TCB: EXPORT effect');
  if (binding.get('reversibility') === 'none') out.push('TCB: irreversible');
  if (binding.get('precondition') === 'none') out.push('TCB: target without precondition');
  return out;
}

/** The generic F1 display (the F2 fallback): the path = value lines of the JSON body. */
function genericF1(m, f2) {
  const sections = [`request: ${m.request.method} ${m.request.host}${escapeVisible(m.request.path)}`];
  // MIP-XLT-2 / MIP-CONF-270: the fallback shows the raw structure, but the unrendered elements of F2 stay unrendered
  // elements in F1 as well, so the package is not approvable
  const unrendered = [...f2.unrendered];
  const flat = (v, p) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) { for (const k of Object.keys(v).sort()) flat(v[k], `${p}.${k}`); return; }
    sections.push(`${p} = ${escapeVisible(JSON.stringify(v))}`);
  };
  const body = m.request.body;
  if (!(body && typeof body === 'object' && ('binary' in body || 'multipart' in body))) flat(body, 'body');
  return { sections: [...sections, `F2 → F1 fallback: ${counted(f2.unrendered.length, 'unrendered element')}`], warnings: [], unrendered, level: 'F1' };
}

/** The F class rules (MIP-XLT-2, MIP-XLT-6). */
export function approvalClass(level, unrendered) {
  if (level === 'F0') return { approvable: false, humanRequired: true, autoEligible: false };
  if (level === 'F1') return { approvable: unrendered.length === 0, humanRequired: true, autoEligible: false };
  return { approvable: unrendered.length === 0, humanRequired: false, autoEligible: unrendered.length === 0 };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// audit-3 (H3, MIP-XLT-10): the fields an http-api binary or multipart body (and a part) is rendered from; the TCB, not the
// translator, names every other field unrendered, so a render never stands for a body it showed only in part (the digest and the
// wire carry the whole body) and the binding is not approvable; any translator of the kind is held to it, a loaded one too
const WHOLE_BODY = Object.freeze({ binary: ['binary', 'rendered_sha256'], multipart: ['multipart'], part: ['name', 'data', 'rendered_sha256'] });
const outside = (o, fields, path) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.keys(o).filter((k) => !fields.includes(k)).sort().map((k) => `${path}.${escapeVisible(k)}: field outside the rendered ${path === 'body' ? 'body' : 'part'}, not shown`) : []);

/** The fields of an http-api binary or multipart body that its translator does not render (empty for any other body). */
export function unrenderedBodyFields(material) {
  const body = material.kind === 'http-api' ? material.body?.request?.body : null;
  if (!body || typeof body !== 'object') return [];
  if ('binary' in body) return outside(body, WHOLE_BODY.binary, 'body');
  if (!Array.isArray(body.multipart)) return [];
  return [...body.multipart.flatMap((p, i) => outside(p, WHOLE_BODY.part, `body.multipart[${i}]`)), ...outside(body, WHOLE_BODY.multipart, 'body')];
}

/**
 * @param o { pkg (EffectPackage Map), bindingIndex, material: { kind, body }, registry (TranslatorRegistry), schemas }
 * @returns { render, level, approvable, humanRequired, autoEligible, translator: { kind, version, type, digest }, displayDigest }
 */
export function renderBinding({ pkg, bindingIndex, material, registry, schemas = {} }) {
  const binding = pkg.get('bindings')[bindingIndex];
  if (!binding) throw new XltError('E_BINDING', 'nonexistent binding index');
  const t = registry.forKind(material.kind);
  if (!t.forms.includes(binding.get('form'))) throw new XltError('E_NO_TRANSLATOR', `the ${t.kind} translator is not for a ${binding.get('form')} binding`);
  const d = translatorDigest(t);
  const listed = (pkg.get('translators') ?? []).some((x) => x.get('type') === t.type && x.get('version') === t.version && sameBytes(x.get('digest'), d));
  if (!listed) throw new XltError('E_NO_TRANSLATOR', `the ${t.kind}/${t.version} translator is not on the package translators list`);
  if (!sameBytes(materialDigest(material.kind, material.body), binding.get('action_digest'))) throw new XltError(MATERIAL_MISMATCH, 'the material is not the preimage of the binding action_digest (MIP-XLT-10)');
  const pinned = material.kind === 'http-api' ? { ...schemas, operations: Object.fromEntries(Object.entries(schemas.operations ?? {}).map(([k, s]) => [k, registry.schema(s)])) } : schemas;
  const a = t.render(material.body, { schemas: pinned });
  const b = t.render(material.body, { schemas: pinned });
  if (!same(a, b)) throw new XltError('E_TRANSLATOR_NONDETERMINISTIC', 'two runs on the same input give different outputs (MIP-XLT-1)');
  const hidden = unrenderedBodyFields(material);
  const whole = hidden.length ? { ...a, unrendered: [...a.unrendered, ...hidden] } : a;
  const out = whole.level === 'F2' && whole.unrendered.length ? genericF1(material.body, whole) : whole;
  const render = {
    summary: blastRadiusLine(pkg, bindingIndex),
    sections: [`translator: ${t.kind}/${t.version} (${out.level})`, ...out.sections],
    warnings: [...tcbRiskFlags(binding), ...out.warnings],
    unrendered: out.unrendered,
  };
  return { render, level: out.level, ...approvalClass(out.level, out.unrendered), translator: { kind: t.kind, version: t.version, type: t.type, digest: d }, displayDigest: displayDigest(render) };
}
