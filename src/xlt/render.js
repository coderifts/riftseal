// A fordító magja (MIP-XLT-1, MIP-XLT-2, MIP-XLT-10, MIP-XLT-11): `render(package_slice) → {summary, sections, warnings, unrendered}`
// a csomag kötéséből és a kötéshez (action_digest) egyeztetett kanonikus anyagból. Az első sor (summary) a TCB által számolt
// hatássugár (a csomag `blast_radius`-a és a kötés mezői), soha az ügynök szövege; a TCB kockázati jelölései (EXPORT, nem
// visszafordítható, előfeltétel nélküli cél) a fordítótól függetlenül állnak. F2 nem üres `unrendered` mellett F1-re esik vissza
// (a generikus F1-megjelenítés), F1 nem üres `unrendered` mellett a csomag nem jóváhagyható, F1 csak emberi jóváhagyással, F0 nem
// írható alá. A `display_digest` a render determinisztikus CBOR map-jének 2.2 `display-digest`-je; a fordító kétszer fut, és eltérő
// kimenet hiba (tiszta függvény).
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { sameBytes } from '../verifier/keys.js';
import { materialDigest } from './material.js';
import { XltError, translatorDigest } from './registry.js';
import { escapeVisible } from './text.js';

/** A render a 2.2 `display-digest` preimage-alakjában (a négy mező, ebben a sorrendben; a kódolás determinisztikus). */
export const renderMap = (r) => new Map([['summary', r.summary], ['sections', r.sections], ['warnings', r.warnings], ['unrendered', r.unrendered]]);
export const displayDigest = (r) => digest('display-digest', encode(renderMap(r)));

/** MIP-XLT-11: a TCB által számolt hatássugár (az első sor). */
export function blastRadiusLine(pkg, bindingIndex) {
  const b = pkg.get('blast_radius');
  const x = pkg.get('bindings')[bindingIndex];
  return `hatássugár: ${b.get('files')} fájl, ${b.get('hunks')} hunk, ${b.get('tables')} tábla, ${b.get('hosts')} hoszt; kötés ${bindingIndex + 1}/${pkg.get('size')} ${x.get('form')} ${x.get('effect_class')}, ${x.get('reversibility')}, ${x.get('precondition')}`;
}

/** A TCB kockázati jelölései a kötésből (a fordító nem veheti el, MIP-XLT-9). */
export function tcbRiskFlags(binding) {
  const out = [];
  if (binding.get('effect_class') === 'EXPORT') out.push('TCB: EXPORT hatás');
  if (binding.get('reversibility') === 'none') out.push('TCB: nem visszafordítható');
  if (binding.get('precondition') === 'none') out.push('TCB: előfeltétel nélküli cél');
  return out;
}

/** A generikus F1-megjelenítés (az F2 visszaesése): a JSON-törzs útvonal = érték sorai. */
function genericF1(m, f2) {
  const sections = [`kérés: ${m.request.method} ${m.request.host}${escapeVisible(m.request.path)}`];
  // MIP-XLT-2 / MIP-CONF-270: a visszaesés megmutatja a nyers szerkezetet, de az F2 nem renderelt elemei F1-ben is nem renderelt
  // elemek maradnak, így a csomag nem jóváhagyható
  const unrendered = [...f2.unrendered];
  const flat = (v, p) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) { for (const k of Object.keys(v).sort()) flat(v[k], `${p}.${k}`); return; }
    sections.push(`${p} = ${escapeVisible(JSON.stringify(v))}`);
  };
  const body = m.request.body;
  if (!(body && typeof body === 'object' && ('binary' in body || 'multipart' in body))) flat(body, 'body');
  return { sections: [...sections, `F2 → F1 visszaesés: ${f2.unrendered.length} nem renderelt elem`], warnings: [], unrendered, level: 'F1' };
}

/** Az F-osztály szabályai (MIP-XLT-2, MIP-XLT-6). */
export function approvalClass(level, unrendered) {
  if (level === 'F0') return { approvable: false, humanRequired: true, autoEligible: false };
  if (level === 'F1') return { approvable: unrendered.length === 0, humanRequired: true, autoEligible: false };
  return { approvable: unrendered.length === 0, humanRequired: false, autoEligible: unrendered.length === 0 };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * @param o { pkg (EffectPackage Map), bindingIndex, material: { kind, body }, registry (TranslatorRegistry), schemas }
 * @returns { render, level, approvable, humanRequired, autoEligible, translator: { kind, version, type, digest }, displayDigest }
 */
export function renderBinding({ pkg, bindingIndex, material, registry, schemas = {} }) {
  const binding = pkg.get('bindings')[bindingIndex];
  if (!binding) throw new XltError('E_BINDING', 'nem létező kötés-index');
  const t = registry.forKind(material.kind);
  if (!t.forms.includes(binding.get('form'))) throw new XltError('E_NO_TRANSLATOR', `a(z) ${t.kind} fordító nem ${binding.get('form')}-kötésre szól`);
  const d = translatorDigest(t);
  const listed = (pkg.get('translators') ?? []).some((x) => x.get('type') === t.type && x.get('version') === t.version && sameBytes(x.get('digest'), d));
  if (!listed) throw new XltError('E_NO_TRANSLATOR', `a csomag translators listáján nincs a(z) ${t.kind}/${t.version} fordító`);
  if (!sameBytes(materialDigest(material.kind, material.body), binding.get('action_digest'))) throw new XltError('E_MATERIAL_MISMATCH', 'az anyag nem a kötés action_digest-jének preimage-e (MIP-XLT-10)');
  const pinned = material.kind === 'http-api' ? { ...schemas, operations: Object.fromEntries(Object.entries(schemas.operations ?? {}).map(([k, s]) => [k, registry.schema(s)])) } : schemas;
  const a = t.render(material.body, { schemas: pinned });
  const b = t.render(material.body, { schemas: pinned });
  if (!same(a, b)) throw new XltError('E_TRANSLATOR_NONDETERMINISTIC', 'ugyanarra a bemenetre két futás eltérő kimenetet ad (MIP-XLT-1)');
  const out = a.level === 'F2' && a.unrendered.length ? genericF1(material.body, a) : a;
  const render = {
    summary: blastRadiusLine(pkg, bindingIndex),
    sections: [`fordító: ${t.kind}/${t.version} (${out.level})`, ...out.sections],
    warnings: [...tcbRiskFlags(binding), ...out.warnings],
    unrendered: out.unrendered,
  };
  return { render, level: out.level, ...approvalClass(out.level, out.unrendered), translator: { kind: t.kind, version: t.version, type: t.type, digest: d }, displayDigest: displayDigest(render) };
}
