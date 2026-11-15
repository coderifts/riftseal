// The render golden vectors (conformance/vectors/render.v1.vectors.json, P5b): per binding kind the canonical material, the binding of
// the deterministic package, the translator (kind, version, F class, hash), the render ({summary, sections, warnings, unrendered}), the
// F-class rules, the bytes of the CLI-style text display (`text`) and the display_digest (2.2 `display-digest`). The translator hash is
// computed from the module source, so the vector must be regenerated on every translator change. `node src/fixtures/render-vectors.js` writes it.
import { writeFileSync } from 'node:fs';
import { MATERIALS, SCHEMAS, testRegistry, vectorPackage } from './render-cases.js';
import { renderBinding } from '../xlt/render.js';
import { renderText } from '../xlt/text.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');

/** The cases and their MIP 12.2 ids. */
export const CASES = Object.freeze([
  ['http-api-f2-full', 'transfer', ['MIP-CONF-110', 'MIP-CONF-271']], ['http-api-control-chars', 'control_chars', ['MIP-CONF-272']],
  ['http-api-agent-text', 'agent_summary', ['MIP-CONF-388']], ['http-api-binary-hash-match', 'binary_match', ['MIP-CONF-273']],
  ['http-api-multipart-hash-match', 'multipart_match', ['MIP-CONF-402']], ['file-diff-visible', 'file_diff', ['MIP-CONF-277']],
  ['git-chain', 'git', []], ['dependency', 'dependency', []], ['sql', 'sql', []],
]);

export function renderVectors() {
  const registry = testRegistry();
  const cases = CASES.map(([name, key, conf]) => {
    const m = MATERIALS[key];
    const p = vectorPackage(m);
    const r = renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry, schemas: SCHEMAS });
    const b = p.pkg.get('bindings')[0];
    return {
      name, conf, material: m, package_digest: hex(p.digest),
      binding: { form: b.get('form'), effect_class: b.get('effect_class'), reversibility: b.get('reversibility'), precondition: b.get('precondition'), action_digest: hex(b.get('action_digest')) },
      translator: { ...r.translator, digest: hex(r.translator.digest) }, level: r.level, approvable: r.approvable, human_required: r.humanRequired, auto_eligible: r.autoEligible,
      render: r.render, text: Buffer.from(renderText(r.render)).toString('utf8'), display_digest: hex(r.displayDigest),
    };
  });
  return { vector: 'render.v1', preimage: 'display_digest = SHA-256(riftseal-mip/1.0/display-digest ‖ 0x00 ‖ deterministic CBOR {summary, sections, warnings, unrendered})', schemas: SCHEMAS, cases };
}

export const renderVectorsText = () => JSON.stringify(renderVectors(), null, 2) + '\n';

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('conformance/vectors/render.v1.vectors.json', ROOT), renderVectorsText());
  console.log('conformance/vectors/render.v1.vectors.json written');
}
