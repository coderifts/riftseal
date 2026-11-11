// A MIP 1.2ai 2.1 mezőtáblájának gépi kiolvasása (objektumonként: mezőút, kulcs, CBOR-típus) a séma-generátornak
// és a fixture-ök táblához mérésének. A 2.1 a normatív (MIP-SEAL-24): a séma ezt tükrözi.
import { readFileSync } from 'node:fs';

const MIP = new URL('../../spec/mip/riftseal-mip-v1.2ai.md', import.meta.url);
const NON_COSE = {
  EffectPackage: 'effect-package',
  ActionBinding: 'action-binding',
  'Broker-transzformáció (a broker konfigurációja, nem aláírt MIP-objektum)': 'broker-transform',
};

/** CBOR-típus a 2.1 típusoszlopából: { base, size, min, nullable, of, values } */
export function parseType(s) {
  let t = s.trim();
  const nullable = / \/ null$/.test(t);
  if (nullable) t = t.replace(/ \/ null$/, '');
  let m = /^bstr(?:, (≥ )?(\d+))?$/.exec(t);
  if (m) return { base: 'bstr', size: m[2] && !m[1] ? Number(m[2]) : undefined, min: m[1] ? Number(m[2]) : undefined, nullable };
  m = /^array(?: \((.+)\))?$/.exec(t);
  if (m) return { base: 'array', of: m[1] ? parseType(m[1]) : undefined, nullable };
  m = /^map \(tstr → (\w+)\)$/.exec(t);
  if (m) return { base: 'map', values: m[1], nullable };
  if (['tstr', 'uint', 'bool', 'map'].includes(t)) return { base: t, nullable };
  throw new Error(`ismeretlen 2.1 típus: ${s}`);
}

export function parseKey(s) {
  const m = /^(-?\d+)/.exec(s.trim());
  if (m) return { int: Number(m[1]) };
  const t = /^`([^`]+)` \(tstr\)$/.exec(s.trim());
  if (t) return { text: t[1] };
  throw new Error(`ismeretlen 2.1 kulcs: ${s}`);
}

/** { slug: { name, typ|null, fields: [{ path, key, type, raw }] } } a 2.1 szakaszból. */
export function readTable21() {
  const text = readFileSync(MIP, 'utf8');
  const sec = text.slice(text.indexOf('### 2.1'), text.indexOf('### 2.2'));
  const out = {};
  let cur = null;
  for (const line of sec.split('\n')) {
    const h = /^\*\*(.+?)\*\* — (?:`typ` `application\/vnd\.riftseal\.([a-z-]+)\.v1\+cwt` — )?/.exec(line);
    if (h) {
      const slug = h[2] || NON_COSE[h[1]];
      cur = slug ? (out[slug] = { name: h[1], typ: h[2] ? `application/vnd.riftseal.${h[2]}.v1+cwt` : null, fields: [] }) : null;
      continue;
    }
    if (!cur) continue;
    const r = /^\| `([^`]+)` \| (.+?) \| (.+?) \| (.*) \|$/.exec(line);
    if (r && r[1] !== 'Mező') cur.fields.push({ path: r[1], key: parseKey(r[2]), type: parseType(r[3]), raw: r[3].trim() });
  }
  return out;
}
