// Machine reading of the MIP 2.1 field table and the 5.1 output table (the English MIP 1.2as) (per object: field path, key, CBOR type) for the schema generator
// and for measuring the fixtures against the table. 2.1 is normative (MIP-SEAL-24): the schema mirrors it.
import { readFileSync } from 'node:fs';
import { MIP_AT_FILE, MIP_BJ_FILE as MIP_AZ_FILE } from './mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083: the current edition 1.2bi; fix-082: the current edition 1.2bh; fix-081: the current edition 1.2bg; fix-080: the current edition 1.2bf; tool-gate-1: the current edition 1.2be; gitea-gate-1: the current edition 1.2bd; fix-060: 1.2bc; hook-gate-1: 1.2bb; fix-050: 1.2ba

const mipUrl = (file) => new URL(`../../${file ?? MIP_AT_FILE}`, import.meta.url);
const NON_COSE = {
  EffectPackage: 'effect-package',
  SealRequest: 'seal-request', // MIP 1.2ap U-85
  ActionBinding: 'action-binding',
  'Broker transform (the broker configuration, not a signed MIP object)': 'broker-transform',
  'Adapter passport (the adapter declaration, not signed)': 'adapter-passport', // MIP 1.2aq U-162 (the 1.2ar title)
};

/**
 * CBOR type from the 2.1 type column: { base, size, min, nullable, of, values, enum, optional }. MIP 1.2aq (U-163): a closed enum
 * has the form `tstr ∈ {`a`, `b`}` (`enum`), an optional field carries the MIP's optional-marker suffix matched below (`optional`, only when true).
 */
export function parseType(s) {
  let t = s.trim();
  const optional = /, optional$/.test(t);
  if (optional) t = t.replace(/, optional$/, '');
  const out = parseBase(t);
  return optional ? { ...out, optional: true } : out;
}

function parseBase(s) {
  let t = s;
  const nullable = / \/ null$/.test(t);
  if (nullable) t = t.replace(/ \/ null$/, '');
  const e = /^tstr ∈ \{(.+)\}$/.exec(t);
  if (e) return { base: 'tstr', enum: [...e[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]), nullable };
  let m = /^bstr(?:, (≥ )?(\d+))?$/.exec(t);
  if (m) return { base: 'bstr', size: m[2] && !m[1] ? Number(m[2]) : undefined, min: m[1] ? Number(m[2]) : undefined, nullable };
  m = /^array(?: \((.+)\))?$/.exec(t);
  if (m) return { base: 'array', of: m[1] ? parseBase(m[1]) : undefined, nullable };
  m = /^map \(tstr → (\w+)\)$/.exec(t);
  if (m) return { base: 'map', values: m[1], nullable };
  if (['tstr', 'uint', 'bool', 'map'].includes(t)) return { base: t, nullable };
  throw new Error(`unknown 2.1 type: ${s}`);
}

/** Types of the anchor header table: the 2.1 CBOR types, plus `int` and `nil` (detached payload). */
export function parseHeaderType(s) {
  const t = s.trim();
  if (t === 'int') return { base: 'int' };
  if (t === 'nil') return { base: 'nil' };
  return parseType(t);
}

export function parseKey(s) {
  const m = /^(-?\d+)/.exec(s.trim());
  if (m) return { int: Number(m[1]) };
  const t = /^`([^`]+)` \(tstr\)$/.exec(s.trim());
  if (t) return { text: t[1] };
  throw new Error(`unknown 2.1 key: ${s}`);
}

/**
 * { slug: { name, typ|null, fields: [{ path, key, type, raw }] } } from section 2.1. The anchor (`anchor`, `+cbor` typ)
 * carries a header table: { name, typ, fields: [], header: [{ name, label, place, type, raw }] }.
 */
export function readTable21(file) {
  const text = readFileSync(mipUrl(file), 'utf8');
  const sec = text.slice(text.indexOf('### 2.1'), text.indexOf('### 2.2'));
  const out = {};
  let cur = null;
  for (const line of sec.split('\n')) {
    const h = /^\*\*(.+?)\*\* — (?:`typ` `application\/vnd\.riftseal\.([a-z-]+)\.v1\+(cwt|cbor)`[^—]* — )?/.exec(line);
    if (h) {
      const slug = h[2] || NON_COSE[h[1]];
      cur = slug ? (out[slug] = { name: h[1], typ: h[2] ? `application/vnd.riftseal.${h[2]}.v1+${h[3]}` : null, fields: [] }) : null;
      if (cur && h[3] === 'cbor') cur.header = [];
      continue;
    }
    if (!cur) continue;
    if (cur.header) {
      const a = /^\| `([^`]+)` \| (?:(-?\d+) \((protected|unprotected)\)|—) \| (.+?) \| (.*) \|$/.exec(line);
      if (a) cur.header.push({ name: a[1], label: a[2] === undefined ? null : Number(a[2]), place: a[3] ?? null, type: parseHeaderType(a[4]), raw: a[4].trim() });
      continue;
    }
    const r = /^\| `([^`]+)` \| (.+?) \| (.+?) \| (.*) \|$/.exec(line);
    if (r && r[1] !== 'Field') cur.fields.push({ path: r[1], key: parseKey(r[2]), type: parseType(r[3]), raw: r[3].trim() });
  }
  return out;
}

/** Field names of table 5.1 and the closed list of `proves_ceiling` (the codes of the closed-list paragraph, in order). */
export function readTable51() {
  // semakor-a-3b (1.2av): the 5.1 table of the current edition (the optional receipt_chain_head row, the decision_auto ceiling);
  // release-030-prep: the current edition is 1.2aw (its 5.1 section is the 1.2av one byte for byte); t6b-sidecar-f1: 1.2ax (the same); fix-041: 1.2ay (the same); deploy-gate-1: 1.2az (the same)
  const text = readFileSync(mipUrl(MIP_AZ_FILE), 'utf8');
  const sec = text.slice(text.indexOf('### 5.1'), text.indexOf('## 6.'));
  const rows = [...sec.matchAll(/^\| `([a-z_]+)` \| (.*?) \|/gm)];
  // MIP 1.2ao: the optional row (failure_report) is not a required output field
  const fields = rows.filter((m) => !m[2].startsWith('optional')).map((m) => m[1]);
  const optional = rows.filter((m) => m[2].startsWith('optional')).map((m) => m[1]);
  const para = sec.split('\n').find((l) => l.startsWith('**The closed list of `proves_ceiling`**'));
  const ceilings = [...para.matchAll(/`([a-z_]+)` →/g)].map((m) => m[1]);
  return { fields, optional, ceilings };
}
