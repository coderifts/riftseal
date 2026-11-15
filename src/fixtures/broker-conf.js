// The CONF ids with broker and MCP component (conformance/broker-conf.v1.json), modelled on issuer-conf.v1.json. The MIP 1.2ao
// 12.9 table has no broker or mcp component (the WIRE-4…12 and MCP-1…21 rows are "consumption point"), so the classification
// follows the rule area (P5a, conflict U-35): the tests of MIP-WIRE-4…12 and of the broker-specific MIP-DIV-1 are `broker`, the
// tests of MIP-MCP-1…21 are `mcp`; the 12.5 interop vector (MIP-CONF-308) has its own row. Ids measured with a verifier bundle
// (part of verifier-conf) are marked `verifier_bundle`. `node src/fixtures/broker-conf.js` writes it.
import { readFileSync, writeFileSync } from 'node:fs';
import { MIP_FILE, MIP_SHA256 } from './mip-pin.js';
import { componentsOf } from './issuer-conf.js';

const ROOT = new URL('../../', import.meta.url);
const byNum = (a, b) => Number(a.slice(9)) - Number(b.slice(9));
const range = (area, a, b) => Array.from({ length: b - a + 1 }, (_, i) => `MIP-${area}-${a + i}`);

export const BROKER_RULES = Object.freeze([...range('WIRE', 4, 12), 'MIP-DIV-1']);
export const MCP_RULES = Object.freeze(range('MCP', 1, 21));
export const INTEROP = Object.freeze(['MIP-CONF-308']);

/** The 12.9 rows: rule → referenced tests (MUST / MUST NOT rows only). */
export function rulesTests(mipText) {
  const sec = mipText.slice(mipText.indexOf('### 12.9'), mipText.indexOf('## 13.'));
  const out = new Map();
  for (const m of sec.matchAll(/^\| (MIP-[A-Z]+-\d+) \| MUST(?: NOT)? \| (.*?) \|/gm)) out.set(m[1], m[2].match(/MIP-CONF-\d+/g) ?? []);
  return out;
}

export function brokerConf() {
  const text = readFileSync(new URL(MIP_FILE, ROOT), 'utf8');
  const rt = rulesTests(text);
  const comp = componentsOf(text);
  const verifierIds = new Set(JSON.parse(readFileSync(new URL('conformance/verifier-conf.v1.json', ROOT), 'utf8')).ids);
  const collect = (rules) => [...new Set(rules.flatMap((r) => rt.get(r) ?? []))].sort(byNum);
  const mcp = collect(MCP_RULES);
  const broker = collect(BROKER_RULES).filter((t) => !mcp.includes(t));
  const entry = (t) => ({ id: t, mip_component: comp.get(t) ?? null, verifier_bundle: verifierIds.has(t) });
  return {
    source: `MIP 1.2ao 12.9 (${MIP_FILE}): broker is the tests of MIP-WIRE-4…12 and MIP-DIV-1, mcp is the tests of MIP-MCP-1…21 (in 12.9 their component is consumption point; the broker/mcp split is the P5a classification by rule area, U-35); verifier_bundle is part of verifier-conf.v1.json`,
    mip_sha256: MIP_SHA256,
    rules: { broker: [...BROKER_RULES], mcp: [...MCP_RULES] },
    counts: { broker: broker.length, mcp: mcp.length, interop: INTEROP.length, verifier_bundle: [...broker, ...mcp].filter((t) => verifierIds.has(t)).length },
    broker: broker.map(entry),
    mcp: mcp.map(entry),
    interop: INTEROP.map(entry),
  };
}

export const brokerConfText = () => JSON.stringify(brokerConf(), null, 2) + '\n';

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('conformance/broker-conf.v1.json', ROOT), brokerConfText());
  console.log('conformance/broker-conf.v1.json written');
}
