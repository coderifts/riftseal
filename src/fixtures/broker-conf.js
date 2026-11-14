// A broker- és az MCP-komponensű CONF-azonosítók (conformance/broker-conf.v1.json), az issuer-conf.v1.json mintájára. A MIP 1.2ao
// 12.9 táblájában nincs broker vagy mcp komponens (a WIRE-4…12 és az MCP-1…21 sorai „consumption point”), ezért a besorolás a
// szabály-terület szerint áll (P5a, ütközés U-35): a MIP-WIRE-4…12 és a brokerre szóló MIP-DIV-1 tesztjei `broker`, a MIP-MCP-1…21
// tesztjei `mcp`; a 12.5 interop-vektor (MIP-CONF-308) külön sorban. A verifier-bundle-lel mért azonosítók (a verifier-conf
// részei) `verifier_bundle` jelölést kapnak. `node src/fixtures/broker-conf.js` kiírja.
import { readFileSync, writeFileSync } from 'node:fs';
import { MIP_FILE, MIP_SHA256 } from './mip-pin.js';
import { componentsOf } from './issuer-conf.js';

const ROOT = new URL('../../', import.meta.url);
const byNum = (a, b) => Number(a.slice(9)) - Number(b.slice(9));
const range = (area, a, b) => Array.from({ length: b - a + 1 }, (_, i) => `MIP-${area}-${a + i}`);

export const BROKER_RULES = Object.freeze([...range('WIRE', 4, 12), 'MIP-DIV-1']);
export const MCP_RULES = Object.freeze(range('MCP', 1, 21));
export const INTEROP = Object.freeze(['MIP-CONF-308']);

/** A 12.9 sorai: szabály → a hivatkozott tesztek (csak MUST / MUST NOT sor). */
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
    source: `MIP 1.2ao 12.9 (${MIP_FILE}): a broker a MIP-WIRE-4…12 és a MIP-DIV-1 tesztjei, az mcp a MIP-MCP-1…21 tesztjei (a 12.9-ben ezek komponense consumption point; a broker/mcp bontás a P5a szabály-terület szerinti besorolása, U-35); a verifier_bundle a verifier-conf.v1.json része`,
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
  console.log('conformance/broker-conf.v1.json írva');
}
