// A tools/list felület-pinje (a CodeRifts mcp-drift mintájára, a MIP szabálya szerint): a pin a csomag `tool_schema_digest`-je
// (MIP-OBJ-7), a tools/list `tools` tömbjének név szerint rendezett, teljes leíróinak JCS-bájtján számolt 2.2 `input`-digest. A pin
// eltérése (új, eltűnt vagy megváltozott tool, köztük az annotációk) a hívást visszatartja; az annotációk a pinben bemenetként
// állnak, a besorolásban nem (MIP-MCP-4).
import { canonicalBytes } from '../../jcs.js';
import { digest } from '../../digest.js';
import { sameBytes } from '../../verifier/keys.js';

export class SurfaceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'SurfaceError'; this.code = code; }
}

export function surfaceDigest(tools) {
  if (!Array.isArray(tools) || !tools.every((t) => t && typeof t.name === 'string')) throw new SurfaceError('E_SURFACE', 'a tools/list tools tömbje névvel ellátott leírókból áll');
  const names = tools.map((t) => t.name);
  if (new Set(names).size !== names.length) throw new SurfaceError('E_SURFACE', 'ismétlődő tool-név');
  const sorted = [...tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return digest('input', canonicalBytes(sorted, { integersOnly: false }));
}

/** @returns { pinned: bool, observed: bstr 32 } */
export function checkSurface(pin, tools) {
  const observed = surfaceDigest(tools);
  return { pinned: sameBytes(pin, observed), observed };
}
