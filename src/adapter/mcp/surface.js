// The tools/list surface pin (modelled on CodeRifts mcp-drift, per the MIP rule): the pin is the package `tool_schema_digest`
// (MIP-OBJ-7), a 2.2 `input` digest over the JCS bytes of the full descriptors of the tools/list `tools` array, sorted by name.
// A pin mismatch (new, removed or changed tool, annotations included) holds the call; annotations are an input to the pin,
// not to the classification (MIP-MCP-4).
import { canonicalBytes } from '../../jcs.js';
import { digest } from '../../digest.js';
import { sameBytes } from '../../verifier/keys.js';

export class SurfaceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'SurfaceError'; this.code = code; }
}

export function surfaceDigest(tools) {
  if (!Array.isArray(tools) || !tools.every((t) => t && typeof t.name === 'string')) throw new SurfaceError('E_SURFACE', 'the tools/list tools array consists of named descriptors');
  const names = tools.map((t) => t.name);
  if (new Set(names).size !== names.length) throw new SurfaceError('E_SURFACE', 'duplicate tool name');
  const sorted = [...tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return digest('input', canonicalBytes(sorted, { integersOnly: false }));
}

/** @returns { pinned: bool, observed: bstr 32 } */
export function checkSurface(pin, tools) {
  const observed = surfaceDigest(tools);
  return { pinned: sameBytes(pin, observed), observed };
}
