// MIP-SEAL-13: a tool-sémában nem szereplő kulcs az MCP-argumentumokban elutasítás. A séma a tools/list `inputSchema`-ja
// (JSON Schema); a kulcskészlet a `properties`, beágyazott objektumra rekurzívan (`properties`, tömbnél az `items`). Az
// `additionalProperties: true` sem enged ismeretlen kulcsot: a szabály a sémában név szerint szereplő kulcsokra szűkít.
import { PreSealError } from './errors.js';

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

export function checkMcpArguments(args, schema, path = '$.arguments') {
  if (Array.isArray(args)) {
    if (schema?.items) args.forEach((v, i) => checkMcpArguments(v, Array.isArray(schema.items) ? schema.items[i] : schema.items, `${path}[${i}]`));
    return;
  }
  if (!isObject(args)) return;
  const props = isObject(schema?.properties) ? schema.properties : {};
  for (const [k, v] of Object.entries(args)) {
    if (!Object.hasOwn(props, k)) throw new PreSealError('MIP-SEAL-13', `${path}.${k}`, 'a tool-sémában nem szereplő kulcs az MCP-argumentumokban');
    checkMcpArguments(v, props[k], `${path}.${k}`);
  }
}
