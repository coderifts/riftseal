// MIP-SEAL-13: a key in the MCP arguments that is not in the tool schema is rejected. The schema is the tools/list
// `inputSchema` (JSON Schema); the key set is `properties`, recursively for nested objects (`properties`, `items` for arrays).
// `additionalProperties: true` does not allow an unknown key either: the rule narrows to keys named in the schema.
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
    if (!Object.hasOwn(props, k)) throw new PreSealError('MIP-SEAL-13', `${path}.${k}`, 'key in the MCP arguments that is not in the tool schema');
    checkMcpArguments(v, props[k], `${path}.${k}`);
  }
}
