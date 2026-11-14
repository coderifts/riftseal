// Handle-ok (MIP-MCP-10, MIP-MCP-14): a `Set-Cookie`, a deklarált titok-fejlécek és a `secret: true` mezők értéke az ügynökhöz
// handle-ként jut; a handle csak a broker kimenő HTTP-kérésébe helyettesíthető, fájlba vagy gitbe soha.
import { randomBytes } from 'node:crypto';

export class HandleError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'HandleError'; this.code = code; }
}

export const HANDLE_PREFIX = 'rsh_';
export const HANDLE_SINKS = Object.freeze(['http_header', 'http_query', 'http_body']);

export class HandleVault {
  #values = new Map();

  issue(value) {
    const h = `${HANDLE_PREFIX}${Buffer.from(randomBytes(16)).toString('hex')}`;
    this.#values.set(h, value);
    return h;
  }

  /** @param sink 'http_header' | 'http_query' | 'http_body' | 'file' | 'git' */
  substitute(handle, sink) {
    if (!HANDLE_SINKS.includes(sink)) throw new HandleError('E_HANDLE_SINK', `handle nem helyettesíthető ide: ${sink} (MIP-MCP-14)`);
    if (!this.#values.has(handle)) throw new HandleError('E_HANDLE_UNKNOWN', 'ismeretlen handle');
    return this.#values.get(handle);
  }

  get size() { return this.#values.size; }
}

/** Fájl- vagy git-tartalom handle-szkennelése: handle a tartalomban elutasítás (MIP-MCP-14). */
export function rejectHandlesIn(content, sink) {
  if (String(content).includes(HANDLE_PREFIX)) throw new HandleError('E_HANDLE_SINK', `handle a(z) ${sink} tartalmában (MIP-MCP-14)`);
  return content;
}

function secretPaths(schema, path = []) {
  if (!schema || typeof schema !== 'object') return [];
  if (schema.secret === true) return [path];
  return Object.entries(schema.properties ?? {}).flatMap(([k, s]) => secretPaths(s, [...path, k]));
}

function replaceAt(value, path, vault) {
  if (!path.length) return vault.issue(value);
  if (!value || typeof value !== 'object' || !(path[0] in value)) return value;
  return { ...value, [path[0]]: replaceAt(value[path[0]], path.slice(1), vault) };
}

/**
 * A válasz az ügynöknek: a `set-cookie` és a deklarált titok-fejlécek handle-lé, a kimeneti séma `secret: true` mezői
 * handle-lé (új objektumok, a bemenet változatlan).
 */
export function toAgent(response, { vault, secretHeaders = [], outputSchema = null, json = null }) {
  const headers = response.headers.map(([n, v]) => ((n === 'set-cookie' || secretHeaders.includes(n)) ? [n, vault.issue(v)] : [n, v]));
  const body = json === null ? null : secretPaths(outputSchema).reduce((acc, p) => replaceAt(acc, p, vault), json);
  return { status: response.status, headers, json: body };
}
