// The broker's egress rules: classification from the policy's three tables (`read_operations`, `inference_allowlist`,
// `interactive_patterns`, MIP-MCP-4, MIP-MCP-8, MIP-SEAL-18); tool schema annotations (`readOnlyHint`) are inputs only; for reads
// a fixed route template and schema-based parameter check (MIP-MCP-15); inference only to the allowlisted provider, region,
// model, method and route template, within the byte budget (MIP-MCP-20), without stateful endpoints or `store: true`
// (MIP-MCP-11); each call's byte count and hash are logged and summarized in the receipt (MIP-MCP-12).
import { encode } from '../cbor.js';
import { digest } from '../digest.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Route template matching: `{name}` is one segment; the parameters on a match, otherwise null. */
export function matchTemplate(template, path) {
  const t = template.split('/');
  const p = path.split('?')[0].split('/');
  if (t.length !== p.length) return null;
  const params = {};
  for (let i = 0; i < t.length; i++) {
    const m = /^\{([a-z_][a-z0-9_]*)\}$/i.exec(t[i]);
    if (m) {
      if (!p[i]) return null;
      params[m[1]] = decodeURIComponent(p[i]);
    } else if (t[i] !== p[i]) return null;
  }
  return params;
}

const rowOf = (x) => (x instanceof Map ? x : new Map([['host', x[0]], ['method', x[1]], ['route_template', x[2]]]));
/** The classification route: `route` (for MCP `/<tool name>`), otherwise the `path`. */
const routeOf = (req) => req.route ?? req.path;
const rowMatches = (row, req) => row.get('host') === req.host && row.get('method') === req.method && matchTemplate(row.get('route_template'), routeOf(req)) !== null;

/**
 * Classification from the three tables; null if in none (MIP-MCP-8: held regardless of method). Annotations
 * (`hints`) deliberately take no part (MIP-MCP-4).
 */
export function classify(policy, req) {
  if ((policy.get('read_operations') ?? []).map(rowOf).some((r) => rowMatches(r, req))) return 'read';
  if ((policy.get('inference_allowlist') ?? []).some((r) => r.get('host') === req.host)) return 'inference';
  if ((policy.get('interactive_patterns') ?? []).some((r) => r instanceof Map && r.get('host') === req.host && r.get('method') === req.method && matchTemplate(r.get('route_template') ?? '', routeOf(req)))) return 'interactive';
  return null;
}

const STRICT = {
  int: (v) => /^-?\d{1,18}$/.test(v),
  // audit-4 (M18): `.` and `..` are path steps, not ids (a route parameter is decoded before the check, so %2e%2e is `..` too)
  id: (v) => /^[A-Za-z0-9_.-]{1,128}$/.test(v) && v !== '.' && v !== '..',
  enum: (v, s) => (s.get('values') ?? []).includes(v),
};

/**
 * Read parameter check (MIP-MCP-15): every route and query parameter is in the row's `params` schema; free text only
 * in an `open: true` field, within the `max_length` limit. @returns null if valid, otherwise the reason
 */
export function checkReadParams(policy, req) {
  const row = (policy.get('read_operations') ?? []).map(rowOf).find((r) => rowMatches(r, req));
  if (!row) return 'not a fixed route template';
  const schema = row.get('params') ?? new Map();
  const values = [...Object.entries(matchTemplate(row.get('route_template'), routeOf(req))), ...(req.query ?? [])];
  for (const [name, v] of values) {
    const s = schema.get(name);
    if (!s) return `undeclared parameter: ${name}`;
    const type = s.get('type');
    if (type === 'text') {
      if (s.get('open') !== true) return `free text in a field that is not open: ${name}`;
      if (v.length > (s.get('max_length') ?? 0)) return `${name} exceeds the length limit`;
    } else if (!STRICT[type]?.(v, s)) return `${name} is not of the schema type ${type}`;
  }
  return null;
}

const STATEFUL = /\/(files|uploads|vector_stores|batches|fine_tuning|fine-tunes)(\/|$)/;

/** Inference call authorization (MIP-MCP-11, MIP-MCP-20); @returns { allowed, reason } */
export function inferenceDecision(policy, req, { region }) {
  if (STATEFUL.test(req.path)) return { allowed: false, reason: 'stateful endpoint on an inference_allowlist host (MIP-MCP-11)' };
  if (req.json && typeof req.json === 'object' && req.json.store === true) return { allowed: false, reason: 'store: true on an inference_allowlist host (MIP-MCP-11)' };
  const rows = (policy.get('inference_allowlist') ?? []).filter((r) => r.get('host') === req.host);
  if (!rows.length) return { allowed: false, reason: 'the host is not on the inference_allowlist (MIP-MCP-20)' };
  const model = req.json?.model;
  const row = rows.find((r) => r.get('method') === req.method && matchTemplate(r.get('route_template'), req.path) && r.get('model') === model && r.get('region') === region);
  if (!row) return { allowed: false, reason: 'the provider, region, model, method or route template is not on the allowlist (MIP-MCP-20)' };
  if (req.body.length > row.get('max_bytes')) return { allowed: false, reason: 'above the declared byte budget (MIP-MCP-20)' };
  return { allowed: true, reason: null };
}

/** The inference log (MIP-MCP-12): byte count and hash per call; the receipt `inference_egress_summary` is the summary. */
export class EgressLog {
  constructor() { this.entries = []; }

  record({ host, path, body, allowed, reason }) {
    this.entries.push({ host, path, bytes: body.length, hash: hex(digest('input', body)), allowed, reason });
  }

  summary(policy) {
    return new Map([
      ['allowed', this.entries.filter((e) => e.allowed).length], ['blocked', this.entries.filter((e) => !e.allowed).length],
      ['allowlist_digest', digest('input', encode(policy.get('inference_allowlist') ?? []))],
    ]);
  }
}
