// A közvetítő egress-szabályai: a besorolás a policy három táblájából (`read_operations`, `inference_allowlist`,
// `interactive_patterns`, MIP-MCP-4, MIP-MCP-8, MIP-SEAL-18), a tool-séma annotációi (`readOnlyHint`) csak bemenetek; olvasásnál
// rögzített útvonal-sablon és sémaszerinti paraméter-ellenőrzés (MIP-MCP-15); inference csak az allowlist szolgáltatójára,
// régiójára, modelljére, metódusára és útvonal-sablonjára, a bájtkereten belül (MIP-MCP-20), állapottartó végpont és `store: true`
// nélkül (MIP-MCP-11), minden hívás bájtszáma és hashe naplózva, a receiptbe összesítve (MIP-MCP-12).
import { encode } from '../cbor.js';
import { digest } from '../digest.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Útvonal-sablon illesztése: `{név}` egy szegmens; találatnál a paraméterek, különben null. */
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
/** A besorolás útvonala: `route` (MCP-nél `/<tool név>`), különben a `path`. */
const routeOf = (req) => req.route ?? req.path;
const rowMatches = (row, req) => row.get('host') === req.host && row.get('method') === req.method && matchTemplate(row.get('route_template'), routeOf(req)) !== null;

/**
 * Besorolás a három táblából; null, ha egyikben sincs (MIP-MCP-8: metódustól függetlenül visszatartva). Az annotációk
 * (`hints`) szándékosan nem vesznek részt (MIP-MCP-4).
 */
export function classify(policy, req) {
  if ((policy.get('read_operations') ?? []).map(rowOf).some((r) => rowMatches(r, req))) return 'read';
  if ((policy.get('inference_allowlist') ?? []).some((r) => r.get('host') === req.host)) return 'inference';
  if ((policy.get('interactive_patterns') ?? []).some((r) => r instanceof Map && r.get('host') === req.host && r.get('method') === req.method && matchTemplate(r.get('route_template') ?? '', routeOf(req)))) return 'interactive';
  return null;
}

const STRICT = {
  int: (v) => /^-?\d{1,18}$/.test(v),
  id: (v) => /^[A-Za-z0-9_.-]{1,128}$/.test(v),
  enum: (v, s) => (s.get('values') ?? []).includes(v),
};

/**
 * Olvasás paraméter-ellenőrzése (MIP-MCP-15): minden útvonal- és query-paraméter a sor `params` sémájában; szabad szöveg csak
 * `open: true` mezőben, a `max_length` hosszkorláttal. @returns null, ha rendben, különben az ok
 */
export function checkReadParams(policy, req) {
  const row = (policy.get('read_operations') ?? []).map(rowOf).find((r) => rowMatches(r, req));
  if (!row) return 'nem rögzített útvonal-sablon';
  const schema = row.get('params') ?? new Map();
  const values = [...Object.entries(matchTemplate(row.get('route_template'), routeOf(req))), ...(req.query ?? [])];
  for (const [name, v] of values) {
    const s = schema.get(name);
    if (!s) return `nem deklarált paraméter: ${name}`;
    const type = s.get('type');
    if (type === 'text') {
      if (s.get('open') !== true) return `szabad szöveg nem megnyitott mezőben: ${name}`;
      if (v.length > (s.get('max_length') ?? 0)) return `a(z) ${name} a hosszkorlát fölött`;
    } else if (!STRICT[type]?.(v, s)) return `a(z) ${name} nem a séma ${type} típusa`;
  }
  return null;
}

const STATEFUL = /\/(files|uploads|vector_stores|batches|fine_tuning|fine-tunes)(\/|$)/;

/** Az inference-hívás engedélyezése (MIP-MCP-11, MIP-MCP-20); @returns { allowed, reason } */
export function inferenceDecision(policy, req, { region }) {
  if (STATEFUL.test(req.path)) return { allowed: false, reason: 'állapottartó végpont az inference_allowlist hosztján (MIP-MCP-11)' };
  if (req.json && typeof req.json === 'object' && req.json.store === true) return { allowed: false, reason: 'store: true az inference_allowlist hosztján (MIP-MCP-11)' };
  const rows = (policy.get('inference_allowlist') ?? []).filter((r) => r.get('host') === req.host);
  if (!rows.length) return { allowed: false, reason: 'a hoszt nincs az inference_allowlist-en (MIP-MCP-20)' };
  const model = req.json?.model;
  const row = rows.find((r) => r.get('method') === req.method && matchTemplate(r.get('route_template'), req.path) && r.get('model') === model && r.get('region') === region);
  if (!row) return { allowed: false, reason: 'a szolgáltató, régió, modell, metódus vagy útvonal-sablon nincs az allowlisten (MIP-MCP-20)' };
  if (req.body.length > row.get('max_bytes')) return { allowed: false, reason: 'a deklarált bájtkeret fölött (MIP-MCP-20)' };
  return { allowed: true, reason: null };
}

/** Az inference-napló (MIP-MCP-12): hívásonként bájtszám és hash; a receipt `inference_egress_summary`-je az összesítés. */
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
