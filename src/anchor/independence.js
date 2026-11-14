// A két horgony szabálya (MIP-PROTO-29): hosztolt kibocsátónál két független horgony (RFC 3161 és transzparencia-napló, vagy két
// független TSA), ahol a függetlenség eltérő szervezetet, infrastruktúrát és időforrást jelent. A policy `anchor_sources` bejegyzése
// ({kind, name, public_key}) ezeket nem hordozza (U-59), ezért a telepítési leírás adja ({name, organization, infrastructure,
// time_source}). A horgonyzott fejek összevetése: ugyanabból a genezisből (counter_id, chain_id) ugyanarra a számlálóértékre két
// eltérő láncfej elágazás, elutasítva.
export class AnchorIndependenceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'AnchorIndependenceError'; this.code = code; }
}

const PAIRS = Object.freeze([['tsa', 'log'], ['log', 'tsa'], ['tsa', 'tsa']]);

/** @param sources [{ kind, name, organization, infrastructure, time_source }] (a policy anchor_sources-a a telepítési leírással) */
export function checkHostedAnchors(sources) {
  for (let i = 0; i < sources.length; i++) {
    for (let j = i + 1; j < sources.length; j++) {
      const [a, b] = [sources[i], sources[j]];
      if (!PAIRS.some(([x, y]) => a.kind === x && b.kind === y)) continue;
      if (a.organization !== b.organization && a.infrastructure !== b.infrastructure && a.time_source !== b.time_source) return { a: a.name, b: b.name };
    }
  }
  throw new AnchorIndependenceError('E_ANCHOR_NOT_INDEPENDENT', 'hosztolt kibocsátónál két független horgony kell: eltérő szervezet, infrastruktúra és időforrás (MIP-PROTO-29)');
}

const hex = (b) => Buffer.from(b).toString('hex');

/**
 * Két horgony által tanúsított fejek (MIP-PROTO-29, MIP-PROTO-44): azonos genezisből (counter_id, chain_id) és azonos
 * számlálóértékre eltérő láncfej elágazás.
 * @param heads [{ source, counter_id, chain_id, counter, chain }]
 */
export function checkAnchoredHeads(heads) {
  const seen = new Map();
  for (const h of heads) {
    const k = `${hex(h.counter_id)}:${hex(h.chain_id)}:${h.counter}`;
    if (seen.has(k) && seen.get(k).chain !== hex(h.chain)) {
      throw new AnchorIndependenceError('E_ANCHOR_FORK', `két horgony eltérő láncfejet tanúsít ugyanabból a genezisből (${seen.get(k).source}, ${h.source})`);
    }
    seen.set(k, { chain: hex(h.chain), source: h.source });
  }
  return true;
}
