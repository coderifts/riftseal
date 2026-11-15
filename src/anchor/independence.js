// The two-anchor rule (MIP-PROTO-29): a hosted issuer has two independent anchors (RFC 3161 and a transparency log, or two
// independent TSAs), where independence means a different organization, infrastructure and time source. The policy `anchor_sources`
// entry ({kind, name, public_key}) does not carry these (U-59), so the deployment description supplies them ({name, organization,
// infrastructure, time_source}). Comparing anchored heads: two different chain heads from the same genesis (counter_id, chain_id)
// for the same counter value are a fork, rejected.
export class AnchorIndependenceError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'AnchorIndependenceError'; this.code = code; }
}

const PAIRS = Object.freeze([['tsa', 'log'], ['log', 'tsa'], ['tsa', 'tsa']]);

/** @param sources [{ kind, name, organization, infrastructure, time_source }] (the policy anchor_sources with the deployment description) */
export function checkHostedAnchors(sources) {
  for (let i = 0; i < sources.length; i++) {
    for (let j = i + 1; j < sources.length; j++) {
      const [a, b] = [sources[i], sources[j]];
      if (!PAIRS.some(([x, y]) => a.kind === x && b.kind === y)) continue;
      if (a.organization !== b.organization && a.infrastructure !== b.infrastructure && a.time_source !== b.time_source) return { a: a.name, b: b.name };
    }
  }
  throw new AnchorIndependenceError('E_ANCHOR_NOT_INDEPENDENT', 'a hosted issuer needs two independent anchors: different organization, infrastructure and time source (MIP-PROTO-29)');
}

const hex = (b) => Buffer.from(b).toString('hex');

/**
 * Heads attested by two anchors (MIP-PROTO-29, MIP-PROTO-44): a different chain head from the same genesis (counter_id, chain_id)
 * for the same counter value is a fork.
 * @param heads [{ source, counter_id, chain_id, counter, chain }]
 */
export function checkAnchoredHeads(heads) {
  const seen = new Map();
  for (const h of heads) {
    const k = `${hex(h.counter_id)}:${hex(h.chain_id)}:${h.counter}`;
    if (seen.has(k) && seen.get(k).chain !== hex(h.chain)) {
      throw new AnchorIndependenceError('E_ANCHOR_FORK', `two anchors attest different chain heads from the same genesis (${seen.get(k).source}, ${h.source})`);
    }
    seen.set(k, { chain: hex(h.chain), source: h.source });
  }
  return true;
}
