// Az idő a fogyasztási pontokon (MIP-PROTO-41, MIP-DIV-5): legalább két független, NTS-hitelesített forrás (RFC 8915; a válaszban
// a 0x0404 kiterjesztés), ahol a függetlenség eltérő üzemeltetőt és eltérő ASN-t jelent, és a forrásokat a policy nevezi.
// time_error_bound = max_forrás(root_delay/2 + root_dispersion + δ/2 + ε + ψ + PHI·(most − mintavétel) + |θ|) + a források közti
// legnagyobb eltérés, felfelé kerekítve ezredmásodpercre, legalább δ/2 (nulla nem lehet). Elérhetetlen vagy nem független forrás,
// illetve time_error_bound > max_time_error_bound mellett nincs aktiválás. A hálózati NTS-kliens a mintavevő (`sampler`); a P5b-ben a
// mintákat a tesztek adják (hálózat nincs), a döntés és a képlet ez a modul.
export const PHI = 15e-6; // RFC 5905 §4: a frekvencia-tűrés, 15 ppm
export const MAXDIST_MS = 1000; // RFC 5905 §7.2
export const NTS_AUTH_EXTENSION = 0x0404; // RFC 8915 §5.6

export class TimeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'TimeError'; this.code = code; }
}

/**
 * Egy forrás korlátja ezredmásodpercben (törtrésszel; a kerekítés a teljes korláton történik).
 * @param s { rootDelay, rootDispersion, delta, epsilon, psi, theta (ms), sampledAt, now (s) }
 */
export function sourceBound(s, now) {
  const age = Math.max(0, now - s.sampledAt);
  return s.rootDelay / 2 + s.rootDispersion + s.delta / 2 + s.epsilon + s.psi + PHI * age * 1000 + Math.abs(s.theta);
}

/** A kerekítés előtti korlát (ms): a forrásonkénti korlátok maximuma + a források közti legnagyobb eltérés (`spread`, alapértéke a mért eltolások különbsége). */
export function rawTimeErrorBound(samples, now, { spread } = {}) {
  if (samples.length < 2) throw new TimeError('E_NTS_SOURCES', 'legalább két NTS-forrás kell (MIP-PROTO-41)');
  const offsets = samples.map((s) => s.theta);
  const between = spread ?? Math.max(...offsets) - Math.min(...offsets);
  return Math.max(...samples.map((s) => sourceBound(s, now))) + Math.abs(between);
}

/** A `time_error_bound` uint ezredmásodperc: felfelé kerekítve, legalább δ/2 (nulla nem lehet). */
export function timeErrorBound(samples, now, o = {}) {
  const raw = rawTimeErrorBound(samples, now, o);
  const floor = Math.max(...samples.map((s) => s.delta / 2));
  return Math.max(1, Math.ceil(Math.max(raw, floor) - 1e-9));
}

/** A források függetlensége: eltérő üzemeltető és eltérő ASN páronként (MIP-PROTO-41). */
export function independent(sources) {
  for (let i = 0; i < sources.length; i++) {
    for (let j = i + 1; j < sources.length; j++) {
      if (sources[i].operator === sources[j].operator || sources[i].asn === sources[j].asn) return false;
    }
  }
  return true;
}

/**
 * A megbízható óra: a policy `nts_sources`-a szerint nevezett, független forrásokból mintát vesz, és a korláttal együtt adja
 * az időt; a helyi óra csak a mintavétel idejét méri, a Permit-időket nem dönti el.
 * @param o { policy (Map), sources: [{ name, operator, asn }], sampler: (source) => minta | null, localNow: () => s }
 */
export class TrustedClock {
  constructor(o) { Object.assign(this, o); }

  /** @returns { now (s, a források medián-ideje), timeErrorBound (ms) } — vagy TimeError: nincs aktiválás */
  read() {
    const named = new Set(this.policy.get('nts_sources'));
    const sources = this.sources.filter((s) => named.has(s.name));
    if (sources.length < 2) throw new TimeError('E_NTS_SOURCES', 'kevesebb mint két, a policy által nevezett NTS-forrás');
    if (!independent(sources)) throw new TimeError('E_NTS_INDEPENDENCE', 'a források üzemeltetője vagy ASN-je azonos (MIP-PROTO-41)');
    const samples = sources.map((s) => this.sampler(s));
    if (samples.some((x) => !x)) throw new TimeError('E_NTS_UNREACHABLE', 'egy NTS-forrás nem elérhető (MIP-PROTO-41)');
    if (samples.some((x) => x.extension !== NTS_AUTH_EXTENSION)) throw new TimeError('E_NTS_AUTH', 'a válaszban nincs NTS Authenticator (0x0404, RFC 8915 §5.7)');
    const local = this.localNow();
    const bound = timeErrorBound(samples, local);
    const max = this.policy.get('max_time_error_bound');
    if (bound > Math.min(max, MAXDIST_MS)) throw new TimeError('E_TIME_ERROR_BOUND', `time_error_bound ${bound} ms > max_time_error_bound ${max} ms (MIP-PROTO-41)`);
    // a források ideje: a helyi idő + a mért eltolás; a medián (két forrásnál az átlag) a döntés ideje
    const times = samples.map((x) => local + x.theta / 1000).sort((a, b) => a - b);
    const mid = times.length % 2 ? times[(times.length - 1) / 2] : (times[times.length / 2 - 1] + times[times.length / 2]) / 2;
    return { now: Math.floor(mid), timeErrorBound: bound };
  }
}
