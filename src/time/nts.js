// Time at the consumption points (MIP-PROTO-41, MIP-DIV-5): at least two independent, NTS-authenticated sources (RFC 8915; the
// 0x0404 extension in the response), where independence means a different operator and a different ASN, and the policy names
// the sources. time_error_bound = max_source(root_delay/2 + root_dispersion + δ/2 + ε + ψ + PHI·(now − sampled_at) + |θ|) + the
// largest difference between the sources, rounded up to milliseconds, at least δ/2 (never zero). With an unreachable or
// non-independent source, or time_error_bound > max_time_error_bound, there is no activation. The network NTS client is the
// sampler (`sampler`): src/time/nts-client.js (hotfix-011); the tests supply samples without the network. This module holds the
// decision and the formula.
export const PHI = 15e-6; // RFC 5905 §4: frequency tolerance, 15 ppm
export const MAXDIST_MS = 1000; // RFC 5905 §7.2
export const NTS_AUTH_EXTENSION = 0x0404; // RFC 8915 §5.6

export class TimeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'TimeError'; this.code = code; }
}

/**
 * The bound of one source in milliseconds (fractional; rounding happens on the total bound).
 * @param s { rootDelay, rootDispersion, delta, epsilon, psi, theta (ms), sampledAt, now (s) }
 */
export function sourceBound(s, now) {
  const age = Math.max(0, now - s.sampledAt);
  return s.rootDelay / 2 + s.rootDispersion + s.delta / 2 + s.epsilon + s.psi + PHI * age * 1000 + Math.abs(s.theta);
}

/** The bound before rounding (ms): the maximum of the per-source bounds + the largest difference between sources (`spread`, defaults to the difference of the measured offsets). */
export function rawTimeErrorBound(samples, now, { spread } = {}) {
  if (samples.length < 2) throw new TimeError('E_NTS_SOURCES', 'at least two NTS sources are required (MIP-PROTO-41)');
  const offsets = samples.map((s) => s.theta);
  const between = spread ?? Math.max(...offsets) - Math.min(...offsets);
  return Math.max(...samples.map((s) => sourceBound(s, now))) + Math.abs(between);
}

/** `time_error_bound` as uint milliseconds: rounded up, at least δ/2 (never zero). */
export function timeErrorBound(samples, now, o = {}) {
  const raw = rawTimeErrorBound(samples, now, o);
  const floor = Math.max(...samples.map((s) => s.delta / 2));
  return Math.max(1, Math.ceil(Math.max(raw, floor) - 1e-9));
}

/** hotfix-011: an operator or ASN that is missing or `unmeasured` proves no difference: such a source is not independent. */
const measured = (v) => (Number.isSafeInteger(v) && v > 0) || (typeof v === 'string' && v.length > 0 && v !== 'unmeasured');

/** Independence of the sources: different operator and different ASN pairwise (MIP-PROTO-41); an unmeasured value is not different. */
export function independent(sources) {
  if (!sources.every((s) => measured(s.operator) && measured(s.asn))) return false;
  for (let i = 0; i < sources.length; i++) {
    for (let j = i + 1; j < sources.length; j++) {
      if (sources[i].operator === sources[j].operator || sources[i].asn === sources[j].asn) return false;
    }
  }
  return true;
}

/**
 * The trusted clock: samples the independent sources named by the policy's `nts_sources` and returns the time together with
 * the bound; the local clock only measures the sampling time, it does not decide Permit times.
 * @param o { policy (Map), sources: [{ name, operator, asn }], sampler: (source) => sample | null, localNow: () => s }
 */
export class TrustedClock {
  constructor(o) { Object.assign(this, o); }

  /**
   * @returns { now (s, median time of the sources), timeErrorBound (ms), nowMs (t6a-collect: the same median before the cut to
   *   whole seconds, in whole milliseconds; the evidence's observed_at_ms) }, or TimeError: no activation
   */
  read() {
    const named = new Set(this.policy.get('nts_sources'));
    const sources = this.sources.filter((s) => named.has(s.name));
    if (sources.length < 2) throw new TimeError('E_NTS_SOURCES', 'fewer than two NTS sources named by the policy');
    if (!independent(sources)) throw new TimeError('E_NTS_INDEPENDENCE', 'the sources share an operator or ASN (MIP-PROTO-41)');
    const samples = sources.map((s) => this.sampler(s));
    if (samples.some((x) => !x)) throw new TimeError('E_NTS_UNREACHABLE', 'an NTS source is unreachable (MIP-PROTO-41)');
    if (samples.some((x) => x.extension !== NTS_AUTH_EXTENSION)) throw new TimeError('E_NTS_AUTH', 'the response has no NTS Authenticator (0x0404, RFC 8915 §5.7)');
    const local = this.localNow();
    const bound = timeErrorBound(samples, local);
    const max = this.policy.get('max_time_error_bound');
    if (bound > Math.min(max, MAXDIST_MS)) throw new TimeError('E_TIME_ERROR_BOUND', `time_error_bound ${bound} ms > max_time_error_bound ${max} ms (MIP-PROTO-41)`);
    // source time: local time + measured offset; the median (the mean for two sources) is the decision time
    const times = samples.map((x) => local + x.theta / 1000).sort((a, b) => a - b);
    const mid = times.length % 2 ? times[(times.length - 1) / 2] : (times[times.length / 2 - 1] + times[times.length / 2]) / 2;
    return { now: Math.floor(mid), timeErrorBound: bound, nowMs: Math.floor(mid * 1000) };
  }
}
