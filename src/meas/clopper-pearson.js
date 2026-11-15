// The confidence bound of the measurement plan (MIP-MEAS-5, MIP-MEAS-6): the one-sided Clopper–Pearson upper bound for a binomial
// proportion, stratified by template and repo; with zero errors the rule of three (3/n). Arithmetic only: the regularized incomplete
// beta function via Lentz's continued fraction, the inverse via bisection. The one-sided 95% (α = 0.05) is the level of the rule of
// three; the MIP does not fix the level (1.2aq).

function logGamma(x) {
  // Lanczos (g = 7, n = 9)
  const c = [0.99999999999980993, 676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7];
  if (x < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * x)) - logGamma(1 - x);
  const z = x - 1;
  let a = c[0];
  const t = z + 7.5;
  for (let i = 1; i < 9; i += 1) a += c[i] / (z + i);
  return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(t) - t + Math.log(a);
}

function betaContinuedFraction(a, b, x) {
  const TINY = 1e-300;
  let c = 1;
  let d = 1 - ((a + b) * x) / (a + 1);
  if (Math.abs(d) < TINY) d = TINY;
  d = 1 / d;
  let h = d;
  for (let m = 1; m <= 300; m += 1) {
    const m2 = 2 * m;
    let aa = (m * (b - m) * x) / ((a + m2 - 1) * (a + m2));
    d = 1 + aa * d; if (Math.abs(d) < TINY) d = TINY; c = 1 + aa / c; if (Math.abs(c) < TINY) c = TINY; d = 1 / d; h *= d * c;
    aa = (-(a + m) * (a + b + m) * x) / ((a + m2) * (a + m2 + 1));
    d = 1 + aa * d; if (Math.abs(d) < TINY) d = TINY; c = 1 + aa / c; if (Math.abs(c) < TINY) c = TINY; d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < 1e-15) break;
  }
  return h;
}

/** The regularized incomplete beta function I_x(a, b). */
export function regularizedBeta(x, a, b) {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const front = Math.exp(logGamma(a + b) - logGamma(a) - logGamma(b) + a * Math.log(x) + b * Math.log(1 - x));
  return x < (a + 1) / (a + b + 2) ? (front * betaContinuedFraction(a, b, x)) / a : 1 - (front * betaContinuedFraction(b, a, 1 - x)) / b;
}

/** The binomial distribution function P(X ≤ k; n, p) = I_{1−p}(n − k, k + 1). */
export const binomialCdf = (k, n, p) => (k >= n ? 1 : regularizedBeta(1 - p, n - k, k + 1));

/** The one-sided Clopper–Pearson upper bound: the smallest p with P(X ≤ x; n, p) ≤ α (1 when x = n). */
export function clopperPearsonUpper(x, n, alpha = 0.05) {
  if (!Number.isSafeInteger(x) || !Number.isSafeInteger(n) || n <= 0 || x < 0 || x > n) throw new RangeError('0 ≤ x ≤ n, n > 0 integer');
  if (x === n) return 1;
  let lo = x / n;
  let hi = 1;
  for (let i = 0; i < 200; i += 1) {
    const mid = (lo + hi) / 2;
    if (binomialCdf(x, n, mid) > alpha) lo = mid; else hi = mid;
  }
  return hi;
}

/** The MIP upper bound: with zero errors the rule of three (MIP-MEAS-6), otherwise Clopper–Pearson (MIP-MEAS-5). */
export function upperBound(errors, n) {
  if (errors === 0) return { upper: 3 / n, method: 'rule_of_three' };
  return { upper: clopperPearsonUpper(errors, n), method: 'clopper_pearson' };
}

/** The upper bound per stratum (template × repo); there is no pooled number. @param obs [{ template, repo, errors, n }] */
export function stratifiedBounds(obs) {
  const strata = new Map();
  for (const o of obs) {
    if (typeof o.template !== 'string' || typeof o.repo !== 'string') throw new RangeError('every observation belongs to a template and a repo (MIP-MEAS-5)');
    const k = `${o.template}\u0000${o.repo}`;
    const s = strata.get(k) ?? { template: o.template, repo: o.repo, errors: 0, n: 0 };
    strata.set(k, { ...s, errors: s.errors + o.errors, n: s.n + o.n });
  }
  return [...strata.values()].sort((a, b) => a.template.localeCompare(b.template) || a.repo.localeCompare(b.repo)).map((s) => ({ ...s, ...upperBound(s.errors, s.n) }));
}

/** The report form (MIP-MEAS-7): the MIP quotation of REPORT_FORM in prereg.js, with X filled in. */
export const reportLine = (upper) => `<${(upper * 100).toFixed(1)}% felső korlát erre a munkafolyamatra`;

/** Report check: per-stratum lines with template and repo; a pooled number without stratification is an error. @returns [{ code, detail }] */
export function reportIssues(report) {
  const out = [];
  if (!Array.isArray(report?.strata) || report.strata.length === 0) out.push({ code: 'E_MEAS_POOLED', detail: 'no per-stratum line (MIP-MEAS-5)' });
  if (report && ('pooled' in report || 'upper' in report)) out.push({ code: 'E_MEAS_POOLED', detail: 'pooled number without stratification (MIP-MEAS-5)' });
  for (const s of report?.strata ?? []) {
    if (typeof s.template !== 'string' || typeof s.repo !== 'string') out.push({ code: 'E_MEAS_POOLED', detail: 'stratum without template or repo' });
    if (s.line !== reportLine(s.upper)) out.push({ code: 'E_MEAS_REPORT_FORM', detail: `the line form does not follow MIP-MEAS-7: ${s.line}` });
  }
  return out;
}
