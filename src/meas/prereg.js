// Pre-registration of the measurement plan (MIP-MEAS-1–4, MIP-MEAS-7): the record before the measurement starts, without thresholds,
// the package as the unit, the full MIP-MEAS-3 metric list, every denominator = included + excluded + missing, and the report form. On
// any violation the measurement does not start. The metric ids belong to this implementation (the MIP lists them by Hungarian names; 1.2aq).

/** The MIP-MEAS-3 metrics (id → the MIP name, quoted in Hungarian). */
export const METRICS = Object.freeze({
  auto_rate: 'automatikus arány', step_up_rate: 'STEP_UP arány', rejected_rate: 'elutasított arány', no_translator_rate: 'E_NO_TRANSLATOR arány',
  false_accept: 'téves elfogadás', false_reject: 'téves elutasítás', boundary_frequency: 'szakaszhatár gyakorisága', boundary_time: 'szakaszhatár ideje',
  cas_conflict: 'CAS-ütközés', p50: 'p50 idő', p95: 'p95 idő',
});
export const REPORT_FORM = '<X% felső korlát erre a munkafolyamatra';
const THRESHOLD = /threshold|küszöb|limit|target/i;

export class PreregError extends Error {
  constructor(issues) { super(`the measurement does not start: ${issues.map((x) => `${x.code} (${x.detail})`).join('; ')}`); this.name = 'PreregError'; this.issues = issues; }
}

function thresholdKeys(o, path = '') {
  if (!o || typeof o !== 'object') return [];
  return Object.entries(o).flatMap(([k, v]) => [...(THRESHOLD.test(k) ? [`${path}${k}`] : []), ...thresholdKeys(v, `${path}${k}.`)]);
}

/**
 * @param prereg { registered_at, unit, metrics: [id], denominators: { id: { included, excluded, missing, total } }, report_form }
 * @param o { firstMeasuredAt: the time of the first measured package }
 * @returns [{ code, rule, detail }]
 */
export function preregIssues(prereg, { firstMeasuredAt }) {
  const out = [];
  const add = (code, rule, detail) => out.push({ code, rule, detail });
  if (!Number.isSafeInteger(prereg.registered_at) || !(prereg.registered_at < firstMeasuredAt)) add('E_PREREG_LATE', 'MIP-MEAS-1', 'the timestamp is not before the first measured package');
  for (const k of thresholdKeys(prereg)) add('E_PREREG_THRESHOLD', 'MIP-MEAS-1', `threshold field: ${k}`);
  if (prereg.unit !== 'package') add('E_PREREG_UNIT', 'MIP-MEAS-2', `the unit is not the package: ${prereg.unit}`);
  const want = Object.keys(METRICS).sort();
  const got = [...new Set(prereg.metrics ?? [])].sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) add('E_PREREG_METRICS', 'MIP-MEAS-3', `missing: ${want.filter((m) => !got.includes(m)).join(', ') || '—'}; unknown: ${got.filter((m) => !want.includes(m)).join(', ') || '—'}`);
  for (const m of want) {
    const d = prereg.denominators?.[m];
    const ok = d && [d.included, d.excluded, d.missing, d.total].every((x) => Number.isSafeInteger(x) && x >= 0) && d.total === d.included + d.excluded + d.missing;
    if (!ok) add('E_PREREG_DENOMINATOR', 'MIP-MEAS-4', `${m}: the denominator ≠ included + excluded + missing`);
  }
  if (prereg.report_form !== REPORT_FORM) add('E_PREREG_REPORT_FORM', 'MIP-MEAS-7', `the report form is not „${REPORT_FORM}”`);
  return out;
}

/** Starting the measurement: it does not start with a violated pre-registration. */
export function startMeasurement(prereg, ctx) {
  const issues = preregIssues(prereg, ctx);
  if (issues.length) throw new PreregError(issues);
  return { started: true, registered_at: prereg.registered_at };
}
