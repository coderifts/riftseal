// A mérési terv pre-regisztrációja (MIP-MEAS-1–4, MIP-MEAS-7): a rekord a mérés indulása előtt, küszöbszám nélkül, a csomag
// mint egység, a MIP-MEAS-3 teljes mérőszám-listája, minden nevező = bevont + kizárt + hiányzó, és a jelentés formája. Bármely
// sérülésnél a mérés nem indul. A mérőszámok azonosítói e implementációéi (a MIP magyar nevekkel sorolja őket; 1.2aq).

/** A MIP-MEAS-3 mérőszámai (azonosító → a MIP neve). */
export const METRICS = Object.freeze({
  auto_rate: 'automatikus arány', step_up_rate: 'STEP_UP arány', rejected_rate: 'elutasított arány', no_translator_rate: 'E_NO_TRANSLATOR arány',
  false_accept: 'téves elfogadás', false_reject: 'téves elutasítás', boundary_frequency: 'szakaszhatár gyakorisága', boundary_time: 'szakaszhatár ideje',
  cas_conflict: 'CAS-ütközés', p50: 'p50 idő', p95: 'p95 idő',
});
export const REPORT_FORM = '<X% felső korlát erre a munkafolyamatra';
const THRESHOLD = /threshold|küszöb|limit|target/i;

export class PreregError extends Error {
  constructor(issues) { super(`a mérés nem indul: ${issues.map((x) => `${x.code} (${x.detail})`).join('; ')}`); this.name = 'PreregError'; this.issues = issues; }
}

function thresholdKeys(o, path = '') {
  if (!o || typeof o !== 'object') return [];
  return Object.entries(o).flatMap(([k, v]) => [...(THRESHOLD.test(k) ? [`${path}${k}`] : []), ...thresholdKeys(v, `${path}${k}.`)]);
}

/**
 * @param prereg { registered_at, unit, metrics: [id], denominators: { id: { included, excluded, missing, total } }, report_form }
 * @param o { firstMeasuredAt: az első mért csomag ideje }
 * @returns [{ code, rule, detail }]
 */
export function preregIssues(prereg, { firstMeasuredAt }) {
  const out = [];
  const add = (code, rule, detail) => out.push({ code, rule, detail });
  if (!Number.isSafeInteger(prereg.registered_at) || !(prereg.registered_at < firstMeasuredAt)) add('E_PREREG_LATE', 'MIP-MEAS-1', 'az időbélyeg nem az első mért csomag előtt');
  for (const k of thresholdKeys(prereg)) add('E_PREREG_THRESHOLD', 'MIP-MEAS-1', `küszöb-mező: ${k}`);
  if (prereg.unit !== 'package') add('E_PREREG_UNIT', 'MIP-MEAS-2', `az egység nem a csomag: ${prereg.unit}`);
  const want = Object.keys(METRICS).sort();
  const got = [...new Set(prereg.metrics ?? [])].sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) add('E_PREREG_METRICS', 'MIP-MEAS-3', `hiányzó: ${want.filter((m) => !got.includes(m)).join(', ') || '—'}; ismeretlen: ${got.filter((m) => !want.includes(m)).join(', ') || '—'}`);
  for (const m of want) {
    const d = prereg.denominators?.[m];
    const ok = d && [d.included, d.excluded, d.missing, d.total].every((x) => Number.isSafeInteger(x) && x >= 0) && d.total === d.included + d.excluded + d.missing;
    if (!ok) add('E_PREREG_DENOMINATOR', 'MIP-MEAS-4', `${m}: a nevező ≠ bevont + kizárt + hiányzó`);
  }
  if (prereg.report_form !== REPORT_FORM) add('E_PREREG_REPORT_FORM', 'MIP-MEAS-7', `a jelentésforma nem „${REPORT_FORM}”`);
  return out;
}

/** A mérés indítása: sérült pre-regisztrációval nem indul. */
export function startMeasurement(prereg, ctx) {
  const issues = preregIssues(prereg, ctx);
  if (issues.length) throw new PreregError(issues);
  return { started: true, registered_at: prereg.registered_at };
}
