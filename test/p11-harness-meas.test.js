// Covers: MIP-CONF-279, MIP-CONF-280, MIP-CONF-282, MIP-CONF-383, MIP-CONF-410, MIP-CONF-411, MIP-CONF-412.
// P11: the executor-side harness log (MIP-PROTO-40: the package body's encrypted, erasable store under the same deletion rule, no
// personal data outside the deletion rule, digests instead of bodies) and the measurement plan tooling (MIP-MEAS-1–8): the
// pre-registration record, the stratified Clopper–Pearson upper bound with the rule of three at zero errors checked against known
// table values, and the writer-inventory continuity summary from the GIT-28/29 inventory of the mock GitHub world.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { HarnessLog, HarnessLogError, harnessStoreIssues, harnessRecordIssues, personalData } from '../src/executor/harness-log.js';
import { clopperPearsonUpper, binomialCdf, upperBound, stratifiedBounds, reportLine, reportIssues } from '../src/meas/clopper-pearson.js';
import { METRICS, REPORT_FORM, preregIssues, startMeasurement, PreregError } from '../src/meas/prereg.js';
import { inventorySummary, continuityIssues } from '../src/meas/inventory-continuity.js';
import { observeBundle } from './p2a/bundle.js';
import { encode } from '../src/cbor.js';
import { githubWorld } from './p3/github-world.js';

const D = (s) => new Uint8Array(createHash('sha256').update(s).digest());
const BODY = { id: 'pkg-body-store', encrypted: true, deletionRule: { id: 'erase-with-package', retention_seconds: 2592000 } };
const entry = (o = {}) => ({ at: 1, kind: 'tool_call', package_digest: D('pkg-1'), tool: 'create_issue', request_digest: D('req'), response_digest: D('resp'), ...o });

test('MIP-CONF-410: a harness-napló a csomag-törzstől eltérő tárban; hiba', () => {
  const store = { ...BODY, id: 'harness-sidecar' };
  assert.deepEqual(harnessStoreIssues(store, BODY).map((x) => x.code), ['E_HARNESS_STORE']);
  assert.throws(() => new HarnessLog({ store, bodyStore: BODY }), (e) => e instanceof HarnessLogError && e.code === 'E_HARNESS_STORE');
  assert.deepEqual(harnessStoreIssues(BODY, BODY), [], 'azonos tár, titkosítás és törlési szabály mellett rendben');
});

test('MIP-CONF-411: a harness-napló titkosítatlanul; hiba', () => {
  assert.throws(() => new HarnessLog({ store: { ...BODY, encrypted: false }, bodyStore: BODY }), (e) => e.code === 'E_HARNESS_UNENCRYPTED');
});

test('MIP-CONF-412: a harness-napló a csomag-törzsétől eltérő törlési szabállyal; hiba', () => {
  for (const deletionRule of [{ id: 'keep-90d', retention_seconds: 2592000 }, { id: 'erase-with-package', retention_seconds: 7776000 }]) {
    assert.throws(() => new HarnessLog({ store: { ...BODY, deletionRule }, bodyStore: BODY }), (e) => e.code === 'E_HARNESS_DELETION_RULE', JSON.stringify(deletionRule));
  }
});

test('MIP-CONF-383: a harness-napló személyes adatot tartalmaz a törlési szabályon kívül, tiszta receipt-mag mellett; hiba', async () => {
  // a receipt-mag tiszta (nincs benne személyes adat)
  const { rc } = await observeBundle();
  assert.equal(personalData([...rc.payload.values()].map((v) => (typeof v === 'string' ? v : ''))), false);
  // egy más harness által írt rekord személyes adattal, a csomag-törzs törlési szabályán kívül: hiba
  const foreign = [{ ...entry(), deletion_rule: 'erase-with-package' }, { at: 2, kind: 'step', note: 'contact jane.doe@example.org', deletion_rule: 'keep-forever' }];
  assert.deepEqual(harnessRecordIssues(foreign, BODY).map((x) => [x.code, x.index]), [['E_HARNESS_PERSONAL_DATA', 1]]);
  assert.deepEqual(harnessRecordIssues([{ at: 3, kind: 'step', phone: '+36 30 123 4567' }], BODY).map((x) => x.code), ['E_HARNESS_PERSONAL_DATA'], 'törlési szabály nélküli rekord');
  // a saját napló: szabad szöveg, törzs és sémán kívüli mező nem kerülhet bele; az elemek a törlési szabály alatt, a csomaggal törlődnek
  const log = new HarnessLog({ store: BODY, bodyStore: BODY });
  assert.throws(() => log.append(entry({ note: 'jane.doe@example.org' })), (e) => e.code === 'E_HARNESS_FIELD');
  assert.throws(() => log.append(entry({ request_digest: new TextEncoder().encode('{"body":"secret"}') })), (e) => e.code === 'E_HARNESS_FIELD');
  assert.throws(() => log.append(entry({ tool: 'call jane.doe@example.org now' })), (e) => e.code === 'E_HARNESS_FIELD');
  log.append(entry());
  const { tool: _tool, ...modelCall } = entry({ package_digest: D('pkg-2'), kind: 'model_call' });
  log.append(modelCall);
  assert.deepEqual([log.records.length, log.issues(), log.records.every((r) => r.deletion_rule === BODY.deletionRule.id)], [2, [], true]);
  log.erase(D('pkg-1'));
  assert.deepEqual(log.records.map((r) => Buffer.from(r.package_digest).toString('hex')), [Buffer.from(D('pkg-2')).toString('hex')]);
  assert.ok(!personalData(log.records.map((r) => new Map(Object.entries(r)))));
  assert.ok(encode(log.records.map((r) => new Map(Object.entries(r)))).length > 0);
});

const prereg = (o = {}) => ({
  registered_at: 1000, unit: 'package', metrics: Object.keys(METRICS), report_form: REPORT_FORM,
  denominators: Object.fromEntries(Object.keys(METRICS).map((m) => [m, { included: 90, excluded: 6, missing: 4, total: 100 }])), ...o,
});

test('MIP-CONF-279: a pre-regisztrációs fájl tartalmi ellenőrzése (idő, küszöb nélkül, egység, mérőszám-lista, nevező, jelentésforma); bármelyik sérülésénél a mérés nem indul', () => {
  assert.deepEqual(startMeasurement(prereg(), { firstMeasuredAt: 2000 }), { started: true, registered_at: 1000 });
  const cases = [
    [prereg({ registered_at: 2000 }), 'E_PREREG_LATE'],
    [prereg({ auto_rate_threshold: 0.9 }), 'E_PREREG_THRESHOLD'],
    [prereg({ unit: 'run' }), 'E_PREREG_UNIT'],
    [prereg({ metrics: Object.keys(METRICS).filter((m) => m !== 'p95') }), 'E_PREREG_METRICS'],
    [prereg({ denominators: { ...prereg().denominators, cas_conflict: { included: 90, excluded: 6, missing: 0, total: 100 } } }), 'E_PREREG_DENOMINATOR'],
    [prereg({ report_form: 'X% hibaarány' }), 'E_PREREG_REPORT_FORM'],
  ];
  for (const [p, code] of cases) {
    assert.deepEqual(preregIssues(p, { firstMeasuredAt: 2000 }).map((x) => x.code), [code], code);
    assert.throws(() => startMeasurement(p, { firstMeasuredAt: 2000 }), (e) => e instanceof PreregError && e.issues[0].code === code);
  }
});

test('MIP-CONF-280: Clopper–Pearson-referenciavektor rétegzett bemenettel (két sablon, két repó): rétegenkénti felső korlát a rögzített képlettel, 0 hibánál 3/n; a rétegzés nélküli összevont szám a tesztet bukja', () => {
  // ismert táblázati értékek: 1/10 kétoldali 95% CP felső = 0,4450 (α = 0,025 egy oldalon); egyoldalú 95%: 0,3942; 0/10: 1 − 0,05^(1/10)
  assert.equal(clopperPearsonUpper(1, 10, 0.025).toFixed(4), '0.4450');
  assert.equal(clopperPearsonUpper(1, 10).toFixed(4), '0.3942');
  assert.ok(Math.abs(clopperPearsonUpper(0, 10) - (1 - 0.05 ** 0.1)) < 1e-12);
  assert.ok(Math.abs(binomialCdf(1, 10, clopperPearsonUpper(1, 10)) - 0.05) < 1e-9, 'a felső korlát a P(X ≤ x) = α megoldása');
  assert.deepEqual(upperBound(0, 60), { upper: 3 / 60, method: 'rule_of_three' });
  const obs = [
    { template: 'dep-bump', repo: 'o/a', errors: 0, n: 30 }, { template: 'dep-bump', repo: 'o/a', errors: 0, n: 30 },
    { template: 'dep-bump', repo: 'o/b', errors: 2, n: 40 }, { template: 'docs', repo: 'o/a', errors: 1, n: 10 }, { template: 'docs', repo: 'o/b', errors: 0, n: 25 },
  ];
  const strata = stratifiedBounds(obs);
  assert.deepEqual(strata.map((s) => [s.template, s.repo, s.n, s.errors, s.method]), [
    ['dep-bump', 'o/a', 60, 0, 'rule_of_three'], ['dep-bump', 'o/b', 40, 2, 'clopper_pearson'], ['docs', 'o/a', 10, 1, 'clopper_pearson'], ['docs', 'o/b', 25, 0, 'rule_of_three'],
  ]);
  assert.equal(strata[0].upper, 0.05);
  assert.equal(strata[2].upper.toFixed(4), '0.3942');
  const report = { strata: strata.map((s) => ({ ...s, line: reportLine(s.upper) })) };
  assert.equal(report.strata[0].line, '<5.0% felső korlát erre a munkafolyamatra');
  assert.deepEqual(reportIssues(report), []);
  // az összevont (rétegzés nélküli) szám: 3/165 hiba összesen — a teszt ezt elutasítja
  const pooled = { upper: clopperPearsonUpper(3, 165), line: reportLine(clopperPearsonUpper(3, 165)) };
  assert.ok(reportIssues(pooled).some((x) => x.code === 'E_MEAS_POOLED'));
  assert.ok(reportIssues({ ...report, pooled: pooled.upper }).some((x) => x.code === 'E_MEAS_POOLED'));
  assert.throws(() => stratifiedBounds([{ errors: 1, n: 10 }]), RangeError);
});

test('MIP-CONF-282: az író-leltár folytonossága: minden összesítőben az előző leltár óta megjelent írók száma', async () => {
  const gw = await githubWorld({});
  try {
    const inv = gw.integ.inventory;
    const summaries = [];
    let prev = null;
    const snap = async (mutate) => {
      mutate?.(gw);
      await inv.refresh();
      summaries.push(inventorySummary(prev, inv.writerList, { at: gw.now() }));
      prev = [...inv.writerList];
    };
    await snap();
    await snap((g) => g.mock.repo.collaborators.push({ login: 'dev', role_name: 'write', permissions: { push: true } }));
    await snap((g) => { g.mock.repo.collaborators.push({ login: 'dev2', role_name: 'write', permissions: { push: true } }); g.mock.otherInstallations.push({ id: 991, app_id: 991001, app_slug: 'auto-merger', permissions: { contents: 'write' } }); });
    await snap();
    assert.deepEqual(summaries.map((s) => [s.writers, s.new_writers_since_previous]), [[0, 0], [1, 1], [3, 2], [3, 0]]);
    assert.deepEqual(summaries[2].appeared, ['app:991001', 'collaborator:dev2']);
    assert.deepEqual(continuityIssues(summaries), []);
    assert.deepEqual(continuityIssues([{ at: 1, writers: 2 }]).map((x) => x.code), ['E_MEAS_CONTINUITY'], 'a számot nem hordozó összesítő hiba');
  } finally { await gw.close(); }
});
