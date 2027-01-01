// Covers: MIP-CONF-385, MIP-CONF-386, MIP-CONF-387, MIP-CONF-855.
// P11: the MIP generator's meta checks as conformance tests. The test runs spec/mip/generator (gen.py, copy.py) twice with
// python3 into temporary directories and measures: deterministic output equal to the published 1.2bj file (MIP 1.2bj, the default
// layer; fix-083), the byte-identical reproduction of 1.2bh (MIP_LAYER=12bh), of 1.2bg (MIP_LAYER=12bg), of 1.2bf (MIP_LAYER=12bf), of 1.2be (MIP_LAYER=12be), of 1.2bd (MIP_LAYER=12bd), of 1.2bc (MIP_LAYER=12bc), of 1.2bb (MIP_LAYER=12bb), of 1.2ba (MIP_LAYER=12ba), of 1.2az (MIP_LAYER=12az), the byte-identical reproduction of 1.2ay (MIP_LAYER=12ay), of 1.2ax (MIP_LAYER=12ax), of 1.2aw (MIP_LAYER=12aw), of 1.2av (MIP_LAYER=12av), of 1.2au (MIP_LAYER=12au), of 1.2at (MIP_LAYER=12at), of the English 1.2ar and of the Hungarian 1.2aq and its review copy, every CONF test row
// referenced by a rule in 12.9, every T row (T1–T60 and the solo variants) with a negative, fault-injection or measurement test,
// every MUST / MUST NOT rule with a test and not only positive ones (except the two "positive is enough" rules, MIP-VER-25 and
// MIP-CONF-5; the rules without a test are exactly the marked deployment obligations), unique rule identifiers, and zero forbidden
// words in the review copy. MIP 1.2aq (U-153, MIP-CONF-9): the annex of error codes by area equals a grep of `src/` (without
// `src/fixtures/`) done here independently of the generator. P13: the generated src/sealer/known-conf-ids.js equals the 12.9 trace
// table (the sealer reads no MIP file at run time). Without python3 the generator tests are skipped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtempSync, readFileSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { MIP_AQ_FILE, MIP_AQ_SHA256, MIP_AQ_REVIEW_SHA256, MIP_AR_FILE, MIP_AR_SHA256, MIP_AS_FILE, MIP_AS_SHA256, MIP_AT_FILE, MIP_AT_SHA256, MIP_AU_FILE, MIP_AU_SHA256, MIP_AV_FILE, MIP_AV_SHA256, MIP_AW_FILE, MIP_AW_SHA256, MIP_AX_FILE, MIP_AX_SHA256, MIP_AY_FILE, MIP_AY_SHA256, MIP_AZ_FILE, MIP_AZ_SHA256, MIP_BA_FILE, MIP_BA_SHA256, MIP_BB_FILE, MIP_BB_SHA256, MIP_BC_FILE, MIP_BC_SHA256, MIP_BD_FILE, MIP_BD_SHA256, MIP_BE_FILE, MIP_BE_SHA256, MIP_BF_FILE, MIP_BF_SHA256, MIP_BG_FILE, MIP_BG_SHA256, MIP_BH_FILE, MIP_BH_SHA256, MIP_BI_FILE, MIP_BI_SHA256, MIP_BJ_FILE, MIP_BJ_SHA256 } from '../src/fixtures/mip-pin.js';
import { knownConfIdsModule, KNOWN_CONF_IDS_FILE } from '../src/fixtures/known-conf-ids.js';
import { componentsOf } from '../src/fixtures/issuer-conf.js';
import { KNOWN_CONF_IDS } from '../src/sealer/known-conf-ids.js';

const ROOT = new URL('../', import.meta.url).pathname;
const GEN = join(ROOT, 'spec/mip/generator');
const REVIEW = join(ROOT, 'spec/mip/review/hatasengedelyezo-mip-v1.2aq-biralati.md');

function findPython() {
  for (const p of ['/usr/bin/python3', 'python3']) {
    if (p.startsWith('/') && !existsSync(p)) continue;
    try { execFileSync(p, ['--version'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}
const PY = findPython();
const T = { skip: PY ? false : 'no python3: the generator meta tests are skipped' };
const sha = (b) => createHash('sha256').update(b).digest('hex');

/** One generation into a temporary directory: the default layer (MIP 1.2bj, gate-provision-1) { mip, stats }, the 1.2bi, 1.2bh, 1.2bg, 1.2bf, 1.2be, 1.2bd, 1.2bc, 1.2bb, 1.2ba, 1.2az, 1.2ay, 1.2ax, 1.2aw, 1.2av, 1.2au, 1.2at, 1.2as and 1.2ar reproductions { ay, ax, aw, av, au, at, as, ar }, and the 1.2aq reproduction { aq, review, copy }. */
// deploy-gate-1: the generator processes run at the same time (each layer is its own python3 process, none reads another's output),
// so the reproductions of every layer, twice, stay within the suite's per-test timeout
const pexec = promisify(execFile);
const LAYERS = ['12ar', '12as', '12at', '12au', '12av', '12aw', '12ax', '12ay', '12az', '12ba', '12bb', '12bc', '12bd', '12be', '12bf', '12bg', '12bh', '12bi'];
async function generate() {
  const out = mkdtempSync(join(tmpdir(), 'rs-mipgen-'));
  const outAq = mkdtempSync(join(tmpdir(), 'rs-mipgen-aq-'));
  const dirs = Object.fromEntries(LAYERS.map((l) => [l, mkdtempSync(join(tmpdir(), `rs-mipgen-${l.slice(2)}-`))]));
  const gen = (dir, layer = null) => pexec(PY, ['gen.py'], { cwd: GEN, env: { ...process.env, MIP_OUTDIR: dir, ...(layer ? { MIP_LAYER: layer } : {}), PYTHONDONTWRITEBYTECODE: '1' }, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  try {
    const envAq = { ...process.env, MIP_OUTDIR: outAq, MIP_LAYER: '12aq', PYTHONDONTWRITEBYTECODE: '1' };
    const aqThenCopy = async () => { await gen(outAq, '12aq'); return JSON.parse((await pexec(PY, ['copy.py'], { cwd: GEN, env: envAq, encoding: 'utf8' })).stdout); };
    const [def, copy] = await Promise.all([gen(out), aqThenCopy(), ...LAYERS.map((l) => gen(dirs[l], l))]);
    const read = (l) => readFileSync(join(dirs[l], `riftseal-mip-v1.2${l.slice(2)}.md`));
    return {
      mip: readFileSync(join(out, 'riftseal-mip-v1.2bj.md')), stats: JSON.parse(def.stdout), bi: read('12bi'), bh: read('12bh'), bg: read('12bg'), bf: read('12bf'), be: read('12be'), bd: read('12bd'), bc: read('12bc'), bb: read('12bb'), ba: read('12ba'), az: read('12az'), ay: read('12ay'), ax: read('12ax'), aw: read('12aw'), av: read('12av'), au: read('12au'), at: read('12at'), as: read('12as'), ar: read('12ar'),
      aq: readFileSync(join(outAq, 'riftseal-mip-v1.2aq.md')), review: readFileSync(join(outAq, 'hatasengedelyezo-mip-v1.2aq-biralati.md')), copy,
    };
  } finally { for (const d of [out, outAq, ...Object.values(dirs)]) rmSync(d, { recursive: true, force: true }); }
}

let RUN = null;
const run = () => (RUN ??= Promise.all([generate(), generate()]));
const cells = (l) => l.trim().replace(/^\||\|$/g, '').split(' | ').map((c) => c.trim());

/** The MIP structure: rules (1–12.0), CONF tests with type, T rows, the 12.9 rows, deleted tests. */
function parse(text) {
  const lines = text.split('\n');
  const at = (prefix) => lines.findIndex((l) => l.startsWith(prefix));
  const s12 = at('### 12.1 '); const s128 = at('### 12.8 '); const s129 = at('### 12.9 '); const s13 = at('## 13.');
  const ruleRows = []; const tests = new Map(); const tRows = []; const trace = [];
  lines.forEach((l, i) => {
    if (!l.startsWith('| ')) return;
    const c = cells(l);
    if (i < s12 && /^MIP-[A-Z]+-\d+$/.test(c[0]) && ['MUST', 'MUST NOT', 'SHOULD', 'MAY'].includes(c[1])) ruleRows.push({ id: c[0], kw: c[1], ref: c[3] ?? '' });
    else if (i > s12 && i < s128 && /^MIP-CONF-\d+$/.test(c[0])) tests.set(c[0], c[1]);
    else if (i > s128 && i < s129 && /^T\d+/.test(c[0])) tRows.push({ id: c[0], tests: c[2].match(/MIP-CONF-\d+/g) ?? [] });
    else if (i > s129 && i < s13 && /^MIP-[A-Z]+-\d+$/.test(c[0])) trace.push({ id: c[0], kw: c[1], tests: c[2].match(/MIP-CONF-\d+/g) ?? [], cell: c[2] });
  });
  const deleted = new Set((text.match(/Retired test identifiers[^\n]*/)?.[0] ?? '').match(/MIP-CONF-\d+/g) ?? []);
  return { ruleRows, tests, tRows, trace, deleted };
}

test('MIP-CONF-385: Meta: every CONF test has a rule (the generator check as part of the conformance suite)', T, async () => {
  const [a, b] = await run();
  // deterministic and byte-identical to the published 1.2bj (the default layer, gate-provision-1); the 1.2bi, 1.2bh, 1.2bg, 1.2bf, 1.2be, 1.2bd, 1.2bc, 1.2bb, 1.2ba, 1.2az, 1.2ay, 1.2ax, 1.2aw, 1.2av, 1.2au,
  // 1.2at, 1.2as, 1.2ar and 1.2aq reproductions and the review copy
  assert.equal(sha(a.mip), sha(b.mip));
  assert.equal(sha(a.mip), MIP_BJ_SHA256, MIP_BJ_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BJ_FILE))), MIP_BJ_SHA256);
  // gate-provision-1: the 1.2bi reproduction (MIP_LAYER=12bi, its annex frozen: frozen/error-codes-1.2bi.json, the v0.8.4 tag) stays the published 1.2bi
  assert.equal(sha(a.bi), sha(b.bi));
  assert.equal(sha(a.bi), MIP_BI_SHA256, MIP_BI_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BI_FILE))), MIP_BI_SHA256);
  // fix-083: the 1.2bh reproduction (MIP_LAYER=12bh, its annex frozen: frozen/error-codes-1.2bh.json, the v0.8.3 tag) stays the published 1.2bh
  assert.equal(sha(a.bh), sha(b.bh));
  assert.equal(sha(a.bh), MIP_BH_SHA256, MIP_BH_FILE);
  // fix-082: the 1.2bg reproduction (MIP_LAYER=12bg, its annex frozen: frozen/error-codes-1.2bg.json, the v0.8.2 tag) stays the published 1.2bg
  assert.equal(sha(a.bg), sha(b.bg));
  assert.equal(sha(a.bg), MIP_BG_SHA256, MIP_BG_FILE);
  // fix-081: the 1.2bf reproduction (MIP_LAYER=12bf, its annex frozen: frozen/error-codes-1.2bf.json, the v0.8.1 tag) stays the published 1.2bf
  assert.equal(sha(a.bf), sha(b.bf));
  assert.equal(sha(a.bf), MIP_BF_SHA256, MIP_BF_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BF_FILE))), MIP_BF_SHA256);
  // fix-080: the 1.2be reproduction (MIP_LAYER=12be, its annex frozen: frozen/error-codes-1.2be.json, the v0.8.0 tag) stays the published 1.2be
  assert.equal(sha(a.be), sha(b.be));
  assert.equal(sha(a.be), MIP_BE_SHA256, MIP_BE_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BE_FILE))), MIP_BE_SHA256);
  // tool-gate-1: the 1.2bd reproduction (MIP_LAYER=12bd, its annex frozen: frozen/error-codes-1.2bd.json, the v0.7.0 tag) stays the published 1.2bd
  assert.equal(sha(a.bd), sha(b.bd));
  assert.equal(sha(a.bd), MIP_BD_SHA256, MIP_BD_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BD_FILE))), MIP_BD_SHA256);
  // gitea-gate-1: the 1.2bc reproduction (MIP_LAYER=12bc, its annex frozen: frozen/error-codes-1.2bc.json, the v0.6.1 tag) stays the published 1.2bc
  assert.equal(sha(a.bc), sha(b.bc));
  assert.equal(sha(a.bc), MIP_BC_SHA256, MIP_BC_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BC_FILE))), MIP_BC_SHA256);
  // fix-060: the 1.2bb reproduction (MIP_LAYER=12bb, its annex frozen: frozen/error-codes-1.2bb.json, the v0.6.0 tag) stays the published 1.2bb
  assert.equal(sha(a.bb), sha(b.bb));
  assert.equal(sha(a.bb), MIP_BB_SHA256, MIP_BB_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BB_FILE))), MIP_BB_SHA256);
  // hook-gate-1: the 1.2ba reproduction (MIP_LAYER=12ba, its annex frozen: frozen/error-codes-1.2ba.json, the v0.5.1 tag) stays the published 1.2ba
  assert.equal(sha(a.ba), sha(b.ba));
  assert.equal(sha(a.ba), MIP_BA_SHA256, MIP_BA_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_BA_FILE))), MIP_BA_SHA256);
  // fix-050: the 1.2az reproduction (MIP_LAYER=12az, its annex frozen: frozen/error-codes-1.2az.json, the v0.5.0 tag) stays the published 1.2az
  assert.equal(sha(a.az), sha(b.az));
  assert.equal(sha(a.az), MIP_AZ_SHA256, MIP_AZ_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AZ_FILE))), MIP_AZ_SHA256);
  // deploy-gate-1: the 1.2ay reproduction (MIP_LAYER=12ay, its annex frozen: frozen/error-codes-1.2ay.json, the v0.4.1 tag) stays the published 1.2ay
  assert.equal(sha(a.ay), sha(b.ay));
  assert.equal(sha(a.ay), MIP_AY_SHA256, MIP_AY_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AY_FILE))), MIP_AY_SHA256);
  // fix-041: the 1.2ax reproduction (MIP_LAYER=12ax, its annex frozen: frozen/error-codes-1.2ax.json, the v0.4.0 tag) stays the published 1.2ax
  assert.equal(sha(a.ax), sha(b.ax));
  assert.equal(sha(a.ax), MIP_AX_SHA256, MIP_AX_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AX_FILE))), MIP_AX_SHA256);
  // t6b-sidecar-f1: the 1.2aw reproduction (MIP_LAYER=12aw, its annex frozen: frozen/error-codes-1.2aw.json) stays the published 1.2aw
  assert.equal(sha(a.aw), sha(b.aw));
  assert.equal(sha(a.aw), MIP_AW_SHA256, MIP_AW_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AW_FILE))), MIP_AW_SHA256);
  // semakor-b-1: the 1.2av reproduction (MIP_LAYER=12av, its annex frozen) stays the published 1.2av byte for byte
  assert.equal(sha(a.av), sha(b.av));
  assert.equal(sha(a.av), MIP_AV_SHA256, MIP_AV_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AV_FILE))), MIP_AV_SHA256);
  // the 1.2au reproduction (MIP_LAYER=12au, its annex frozen) stays the published 1.2au byte for byte
  assert.equal(sha(a.au), sha(b.au));
  assert.equal(sha(a.au), MIP_AU_SHA256, MIP_AU_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AU_FILE))), MIP_AU_SHA256);
  // the 1.2at reproduction (MIP_LAYER=12at, its annex frozen) stays the published 1.2at byte for byte
  assert.equal(sha(a.at), sha(b.at));
  assert.equal(sha(a.at), MIP_AT_SHA256, MIP_AT_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AT_FILE))), MIP_AT_SHA256);
  assert.equal(a.stats.version, '1.2at');
  assert.equal(sha(a.as), sha(b.as));
  assert.equal(sha(a.as), MIP_AS_SHA256, MIP_AS_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AS_FILE))), MIP_AS_SHA256);
  assert.equal(sha(a.ar), sha(b.ar));
  assert.equal(sha(a.ar), MIP_AR_SHA256, MIP_AR_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AR_FILE))), MIP_AR_SHA256);
  assert.equal(sha(a.aq), sha(b.aq));
  assert.equal(sha(a.review), sha(b.review));
  assert.equal(sha(a.aq), MIP_AQ_SHA256, MIP_AQ_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AQ_FILE))), MIP_AQ_SHA256);
  assert.equal(sha(a.review), sha(readFileSync(REVIEW)));
  assert.equal(sha(a.review), MIP_AQ_REVIEW_SHA256);
  // the forbidden-word count of the review copy is 0
  assert.deepEqual(Object.entries(a.copy.forbidden).filter(([, n]) => n !== 0), []);
  const m = parse(a.mip.toString('utf8'));
  const referenced = new Set(m.trace.flatMap((r) => r.tests));
  const orphans = [...m.tests.keys()].filter((id) => !m.deleted.has(id) && !referenced.has(id));
  assert.deepEqual(orphans, [], 'every (not deleted) CONF test is on the test list of at least one rule');
  assert.deepEqual(a.stats.unused_tests, [], 'the own measurement of the generator too');
  assert.ok(m.tests.size > 700, `${m.tests.size} CONF tests`);
});

test('MIP-CONF-386: Meta: every T row (T1–T60 and the solo variants) has a negative, fault-injection or measurement test', T, async () => {
  const m = parse((await run())[0].mip.toString('utf8'));
  const ids = m.tRows.map((t) => t.id);
  for (let n = 1; n <= 60; n += 1) assert.ok(ids.includes(`T${n}`), `T${n}`);
  assert.ok(ids.some((x) => x.endsWith('-solo')), 'the solo variants too');
  const NEG = ['negative', 'fault injection', 'measurement'];
  const bare = m.tRows.filter((t) => !t.tests.some((id) => NEG.includes(m.tests.get(id))));
  assert.deepEqual(bare.map((t) => t.id), []);
  assert.deepEqual((await run())[0].stats.uncovered_T, []);
});

test('MIP-CONF-387: Meta: every MUST and MUST NOT rule has a test, and none has only positive ones, except the two marked "positive is enough": MIP-VER-25 and MIP-CONF-5', T, async () => {
  const m = parse((await run())[0].mip.toString('utf8'));
  // every rule id is unique
  const seen = new Map();
  for (const r of m.ruleRows) seen.set(r.id, (seen.get(r.id) ?? 0) + 1);
  assert.deepEqual([...seen].filter(([, n]) => n > 1), [], 'unique rule ids');
  const must = m.ruleRows.filter((r) => r.kw === 'MUST' || r.kw === 'MUST NOT');
  const traceOf = new Map(m.trace.map((r) => [r.id, r]));
  assert.deepEqual(must.filter((r) => !traceOf.has(r.id)).map((r) => r.id), [], 'every MUST / MUST NOT is in 12.9');
  const noTest = must.filter((r) => traceOf.get(r.id).tests.length === 0);
  // MIP 1.2aq: the deployment obligations (MIP-SEAL-27 and the new 1.2aq markings) have no test, no other MUST lacks one;
  // MIP 1.2as U-181: MIP-VER-24 is one of them
  assert.deepEqual(noTest.map((r) => [r.id, /deployment obligation/.test(traceOf.get(r.id).cell)]).sort(),
    [['MIP-DB-16', true], ['MIP-PROTO-47', true], ['MIP-SEAL-27', true], ['MIP-SOLO-11', true], ['MIP-SOLO-2', true], ['MIP-VER-24', true]], 'only the deployment obligations are without a test');
  // deciding test: negative, fault injection, measurement, meta, replay (positive and interop do not decide)
  const DECIDING = ['negative', 'fault injection', 'measurement', 'meta', 'replay'];
  const positiveOnly = must.filter((r) => { const t = traceOf.get(r.id).tests; return t.length > 0 && !t.some((id) => DECIDING.includes(m.tests.get(id))); }).map((r) => r.id);
  assert.deepEqual(positiveOnly.sort(), ['MIP-CONF-5', 'MIP-VER-25']);
  for (const id of positiveOnly) assert.match(must.find((r) => r.id === id).ref, /positive suffices/, id);
});

// an independent rewrite of the generator grep (spec/mip/generator/changes12aq.py error_codes): an `E_…` identifier between quotes
const CODE = /['"`](E_[A-Z0-9_]+)['"`]/g;

/** The .js files of `src/` (without `src/fixtures/`) in bytewise lexicographic order, with a `src/…` path. */
function srcFiles(dir = 'src') {
  const out = [];
  for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) { if (rel !== 'src/fixtures') out.push(...srcFiles(rel)); } else if (e.name.endsWith('.js')) out.push(rel);
  }
  return out;
}

/** { code → [the file of the first occurrence `src/…` (without line number, MIP 1.2aq-b), number of occurrences] } */
function errorCodes() {
  const out = new Map();
  for (const f of srcFiles().sort((x, y) => Buffer.compare(Buffer.from(x), Buffer.from(y)))) {
    readFileSync(join(ROOT, f), 'utf8').split('\n').forEach((line) => {
      for (const m of line.matchAll(CODE)) {
        const [first, n] = out.get(m[1]) ?? [f, 0];
        out.set(m[1], [first, n + 1]);
      }
    });
  }
  return out;
}

test('MIP-CONF-855: Meta: annex 18 (error codes by area) equals the current error codes of `src/` (sorted, with the first file and the count, without line number); on a difference the test fails', () => {
  // gate-provision-1: the live annex is the 1.2bj one, the 1.2bi annex is frozen (frozen/error-codes-1.2bi.json); fix-083: the live annex was the 1.2bi one, the 1.2bh annex is frozen (frozen/error-codes-1.2bh.json); fix-082: the live annex was the 1.2bh one, the 1.2bg annex is frozen (frozen/error-codes-1.2bg.json); fix-081: the live annex was the 1.2bg one, the 1.2bf annex is frozen (frozen/error-codes-1.2bf.json); fix-080: the live annex was the 1.2bf one, the 1.2be annex is frozen (frozen/error-codes-1.2be.json); tool-gate-1: the live annex was the 1.2be one, the 1.2bd annex is frozen (frozen/error-codes-1.2bd.json); gitea-gate-1: the live annex was the 1.2bd one, the 1.2bc annex is frozen (frozen/error-codes-1.2bc.json); fix-060: the live annex was the 1.2bc one; the 1.2bb (frozen/error-codes-1.2bb.json) and hook-gate-1's 1.2ba, 1.2az, 1.2ay, 1.2ax, 1.2aw and 1.2av annexes are frozen (frozen/error-codes-1.2ba.json, -1.2az.json, -1.2ay.json, -1.2ax.json, -1.2aw.json, -1.2av.json)
  const text = readFileSync(join(ROOT, MIP_BJ_FILE), 'utf8');
  const at = text.indexOf('\n## 18. Annex: error codes by area (not normative)\n');
  assert.ok(at > 0, 'annex 18');
  const annex = text.slice(at).split('\n').filter((l) => /^\| `E_/.test(l)).map((l) => cells(l)).map(([c, first, n]) => [c.replace(/`/g, ''), first.replace(/`/g, ''), Number(n)]);
  const code = [...errorCodes()].map(([c, [first, n]]) => [c, first, n]);
  // the annex is sorted by area, then by code; the set and the row contents equal the code
  const byCode = (x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0);
  assert.deepEqual([...annex].sort(byCode), [...code].sort(byCode));
  assert.equal(new Set(annex.map((r) => r[0])).size, annex.length, 'every code once');
  // no line number: the cell is a `src/…` file path
  assert.ok(annex.every((r) => /^src\/[^:]+\.js$/.test(r[1])), 'the annex has no line numbers');
  const area = (first) => { const p = first.split('/'); return p.length > 2 ? p.slice(0, 2).join('/') : `${p[0]}/${p[1].split('.')[0]}`; };
  const areas = annex.map((r) => area(r[1]));
  const key = (r) => `${area(r[1])}\u0000${r[0]}`;
  assert.deepEqual(annex, [...code].sort((x, y) => Buffer.compare(Buffer.from(key(x)), Buffer.from(key(y)))), 'sorted by area, then by code');
  // the summary line with the current counts of the code
  assert.match(text, new RegExp(`In total ${code.length} codes, ${new Set(areas).size} areas \\(MIP-CONF-9\\)`));
});

test('P13 (MIP-SEAL-28): the generated src/sealer/known-conf-ids.js holds every non-deleted CONF id of MIP 1.2at 12.9, and is the current generator output', () => {
  assert.equal(readFileSync(join(ROOT, KNOWN_CONF_IDS_FILE), 'utf8'), knownConfIdsModule(), 'run: npm run fixtures');
  // independent read: the CONF coverage rows (componentsOf) give the same set
  // release-030-prep: the known CONF ids come from the current edition (t6b-sidecar-f1: 1.2ax; fix-041: 1.2ay; deploy-gate-1: 1.2az; fix-050: 1.2ba; hook-gate-1: 1.2bb; fix-060: 1.2bc; gitea-gate-1: 1.2bd; tool-gate-1: 1.2be; fix-080: 1.2bf; fix-081: 1.2bg; fix-082: 1.2bh; fix-083: 1.2bi; gate-provision-1: 1.2bj)
  const text = readFileSync(join(ROOT, MIP_BJ_FILE), 'utf8');
  assert.deepEqual([...KNOWN_CONF_IDS].sort(), [...componentsOf(text).keys()].sort());
  assert.equal(new Set(KNOWN_CONF_IDS).size, KNOWN_CONF_IDS.length);
  assert.ok(Object.isFrozen(KNOWN_CONF_IDS));
  const deleted = parse(text).deleted;
  assert.deepEqual(KNOWN_CONF_IDS.filter((id) => deleted.has(id)), [], 'no deleted id in it');
});
