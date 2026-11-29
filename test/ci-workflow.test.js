// Covers: no CONF row; hygiene-1 (4): the CI workflow (.github/workflows/ci.yml) as a file. Every action is pinned to a commit SHA
// (40 hex) with its tag in an end-of-line comment, one SHA per action; the swtpm step has no continue-on-error (a failed install
// fails the job instead of skipping the TPM tests); the test job regenerates the fixtures on Node 24 and fails on any difference to
// the committed tree (npm run fixtures, then git diff --exit-code). The workflow itself is measured only by a push run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const CI = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
/** The steps of one job: the text between its `steps:` and the next job. */
const jobSteps = (job) => {
  const from = CI.indexOf(`\n  ${job}:\n`);
  const rest = CI.slice(from + job.length + 4);
  const next = rest.search(/\n {2}[a-z0-9-]+:\n/);
  const body = next < 0 ? rest : rest.slice(0, next);
  return body.slice(body.indexOf('    steps:\n')).split(/\n(?= {6}- )/).slice(1);
};

test('hygiene-1 (4) ci.yml: every action is pinned to a commit SHA with its tag in an end-of-line comment, the same SHA for the same action', () => {
  const uses = [...CI.matchAll(/^ +- uses: (\S+?)@(\S+)(.*)$/gm)].map((m) => ({ action: m[1], ref: m[2], rest: m[3] }));
  assert.equal(uses.length, 6, 'checkout ×3, setup-node ×2, setup-python ×1');
  for (const u of uses) {
    assert.match(u.ref, /^[0-9a-f]{40}$/, `${u.action}@${u.ref}: a commit SHA, not a tag`);
    assert.match(u.rest, /^ # v\d+(\.\d+){0,2}$/, `${u.action}: the tag in an end-of-line comment`);
  }
  const byAction = uses.reduce((m, u) => ({ ...m, [u.action]: [...(m[u.action] ?? []), u] }), {}); // Node 20 has no Object.groupBy
  assert.deepEqual(Object.keys(byAction).sort(), ['actions/checkout', 'actions/setup-node', 'actions/setup-python']);
  for (const [a, list] of Object.entries(byAction)) assert.equal(new Set(list.map((u) => `${u.ref}${u.rest}`)).size, 1, `${a}: one SHA and one tag`);
});

test('hygiene-1 (4) ci.yml: the swtpm step has no continue-on-error (a failed install fails the job); no step of the workflow has it', () => {
  const swtpm = jobSteps('test').find((s) => /name: swtpm\n/.test(s));
  assert.ok(swtpm, 'the swtpm step');
  assert.match(swtpm, /run: sudo apt-get update && sudo apt-get install -y --no-install-recommends swtpm && swtpm --version/);
  assert.doesNotMatch(CI, /continue-on-error/);
});

test('hygiene-1 (4) ci.yml: the test job regenerates the fixtures on Node 24 after npm test and fails on any difference (npm run fixtures, then git diff --exit-code)', () => {
  const steps = jobSteps('test');
  const i = steps.findIndex((s) => /run: npm test\n/.test(s));
  const fx = steps.findIndex((s) => /run: npm run fixtures && git diff --exit-code\b/.test(s));
  assert.ok(fx > i && i >= 0, `the fixtures step after npm test (steps ${i}, ${fx})`);
  assert.match(steps[fx], /if: matrix\.node == 24\n/);
});

test('audit-2 M22 ci.yml: the fixtures step also fails on a file the generators wrote that is not tracked (git status --porcelain is empty after git diff --exit-code, and prints what it found)', () => {
  const fx = jobSteps('test').find((s) => /name: fixtures\n/.test(s));
  assert.ok(fx, 'the fixtures step');
  assert.match(fx, /run: npm run fixtures && git diff --exit-code && git status --porcelain && test -z "\$\(git status --porcelain\)"\s*$/);
});
