// Covers: no CONF row; live-6 (the Node 20 CI job that hung for 6 hours after the last TPM test, an swtpm child alive): the swtpm
// stop is bounded (SIGTERM, SIGKILL after the grace period, stdio closed, unref) and every test file that can start swtpm stops
// its children in an after hook (swtpmCleanup); npm test carries --test-timeout. ci-hang-1: npm test does not carry --test-force-exit
// (on Node 20 it ended a file before all of its results were reported: a failing test could go unreported).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { STOP_GRACE_MS, stopChild } from '../src/store/tpm/swtpm.js';
import { boundedAfter } from './bounded-after.js';

test('live-6: a child that ignores SIGTERM is killed after the grace period; the stop resolves within twice the grace period', async () => {
  const child = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000); process.stdout.write('up')"], { stdio: ['ignore', 'pipe', 'ignore'] });
  await new Promise((r) => child.stdout.once('data', r));
  const t0 = Date.now();
  await stopChild(child);
  const took = Date.now() - t0;
  assert.ok(took >= STOP_GRACE_MS - 50 && took < 2 * STOP_GRACE_MS + 500, `took ${took} ms`);
  assert.equal(child.signalCode, 'SIGKILL');
  assert.equal(child.stdout.destroyed, true, 'the stdio streams are destroyed');
});

test('live-6: every test file that can start swtpm (tpmWorld, tpmBackend, startSwtpm, a TPM store world) calls swtpmCleanup at the top level', () => {
  const dir = new URL('.', import.meta.url).pathname;
  const starts = /\b(tpmWorld|tpmBackend|startSwtpm)\b|store: 'tpm'/;
  const files = readdirSync(dir).filter((f) => f.endsWith('.test.js') && f !== 'swtpm-cleanup.test.js');
  const using = files.filter((f) => starts.test(readFileSync(new URL(f, import.meta.url), 'utf8')));
  assert.ok(using.length >= 5, using.join(', '));
  assert.deepEqual(using.filter((f) => !/^swtpmCleanup\(\);/m.test(readFileSync(new URL(f, import.meta.url), 'utf8'))), []);
});

/** ci-hang-1b: the bound of a CI job timeout, in minutes (at least the runner-side setup, at most a quarter of an hour). */
const TIMEOUT_MIN = 5;
const TIMEOUT_MAX = 15;
const outOfBound = (values) => values.filter((n) => !(n >= TIMEOUT_MIN && n <= TIMEOUT_MAX));

test(`live-6, ci-hang-1, ci-hang-1b: npm test (with a per-test timeout) and npm run test:e2e run node --test without --test-force-exit; every CI job has a timeout of ${TIMEOUT_MIN} to ${TIMEOUT_MAX} minutes`, () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(pkg.scripts.test, /^node --test --test-timeout=\d+ test\/\*\.test\.js$/);
  // ci-hang-1b: the e2e script without it too (measured on Node 24: it exits and reports the same count without the switch)
  assert.match(pkg.scripts['test:e2e'], /^node --test --test-timeout=\d+ test-e2e\/\*\.e2e\.test\.js$/);
  const ci = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.match(ci, /- run: npm test\n/);
  // ci-flake-1: the CI step runs it with the TAP reporter (NODE_OPTIONS), so a failure's details are in the log before the run ends
  assert.match(ci, /- run: npm test\n {8}env:\n {10}NODE_OPTIONS: --test-reporter=tap\n/);
  const section = ci.slice(ci.indexOf('\njobs:\n'));
  const jobs = [...section.matchAll(/^ {2}([a-z0-9-]+):\n/gm)].map((m) => m[1]);
  const bounded = [...section.matchAll(/^ {4}timeout-minutes: (\d+)$/gm)].map((m) => Number(m[1]));
  assert.deepEqual([jobs, bounded.length], [['test', 'e2e', 'python'], 3]);
  assert.deepEqual(outOfBound(bounded), [], `every job timeout-minutes is at least ${TIMEOUT_MIN} and at most ${TIMEOUT_MAX} (test, e2e, python: ${bounded.join(', ')})`);
  // the bound bites: the timeouts before ci-hang-1 (45, 20, 15) fail on 45 and 20
  assert.deepEqual(outOfBound([45, 20, 15]), [45, 20]);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
