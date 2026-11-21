// Covers: no CONF row; live-6 (the Node 20 CI job that hung for 6 hours after the last TPM test, an swtpm child alive): the swtpm
// stop is bounded (SIGTERM, SIGKILL after the grace period, stdio closed, unref) and every test file that can start swtpm stops
// its children in an after hook (swtpmCleanup); npm test carries --test-timeout and --test-force-exit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { STOP_GRACE_MS, stopChild } from '../src/store/tpm/swtpm.js';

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

test('live-6: npm test runs node --test with a per-test timeout and a forced exit', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(pkg.scripts.test, /^node --test --test-timeout=\d+ --test-force-exit test\/\*\.test\.js$/);
  assert.match(readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8'), /- run: npm test\n/);
});
