// Covers: no CONF row; hygiene-2 (5): the self-test's Python verifier run (src/selftest/python-verifier.js pythonVerify). A run that a
// signal ended (the time limit's SIGTERM, or a signal of its own) has no exit code (null), even when its stdout already holds a whole
// JSON output: that is not a verdict. It is "not run" with the signal named, so the self-test's (d) line FAILs by name (hygiene-1 (3)),
// never "Python exit null" and never PASS. An interpreter that cannot start is "not run" with the start error.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pythonVerify } from '../src/selftest/python-verifier.js';

/** A stand-in interpreter: a shell script that prints a whole verifier-like JSON output and then does `then`. */
function stub(dir, name, then) {
  const p = join(dir, name);
  writeFileSync(p, `#!/bin/sh\nprintf '%s\\n' '{"receipt_verdict":"VALID","exit_code":0}'\n${then}\n`);
  chmodSync(p, 0o755);
  return p;
}

test('hygiene-2 (5) pythonVerify: a run ended by a signal is not a verdict: the time limit\'s SIGTERM and a signal of its own are "not run" with the signal named (no exit null); an interpreter that cannot start is "not run" with the start error', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-pyverify-stub-'));
  try {
    const slow = await pythonVerify(new Uint8Array([0xa0]), { python: stub(dir, 'slow.sh', 'sleep 5'), timeoutMs: 300, trustBundlePin: true });
    assert.deepEqual([slow.ran, slow.exitCode], [false, undefined], JSON.stringify(slow));
    assert.match(slow.reason, /slow\.sh: stopped by SIGTERM at the 300 ms time limit; its output is not a verdict$/);
    const killed = await pythonVerify(new Uint8Array([0xa0]), { python: stub(dir, 'killed.sh', 'kill -KILL $$'), timeoutMs: 5000, trustBundlePin: true });
    assert.deepEqual([killed.ran, killed.exitCode], [false, undefined], JSON.stringify(killed));
    assert.match(killed.reason, /killed\.sh: stopped by SIGKILL; its output is not a verdict$/);
    const missing = await pythonVerify(new Uint8Array([0xa0]), { python: join(dir, 'no-such-python'), trustBundlePin: true });
    assert.equal(missing.ran, false);
    assert.match(missing.reason, /no-such-python: spawn .*no-such-python ENOENT$/);
    // a whole output with a real exit code is still the verdict it reports
    const exit2 = await pythonVerify(new Uint8Array([0xa0]), { python: stub(dir, 'exit2.sh', 'exit 2'), trustBundlePin: true });
    assert.deepEqual([exit2.ran, exit2.exitCode], [true, 2]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
