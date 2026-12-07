// audit-7 (MIP 1.2at U-217): a second serve on the same store, the git OID length of the 2.2 exceptions, the duplicate JSON key.
// python/tests/test_audit7.py measures the Python verifier on the same cases.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withFreshPorts } from './free-port.js';
import { githubWorld } from './p3/github-world.js';
import { RUNTIME_MODULE, deployment, cli, reattest, PINNED_POLICY } from './p3/hosted-runtime-world.js';
import { boundedAfter } from './bounded-after.js';
import { hookWorld, REF } from './p7/hook-world.js';
import { decode } from '../src/cbor.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { receiptIssues } from '../src/verifier/receipt.js';
import { HARNESS_FIELDS } from '../src/executor/harness-log.js';

/** Every file under `dir`: its path, md5, size and mtime (a rewrite with the same bytes changes the mtime). */
function snapshot(dir) {
  const out = {};
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else {
        const s = statSync(p);
        out[p.slice(dir.length + 1)] = { md5: createHash('md5').update(readFileSync(p)).digest('hex'), size: s.size, mtimeMs: s.mtimeMs };
      }
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}

/** A listen that lost its port: the withFreshPorts start throws EADDRINUSE so the next attempt takes fresh ports. */
const portTaken = (r) => r.code === 2 && /listen: EADDRINUSE/.test(r.err);

test('audit-7 (1, U-217, MIP-PROTO-9) a second serve on the same store: a living other process\'s id in serve.pid stops the start (E_LEASE_HELD, the pid file and the holding pid named, nothing was written) before the store is opened, the epochs written and the issued-Permit book saved; exit 2 as a failed listen; the store directory\'s files (md5, size, mtime) and serve.pid unchanged, on a new store and on a provisioned one', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  // the other process: a child of this test, alive until the end of the test
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  try {
    const got = await withFreshPorts(2, async ([hook, issuer]) => {
      const d = await deployment(gw, { hook, issuer });
      try {
        const pidFile = join(d.storeDir, 'serve.pid');
        const held = `${child.pid}\n`;
        const second = async () => {
          mkdirSync(d.storeDir, { recursive: true, mode: 0o700 });
          writeFileSync(pidFile, held, { mode: 0o600 });
          const before = snapshot(d.storeDir);
          const r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
          const named = /E_LEASE_HELD: .*\(process (\d+), ([^)]+)\).*nothing was written/.exec(r.err);
          return {
            code: r.code, lease: named !== null, pid: named?.[1] === String(child.pid), file: named?.[2] === pidFile,
            unchanged: JSON.stringify(snapshot(d.storeDir)) === JSON.stringify(before), pidFile: readFileSync(pidFile, 'utf8') === held,
          };
        };
        // (a) a new deployment: the start would provision the store files
        const fresh = await second();
        // (b) a provisioned store with its epochs file and book: the first start, the owner's re-attestation, one serve
        rmSync(pidFile);
        await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        reattest(gw, d);
        const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        if (portTaken(first)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
        assert.equal(first.code, 0, first.err);
        const provisioned = await second();
        return { fresh, provisioned, files: ['epochs.json', 'issued-permits.json'].every((f) => existsSync(join(d.storeDir, f))) };
      } finally { d.cleanup(); }
    });
    const want = { code: 2, lease: true, pid: true, file: true, unchanged: true, pidFile: true };
    assert.deepEqual(got, { fresh: want, provisioned: want, files: true });
  } finally {
    child.kill('SIGKILL');
    if (child.exitCode === null && child.signalCode === null) await once(child, 'exit');
    await gw.close();
  }
});

test('provision-fix-1 (7, U-219) serve on a store whose serve.pid names a process that exited takes the file over with one line of the runtime\'s free-text log on stderr (runtime: serve: took over the pid file of a dead process <pid> (<file>; U-219)); the stdout lines stay harness log lines; a living holder is E_LEASE_HELD without that line; a start with no pid file writes none', async () => {
  const gw = await githubWorld({ policy: PINNED_POLICY });
  const dead = await new Promise((resolve, reject) => { const p = spawn(process.execPath, ['-e', '0'], { stdio: 'ignore' }); p.once('error', reject); p.once('close', () => resolve(p.pid)); });
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  const tookOver = (r) => r.err.split('\n').filter((l) => /took over/.test(l));
  const harness = (r) => r.out.split('\n').filter(Boolean).every((l) => Object.keys(JSON.parse(l)).every((k) => HARNESS_FIELDS.includes(k)));
  try {
    const got = await withFreshPorts(2, async ([hook, issuer]) => {
      const d = await deployment(gw, { hook, issuer });
      try {
        const pidFile = join(d.storeDir, 'serve.pid');
        await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        reattest(gw, d);
        const fresh = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        if (portTaken(fresh)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
        writeFileSync(pidFile, `${dead}\n`, { mode: 0o600 });
        const over = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        if (portTaken(over)) throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });
        const afterOver = existsSync(pidFile); // removed at the serve's close, as its own
        writeFileSync(pidFile, `${child.pid}\n`, { mode: 0o600 });
        const held = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
        return {
          fresh: [fresh.code, tookOver(fresh), harness(fresh)],
          over: [over.code, tookOver(over), harness(over), afterOver],
          held: [held.code, /E_LEASE_HELD/.test(held.err), tookOver(held)],
          file: pidFile,
        };
      } finally { d.cleanup(); }
    });
    assert.deepEqual(got, {
      fresh: [0, [], true],
      over: [0, [`runtime: serve: took over the pid file of a dead process ${dead} (${got.file}; U-219)`], true, false],
      held: [2, true, []],
      file: got.file,
    });
  } finally {
    child.kill('SIGKILL');
    if (child.exitCode === null && child.signalCode === null) await once(child, 'exit');
    await gw.close();
  }
});

const OID64 = 'ab'.repeat(32); // a SHA-256 repository's OID: 64 hex characters, 32 bytes
const OID40 = 'cd'.repeat(20);

test('audit-7 (2, U-217, MIP-OBJ-23, MIP-GIT-27) the verifier takes only the 20-byte git OID: a receipt on git enforcement whose new_tip_oid (and observed_tip_oid) is 32 bytes is E_NEW_TIP_OID (it was valid), 20 bytes stays valid; python/tests/test_audit7.py gives the same', () => {
  const b = (n) => loadBundleDir(new URL(`../conformance/bundles/${n}/`, import.meta.url).pathname);
  const p = decode(decode(b('receipt-1.2as-enforce').permit)[2]);
  const enforce = decode(decode(b('receipt-1.2as-enforce').receipt)[2]);
  const codes = (x) => receiptIssues(x, p, { policy: null }).map((i) => i.code);
  const tip = (bytes) => new Map(enforce).set('new_tip_oid', bytes).set('observed_tip_oid', bytes);
  assert.deepEqual({ oid32: codes(tip(new Uint8Array(32).fill(7))), oid20: codes(tip(new Uint8Array(20).fill(7))) }, { oid32: ['E_NEW_TIP_OID'], oid20: [] });
});

test('audit-7 (2, U-217, MIP-GIT-27) the hosted check refuses a 64-hex git OID before it turns an OID into bytes: a pull_request head, a merge_group head and a merge_group base; no store record, no consumption', async () => {
  const gw = await githubWorld();
  try {
    const before = gw.hook.cp.store.records.length;
    const reason = 'a git OID is not 40 lowercase hex characters (a 20-byte SHA-1 OID: MIP-GIT-27, the 2.2 exceptions)';
    const got = {
      pr: await gw.hook.pullRequest({ pull_request: { number: 1, head: { sha: OID64 } } }),
      groupHead: await gw.hook.mergeGroup({ merge_group: { head_sha: OID64, base_sha: OID40 } }),
      groupBase: await gw.hook.mergeGroup({ merge_group: { head_sha: OID40, base_sha: OID64 } }),
    };
    assert.deepEqual(got, { pr: { ok: false, reason }, groupHead: { ok: false, reason }, groupBase: { ok: false, reason } });
    assert.equal(gw.hook.cp.store.records.length, before, 'no store record');
  } finally { await gw.close(); }
});

test('audit-7 (2, U-217, MIP-GIT-2) the self-hosted hook refuses a push line with 64-hex OIDs (check_rejected, nothing consumed); its OID bytes come only from 40 lowercase hex characters', async () => {
  const hw = await hookWorld();
  try {
    const before = hw.store.records.length;
    const r = await hw.service.preReceive({ stdin: `${OID64} ${OID64} ${REF}\n`, env: {} });
    assert.deepEqual([r.exit, r.reason, /malformed ref line/.test(r.detail)], [1, 'check_rejected', true]);
    assert.equal(hw.store.records.length, before, 'no store record');
  } finally { await hw.close(); }
});

const ROOT = new URL('../', import.meta.url).pathname;
const VECTORS = JSON.parse(readFileSync(join(ROOT, 'test/vectors/audit-5-parity.json'), 'utf8'));

test('audit-7 (3, U-217, MIP-VER-25) the JS verifier CLI refuses a pin.json with a duplicate key on the JsonBytesError branch: exit 2, one stderr line, nothing on standard output; the bundle\'s own pin.json names the duplicate key, and (audit-7-f2) a --pin file names it too; python/tests/test_audit7.py runs the Python CLI on the same bytes', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'rs-a7-dup-'));
  try {
    const bytes = Buffer.from(VECTORS.pin_bytes.bytes.duplicate_key_root, 'hex');
    const d = join(tmp, 'bundle'); cpSync(join(ROOT, 'conformance/bundles', VECTORS.pin_bytes.bundle), d, { recursive: true });
    writeFileSync(join(d, 'pin.json'), bytes);
    const pf = join(tmp, 'pin.json'); writeFileSync(pf, bytes);
    const run = (...args) => spawnSync(process.execPath, [join(ROOT, 'bin/riftseal-verify.js'), ...args], { encoding: 'utf8', cwd: ROOT });
    const shape = (r, why) => [r.status, r.stdout, r.stderr.trim().split('\n').length, why.test(r.stderr)];
    assert.deepEqual({
      bundle: shape(run('--bundle', d, '--trust-bundle-pin'), /pin\.json: duplicate key$/m),
      configured: shape(run('--bundle', join(ROOT, 'conformance/bundles', VECTORS.pin_bytes.bundle), '--pin', pf), /pin\.json: duplicate key$/m),
    }, { bundle: [2, '', 1, true], configured: [2, '', 1, true] });
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});

// the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
