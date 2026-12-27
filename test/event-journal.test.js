// hotfix-011: the issuer's alerts and audit records in alerts.jsonl and audit.jsonl (src/issuer/event-journal.js): every record
// is one appended line { at, kind, detail }, bytes as hex; the memory lists keep their records as before; the issuer's five audit
// sources go through Issuer.addAudit; a journal that cannot write reports it and loses nothing from memory.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs, { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALERTS_FILE, AUDIT_FILE, appendJsonl, eventJournal, jsonlLine, readJsonl } from '../src/issuer/event-journal.js';
import { makeWorld } from './p2a/world.js';

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-journal-'));
  try { return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('hotfix-011 JSONL: each append is one line; the lines come back in order; bytes are hex, a Map an object, a bigint a string', () => withDir((dir) => {
  const file = join(dir, 'x.jsonl');
  assert.deepEqual(readJsonl(file), [], 'a missing file has no lines');
  appendJsonl(file, { at: 1, kind: 'a', detail: { jti: new Uint8Array([0xab, 0x01]) } });
  appendJsonl(file, { at: 2, kind: 'b', detail: { m: new Map([['k', 1]]), n: 10n } });
  appendJsonl(file, { at: 3, kind: 'c', detail: null });
  const text = readFileSync(file, 'utf8');
  assert.equal(text.split('\n').length, 4, 'three lines and the final newline');
  assert.equal(text.split('\n')[0], '{"at":1,"kind":"a","detail":{"jti":"ab01"}}');
  assert.deepEqual(readJsonl(file).map((r) => r.kind), ['a', 'b', 'c']);
  assert.deepEqual(readJsonl(file)[1].detail, { m: { k: 1 }, n: '10' });
  assert.equal(jsonlLine({ at: 0, kind: 'k', detail: {} }), '{"at":0,"kind":"k","detail":{}}\n');
}));

test('hotfix-011 issuer journal: alert, alertReceipt and addAudit each append a line; the memory lists are unchanged in shape', () => withDir((dir) => {
  const w = makeWorld();
  w.iss.config = { ...w.iss.config, journal: eventJournal({ dir }) };
  w.iss.alert('receiptless_commit', { sha: 'aa' });
  w.iss.alertReceipt({ jti: 'cc', package_digest: 'dd' });
  w.iss.addAudit({ kind: 'activation_denied', jti: 'ee', detail: 'E_X', final: true });
  w.iss.addAudit({ kind: 'executor_pr_token', workload: 'spiffe://w', at: 42 });
  const alerts = readJsonl(join(dir, ALERTS_FILE));
  assert.equal(alerts.length, 2);
  assert.deepEqual(alerts.map((a) => [a.kind, a.detail]), [['receiptless_commit', { sha: 'aa' }], ['alert_receipt', { jti: 'cc', package_digest: 'dd' }]]);
  assert.ok(alerts.every((a) => a.at === w.iss.now()));
  const audit = readJsonl(join(dir, AUDIT_FILE));
  assert.deepEqual(audit, [
    { at: w.iss.now(), kind: 'activation_denied', detail: { jti: 'ee', detail: 'E_X', final: true } },
    { at: 42, kind: 'executor_pr_token', detail: { workload: 'spiffe://w' } },
  ]);
  assert.deepEqual(w.iss.alerts.at(-1), { kind: 'receiptless_commit', detail: { sha: 'aa' }, at: w.iss.now() });
  assert.deepEqual(w.iss.audit.at(-1), { kind: 'executor_pr_token', workload: 'spiffe://w', at: 42 });
}));

test('hotfix-011 issuer journal: a directory that cannot be written reports each failed line and keeps every record in memory', () => {
  const w = makeWorld();
  const failed = [];
  w.iss.config = { ...w.iss.config, journal: eventJournal({ dir: join(tmpdir(), 'rs-journal-missing', String(process.pid)), onError: (e, stream) => failed.push(stream) }) };
  const before = { alerts: w.iss.alerts.length, audit: w.iss.audit.length };
  w.iss.alert('store_compromised', { jti: 'aa' });
  w.iss.addAudit({ kind: 'lease_expired', at: 1 });
  assert.deepEqual(failed, ['alerts', 'audit']);
  assert.equal(w.iss.alerts.length, before.alerts + 1);
  assert.equal(w.iss.audit.length, before.audit + 1);
  assert.throws(() => eventJournal({ dir: tmpdir() }).record('other', { at: 0, kind: 'x', detail: null }), RangeError);
});

test('hotfix-011 issuer journal: an issuer without a journal (every path but the hosted runtime) writes no file and keeps the memory lists', () => {
  const w = makeWorld();
  assert.equal(w.iss.config.journal, undefined);
  w.iss.alert('x', {}); w.iss.addAudit({ kind: 'y' });
  assert.equal(w.iss.alerts.at(-1).kind, 'x');
  assert.equal(w.iss.audit.at(-1).kind, 'y');
});

test('fix-041 each appended line is fsynced, then its directory: the fsync of the directory follows the file\'s, for a new file and for an existing one (the receipt-chain checkpoints share appendJsonl)', () => withDir((dir) => {
  const file = join(dir, 'y.jsonl');
  const fds = new Map(); const ops = [];
  const open = fs.openSync; const fsync = fs.fsyncSync;
  mock.method(fs, 'openSync', function wrapped(...a) { const fd = open.apply(fs, a); fds.set(fd, String(a[0])); return fd; });
  mock.method(fs, 'fsyncSync', function wrapped(fd) { ops.push(fds.get(fd)); return fsync.call(fs, fd); });
  try {
    appendJsonl(file, { at: 1, kind: 'a', detail: null });
    appendJsonl(file, { at: 2, kind: 'b', detail: null });
  } finally { mock.restoreAll(); }
  assert.deepEqual(ops, [file, dir, file, dir]);
  assert.deepEqual(readJsonl(file).map((r) => r.kind), ['a', 'b']);
}));
