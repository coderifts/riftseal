// hotfix-011: the issuer's alerts and audit records outside the process memory. Two append-only JSON Lines files next to the store
// (the hosted runtime opens them, src/issuer/github/runtime.js): alerts.jsonl (Issuer.alert, Issuer.alertReceipt) and audit.jsonl
// (Issuer.addAudit), one line per record, `{ at, kind, detail }`; each line is appended and fsynced before the call returns. The
// memory arrays stay as they were (the tests read them); the file is a second copy the operator reads (docs/operations.md). Bytes
// are written as hex, a Map as an object, a bigint as a decimal string. A write that fails is reported to `onError` (the runtime
// logs it) and does not stop the caller: an alert is never lost from memory because the disk refused it.
// fix-041: after the line's fsync the directory is fsynced too (a file the call created is durable only with its directory entry); the
// fs calls go through the module's `fs` object (node:fs), as in src/durable-file.js, so that a test sees each call.
import fs from 'node:fs';
import { dirname, join } from 'node:path';
import { syncDir } from '../durable-file.js';

export const ALERTS_FILE = 'alerts.jsonl';
export const AUDIT_FILE = 'audit.jsonl';
const FILES = Object.freeze({ alerts: ALERTS_FILE, audit: AUDIT_FILE });

/** The JSON form of a record value: bytes → hex, Map → object, bigint → decimal string. */
function jsonValue(_key, v) {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  if (v instanceof Map) return Object.fromEntries(v);
  if (typeof v === 'bigint') return v.toString();
  return v;
}

/** The line of one record, newline included. */
export const jsonlLine = (record) => `${JSON.stringify(record, jsonValue)}\n`;

/** Appends one line to `path` (created 0600 when missing), fsyncs it, then (fix-041) fsyncs its directory. */
export function appendJsonl(path, record) {
  const fd = fs.openSync(path, 'a', 0o600);
  try {
    fs.writeSync(fd, jsonlLine(record));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  syncDir(dirname(path));
}

/** The records of a JSON Lines file (empty when the file is missing); a line that is not JSON is a SyntaxError with its number. */
export function readJsonl(path) {
  if (!fs.existsSync(path)) return [];
  return fs.readFileSync(path, 'utf8').split('\n').filter((l) => l.length > 0).map((l, i) => {
    try { return JSON.parse(l); } catch (e) { throw new SyntaxError(`${path}: line ${i + 1}: ${e.message}`); }
  });
}

/**
 * The journal of one store directory: record('alerts' | 'audit', { at, kind, detail }) appends to that stream's file.
 * @param o { dir, onError (error, stream) }
 */
export function eventJournal({ dir, onError = () => {} }) {
  return {
    paths: { alerts: join(dir, ALERTS_FILE), audit: join(dir, AUDIT_FILE) },
    record(stream, { at, kind, detail }) {
      const file = FILES[stream];
      if (!file) throw new RangeError(`unknown journal stream ${stream}`);
      try { appendJsonl(join(dir, file), { at, kind, detail }); } catch (e) { onError(e, stream); }
    },
  };
}
