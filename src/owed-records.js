// fix-081 (review-081, MIP 1.2bg): the records of a gate in one JSON file next to its store, with what a failed write owes. A put is the
// gate's intent: it is in the memory at once and the gate goes on by it, and it is written durably (writeDurable). When that write fails
// the record is owed: it stays in the memory, the tick writes it first (write()) and then does what is left. The file is written whole,
// so any write that succeeds pays every owed record.
// Two things do not go by the intent alone: a step that must not come before its record on the disk (a consumption, a call to a server)
// asks assertWritten() or owes() first, and an alert goes out through whenWritten(), after the durable write that marks it, so that a stop before the write
// leaves one alert, that of the restart. What is owed is in the memory of the process: a stop loses it.
import { writeDurable } from './durable-file.js';

export class OwedRecords {
  /** @param o { file (null: memory only), keyOf (record) → its key, records (as read from the file), log } */
  constructor({ file = null, keyOf = (r) => r.domain, records = {}, log = null } = {}) {
    this.file = file;
    this.keyOf = keyOf;
    this.records = records;
    this.log = log;
    this.owed = new Set(); // the keys whose record is not on the disk as it is here
    this.waiting = []; // { key, fn }: what waits for the durable write
    this.failure = null; // the last write's error
  }

  get(key) { return this.records[key] ?? null; }

  all() { return Object.values(this.records); }

  /** The record as the gate means it, then its durable write; a write that fails leaves it owed and does not throw. @returns the record */
  put(rec) {
    const key = this.keyOf(rec);
    this.records = { ...this.records, [key]: rec };
    this.owed = new Set([...this.owed, key]);
    this.write();
    return rec;
  }

  /** The record as it is now with `fields` over it. */
  patch(key, fields) { return this.put({ ...this.records[key], ...fields }); }

  /** Whether the record is not durable as it is in the memory. */
  owes(key) { return this.owed.has(key); }

  /** Before a step that must not come ahead of its record on the disk. @throws the write's error while the record is owed */
  assertWritten(key) { if (this.owes(key)) throw this.failure ?? new Error('the record is not written'); }

  /** Writes what is owed, then does what waited for it. @returns whether nothing is owed any more */
  write() {
    if (this.owed.size === 0) return true;
    try { if (this.file) writeDurable(this.file, `${JSON.stringify(this.records)}\n`); } catch (e) {
      this.failure = e;
      this.log?.(`${this.file} was not written (${e.message}); ${this.owed.size} record(s) are owed, written at the tick`);
      return false;
    }
    const { waiting } = this;
    this.owed = new Set();
    this.waiting = [];
    this.failure = null;
    for (const w of waiting) {
      // one that throws does not keep the others from going out
      try { w.fn(); } catch (e) { this.log?.(`${w.key}: what waited for the write failed: ${e.message}`); }
    }
    return true;
  }

  /** `fn` once the record is durable: now, or after the write that pays it. */
  whenWritten(key, fn) {
    if (!this.owes(key)) { fn(); return; }
    this.waiting = [...this.waiting, { key, fn }];
  }
}
