// The issuer registers (activation, COMMITTED, anchor, owner objects, key register): append-only logs with a hash chain and
// their own anchoring (MIP-PROTO-13, MIP-DIV-20). A register restored to an older state is revealed by an anchor mismatch. The
// anchor sink (`sink`) is a store independent of the issuer (in tests: an object).
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';

const ZERO = new Uint8Array(32);
const link = (prev, entry) => new Uint8Array(createHash('sha256').update(prev).update(encode(entry)).digest());
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

export class AppendLog {
  constructor(name) {
    this.name = name;
    this.entries = [];
    this.heads = [ZERO];
  }

  append(entry) {
    this.entries.push(entry);
    this.heads.push(link(this.heads.at(-1), entry));
    return this.entries.length - 1;
  }

  get size() { return this.entries.length; }
  get head() { return this.heads.at(-1); }
  snapshot() { return { entries: [...this.entries], heads: [...this.heads] }; }
  restore(s) { this.entries = [...s.entries]; this.heads = [...s.heads]; }

  /** Own anchoring: the (size, head) pair goes to the independent sink. */
  anchor(sink) { sink.publish(this.name, { size: this.size, head: this.head }); }

  /** Whether the sink's latest anchor is a prefix of the log (rollback detection, MIP-DIV-20). */
  verifyAgainst(sink) {
    const last = sink.latest(this.name);
    if (!last) return { ok: true };
    if (this.size < last.size) return { ok: false, reason: `the register (${this.name}) is shorter than its latest anchor: rollback` };
    if (!same(this.heads[last.size], last.head)) return { ok: false, reason: `the register (${this.name}) differs from the anchored prefix` };
    return { ok: true };
  }
}

/** The anchor sink: the sequence of anchors per register (independent of the issuer). */
export class AnchorSink {
  constructor() { this.byName = new Map(); }
  publish(name, a) { this.byName.set(name, [...(this.byName.get(name) ?? []), a]); }
  latest(name) { return this.byName.get(name)?.at(-1) ?? null; }
}
