// A kibocsátói nyilvántartások (aktiválási, COMMITTED, horgony, tulajdonosi objektumok, kulcsregiszter): csak
// hozzáfűzhető naplók hash-lánccal és saját horgonyzással (MIP-PROTO-13, MIP-DIV-20). A régebbi állapotra visszaállított
// nyilvántartást a horgony eltérése mutatja. A horgony-nyelő (`sink`) a kibocsátótól független tár (teszt: objektum).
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

  /** Saját horgonyzás: a (méret, fej) pár a független nyelőbe. */
  anchor(sink) { sink.publish(this.name, { size: this.size, head: this.head }); }

  /** A nyelő legutolsó horgonya a napló előtagja-e (visszaállítás-észlelés, MIP-DIV-20). */
  verifyAgainst(sink) {
    const last = sink.latest(this.name);
    if (!last) return { ok: true };
    if (this.size < last.size) return { ok: false, reason: `a nyilvántartás (${this.name}) rövidebb a legutolsó horgonyánál: visszaállítás` };
    if (!same(this.heads[last.size], last.head)) return { ok: false, reason: `a nyilvántartás (${this.name}) a horgonyzott előtagtól eltér` };
    return { ok: true };
  }
}

/** A horgony-nyelő: nyilvántartásonként a horgonyok sorozata (a kibocsátótól független). */
export class AnchorSink {
  constructor() { this.byName = new Map(); }
  publish(name, a) { this.byName.set(name, [...(this.byName.get(name) ?? []), a]); }
  latest(name) { return this.byName.get(name)?.at(-1) ?? null; }
}
