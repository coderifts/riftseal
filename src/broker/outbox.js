// Durable outbox (MIP-MCP-16): on a non-atomic HTTP target, a durable entry before dispatch, single dispatch and provider
// readback; "unchanged target" can be claimed only for an `atomic_on_write` target. The entry is keyed by the binding's idempotency key.
import { readFileSync, existsSync } from 'node:fs';
import { writeDurable } from '../durable-file.js';

export class OutboxError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'OutboxError'; this.code = code; }
}

export class Outbox {
  /** @param path the durable state file (written synchronously before every state change, with atomic rename) */
  constructor(path) {
    if (!path) throw new OutboxError('E_OUTBOX_PATH', 'the durable outbox requires a file path');
    this.path = path;
    this.entries = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  }

  #persist(next) {
    // audit-6 (M6, U-216): fsync, rename, directory fsync (the temporary name as before)
    writeDurable(this.path, JSON.stringify(next), { mode: 0o666, tmp: `${this.path}.tmp` });
    this.entries = next;
  }

  stateOf(key) { return this.entries[key]?.state ?? null; }

  /** The durable entry before dispatch; a key already dispatched or uncertain gets no second dispatch. */
  claim(key, at) {
    const s = this.stateOf(key);
    if (s !== null) throw new OutboxError('E_OUTBOX_ONCE', `the key is already ${s}: single dispatch (MIP-MCP-16)`);
    this.#persist({ ...this.entries, [key]: { state: 'pending', at } });
  }

  mark(key, state, extra = {}) {
    if (!this.entries[key]) throw new OutboxError('E_OUTBOX_UNKNOWN', 'unknown outbox key');
    this.#persist({ ...this.entries, [key]: { ...this.entries[key], state, ...extra } });
  }
}
