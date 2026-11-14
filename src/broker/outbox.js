// Tartós outbox (MIP-MCP-16): nem atomi HTTP-célon a kiküldés előtt tartós bejegyzés, egyszeri kiküldés és szolgáltatói
// visszaolvasás; „változatlan cél” csak `atomic_on_write` célnál állítható. A bejegyzés a kötés idempotencia-kulcsán áll.
import { readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs';

export class OutboxError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'OutboxError'; this.code = code; }
}

export class Outbox {
  /** @param path a tartós állapotfájl (minden állapotváltás előtt szinkron, atomi átnevezéssel írva) */
  constructor(path) {
    if (!path) throw new OutboxError('E_OUTBOX_PATH', 'a tartós outbox fájlútvonalat kér');
    this.path = path;
    this.entries = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  }

  #persist(next) {
    writeFileSync(`${this.path}.tmp`, JSON.stringify(next));
    renameSync(`${this.path}.tmp`, this.path);
    this.entries = next;
  }

  stateOf(key) { return this.entries[key]?.state ?? null; }

  /** A kiküldés előtti tartós bejegyzés; a már kiküldött vagy bizonytalan kulcsra nincs második kiküldés. */
  claim(key, at) {
    const s = this.stateOf(key);
    if (s !== null) throw new OutboxError('E_OUTBOX_ONCE', `a kulcs már ${s}: egyszeri kiküldés (MIP-MCP-16)`);
    this.#persist({ ...this.entries, [key]: { state: 'pending', at } });
  }

  mark(key, state, extra = {}) {
    if (!this.entries[key]) throw new OutboxError('E_OUTBOX_UNKNOWN', 'ismeretlen outbox-kulcs');
    this.#persist({ ...this.entries, [key]: { ...this.entries[key], state, ...extra } });
  }
}
