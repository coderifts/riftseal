// The issuer's last seen WebAuthn sign count per credential (approver-2, gap R6 of approver-1). Not part of the consume store (its
// leaves are a closed 2.1 object, consume records only) and not of the mandate (owner-signed, it changes only with a new owner
// signature): an issuer-side table, in memory, or persisted in the runtime's own file next to the store (`sign-counts.json` in the
// store directory, as observations.json), so that a restart cannot reset it. The rule is checkSignCount (src/webauthn/checks.js).
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { checkSignCount } from '../webauthn/checks.js';

export const SIGN_COUNT_FILE = 'sign-counts.json';

export class SignCountBook {
  /** @param o { file (the persisted table, or null: in memory only) } */
  constructor({ file = null } = {}) {
    this.file = file;
    this.counts = new Map();
    if (file && existsSync(file)) {
      let doc;
      try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new Error(`${file} is not a readable sign count table (${e.message}); it is not reset silently`); }
      for (const [k, v] of Object.entries(doc ?? {})) {
        if (!/^([0-9a-f]{2})+$/.test(k) || !Number.isSafeInteger(v) || v < 0) throw new Error(`${file}: the entry ${k} is not a credential ID and a sign count`);
        this.counts.set(k, v);
      }
    }
  }

  /** Throws E_SIGN_COUNT (WebAuthnCheckError) when the received value breaks the rule for this credential. */
  check(credentialIdHex, received) { checkSignCount(this.counts.get(credentialIdHex), received); }

  /** Records an accepted assertion's sign count (after its nonce was consumed). */
  record(credentialIdHex, received) {
    this.counts.set(credentialIdHex, received);
    if (!this.file) return;
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(Object.fromEntries([...this.counts].sort(([a], [b]) => (a < b ? -1 : 1))), null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, this.file);
  }

  last(credentialIdHex) { return this.counts.get(credentialIdHex); }
}
