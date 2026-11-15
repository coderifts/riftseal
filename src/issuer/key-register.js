// The key register and the key status snapshot chain (MIP-PROTO-25, MIP-PROTO-26, MIP-VER-19): a replacement without compromise
// uses `retire` (retired_at), a compromise uses only `revoke` (compromised_at); closing a compromised key with retire is rejected.

export class RegisterError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'RegisterError';
    this.code = code;
  }
}

const hex = (b) => Buffer.from(b).toString('hex');

export class KeyRegister {
  constructor() {
    this.keys = new Map(); // kid-hex → { kid, coseKey, status, retired_at, compromised_at }
  }

  add(kid, coseKey) {
    this.keys.set(hex(kid), { kid, coseKey, status: 'active', retired_at: null, compromised_at: null });
  }

  /** @param op { op: 'retire' | 'revoke', kid, reason: 'rotation' | 'compromise', at } */
  apply({ op, kid, reason, at }) {
    const k = this.keys.get(hex(kid));
    if (!k) throw new RegisterError('E_UNKNOWN_KEY', 'unknown key');
    if (k.status !== 'active') throw new RegisterError('E_KEY_CLOSED', 'the key is already closed');
    if (op === 'retire') {
      if (reason === 'compromise') throw new RegisterError('E_RETIRE_COMPROMISED', 'a compromised key cannot be closed with retire, only with revoke (MIP-PROTO-25, MIP-PROTO-26)');
      this.keys.set(hex(kid), { ...k, status: 'retired', retired_at: at });
      return;
    }
    if (op === 'revoke') {
      if (reason !== 'compromise') throw new RegisterError('E_REVOKE_NOT_COMPROMISE', 'revoke is only for compromise (MIP-PROTO-26)');
      this.keys.set(hex(kid), { ...k, status: 'revoked', compromised_at: at });
      return;
    }
    throw new RegisterError('E_OP', `unknown operation: ${op}`);
  }

  entries() {
    return [...this.keys.values()].map((k) => new Map([
      ['kid', k.kid], ['public_key', k.coseKey], ['status', k.status], ['retired_at', k.retired_at], ['compromised_at', k.compromised_at],
    ]));
  }

  states() {
    return [...this.keys.values()].map((k) => new Map([['kid', k.kid], ['status', k.status], ['retired_at', k.retired_at], ['compromised_at', k.compromised_at]]));
  }
}
