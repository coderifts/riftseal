// A kulcsregiszter és a kulcsállapot-pillanatkép lánca (MIP-PROTO-25, MIP-PROTO-26, MIP-VER-19): nem-kompromittálási
// cserére `retire` (retired_at), kompromittálásra kizárólag `revoke` (compromised_at); a kompromittált kulcs retire-rel
// való lezárása elutasítva.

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
    if (!k) throw new RegisterError('E_UNKNOWN_KEY', 'ismeretlen kulcs');
    if (k.status !== 'active') throw new RegisterError('E_KEY_CLOSED', 'a kulcs már le van zárva');
    if (op === 'retire') {
      if (reason === 'compromise') throw new RegisterError('E_RETIRE_COMPROMISED', 'kompromittált kulcs retire-rel nem zárható, csak revoke-kal (MIP-PROTO-25, MIP-PROTO-26)');
      this.keys.set(hex(kid), { ...k, status: 'retired', retired_at: at });
      return;
    }
    if (op === 'revoke') {
      if (reason !== 'compromise') throw new RegisterError('E_REVOKE_NOT_COMPROMISE', 'a revoke csak kompromittálásra (MIP-PROTO-26)');
      this.keys.set(hex(kid), { ...k, status: 'revoked', compromised_at: at });
      return;
    }
    throw new RegisterError('E_OP', `ismeretlen művelet: ${op}`);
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
