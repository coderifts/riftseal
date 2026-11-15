// A DB-adapter szállítási rétege (MIP-DB-15): a PostgreSQL-kliens a startup előtt egy `transport(host, port)` függvénytől kapja a
// nyitott, kétirányú (Duplex) kapcsolatot. A production-út a pinelt TLS (verify-full, a szerver tanúsítványa vagy kulcsa a
// kibocsátó policy-jában); ennek csak a váza áll itt, és minden kapcsolódást E_DB_TRANSPORT-tal elutasít, így transport nélkül az
// adapter nem ír (fail-closed). Más transport a hívótól jön (a tesztvilágé: test/p10/db-world.js).
import { PgClientError } from './pg-client.js';

/** @param pin a kibocsátó policy-jának szerver-pinje @returns (host, port) → Promise<Duplex>, amely most mindig elutasít */
export function tlsPinnedTransport(pin) {
  return async () => {
    throw new PgClientError('E_DB_TRANSPORT', `TLS pin transport not implemented; MIP-DB-15 (pin: ${pin ? 'megadva' : 'nincs'})`);
  };
}
