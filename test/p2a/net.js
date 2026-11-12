// A hálózati tesztek segédje: a kibocsátó HTTPS-szervere a teszt-CA-val (conformance/keys/ca/, a CA csak itt lokális,
// rendszer-trust-store-t nem érint), és kliens a három kliens-tanúsítvánnyal vagy tanúsítvány nélkül.
import { readFileSync } from 'node:fs';
import { createIssuerServer } from '../../src/issuer/server.js';
import { issuerClient } from '../../src/executor/client.js';

const CA_DIR = new URL('../../conformance/keys/ca/', import.meta.url);
export const pem = (f) => readFileSync(new URL(f, CA_DIR));

export async function startServer(iss) {
  const srv = createIssuerServer(iss, { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { srv, port: srv.address().port, close: () => new Promise((r) => srv.close(r)) };
}

/** @param who 'client-in-scope' | 'client-out-of-scope' | 'client-no-san' | null (tanúsítvány nélkül) */
export function client(port, who = 'client-in-scope') {
  const tls = who ? { key: pem(`${who}.key.pem`), cert: pem(`${who}.cert.pem`), ca: pem('ca.cert.pem') } : { ca: pem('ca.cert.pem') };
  return issuerClient({ port, tls });
}
