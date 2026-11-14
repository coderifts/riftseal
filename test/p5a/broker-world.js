// A P5a broker-tesztjeinek világa: a P2a-világ (kibocsátó, szoftveres tár, fogyasztási pont), a broker a teszt-transzformációval
// és a teszt-titokkal, és egy mock cél-szerver a teszt-CA alatt, amely a beérkezett bájtot naplózza. A cél logikai hosztja
// api.github.com (a P2a kötésének hosztja); a kapcsolat a validált 127.0.0.1-re megy, a tanúsítványt a teszt-CA `localhost`
// nevére ellenőrizzük (`tlsName`).
import { randomBytes } from 'node:crypto';
import { makeWorld, seal, issue, signAs, M } from '../p2a/world.js';
import { pem } from '../p2a/net.js';
import { startMock, json } from './mock-server.js';
import { Broker } from '../../src/broker/broker.js';
import { TransformRegistry } from '../../src/broker/transform.js';
import { targetScopeHash } from '../../src/issuer/activation.js';
import { activationEvidence } from '../../src/executor/receipt.js';

export const SECRET = 'ghs_P5A_test_secret_value_0001';
export const HOST = 'api.github.com';
export const PATH0 = '/repos/o/r/git/refs/heads/b0';
export const STATEMENT_PATH = '/.well-known/riftseal/statement';

export const transformMap = (o = {}) => M([
  ['transform_id', 'bt-github-rest'], ['transform_version', '1'], ['secret_query_fields', o.secretQuery ?? []],
  ['secret_header_fields', o.secretHeaders ?? ['authorization']], ['time_query_fields', o.timeQuery ?? []], ['time_header_fields', o.timeHeaders ?? []],
  ['hosts', o.hosts ?? [HOST]],
]);

/** A P2a első kötésének kérése strukturált mezőkben (a httpBinding preimage-ével egyezik). */
export const bindingRequest = (i = 0) => ({ kind: 'http', scheme: 'https', host: HOST, method: 'PATCH', path: `/repos/o/r/git/refs/heads/b${i}`, query: [], contentType: 'application/json', body: { sha: String(i) } });

/** A megbízható szerver (MIP-DEF-18) aláírt állítása a kötésről. */
export function statement(w, packageDigest, { bindingIndex = 0, iat = w.now() + 60, observed = false, signer = 'def18', name = 'def18-test' } = {}) {
  return signAs(w.K[signer], 'server-statement', M([[1, name], [6, iat], ['package_digest', packageDigest], ['binding_index', bindingIndex], ['transition_observed', observed]]));
}

/**
 * @param o { world: makeWorld-opciók, kind, idempotency, transform, routes: (req, bw) => válasz | undefined, statement: (req, bw) => COSE | null,
 *   broker: Broker-opciók felülírása, targets: további célok }
 */
export async function brokerWorld(o = {}) {
  const w = o.worldInstance ?? makeWorld(o.world ?? {}); // a TPM-világ (tpmWorld) is átadható
  const bw = { w, resolveCalls: 0, vaultReads: 0, executed: [] };
  bw.mock = await startMock((req) => {
    const custom = o.routes?.(req, bw);
    if (custom !== undefined) return custom;
    if (req.target.startsWith(STATEMENT_PATH)) {
      const st = o.statement ? o.statement(req, bw) : null;
      return st ? { status: 200, headers: [['content-type', 'application/cose']], body: Buffer.from(st) } : json(404, {});
    }
    if (req.target.startsWith('/readback')) return json(200, { found: true });
    bw.executed.push(req);
    return json(200, { ref: 'refs/heads/b0', object: { sha: '0' } });
  });
  bw.resolveIp = o.resolveIp ?? (() => '127.0.0.1');
  bw.targets = {
    [HOST]: { ips: ['127.0.0.1'], port: bw.mock.port, kind: o.kind ?? 'provider', idempotency: o.idempotency ?? true, trustedServer: 'def18-test', statementPath: STATEMENT_PATH, tlsName: 'localhost', ...(o.target ?? {}) },
    ...(o.targets?.(bw) ?? {}),
  };
  bw.broker = new Broker({
    aud: 'executor:exec-test-1', issuerKey: w.K.issuer.publicKey, executorKeys: [{ kid: w.K.executor.kid, key: w.K.executor.publicKey }],
    policy: w.iss.policy.payload, transforms: new TransformRegistry([o.transform ?? transformMap()]),
    vault: { value: (ref, kind, name) => { bw.vaultReads += 1; return name === 'authorization' ? `Bearer ${SECRET}` : `${SECRET}-${name}`; } },
    targets: bw.targets, resolve: async (h) => { bw.resolveCalls += 1; return bw.resolveIp(h, bw.resolveCalls); }, ca: pem('ca.cert.pem'), now: w.now,
    ...(o.broker ?? {}),
  });
  bw.close = () => bw.mock.close();
  return bw;
}

/** Aktiválási bizonyíték a végrehajtói kulccsal (vagy a megadottal) a világ fogyasztási pontjára. */
export function evidenceFor(w, permit, { key = w.K.executor.privateKey, cp = w.cp } = {}) {
  return activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: w.now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: cp.id, targetScopeHash: targetScopeHash(cp.targetScope), nonce: new Uint8Array(randomBytes(16)),
  }, key);
}

/** Permit → broker-előkészítés → fogyasztás a brokerrel mint hatással. */
export async function dispatch(bw, { sealed, permit, request = bindingRequest(), cp = bw.w.cp, prepare = {}, targetKind } = {}) {
  const w = bw.w;
  const s = sealed ?? seal(w);
  const p = permit ?? issue(w, s);
  const evidence = evidenceFor(w, p, { cp });
  const prep = await bw.broker.prepare({ permitBytes: p.bytes, evidence, pkg: s.pkg, request, ...prepare });
  const result = await cp.consume({
    permitBytes: p.bytes, permit: p.payload, evidence, targetScopeHash: targetScopeHash(cp.targetScope), targetKind: targetKind ?? (bw.targets[request.host].kind === 'atomic' ? 'atomic' : 'provider'),
    effect: () => bw.broker.send(prep, { ledger: cp.store }),
  });
  return { s, p, evidence, prep, result };
}
