// World for the P5a broker tests: the P2a world (issuer, software store, consumption point), the broker with the test transform
// and the test secret, and a mock target server under the test CA that logs the received bytes. The logical target host is
// api.github.com (the host of the P2a binding); the connection goes to the validated 127.0.0.1, the certificate is checked
// against the test CA name `localhost` (`tlsName`). audit-8 (3, M18b): a frame goes only to the port its authority names, so the
// requests and the bindings of the world name the mock's port (`bw.request`, `w.httpAuthority`).
import { randomBytes } from 'node:crypto';
import { makeWorld, seal, issue, signAs, M } from '../p2a/world.js';
import { pem } from '../p2a/net.js';
import { startMock, json } from './mock-server.js';
import { Broker } from '../../src/broker/broker.js';
import { hostAuthority } from '../../src/broker/canonical.js';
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

/** The request of the first P2a binding in structured fields (matches the httpBinding preimage); `port`: the port its authority names. */
export const bindingRequest = (i = 0, port = undefined) => ({ kind: 'http', scheme: 'https', host: HOST, ...(port === undefined ? {} : { port }), method: 'PATCH', path: `/repos/o/r/git/refs/heads/b${i}`, query: [], contentType: 'application/json', body: { sha: String(i) } });

/** The signed statement of the trusted server (MIP-DEF-18) about the binding. */
export function statement(w, packageDigest, { bindingIndex = 0, iat = w.now() + 60, observed = false, signer = 'def18', name = 'def18-test' } = {}) {
  return signAs(w.K[signer], 'server-statement', M([[1, name], [6, iat], ['package_digest', packageDigest], ['binding_index', bindingIndex], ['transition_observed', observed]]));
}

/**
 * @param o { world: makeWorld options, kind, idempotency, transform, routes: (req, bw) => response | undefined, statement: (req, bw) => COSE | null,
 *   broker: Broker option overrides, targets: additional targets }
 */
export async function brokerWorld(o = {}) {
  const w = o.worldInstance ?? makeWorld(o.world ?? {}); // the TPM world (tpmWorld) can also be passed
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
  // audit-8 (3): the world's HTTP bindings and requests name the mock's port (seal reads w.httpAuthority)
  w.httpAuthority = hostAuthority('https', HOST, bw.mock.port);
  bw.request = (i = 0) => bindingRequest(i, bw.mock.port);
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

/** Activation evidence with the executor key (or the given one) for the world consumption point. */
export function evidenceFor(w, permit, { key = w.K.executor.privateKey, cp = w.cp } = {}) {
  return activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: w.now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: cp.id, targetScopeHash: targetScopeHash(cp.targetScope), nonce: new Uint8Array(randomBytes(16)),
  }, key);
}

/** Permit → broker prepare → consumption with the broker as the effect. */
export async function dispatch(bw, { sealed, permit, request = bw.request(), cp = bw.w.cp, prepare = {}, targetKind } = {}) {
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
