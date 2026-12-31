// gitea-gate-1 (MIP 1.2bd): the world of the Gitea gate tests, on the P2a world (test/p2a/world.js): the issuer in this process with
// the cp-gitea-1 consumption point (kind gitea_gate) on the software store, the Gitea mock (test/p3/gitea-mock.js) behind the client's
// transport, the gate (src/forge/gitea/service.js) with its pending file and receipt directory in a temporary directory, and the
// in-process approver of the hook gate's tests (test/p9/hook-world.js fakeApprover: it renders the binding with the pinned git/3
// and signs the approvals with the world's approver keys). The policy pins git/3; the mandate's scope.repo is the repository's URL.
import { mkdtempSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { selfHostedScope } from '../../src/git-hook/scope.js';
import { GiteaClient } from '../../src/forge/gitea/client.js';
import { GiteaGate, GITEA_PENDING_FILE, GITEA_POINT_ID } from '../../src/forge/gitea/service.js';
import { PERMIT_MAX_TTL } from '../../src/issuer/constants.js';
import { GIT_XLT } from '../../src/forge/core.js';
import { translatorDigest } from '../../src/xlt/registry.js';
import { makeWorld, consumptionPoint, scopeMandate, M, SPIFFE } from '../p2a/world.js';
import { fakeApprover } from '../p9/hook-world.js';
import { GiteaMock } from './gitea-mock.js';

export const REPO_URL = 'https://gitea.test/o/r';
export const BOT_TOKEN = 'bot-token-0123456789';
export const SECRET = 'webhook-secret-0123456789abcdef';
/** The pinned key of the mock server (its bytes: the identity's input; the mock has no TLS). */
export const SERVER_KEY = new Uint8Array(Buffer.from('gitea.test pinned key (test)'));

/** @param o { approver (fakeApprover options), waitS, mock (GiteaMock options) } */
export function giteaWorld(o = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rsgt-')));
  const dir = join(home, 'gitea');
  mkdirSync(join(dir, 'store'), { recursive: true });
  const w = makeWorld({
    policy: (p) => { p.set('translator_digests', [...p.get('translator_digests'), translatorDigest(GIT_XLT)]); return p; },
    mandate: scopeMandate({ repo: REPO_URL, branch: 'main' }, o.mandate),
    config: { permitTtl: PERMIT_MAX_TTL, consumptionPoints: { [GITEA_POINT_ID]: { kind: 'gitea_gate', storeId: 'exec-store-1' } } },
  });
  const targetScope = selfHostedScope({ repoUrl: REPO_URL, identity: { tlsKey: SERVER_KEY }, ref: 'refs/heads/main' });
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: GITEA_POINT_ID, targetScope });
  const mock = new GiteaMock(o.mock);
  const client = new GiteaClient({ base: mock.url, token: BOT_TOKEN, owner: 'o', repo: 'r', transport: mock.transport() });
  const gw = { ...w, w, home, dir, cp, mock, client, targetScope, lines: [] };
  gw.approver = o.approverApi ?? fakeApprover(gw, o.approver);
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const options = {
    client, host: 'gitea.test', owner: 'o', repo: 'r', branch: 'main', repositoryId: mock.repositoryId, botLogin: 'riftseal-bot', targetScope,
    iss: w.iss, cp, executorKey: w.K.executor.privateKey, executorKid: w.K.executor.kid, workloadId: SPIFFE, approver: gw.approver,
    file: join(dir, 'store', GITEA_PENDING_FILE), receiptDir: join(dir, 'receipts'), waitS: o.waitS ?? 3600, ...(o.observeWindowS ? { observeWindowS: o.observeWindowS } : {}), now: w.now,
    sleep: async (ms) => { w.clock.t += Math.max(1, Math.ceil(ms / 1000)); }, ownerPin: w.K.owner, issuerKey: w.K.issuer,
    policyBytes: w.policyBytes, mandateBytes: w.mandateBytes, mandateHistory: [hist], htmlBase: REPO_URL, log: (t) => gw.lines.push(t),
  };
  gw.gate = new GiteaGate(options);
  gw.restart = (over = {}) => { gw.gate.stop(); gw.gate = new GiteaGate({ ...options, ...over }); return gw.gate; };
  /** A pull_request event straight to the gate, then its decision settled. */
  gw.event = async (event, payload) => { const r = await gw.gate.webhook({ event, payload }); await gw.gate.settled(); return r; };
  gw.close = async () => { gw.gate.stop(); await gw.gate.settled(); rmSync(home, { recursive: true, force: true }); };
  return gw;
}
