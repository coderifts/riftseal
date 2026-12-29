// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-5, MIP-FORGE-7): `riftseal-gitea init` and `riftseal-gitea check`.
// init --gitea-dir <dir> --server <https URL> --repo <owner>/<repo> --token-file <path> --tls-key <pem> --listen 127.0.0.1:<port>
//   [--branch <name>]: a new gate directory (0700) with gitea-config.json (the token file's path, never the token), the server's pinned
//   key or certificate (gitea-server.pem), a fresh webhook secret (.coderifts/keys/gitea-webhook.secret, 0600, not printed), the key
//   and certificate material of the hook gate's layout (src/hook/init.js: the issuer's Ed25519 key, the executor's P-256 key, the local
//   CA's issuer endpoint certificate, the approver's client certificate, the gate's agent certificate, the approver page's
//   certificate) and approver.env. The owner's objects are not written (MIP-DIV-21).
// check --gitea-dir <dir> [--live]: one PASS / FAIL / SKIP line per step (the self-test's form), then a SUMMARY; exit 0 without a FAIL:
//   (a) config   gitea-config.json is valid
//   (b) tls      the server answers on the pinned TLS key
//   (c) token    GET /user with the token: the bot user's login
//   (d) repo     GET the repository: Repository.id and its clone_url is the configured repository URL
//   (e) protect  the protected branch's protection: enable_status_check, the context "riftseal", block_admin_merge_override true
//   (f) webhook  an active webhook of the repository sends to the gate's listen address
//   (g) inventory the writer inventory reads (its writers named)
//   (h) live     with --live: SKIP in this release (no pull request is opened by the check)
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { writeSynced } from '../../durable-file.js';
import { approverPageCertificate, caCertificate, clientCertificate, ed25519, p256, privatePem, serverCertificate } from '../../provision/material.js';
import { APPROVER_RP_ID, APPROVER_SPIFFE, PAGE_VALIDITY } from '../../provision/approver-step.js';
import { approverEnv } from '../../hook/init.js';
import { GiteaClient, httpOf, spkiOf } from './client.js';
import { readInventory } from './inventory.js';
import { GITEA_CONFIG_FILE, GITEA_CONFIG_FORMAT, GITEA_FILES, protectionIssue, readGiteaConfig, repoUrlOf } from './runner.js';
import { canonicalRepoUrl } from '../../git-hook/scope.js';
import { WEBHOOK_PATH } from './webhook.js';

export const GITEA_INIT_PORTS = Object.freeze({ page: 8449, agent: 8450, issuer: 8451 });
export const GITEA_WORKLOAD = 'spiffe://riftseal.com/workload/gitea-gate';
export const GITEA_AUD = 'riftseal:cp-gitea-1';
/** gitea-gate-2: the docs section of the Gitea side (the protection, the context, the bot's token and its scopes, the webhook). */
export const GITEA_SIDE_DOC = 'docs/gitea-gate.md#the-gitea-side';
export const CHECK_STEPS = Object.freeze(['(a) config', '(b) tls', '(c) token', '(d) repo', '(e) protect', '(f) webhook', '(g) inventory', '(h) live']);

export class GiteaInitError extends Error {
  constructor(message) { super(message); this.name = 'GiteaInitError'; }
}

/** @param o { giteaDir, server, repo (owner/repo), tokenFile, tlsKey (PEM path), listen, branch, now, out } @returns { config, written } */
export function initGiteaDir(o) {
  const dir = resolve(o.giteaDir);
  if (existsSync(dir)) throw new GiteaInitError(`${dir} exists: init does not write over a gate directory`);
  if (!existsSync(dirname(dir))) throw new GiteaInitError(`${dirname(dir)} does not exist`);
  const [owner, repo, ...rest] = String(o.repo ?? '').split('/');
  if (!owner || !repo || rest.length) throw new GiteaInitError('--repo is <owner>/<repo>');
  if (!isAbsolute(o.tokenFile ?? '') || !existsSync(o.tokenFile)) throw new GiteaInitError('--token-file is the absolute path of an existing file (the bot user\'s token; init does not read or copy it)');
  let pem;
  try { pem = readFileSync(o.tlsKey, 'utf8'); spkiOf(pem); } catch { throw new GiteaInitError('--tls-key is a PEM public key or certificate of the Gitea server (its pinned TLS key, MIP-OBJ-40)'); }
  const ports = { ...GITEA_INIT_PORTS, ...(o.ports ?? {}) };
  const rpId = o.rpId ?? APPROVER_RP_ID;
  const config = {
    format: GITEA_CONFIG_FORMAT, workload_id: GITEA_WORKLOAD, aud: GITEA_AUD, server: o.server, owner, repo, branch: o.branch ?? 'main',
    token_file: o.tokenFile, listen: o.listen, approver: { port: ports.agent, rp_id: rpId, origin: `https://${rpId}:${ports.page}` }, issuer_listen: `127.0.0.1:${ports.issuer}`, profile: 'team',
  };
  mkdirSync(dir, { mode: 0o700 });
  mkdirSync(join(dir, dirname(GITEA_FILES.issuerKey)), { recursive: true, mode: 0o700 });
  const written = [];
  const put = (rel, data, mode = 0o600) => { writeSynced(join(dir, rel), data, mode); written.push(rel); };
  const now = o.now();
  const ca = p256(); const tls = p256(); const approverClient = p256(); const agent = p256(); const page = p256();
  put(GITEA_CONFIG_FILE, `${JSON.stringify(config, null, 2)}\n`);
  readGiteaConfig(dir);
  put(GITEA_FILES.serverKey, pem, 0o644);
  put(GITEA_FILES.webhookSecret, `${randomBytes(32).toString('hex')}\n`);
  put(GITEA_FILES.issuerKey, privatePem(ed25519().privateKey));
  put(GITEA_FILES.executorKey, privatePem(p256().privateKey));
  put(GITEA_FILES.issuerClientCa, caCertificate(ca.material, now), 0o644);
  put(GITEA_FILES.issuerTlsKey, privatePem(tls.privateKey));
  put(GITEA_FILES.issuerTlsCert, serverCertificate(ca.material, tls.material, [{ ip: '127.0.0.1' }, { dns: 'localhost' }], now), 0o644);
  put(GITEA_FILES.approverClientKey, privatePem(approverClient.privateKey));
  put(GITEA_FILES.approverClientCert, clientCertificate(ca.material, approverClient.material, APPROVER_SPIFFE, now), 0o644);
  put(GITEA_FILES.agentKey, privatePem(agent.privateKey));
  put(GITEA_FILES.agentCert, clientCertificate(ca.material, agent.material, GITEA_WORKLOAD, now), 0o644);
  put(GITEA_FILES.approverTlsKey, privatePem(page.privateKey));
  put(GITEA_FILES.approverTlsCert, approverPageCertificate(page.material, rpId, now, PAGE_VALIDITY), 0o644);
  put(GITEA_FILES.approverEnv, approverEnv({ rpId, ports, profile: 'team' }));
  o.out(`gate directory: ${dir} (0700): ${owner}/${repo} branch ${config.branch} on ${o.server}, workload ${GITEA_WORKLOAD}, aud ${GITEA_AUD}\n`);
  o.out(`written: ${written.join(', ')} (the local CA's key is not kept; the token is not read or copied)\n`);
  o.out([
    'not written: the owner\'s objects (MIP-DIV-21). The owner signs, into the gate directory: policy.cose and mandate.cose (scope.repo',
    `  ${repoUrlOf(config)}, scope.branch ${config.branch}, scope.workloads holding ${GITEA_WORKLOAD}, git/3 on the signed translator list),`,
    '  mandate-history.cose and owner-public.pem; after the first serve, store-reattestation.cose over the counter_id and chain_id it prints.',
    `In Gitea: a webhook of type gitea to http://${o.listen}${WEBHOOK_PATH} with the events pull_request and push and the secret in ${join(dir, GITEA_FILES.webhookSecret)};`,
    `  the branch protection of ${config.branch} with Enable Status Check, the pattern riftseal, and the admins' bypass removed.`,
    '',
  ].join('\n'));
  return { giteaDir: dir, config, written };
}

/** @param o { giteaDir, live, out, transport (a test's) } @returns { rows, exitCode } */
export async function runGiteaCheck(o) {
  const rows = [];
  const word = (pass) => (pass === 'skip' ? 'SKIP' : pass ? 'PASS' : 'FAIL');
  // gitea-gate-2: a FAIL of the Gitea side (the token, the protection and its context, the webhook, or a read the token's scopes do
  // not allow: HTTP 401 or 403) names the section of the docs that sets it up
  const sideStep = new Set([CHECK_STEPS[2], CHECK_STEPS[4], CHECK_STEPS[5]]);
  const pointer = (step, pass, detail) => (pass === false && (sideStep.has(step) || /HTTP 40[13]\b/.test(detail)) ? `${detail} (see ${GITEA_SIDE_DOC})` : detail);
  const row = (step, pass, text) => { const detail = pointer(step, pass, text); rows.push({ step, pass, detail }); o.out(`${word(pass)} ${step}: ${detail}\n`); };
  let config = null; let client = null; let bot = null;
  try {
    config = readGiteaConfig(o.giteaDir);
    const token = readFileSync(config.token_file, 'utf8').trim();
    const spki = spkiOf(readFileSync(join(o.giteaDir, GITEA_FILES.serverKey), 'utf8'));
    client = new GiteaClient({ base: config.server, token, spki, owner: config.owner, repo: config.repo, transport: o.transport });
    row(CHECK_STEPS[0], true, `${config.owner}/${config.repo} branch ${config.branch} on ${config.server}, listen ${config.listen}`);
  } catch (e) { row(CHECK_STEPS[0], false, e.message); }
  const skipAll = (from, why) => { for (const s of CHECK_STEPS.slice(from)) if (!rows.some((r) => r.step === s)) row(s, false, why); };
  if (!client) skipAll(1, 'no valid configuration, token file or pinned key');
  else {
    const u = await client.call('GET', '/user');
    if (u.status === null) { row(CHECK_STEPS[1], false, u.error); skipAll(2, 'the server does not answer on the pinned key'); } else {
      row(CHECK_STEPS[1], true, `${config.server} answers on the pinned TLS key`);
      bot = u.status === 200 && typeof u.body?.login === 'string' ? u.body.login : null;
      row(CHECK_STEPS[2], Boolean(bot), bot ? `the token is the user ${bot}` : `GET /user: ${httpOf(u)}`);
      try {
        const repo = await client.repository();
        const same = canonicalRepoUrl(repo.clone_url ?? '') === repoUrlOf(config);
        row(CHECK_STEPS[3], Number.isSafeInteger(repo.id) && same, `Repository.id ${repo.id}, clone_url ${repo.clone_url}${same ? '' : `, not ${repoUrlOf(config)}`}`);
      } catch (e) { row(CHECK_STEPS[3], false, e.message); }
      try {
        const p = await client.protectionOrNull(config.branch);
        const why = protectionIssue(p, config.branch) ?? (p.block_admin_merge_override === true ? null : `block_admin_merge_override is ${JSON.stringify(p.block_admin_merge_override)}: the repository admins merge without the status, and the receipts carry no INVENTORY_CLEAN`);
        row(CHECK_STEPS[4], why === null, why ?? `${config.branch}: enable_status_check, the context riftseal, block_admin_merge_override true`);
      } catch (e) { row(CHECK_STEPS[4], false, e.message); }
      try {
        const want = `http://${config.listen}${WEBHOOK_PATH}`;
        const hit = (await client.hooks()).find((h) => h?.active === true && h?.config?.url === want);
        const events = hit?.events ?? [];
        row(CHECK_STEPS[5], Boolean(hit) && ['pull_request', 'push'].every((e) => events.includes(e)), hit ? `the webhook ${hit.id} sends ${events.join(', ')} to ${want}` : `no active webhook sends to ${want}`);
      } catch (e) { row(CHECK_STEPS[5], false, e.message); }
      const inv = await readInventory(client, { branch: config.branch, botLogin: bot });
      row(CHECK_STEPS[6], inv.state === 'clean', inv.state === 'clean' ? `${inv.writers.length} writer(s) outside the executor${inv.writers.length ? `: ${inv.writers.join(', ')} (no INVENTORY_CLEAN)` : ''}` : `the inventory cannot be read (${inv.error}): unknown`);
    }
  }
  row(CHECK_STEPS[7], 'skip', o.live ? 'no pull request is opened by the check in this release' : 'no --live');
  const failed = rows.some((x) => x.pass === false);
  o.out(['', 'SUMMARY', ...CHECK_STEPS.map((s) => `${word(rows.find((x) => x.step === s)?.pass ?? 'skip')} ${s}`), ''].join('\n'));
  return { rows, exitCode: failed ? 1 : 0 };
}
