// The provisioned machine of the P5a/P5c tests: the P4a files that a real machine already has (the four App keys, the webhook secret,
// optionally the webhook TLS pair), the provisioning and the runner command code against the P3 mock world.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { runProvisionCli } from '../../src/provision/cli.js';
import { runAgentCli } from '../../src/provision/agent-cli.js';
import { ENV_FILE } from '../../src/provision/steps.js';
import { runCli } from '../../src/issuer/github/cli.js';
import { APP_NAMES } from '../../src/issuer/github/config.js';
const APPROVER_RP = 'approve.riftseal.invalid';
import { signP256, scalarFromJwk } from '../../src/fixtures/ecdsa-p256.js';
import { SCOPE, WEBHOOK_SECRET, HOOK_SPIFFE } from '../p3/github-world.js';
import { SPIFFE } from '../p2a/world.js';
import { pem } from '../p3/github-mock.js';

const UID = process.getuid();
export const OWNER_TOKEN = 'gho_owner_test_token_for_the_mock';
// m23-ports: the common port helper (test/free-port.js); the approver's two ports also free on ::1, where it listens as well
import { freePort } from '../free-port.js';

export { freePort };

/**
 * A software WebAuthn credential in the form of the conformance test authenticator (P-256, RFC 6979 signatures); installer-1b: its
 * entry names the RP ID it is registered for, as an enrollment entry does (the sign step refuses an entry without it).
 */
export function credential(role, rpId = APPROVER_RP) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const d = scalarFromJwk(privateKey.export({ format: 'jwk' }));
  const id = randomBytes(16).toString('hex');
  return {
    role, signRaw: (m) => signP256(d, m), webauthn: { credential_id_hex: id },
    entry: { role, credential_id_hex: id, aaguid_hex: randomBytes(16).toString('hex'), public_key_pem: createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }), rp_id: rpId },
  };
}

/**
 * The machine before provisioning: the existing P4a files (the four App keys, the webhook TLS pair and secret: "adopt existing"),
 * an agent working directory, a place for the owner key outside the base, the approvers' credentials file, the P4a environment.
 */
// approver-3c: the user trust setting of the page certificate as `plutil -extract trustList.<SHA-1>.trustSettings xml1 -o -` printed
// it on 2026-11-21 (the unrestricted setting); the restricted one adds the policy string as `add-trusted-cert -s <name>` writes it
const plistOf = (restricted) => ['<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
  '<plist version="1.0">', '<array>', '\t<dict>', '\t\t<key>kSecTrustSettingsPolicy</key>', '\t\t<data>', '\t\tKoZIhvdjZAED', '\t\t</data>',
  '\t\t<key>kSecTrustSettingsPolicyName</key>', '\t\t<string>sslServer</string>',
  ...(restricted ? ['\t\t<key>kSecTrustSettingsPolicyString</key>', '\t\t<string>approve.riftseal.invalid</string>'] : []),
  '\t</dict>', '</array>', '</plist>', ''].join('\n');

/**
 * The macOS trust commands as a seam: `security verify-cert` (trusted or not), `security trust-settings-export`, and `plutil` with
 * the user trust setting of the certificate (`setting`: 'unrestricted', 'restricted' or 'none'); `calls` records the argv.
 */
export function macTrustExec({ trusted = true, setting = 'unrestricted', calls = null } = {}) {
  return (cmd, args = []) => {
    calls?.push([cmd, ...args]);
    if (cmd === 'security' && args[0] === 'verify-cert') {
      return trusted ? { status: 0, stdout: '...certificate verification successful.\n', stderr: '' } : { status: 1, stdout: '---\nCert Verify Result: CSSMERR_TP_NOT_TRUSTED\n', stderr: '' };
    }
    if (cmd === 'security' && args[0] === 'trust-settings-export') return { status: 0, stdout: '...Trust Settings exported successfully.\n', stderr: '' };
    if (cmd === 'plutil') {
      return setting === 'none'
        ? { status: 1, stdout: '', stderr: `${args.at(-1)}: Could not extract value, error: No value at that key path or invalid key path: ${args[1]}\n` }
        : { status: 0, stdout: plistOf(setting === 'restricted'), stderr: '' };
    }
    return { status: 1, stdout: '', stderr: '' };
  };
}

export async function machine(gw, { webhook = true, approval = null } = {}) {
  const baseDir = mkdtempSync(join(tmpdir(), 'rs-provision-'));
  const ownerDir = mkdtempSync(join(tmpdir(), 'rs-owner-'));
  const agentWork = mkdtempSync(join(tmpdir(), 'rs-agentwork-'));
  const agentHome = mkdtempSync(join(tmpdir(), 'rs-agenthome-'));
  const keys = join(baseDir, '.coderifts', 'keys');
  mkdirSync(keys, { recursive: true, mode: 0o700 }); mkdirSync(join(baseDir, 'secrets'));
  const put = (path, data, mode) => { writeFileSync(path, data); chmodSync(path, mode); };
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) put(join(keys, `github-app-${n}.pem`), gw.apps[n].privateKey.export({ type: 'pkcs8', format: 'pem' }), 0o600);
  if (webhook) {
    put(join(keys, 'github-webhook.key.pem'), pem('server.key.pem'), 0o600);
    put(join(keys, 'github-webhook.cert.pem'), pem('server.cert.pem'), 0o644);
  }
  put(join(baseDir, 'secrets/webhook-secret'), `${WEBHOOK_SECRET}\n`, 0o600);
  const rp = approval?.rpId ?? APPROVER_RP;
  const creds = { approver1: credential('approver', rp), approver2: credential('approver', rp), owner: credential('owner', rp) };
  writeFileSync(join(baseDir, 'credentials.json'), JSON.stringify(Object.values(creds).map((c) => c.entry)));
  // live-7: the check App delivers to the webhook listen address itself (no tunnel in a test); the env step reads it from the App
  const hookPort = await freePort();
  gw.mock.hookUrls = new Map([[gw.apps.check.appId, `https://127.0.0.1:${hookPort}/webhook`]]);
  const env = {
    RIFTSEAL_GITHUB_ORG: SCOPE.org, RIFTSEAL_GITHUB_REPOSITORY: `${SCOPE.owner}/${SCOPE.repo}`, RIFTSEAL_GITHUB_REPOSITORY_ID: String(SCOPE.repositoryId),
    RIFTSEAL_GITHUB_REF: SCOPE.ref, RIFTSEAL_GITHUB_CHAIN_REPOSITORY: `${SCOPE.chain.owner}/${SCOPE.chain.repo}`, RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: String(SCOPE.chain.repositoryId),
    RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin', RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: `127.0.0.1:${hookPort}`,
    RIFTSEAL_GITHUB_AGENT_WORKDIRS: agentWork, RIFTSEAL_WORKLOAD_ID: HOOK_SPIFFE, RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${await freePort()}`,
    // installer-2: no extra names for the issuer certificate (a loopback deployment, the question's default)
    RIFTSEAL_ISSUER_SAN: '',
    // path-scope-1 (MIP-PROTO-48): the whole tree; a test narrows it
    RIFTSEAL_VISIBLE_PATHS: '/',
    // approver-3: the D2 origin and RP ID (the approver step issues the page certificate for them), on free ports; approver-3b:
    // the operator's names (the environment file carries the RIFTSEAL_RUNTIME_ ones)
    RIFTSEAL_APPROVAL_ORIGIN: approval?.origin ?? `https://${APPROVER_RP}:${await freePort({ ipv6: true })}`, RIFTSEAL_RP_ID: approval?.rpId ?? APPROVER_RP,
    RIFTSEAL_APPROVER_AGENT_PORT: String(await freePort({ ipv6: true })),
    // U-188: the owner's own GitHub token for `provision writers` (a user token of the mock; the test never runs `gh auth token`)
    GH_TOKEN: OWNER_TOKEN,
  };
  gw.mock.addUserToken(OWNER_TOKEN, { login: 'owner-admin', permissions: { metadata: 'read', organization_administration: 'read' } });
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gw.apps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gw.apps[n].installationId) });
  // approver-3: the simulated hosts file (both lines), the injected lookup and the trust command seam (no real OS call in a test)
  const hostsFile = join(ownerDir, 'hosts');
  writeFileSync(hostsFile, `127.0.0.1 localhost\n127.0.0.1 ${APPROVER_RP}\n::1 ${APPROVER_RP}\n`);
  const seams = {
    hosts: { file: hostsFile, lookup: async (n) => (readFileSync(hostsFile, 'utf8').includes(` ${n}`) ? [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }] : []) },
    platform: 'darwin',
    exec: macTrustExec(),
  };
  const m = {
    seams, hostsFile, now: gw.now,
    baseDir, ownerKey: join(ownerDir, 'owner-signing.pem'), agentHome, env, creds, runtimeDir: join(baseDir, 'runtime'),
    cleanup: () => { for (const d of [baseDir, ownerDir, agentWork, agentHome]) rmSync(d, { recursive: true, force: true }); },
  };
  return m;
}

export class Interrupted extends Error {}

/** One run of the provisioning command code; the answers are given by question, an unexpected question fails the test. */
export async function provision(gw, m, args, { answers = {}, faults = null, exec = undefined } = {}) {
  let out = ''; let err = ''; const asked = [];
  const ask = async (q) => {
    asked.push(q);
    const hit = Object.entries(answers).find(([re]) => new RegExp(re).test(q));
    if (!hit) throw new Error(`unexpected question: ${q}`);
    return typeof hit[1] === 'function' ? hit[1](q) : hit[1]; // a function answer plays the operator (e.g. runs the hosts command)
  };
  // an interrupted run: the injected fault throws out of the step at the named point, as a killed process would stop there
  const injected = faults ? { at: (point) => { if (point === faults.crashAt) throw new Interrupted(point); } } : null;
  let code;
  try {
    code = await runProvisionCli(args, { baseDir: m.baseDir, env: m.env, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, ask, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: pem('ca.cert.pem') }, faults: injected, ...(m.seams ?? {}), ...(exec ? { exec } : {}) });
  } catch (e) {
    if (!(e instanceof Interrupted)) throw e;
    code = 'interrupted';
  }
  return { code, out, err, asked };
}

/**
 * audit-3 (H10): the owner's invitation (riftseal-provision agent invite, on the provisioning's clock), then the agent's enrollment
 * from it. @returns { pairing, request, invite (the invitation file), fingerprints: { owner, agent } }
 */
export async function enroll(m, spiffe = SPIFFE) {
  const invite = join(m.agentHome, 'invite.json');
  let iout = ''; let ierr = '';
  const ic = await runProvisionCli(['agent', 'invite', '--spiffe', spiffe, '--out', invite], { baseDir: m.baseDir, env: m.env, now: m.now, uid: UID, out: (t) => { iout += t; }, err: (t) => { ierr += t; }, ask: async (q) => { throw new Error(`unexpected question: ${q}`); } });
  assert.equal(ic, 0, ierr);
  let out = ''; let err = '';
  const code = await runAgentCli(['enroll', '--dir', m.agentHome, '--invite', invite], { baseDir: m.baseDir, out: (t) => { out += t; }, err: (t) => { err += t; } });
  assert.equal(code, 0, err);
  const fp = (t) => /invitation key: ([0-9a-f ]+) \(/.exec(t)?.[1];
  return { pairing: /pairing code: ([0-9]{6})/.exec(out)[1], request: join(m.agentHome, 'enroll-request.json'), invite, fingerprints: { owner: fp(iout), agent: fp(out) } };
}

/** The environment file as the operator sources it. */
export const envFile = (m) => Object.fromEntries(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').split('\n').filter((l) => l && !l.startsWith('#')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

export async function runner(gw, m, args, env, session = async () => {}, { webhookCa = pem('ca.cert.pem') } = {}) {
  let out = ''; let err = '';
  let release; const stop = new Promise((r) => { release = r; });
  let sessionError = null;
  const code = await runCli(args, {
    env, baseDir: m.baseDir, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, stop,
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa }, platform: m.seams?.platform, exec: m.seams?.exec,
    // hotfix-011: the trusted clock of the mock world (the world's time, the 120 ms bound of before); m.clock replaces it
    clock: m.clock !== undefined ? m.clock : { read: () => ({ now: gw.now(), timeErrorBound: 120 }) },
    onListening: (svc) => {
      gw.mock.webhook = { url: `https://127.0.0.1:${svc.address.port}/webhook`, secret: WEBHOOK_SECRET, ca: webhookCa };
      session(svc).catch((e) => { sessionError = e; }).finally(() => release());
    },
  });
  if (sessionError) throw sessionError;
  return { code, out, err };
}

/**
 * hygiene-1 (MIP-DIV-21): a provisioning journal for a hand-built deployment whose owner signing key is recorded as removed (the
 * preflight's owner-key line reads it); the key path does not exist.
 */
export function ownerKeyRemovedJournal(runtimeDir, keyPath = '/nonexistent/riftseal-test/owner-signing.pem', { issuerListen = null } = {}) {
  mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
  const journal = {
    format: 'riftseal-provision-journal/1', agents: [], answers: {},
    steps: { keys: { state: 'done', at: 0, result: { owner_key_path: keyPath, owner_fingerprint: 'test-owner-fingerprint' } } },
    owner_key_removed: { path: keyPath, fingerprint: 'test-owner-fingerprint', removed_at: 0 },
    // installer-2: the issuer endpoint's record the preflight's issuer-endpoint line compares the environment with
    ...(issuerListen ? { issuer: { listen: issuerListen, san: [], at: 0 } } : {}),
  };
  writeFileSync(join(runtimeDir, 'provision-journal.json'), `${JSON.stringify(journal, null, 2)}\n`, { mode: 0o600 });
}
