// The approver step of `riftseal provision` (approver-3): what the approver service (bin/riftseal-approver.js) needs on the operator's
// machine, each part measured first and idempotent. The provisioning never raises its privileges: where root (or the user's own
// keychain) is needed, it prints the one-line command, waits for the operator and measures again; there is no silent fallback.
//   (a) hosts: approve.riftseal.invalid resolves to 127.0.0.1 and ::1 (the hosts file lines and a real lookup, a difference named);
//   (b) the page certificate: a self-signed leaf (not a CA) for the RP ID, EC P-256, 398 days (the browsers' upper bound), kept when
//       it is for the name, valid and matches its key, replaced with the reason otherwise;
//   (c) trust: the one-line command that marks the leaf trusted for this name only (macOS login keychain, Linux NSS for Chromium),
//       then the measurement where one exists; the result does not block the provisioning, the preflight says it;
//   (d) the service's client certificate from the deployment CA (SPIFFE URI SAN), as the agent approve step issues the agents';
//   (e) the environment variables come in the env step (approverVars), after the four files.
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { EXEC_TIMEOUT_MS, SECURITY_TIMEOUT_MS, timedOut, timedSpawn } from '../timed-exec.js';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { lookup as dnsLookup } from 'node:dns/promises';
import { join } from 'node:path';
import { APPROVER_FILES, originIssue } from '../approver/config.js';
import { ISSUER_TLS_PUBLIC } from '../issuer/github/runtime.js';
import { approverPageCertificate, clientCertificate, materialOf, p256, privatePem, sha256Hex } from './material.js';
import { ProvisionError } from './journal.js';

export const APPROVER_RP_ID = 'approve.riftseal.invalid';
export const APPROVER_ORIGIN = `https://${APPROVER_RP_ID}:8444`;
export const APPROVER_SPIFFE = 'spiffe://riftseal.com/workload/approver';
export const PAGE_VALIDITY = 398 * 86400;
export const HOSTS_FILE = '/etc/hosts';

// ---- (a) hosts ----

export const hostsLines = (rpId) => [`127.0.0.1 ${rpId}`, `::1 ${rpId}`];

/** The one-line command the operator runs: appends each line to the hosts file only when it is not there yet. */
export function hostsCommand(rpId, file = HOSTS_FILE) {
  return hostsLines(rpId).map((l) => `grep -qxF '${l}' ${file} || echo '${l}' | sudo tee -a ${file} >/dev/null`).join('; ');
}

/** The hosts file: whether a non-comment line maps 127.0.0.1 and ::1 to the name. */
export function parseHosts(text, rpId) {
  const has = { v4: false, v6: false };
  for (const raw of String(text).split('\n')) {
    const [addr, ...names] = raw.replace(/#.*/, '').trim().split(/\s+/);
    if (!names.map((n) => n.toLowerCase()).includes(rpId)) continue;
    if (addr === '127.0.0.1') has.v4 = true;
    if (addr === '::1') has.v6 = true;
  }
  return has;
}

/**
 * @param o { file (the hosts file path), lookup (async (name, { all: true }) => [{ address, family }]) } @returns { file { v4, v6 },
 *   resolved { v4, v6, addresses }, ok (the lookup resolves the name to both), difference (null or the English sentence) }
 */
export async function measureHosts(rpId, { file = HOSTS_FILE, lookup = dnsLookup } = {}) {
  let text = '';
  try { text = readFileSync(file, 'utf8'); } catch { text = ''; }
  const f = parseHosts(text, rpId);
  let addresses = [];
  try { addresses = (await lookup(rpId, { all: true })).map((a) => a.address); } catch { addresses = []; }
  const resolved = { v4: addresses.includes('127.0.0.1'), v6: addresses.includes('::1'), addresses };
  const ok = resolved.v4 && resolved.v6;
  let difference = null;
  if ((f.v4 && f.v6) !== ok) {
    difference = ok
      ? `the lookup resolves ${rpId} to 127.0.0.1 and ::1, but ${file} does not carry both lines (another resolver answers)`
      : `${file} carries the lines, but the lookup of ${rpId} gives ${addresses.join(', ') || 'no address'} (a resolver cache, or another hosts file in use)`;
  }
  return { file: f, resolved, ok, difference };
}

// ---- (b) the page certificate ----

/** Why the page certificate cannot stay (null: it can): the name, a CA, the validity, the key. */
export function pageCertIssue({ certPem, keyPem, rpId, now }) {
  let cert;
  try { cert = new X509Certificate(certPem); } catch { return 'it is not a readable certificate'; }
  const names = (cert.subjectAltName ?? '').split(', ').filter((n) => n.startsWith('DNS:')).map((n) => n.slice(4).toLowerCase());
  if (!names.includes(rpId)) return `it is not for ${rpId} (its DNS names: ${names.join(', ') || 'none'})`;
  if (cert.ca) return 'it is a CA certificate; the approver page uses a leaf, not a CA';
  const t = now * 1000;
  if (t < Date.parse(cert.validFrom) || t > Date.parse(cert.validTo)) return `it is not valid now (valid ${cert.validFrom} to ${cert.validTo})`;
  let key;
  try { key = createPrivateKey(keyPem); } catch { return 'its key file is not a readable private key'; }
  if (!cert.checkPrivateKey(key)) return 'the key file is not the key of this certificate';
  return null;
}

// ---- (c) trust ----

const LOGIN_KEYCHAIN = '"$HOME/Library/Keychains/login.keychain-db"';

/**
 * Why the macOS command has no host-name restriction (`-s`), as the step and the README say it (approver-3c).
 * @param rpId the only DNS name of the page certificate
 */
export const UNRESTRICTED_REASON = (rpId) => `no host-name restriction (-s): the certificate is CA:false and its only SAN is ${rpId}, so the trust does not reach another name, and Chrome does not take a host-name-restricted trust setting (measured 2026-11-21)`;

/**
 * live-7: the NSS shared DB Chromium uses on Linux, measured (Chromium docs/linux/cert_management.md: since M146 the default is
 * $HOME/.local/share/pki/nssdb; an existing $HOME/.pki/nssdb is used instead). @param o { home, exists } (tests: the home and the
 * existence measurement) @returns { dir (absolute), shown (as the command prints it), why, exists }
 */
export function nssDb({ home = process.env.HOME ?? '', exists = existsSync } = {}) {
  const legacy = join(home, '.pki', 'nssdb');
  if (exists(legacy)) return { dir: legacy, shown: '$HOME/.pki/nssdb', why: 'the existing $HOME/.pki/nssdb, which Chromium keeps using', exists: true };
  const dir = join(home, '.local', 'share', 'pki', 'nssdb');
  return { dir, shown: '$HOME/.local/share/pki/nssdb', why: 'the default of Chromium since M146', exists: exists(dir) };
}

/**
 * The one-line command that marks the leaf trusted, by OS; `note` is what the command does not cover. On macOS the trust setting
 * has no host-name restriction (approver-3c, measured: Chrome ignored the `-s` setting that Safari took; Chromium's TrustStoreMac
 * skips a trust setting with kSecTrustSettingsPolicyString); `replace` removes a restricted setting first and adds the unrestricted one.
 */
export function trustCommand(platform, certPath, rpId, { nss = null } = {}) {
  if (platform === 'darwin') {
    const add = `security add-trusted-cert -r trustRoot -p ssl -k ${LOGIN_KEYCHAIN} '${certPath}'`;
    return { command: add, replace: `security remove-trusted-cert '${certPath}' && ${add}`, note: `the login keychain of this user, no sudo; macOS asks for the user password; ${UNRESTRICTED_REASON(rpId)}` };
  }
  if (platform === 'linux') {
    const db = nss ?? nssDb();
    const missing = db.exists ? '' : '; it does not exist yet: start Chromium or Chrome once to create it';
    return { command: `certutil -d sql:${db.shown} -A -t "P,," -n ${rpId} -i '${certPath}'`, note: `the NSS database of Chromium and Chrome, ${db.shown} (${db.why})${missing}; Firefox keeps its own certificate store, not covered by this command` };
  }
  return { command: null, note: `trusting the certificate on ${platform} is not measured; mark ${certPath} trusted for ${rpId} by hand` };
}

/**
 * approver-3b: the line of a command's output that says something (measured 2026-11-21: the first line of a failing
 * `security verify-cert` is "---"): the verdict line ("Cert Verify Result", "verification"), else the first line that is not only
 * punctuation.
 */
export function outputLine(text) {
  const lines = text.split('\n').map((l) => l.trim()).filter((l) => /[a-z0-9]/i.test(l));
  return lines.find((l) => /cert verify result|verification|error/i.test(l)) ?? lines[0] ?? '';
}

/**
 * approver-3c: the user-domain trust setting of this certificate on macOS, from `security trust-settings-export` (the entries are
 * keyed by the certificate's SHA-1) and `plutil -extract trustList.<SHA-1>.trustSettings`. `security verify-cert` passes with a
 * host-name-restricted setting that Chrome does not take, so it is not a sufficient measurement on its own.
 * @returns { state: 'unrestricted' | 'restricted' | 'none' | 'not_measured', detail }
 */
export function macTrustSetting(certPath, exec) {
  let sha1;
  try { sha1 = new X509Certificate(readFileSync(certPath)).fingerprint.replaceAll(':', ''); } catch { return { state: 'not_measured', detail: 'the certificate is not readable' }; }
  const dir = mkdtempSync(join(tmpdir(), 'rs-trust-'));
  try {
    const file = join(dir, 'trust-settings.plist');
    const ex = exec('security', ['trust-settings-export', file]);
    // hygiene-2 (7): a security command past its time limit is named, not read as an answer
    if (timedOut(ex)) return { state: 'not_measured', detail: `security trust-settings-export gave no answer within ${SECURITY_TIMEOUT_MS / 1000} s (the time limit; a keychain dialog left open?)` };
    if (ex.error?.code === 'ENOENT' || ex.status !== 0) return { state: 'not_measured', detail: `security trust-settings-export: ${outputLine(`${ex.stdout ?? ''}${ex.stderr ?? ''}`) || `exit ${ex.status}`}` };
    const r = exec('plutil', ['-extract', `trustList.${sha1}.trustSettings`, 'xml1', '-o', '-', file]);
    if (timedOut(r)) return { state: 'not_measured', detail: `plutil gave no answer within ${SECURITY_TIMEOUT_MS / 1000} s (the time limit)` };
    if (r.error?.code === 'ENOENT') return { state: 'not_measured', detail: 'the plutil command is not available' };
    if (r.status !== 0) return { state: 'none', detail: 'no user trust setting for this certificate' };
    return /<key>kSecTrustSettingsPolicyString<\/key>/.test(r.stdout ?? '')
      ? { state: 'restricted', detail: 'the user trust setting is restricted by host name' }
      : { state: 'unrestricted', detail: 'the user trust setting has no host-name restriction' };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/**
 * The trust measurement, where one exists. @param exec (cmd, args) => { status, stdout, stderr, error } (spawnSync shape)
 * @returns { state: 'verified' | 'restricted' | 'not_trusted' | 'not_measured', detail }; `restricted` (macOS): verify-cert passes,
 *   but the user trust setting carries a host-name restriction, which Chrome does not take
 */
export function measureTrust(platform, certPath, rpId, exec = timedSpawn(SECURITY_TIMEOUT_MS), { nss = null } = {}) {
  const run = (cmd, args) => {
    const r = exec(cmd, args);
    // hygiene-2 (7): past its time limit (a keychain dialog may wait for the user): named, and not trusted
    if (timedOut(r)) return { status: null, text: `${cmd} gave no answer within ${SECURITY_TIMEOUT_MS / 1000} s (the time limit; a keychain dialog left open?)`, timedOut: true };
    if (r.error?.code === 'ENOENT') return null;
    return { status: r.status, text: outputLine(`${r.stdout ?? ''}${r.stderr ?? ''}`) };
  };
  if (platform === 'darwin') {
    const r = run('security', ['verify-cert', '-c', certPath, '-p', 'ssl', '-s', rpId]);
    if (!r) return { state: 'not_measured', detail: 'the security command is not available' };
    if (r.timedOut || r.status !== 0) return { state: 'not_trusted', detail: `security verify-cert: ${r.text || `exit ${r.status}`}` };
    const setting = macTrustSetting(certPath, exec);
    if (setting.state === 'restricted') return { state: 'restricted', detail: `security verify-cert: ${r.text}; ${setting.detail}` };
    return { state: 'verified', detail: `security verify-cert: ${r.text}; ${setting.state === 'not_measured' ? `${setting.detail}: Chrome's acceptance is measured only in the browser` : setting.detail}` };
  }
  if (platform === 'linux') {
    const db = nss ?? nssDb();
    const r = run('certutil', ['-d', `sql:${db.dir}`, '-L', '-n', rpId]);
    if (!r) return { state: 'not_measured', detail: 'the certutil command is not available (the NSS tools)' };
    return r.status === 0 ? { state: 'verified', detail: `certutil: ${rpId} is in the NSS database of Chromium, ${db.shown} (Firefox not measured)` } : { state: 'not_trusted', detail: `certutil: ${db.shown}: ${r.text || `exit ${r.status}`}` };
  }
  return { state: 'not_measured', detail: `trust on ${platform} is not measured` };
}

// ---- (d) the client certificate ----

/** Why the service's client certificate cannot stay (null: it can): issued by the deployment CA, the SPIFFE ID, the validity, the key. */
export function clientCertIssue({ certPem, keyPem, caPem, spiffeId, now }) {
  let cert; let ca;
  try { cert = new X509Certificate(certPem); } catch { return 'it is not a readable certificate'; }
  try { ca = new X509Certificate(caPem); } catch { return 'the deployment CA certificate is not readable'; }
  if (!cert.checkIssued(ca) || !cert.verify(ca.publicKey)) return 'it is not issued by the deployment CA';
  if (!(cert.subjectAltName ?? '').split(', ').includes(`URI:${spiffeId}`)) return `its SPIFFE ID is not ${spiffeId}`;
  const t = now * 1000;
  if (t < Date.parse(cert.validFrom) || t > Date.parse(cert.validTo)) return `it is not valid now (valid ${cert.validFrom} to ${cert.validTo})`;
  let key;
  try { key = createPrivateKey(keyPem); } catch { return 'its key file is not a readable private key'; }
  if (!cert.checkPrivateKey(key)) return 'the key file is not the key of this certificate';
  return null;
}

/** The trust measurement as the step and the status name it. */
export function trustLabel(trust) {
  if (trust.state === 'restricted') return `verified for Safari, restricted by host name: Chrome does not take this setting (${trust.detail})`;
  return `${trust.state.replace('_', ' ')} (${trust.detail})`;
}

/**
 * approver-3b: waits for the operator's Enter on a terminal; without one (stdin is not a TTY) it does not wait and says so, and the
 * caller's measurement stands. @returns whether it waited
 */
async function waitForOperator(ctx, part, question) {
  if (ctx.interactive === false) {
    ctx.out(`approver ${part}: no terminal (stdin is not a TTY), so the step did not wait for the command; measured once\n`);
    return false;
  }
  await ctx.ask(question);
  return true;
}

const readOr = (p) => (existsSync(p) ? readFileSync(p) : null);

/**
 * The step. @param ctx the provisioning context, with the test seams `hosts` { file, lookup }, `platform` and `exec`
 * @param o { origin, rpId (the answers of the env step), caKeyPath, put (path, data, mode), measure (secrets, publics, keyFiles) }
 */
export async function approverParts(ctx, { origin, rpId, caKeyPath, put, measure }) {
  const out = (t) => ctx.out(`${t}\n`);
  const port = Number(new URL(origin).port || 0);
  const issue = port ? originIssue(origin, rpId, port) : `the approver origin ${origin} carries no port`;
  if (issue) throw new ProvisionError('E_APPROVER', `${issue}; the approver page is https://${APPROVER_RP_ID}:<port> (default ${APPROVER_ORIGIN})`);
  const at = (p) => join(ctx.baseDir, p);
  const now = ctx.now();
  const result = {};

  // (a) hosts
  let h = await measureHosts(rpId, ctx.hosts ?? {});
  if (!h.ok) {
    out(`approver hosts: ${rpId} does not resolve to 127.0.0.1 and ::1 (lookup: ${h.resolved.addresses.join(', ') || 'no address'}).`);
    out(`  add these lines to ${ctx.hosts?.file ?? HOSTS_FILE}:\n    ${hostsLines(rpId).join('\n    ')}`);
    out(`  the provisioning does not edit the hosts file; run this one line yourself (it needs sudo):\n    ${hostsCommand(rpId, ctx.hosts?.file ?? HOSTS_FILE)}`);
    if (await waitForOperator(ctx, 'hosts', `Press Enter after the hosts command has run (the provisioning measures ${rpId} again): `)) h = await measureHosts(rpId, ctx.hosts ?? {});
    if (!h.ok) throw new ProvisionError('E_APPROVER_HOSTS', `${rpId} still does not resolve to 127.0.0.1 and ::1 (lookup: ${h.resolved.addresses.join(', ') || 'no address'}; hosts file: 127.0.0.1 ${h.file.v4 ? 'present' : 'missing'}, ::1 ${h.file.v6 ? 'present' : 'missing'}); run: ${hostsCommand(rpId, ctx.hosts?.file ?? HOSTS_FILE)}`);
  }
  out(`approver hosts: ${rpId} resolves to 127.0.0.1 and ::1${h.difference ? `; note: ${h.difference}` : ''}`);
  result.hosts = { state: 'measured', difference: h.difference };

  // (b) the page certificate
  const certPem = readOr(at(APPROVER_FILES.tlsCert)); const keyPem = readOr(at(APPROVER_FILES.tlsKey));
  const why = certPem && keyPem ? pageCertIssue({ certPem, keyPem, rpId, now }) : 'it does not exist yet';
  if (why) {
    if (certPem || keyPem) out(`approver page certificate: replaced: ${why}`);
    const k = p256();
    put(at(APPROVER_FILES.tlsKey), privatePem(k.privateKey), 0o600);
    put(at(APPROVER_FILES.tlsCert), approverPageCertificate(k.material, rpId, now, PAGE_VALIDITY), 0o644);
  }
  const page = new X509Certificate(readFileSync(at(APPROVER_FILES.tlsCert)));
  out(`approver page certificate: ${why ? 'issued' : 'kept'}: ${APPROVER_FILES.tlsCert}, self-signed leaf for ${rpId}, valid until ${page.validTo}, sha256 ${sha256Hex(page.raw)}`);
  result.page_cert = { state: why ? 'issued' : 'kept', valid_to: page.validTo, sha256: sha256Hex(page.raw) };

  // (c) trust: measured first; the command only when it is not verified, then Enter and measured again (as the hosts entry); a
  // trust that is still not established does not stop the step (the preflight fails on it)
  const platform = ctx.platform ?? process.platform;
  const certFile = at(APPROVER_FILES.tlsCert);
  let trust = measureTrust(platform, certFile, rpId, ctx.exec);
  if (trust.state !== 'verified') {
    const tc = trustCommand(platform, certFile, rpId);
    out(`approver trust: ${trustLabel(trust)}`);
    // approver-3c: a host-name-restricted setting is replaced (removed, then added without the restriction)
    if (trust.state === 'restricted' && tc.replace) out(`approver trust: replace it with a setting without the host-name restriction (${tc.note}):\n    ${tc.replace}`);
    else out(tc.command ? `approver trust: mark the page certificate trusted (${tc.note}):\n    ${tc.command}` : `approver trust: ${tc.note}`);
    const waitable = tc.command && (trust.state === 'not_trusted' || trust.state === 'restricted');
    if (waitable && await waitForOperator(ctx, 'trust', `Press Enter after the trust command has run (the provisioning measures the trust of ${rpId} again): `)) {
      trust = measureTrust(platform, certFile, rpId, ctx.exec);
    }
  }
  out(`approver trust: ${trustLabel(trust)}`);
  result.trust = trust;

  // (d) the client certificate
  const caPem = readFileSync(at(ISSUER_TLS_PUBLIC.clientCa));
  const cCert = readOr(at(APPROVER_FILES.clientCert)); const cKey = readOr(at(APPROVER_FILES.clientKey));
  const cWhy = cCert && cKey ? clientCertIssue({ certPem: cCert, keyPem: cKey, caPem, spiffeId: APPROVER_SPIFFE, now }) : 'it does not exist yet';
  if (cWhy) {
    if (cCert || cKey) out(`approver client certificate: replaced: ${cWhy}`);
    const caKey = createPrivateKey(readFileSync(caKeyPath));
    const k = p256();
    put(at(APPROVER_FILES.clientKey), privatePem(k.privateKey), 0o600);
    put(at(APPROVER_FILES.clientCert), clientCertificate(materialOf(caKey), k.material, APPROVER_SPIFFE, now), 0o600);
  }
  out(`approver client certificate: ${cWhy ? 'issued' : 'kept'}: ${APPROVER_FILES.clientCert}, ${APPROVER_SPIFFE}, from the deployment CA`);
  result.client_cert = { state: cWhy ? 'issued' : 'kept', spiffe_id: APPROVER_SPIFFE };

  const issues = measure([APPROVER_FILES.tlsKey, APPROVER_FILES.clientKey], [APPROVER_FILES.tlsCert, APPROVER_FILES.clientCert], [APPROVER_FILES.tlsKey, APPROVER_FILES.clientKey]);
  if (issues.length) throw new ProvisionError('E_APPROVER', `the approver files: ${issues.join('; ')}`);
  return result;
}

// ---- (f) opening the page (approver-3c) ----

/** Why the page is opened by a command: measured 2026-11-21, the address typed by hand into Chrome's address bar became a search. */
export const OPEN_NOTE = 'a .invalid name typed by hand into the address bar may be taken as a search (measured in Chrome)';

/** The commands that open the approver page in a browser, by OS (the origin is checked https://, no shell characters). */
export function openCommands(platform, origin) {
  if (platform === 'darwin') return [`open -a "Google Chrome" ${origin}`, `open -a Safari ${origin}`];
  if (platform === 'linux') return [`xdg-open ${origin}`];
  return [];
}

// ---- (e) the ports of the environment ----

/**
 * Whether a port is free on 127.0.0.1 and ::1; a port in use names its listening process (lsof) where it can.
 * @returns { free, owner (null or the English description) }
 */
export async function portUse(port, exec = timedSpawn(EXEC_TIMEOUT_MS)) {
  const { createServer } = await import('node:net');
  const tryHost = (host) => new Promise((resolve) => {
    const s = createServer();
    s.once('error', (e) => resolve(e.code === 'EADDRNOTAVAIL' ? true : e.code !== 'EADDRINUSE' ? true : false));
    s.listen(port, host, () => s.close(() => resolve(true)));
  });
  if ((await tryHost('127.0.0.1')) && (await tryHost('::1'))) return { free: true, owner: null };
  const r = exec('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-Fpc']);
  if (timedOut(r)) return { free: false, owner: `its process is not known (lsof gave no answer within ${EXEC_TIMEOUT_MS / 1000} s, the time limit)` };
  if (r.error?.code === 'ENOENT' || r.status !== 0) return { free: false, owner: 'its process is not known (lsof is not available or gave nothing)' };
  const pid = /^p(\d+)$/m.exec(r.stdout ?? '')?.[1]; const cmd = /^c(.+)$/m.exec(r.stdout ?? '')?.[1];
  return { free: false, owner: pid ? `process ${pid} (${cmd ?? 'unknown command'}) listens on it` : 'its process is not known' };
}
