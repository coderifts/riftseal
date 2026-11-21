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
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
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

/** The one-line command that marks the leaf trusted for this name only, by OS; `note` is what the command does not cover. */
export function trustCommand(platform, certPath, rpId) {
  if (platform === 'darwin') {
    return { command: `security add-trusted-cert -r trustRoot -p ssl -s ${rpId} -k "$HOME/Library/Keychains/login.keychain-db" '${certPath}'`, note: 'the login keychain of this user, no sudo; macOS asks for the user password' };
  }
  if (platform === 'linux') {
    return { command: `certutil -d sql:$HOME/.pki/nssdb -A -t "P,," -n ${rpId} -i '${certPath}'`, note: 'the NSS database of Chromium and Chrome; Firefox keeps its own certificate store, not covered by this command' };
  }
  return { command: null, note: `trusting the certificate on ${platform} is not measured; mark ${certPath} trusted for ${rpId} by hand` };
}

/**
 * The trust measurement, where one exists. @param exec (cmd, args) => { status, stdout, stderr, error } (spawnSync shape)
 * @returns { state: 'verified' | 'not_trusted' | 'not_measured', detail }
 */
/**
 * approver-3b: the line of a command's output that says something (measured 2026-11-21: the first line of a failing
 * `security verify-cert` is "---"): the verdict line ("Cert Verify Result", "verification"), else the first line that is not only
 * punctuation.
 */
export function outputLine(text) {
  const lines = text.split('\n').map((l) => l.trim()).filter((l) => /[a-z0-9]/i.test(l));
  return lines.find((l) => /cert verify result|verification|error/i.test(l)) ?? lines[0] ?? '';
}

export function measureTrust(platform, certPath, rpId, exec = (c, a) => spawnSync(c, a, { encoding: 'utf8' })) {
  const run = (cmd, args) => {
    const r = exec(cmd, args);
    if (r.error?.code === 'ENOENT') return null;
    return { status: r.status, text: outputLine(`${r.stdout ?? ''}${r.stderr ?? ''}`) };
  };
  if (platform === 'darwin') {
    const r = run('security', ['verify-cert', '-c', certPath, '-p', 'ssl', '-s', rpId]);
    if (!r) return { state: 'not_measured', detail: 'the security command is not available' };
    return r.status === 0 ? { state: 'verified', detail: `security verify-cert: ${r.text}` } : { state: 'not_trusted', detail: `security verify-cert: ${r.text || `exit ${r.status}`}` };
  }
  if (platform === 'linux') {
    const r = run('certutil', ['-d', `sql:${process.env.HOME}/.pki/nssdb`, '-L', '-n', rpId]);
    if (!r) return { state: 'not_measured', detail: 'the certutil command is not available (the NSS tools)' };
    return r.status === 0 ? { state: 'verified', detail: `certutil: ${rpId} is in the NSS database of Chromium (Firefox not measured)` } : { state: 'not_trusted', detail: `certutil: ${r.text || `exit ${r.status}`}` };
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
    out(`approver trust: ${trust.state.replace('_', ' ')} (${trust.detail})`);
    out(tc.command ? `approver trust: mark the page certificate trusted for ${rpId} only (${tc.note}):\n    ${tc.command}` : `approver trust: ${tc.note}`);
    if (tc.command && trust.state === 'not_trusted' && await waitForOperator(ctx, 'trust', `Press Enter after the trust command has run (the provisioning measures the trust of ${rpId} again): `)) {
      trust = measureTrust(platform, certFile, rpId, ctx.exec);
    }
  }
  out(`approver trust: ${trust.state.replace('_', ' ')} (${trust.detail})`);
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

// ---- (e) the ports of the environment ----

/**
 * Whether a port is free on 127.0.0.1 and ::1; a port in use names its listening process (lsof) where it can.
 * @returns { free, owner (null or the English description) }
 */
export async function portUse(port, exec = (c, a) => spawnSync(c, a, { encoding: 'utf8' })) {
  const { createServer } = await import('node:net');
  const tryHost = (host) => new Promise((resolve) => {
    const s = createServer();
    s.once('error', (e) => resolve(e.code === 'EADDRNOTAVAIL' ? true : e.code !== 'EADDRINUSE' ? true : false));
    s.listen(port, host, () => s.close(() => resolve(true)));
  });
  if ((await tryHost('127.0.0.1')) && (await tryHost('::1'))) return { free: true, owner: null };
  const r = exec('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-Fpc']);
  if (r.error?.code === 'ENOENT' || r.status !== 0) return { free: false, owner: 'its process is not known (lsof is not available or gave nothing)' };
  const pid = /^p(\d+)$/m.exec(r.stdout ?? '')?.[1]; const cmd = /^c(.+)$/m.exec(r.stdout ?? '')?.[1];
  return { free: false, owner: pid ? `process ${pid} (${cmd ?? 'unknown command'}) listens on it` : 'its process is not known' };
}
