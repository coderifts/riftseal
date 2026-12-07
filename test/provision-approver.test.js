// Covers: no CONF row; the approver step of `riftseal provision` (approver-3, src/provision/approver-step.js): the hosts measurement
// (the hosts file and an injected lookup, a difference named; a missing line prints the lines and the one-line command, waits for
// Enter and measures again; the provisioning never edits the hosts file), the page certificate (a self-signed leaf for the RP ID,
// P-256, 398 days, CA:false; kept when valid, replaced with the reason otherwise), the trust command per OS and its measurement
// (it does not block), the service's client certificate from the deployment CA, the ports of the env step (a port in use names its
// process), the status lines, and the re-signature with the enrolled credentials. The operator commands are pinned word for word.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { X509Certificate } from 'node:crypto';
import { githubWorld } from './p3/github-world.js';
import { machine, provision, macTrustExec } from './p5/provisioned.js';
import { APPROVER_FILES } from '../src/approver/config.js';
import { ENV_FILE } from '../src/provision/steps.js';
import { decode } from '../src/cbor.js';
import { createIssuerServer } from '../src/issuer/server.js';
import { issuerClient } from '../src/executor/client.js';
import { OPEN_ROUTES, ISSUER_TLS_PUBLIC, RUNTIME_FILES } from '../src/issuer/github/runtime.js';
import { makeWorld } from './p2a/world.js';
import { pem } from './p3/github-mock.js';
import {
  APPROVER_SPIFFE, PAGE_VALIDITY, clientCertIssue, macTrustSetting, nssDb, openCommands, outputLine, hostsCommand, hostsLines, measureHosts, measureTrust, pageCertIssue, parseHosts, portUse, trustCommand,
} from '../src/provision/approver-step.js';
import { approverPageCertificate, caCertificate, clientCertificate, p256, privatePem } from '../src/provision/material.js';
import { boundedAfter } from './bounded-after.js';
import { listenZero } from './free-port.js';

const RP = 'approve.riftseal.invalid';
const NOW = 1795000000;

test('approver-3 operator commands, word for word: the hosts line (appends only when missing, sudo by the operator) and the trust command per OS', () => {
  assert.deepEqual(hostsLines(RP), ['127.0.0.1 approve.riftseal.invalid', '::1 approve.riftseal.invalid']);
  assert.equal(hostsCommand(RP), "grep -qxF '127.0.0.1 approve.riftseal.invalid' /etc/hosts || echo '127.0.0.1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null; grep -qxF '::1 approve.riftseal.invalid' /etc/hosts || echo '::1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null");
  const cert = '/base/.coderifts/keys/approver-tls.cert.pem';
  // approver-3c: no host-name restriction (-s); a restricted setting is removed first, then added without it
  const add = `security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" '${cert}'`;
  assert.deepEqual(trustCommand('darwin', cert, RP), {
    command: add,
    replace: `security remove-trusted-cert '${cert}' && ${add}`,
    note: 'the login keychain of this user, no sudo; macOS asks for the user password; no host-name restriction (-s): the certificate is CA:false and its only SAN is approve.riftseal.invalid, so the trust does not reach another name, and Chrome does not take a host-name-restricted trust setting (measured 2026-11-21)',
  });
  assert.equal(trustCommand('darwin', cert, RP).command.includes(' -s '), false);
  assert.deepEqual(openCommands('darwin', 'https://approve.riftseal.invalid:8444'), ['open -a "Google Chrome" https://approve.riftseal.invalid:8444', 'open -a Safari https://approve.riftseal.invalid:8444']);
  assert.deepEqual(openCommands('linux', 'https://approve.riftseal.invalid:8444'), ['xdg-open https://approve.riftseal.invalid:8444']);
  assert.deepEqual(openCommands('win32', 'https://approve.riftseal.invalid:8444'), []);
  // live-7: the NSS shared DB measured (Chromium docs/linux/cert_management.md): an existing $HOME/.pki/nssdb, else the M146 default
  const legacy = nssDb({ home: '/home/u', exists: (p) => p === '/home/u/.pki/nssdb' });
  assert.deepEqual(legacy, { dir: '/home/u/.pki/nssdb', shown: '$HOME/.pki/nssdb', why: 'the existing $HOME/.pki/nssdb, which Chromium keeps using', exists: true });
  assert.deepEqual(trustCommand('linux', cert, RP, { nss: legacy }), { command: `certutil -d sql:$HOME/.pki/nssdb -A -t "P,," -n approve.riftseal.invalid -i '${cert}'`, note: 'the NSS database of Chromium and Chrome, $HOME/.pki/nssdb (the existing $HOME/.pki/nssdb, which Chromium keeps using); Firefox keeps its own certificate store, not covered by this command' });
  const fresh = nssDb({ home: '/home/u', exists: (p) => p === '/home/u/.local/share/pki/nssdb' });
  assert.deepEqual(fresh, { dir: '/home/u/.local/share/pki/nssdb', shown: '$HOME/.local/share/pki/nssdb', why: 'the default of Chromium since M146', exists: true });
  assert.deepEqual(trustCommand('linux', cert, RP, { nss: fresh }), { command: `certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "P,," -n approve.riftseal.invalid -i '${cert}'`, note: 'the NSS database of Chromium and Chrome, $HOME/.local/share/pki/nssdb (the default of Chromium since M146); Firefox keeps its own certificate store, not covered by this command' });
  const none = nssDb({ home: '/home/u', exists: () => false });
  assert.equal(none.exists, false);
  assert.match(trustCommand('linux', cert, RP, { nss: none }).note, /\$HOME\/\.local\/share\/pki\/nssdb \(the default of Chromium since M146\); it does not exist yet: start Chromium or Chrome once to create it;/);
  // the measurement reads the same database
  const seen = [];
  measureTrust('linux', cert, RP, (c, a) => { seen.push([c, ...a]); return { status: 0, stdout: '' }; }, { nss: legacy });
  assert.deepEqual(seen, [['certutil', '-d', 'sql:/home/u/.pki/nssdb', '-L', '-n', RP]]);
  assert.deepEqual(trustCommand('win32', cert, RP), { command: null, note: `trusting the certificate on win32 is not measured; mark ${cert} trusted for approve.riftseal.invalid by hand` });
});

test('approver-3 hosts: the file lines (comments and aliases), the lookup, and their difference named both ways', async () => {
  assert.deepEqual(parseHosts('# 127.0.0.1 approve.riftseal.invalid\n127.0.0.1\tlocalhost approve.riftseal.invalid\n', RP), { v4: true, v6: false });
  const dir = (await import('node:fs')).mkdtempSync(join((await import('node:os')).tmpdir(), 'rs-hosts-'));
  const file = join(dir, 'hosts');
  writeFileSync(file, `127.0.0.1 ${RP}\n::1 ${RP}\n`);
  const both = async () => [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }];
  assert.deepEqual(await measureHosts(RP, { file, lookup: both }), { file: { v4: true, v6: true }, resolved: { v4: true, v6: true, addresses: ['127.0.0.1', '::1'] }, ok: true, difference: null });
  const cached = await measureHosts(RP, { file, lookup: async () => { throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); } });
  assert.equal(cached.ok, false);
  assert.equal(cached.difference, `${file} carries the lines, but the lookup of ${RP} gives no address (a resolver cache, or another hosts file in use)`);
  writeFileSync(file, '');
  assert.equal((await measureHosts(RP, { file, lookup: both })).difference, `the lookup resolves ${RP} to 127.0.0.1 and ::1, but ${file} does not carry both lines (another resolver answers)`);
});

test('approver-3 certificates on real X.509: the page certificate is a self-signed leaf for the RP ID only, P-256, 398 days, CA:false; the issues of a page and a client certificate', () => {
  const k = p256();
  const pem = approverPageCertificate(k.material, RP, NOW, PAGE_VALIDITY);
  const c = new X509Certificate(pem);
  assert.deepEqual([c.subjectAltName, c.ca, c.issuer === c.subject, c.publicKey.asymmetricKeyDetails.namedCurve], [`DNS:${RP}`, false, true, 'prime256v1']);
  assert.equal((Date.parse(c.validTo) - Date.parse(c.validFrom)) / 1000, PAGE_VALIDITY + 60);
  assert.equal(PAGE_VALIDITY, 398 * 86400);
  assert.equal(pageCertIssue({ certPem: pem, keyPem: privatePem(k.privateKey), rpId: RP, now: NOW }), null);
  assert.equal(pageCertIssue({ certPem: pem, keyPem: privatePem(k.privateKey), rpId: RP, now: NOW + 400 * 86400 }).startsWith('it is not valid now'), true);
  assert.equal(pageCertIssue({ certPem: pem, keyPem: privatePem(p256().privateKey), rpId: RP, now: NOW }), 'the key file is not the key of this certificate');
  assert.equal(pageCertIssue({ certPem: approverPageCertificate(k.material, 'other.invalid', NOW), keyPem: privatePem(k.privateKey), rpId: RP, now: NOW }), `it is not for ${RP} (its DNS names: other.invalid)`);
  // the client certificate: issued by the deployment CA with the SPIFFE ID, else named
  const ca = p256(); const caPem = caCertificate(ca.material, NOW); const other = caCertificate(p256().material, NOW);
  const ck = p256(); const cpem = clientCertificate(ca.material, ck.material, APPROVER_SPIFFE, NOW);
  assert.equal(clientCertIssue({ certPem: cpem, keyPem: privatePem(ck.privateKey), caPem, spiffeId: APPROVER_SPIFFE, now: NOW }), null);
  assert.equal(clientCertIssue({ certPem: cpem, keyPem: privatePem(ck.privateKey), caPem: other, spiffeId: APPROVER_SPIFFE, now: NOW }), 'it is not issued by the deployment CA');
  assert.equal(clientCertIssue({ certPem: cpem, keyPem: privatePem(ck.privateKey), caPem, spiffeId: 'spiffe://riftseal.com/workload/other', now: NOW }), 'its SPIFFE ID is not spiffe://riftseal.com/workload/other');
});

test('approver-3 trust measurement: macOS security verify-cert (verified, not trusted, not available), Linux certutil, Windows not measured', () => {
  // approver-3c: an unreadable certificate leaves the trust setting unmeasured; verify-cert alone does not measure Chrome
  assert.deepEqual(measureTrust('darwin', '/c.pem', RP, () => ({ status: 0, stdout: '...certificate verification successful.\n' })), { state: 'verified', detail: 'security verify-cert: ...certificate verification successful.; the certificate is not readable: Chrome\'s acceptance is measured only in the browser' });
  assert.deepEqual(measureTrust('darwin', '/c.pem', RP, () => ({ status: 1, stderr: 'Cert Verify Result: CSSMERR_TP_NOT_TRUSTED\n' })), { state: 'not_trusted', detail: 'security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED' });
  assert.deepEqual(measureTrust('darwin', '/c.pem', RP, () => ({ error: { code: 'ENOENT' } })), { state: 'not_measured', detail: 'the security command is not available' });
  const seen = [];
  measureTrust('darwin', '/c.pem', RP, (c, a) => { seen.push([c, ...a]); return { status: 0, stdout: 'ok' }; });
  assert.deepEqual(seen, [['security', 'verify-cert', '-c', '/c.pem', '-p', 'ssl', '-s', RP]]);
  assert.equal(measureTrust('linux', '/c.pem', RP, () => ({ status: 0, stdout: '' })).state, 'verified');
  assert.deepEqual(measureTrust('linux', '/c.pem', RP, () => ({ error: { code: 'ENOENT' } })), { state: 'not_measured', detail: 'the certutil command is not available (the NSS tools)' });
  assert.deepEqual(measureTrust('win32', '/c.pem', RP), { state: 'not_measured', detail: 'trust on win32 is not measured' });
});

test('approver-3c macOS trust setting: read from trust-settings-export by the certificate\'s SHA-1; a host-name restriction (kSecTrustSettingsPolicyString) makes verify-cert\'s pass "restricted"; no setting, a failing export or no plutil are named', async () => {
  const { mkdtempSync: mk } = await import('node:fs');
  const dir = mk(join((await import('node:os')).tmpdir(), 'rs-trust-test-'));
  try {
    const k = p256();
    const file = join(dir, 'page.cert.pem');
    writeFileSync(file, approverPageCertificate(k.material, RP, NOW));
    const sha1 = new X509Certificate(readFileSync(file)).fingerprint.replaceAll(':', '');
    const calls = [];
    assert.deepEqual(macTrustSetting(file, macTrustExec({ calls })), { state: 'unrestricted', detail: 'the user trust setting has no host-name restriction' });
    assert.equal(calls[0][0], 'security'); assert.equal(calls[0][1], 'trust-settings-export');
    assert.deepEqual(calls[1].slice(0, 6), ['plutil', '-extract', `trustList.${sha1}.trustSettings`, 'xml1', '-o', '-']);
    assert.equal(existsSync(calls[0][2]), false, 'the exported file is removed');
    assert.deepEqual(macTrustSetting(file, macTrustExec({ setting: 'restricted' })), { state: 'restricted', detail: 'the user trust setting is restricted by host name' });
    assert.deepEqual(macTrustSetting(file, macTrustExec({ setting: 'none' })), { state: 'none', detail: 'no user trust setting for this certificate' });
    assert.deepEqual(macTrustSetting(file, (c) => (c === 'security' ? { status: 1, stdout: '', stderr: 'SecTrustSettingsCreateExternalRepresentation: No Trust Settings were found.\n' } : { status: 0 })), { state: 'not_measured', detail: 'security trust-settings-export: SecTrustSettingsCreateExternalRepresentation: No Trust Settings were found.' });
    assert.deepEqual(macTrustSetting(file, (c) => (c === 'plutil' ? { error: { code: 'ENOENT' } } : { status: 0 })), { state: 'not_measured', detail: 'the plutil command is not available' });
    // measureTrust: verified only with an unrestricted (or no) user setting; restricted with the restriction
    assert.deepEqual(measureTrust('darwin', file, RP, macTrustExec({ setting: 'restricted' })), { state: 'restricted', detail: 'security verify-cert: ...certificate verification successful.; the user trust setting is restricted by host name' });
    assert.equal(measureTrust('darwin', file, RP, macTrustExec({ setting: 'none' })).state, 'verified');
    assert.equal(measureTrust('darwin', file, RP, macTrustExec({ trusted: false, setting: 'restricted' })).state, 'not_trusted');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('approver-3c step: a host-name-restricted trust setting (verify-cert passes, Chrome refuses): "verified for Safari, restricted by host name", the remove-and-add command, Enter, measured again; the status names it', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    // the operator's command changes the keychain: the seam the run holds answers from the current state
    let keychain = macTrustExec({ setting: 'restricted' });
    m.seams.exec = (c, a) => keychain(c, a);
    const run = await provisioned(gw, m, { 'Press Enter after the trust command': () => { keychain = macTrustExec(); return ''; } });
    assert.equal(run.code, 0, run.err);
    const cert = join(m.baseDir, APPROVER_FILES.tlsCert);
    const lines = run.out.split('\n');
    const i = lines.indexOf('approver trust: verified for Safari, restricted by host name: Chrome does not take this setting (security verify-cert: ...certificate verification successful.; the user trust setting is restricted by host name)');
    assert.ok(i >= 0);
    assert.ok(lines[i + 1].startsWith('approver trust: replace it with a setting without the host-name restriction (the login keychain of this user'));
    assert.equal(lines[i + 2], `    security remove-trusted-cert '${cert}' && security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" '${cert}'`);
    assert.equal(lines[i + 3], 'approver trust: verified (security verify-cert: ...certificate verification successful.; the user trust setting has no host-name restriction)');
    // still restricted after the Enter: exit 0, the status says it
    m.seams.exec = macTrustExec({ setting: 'restricted' });
    assert.equal((await provision(gw, m, ['approver'], { answers: { 'Press Enter after the trust command': '' } })).code, 0);
    assert.match((await provision(gw, m, ['status'])).out, /^approver trust: verified for Safari, restricted by host name: Chrome does not take this setting \(/m);
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3 ports: a free port; a port in use names its listening process (lsof), or says it is not known', async () => {
  // audit-5 F1 (M23): the listener first, on port 0 (no port taken between a free-port probe and the listen); the free case after it
  const s = createServer(); const port = await listenZero(s);
  try {
    assert.deepEqual(await portUse(port, () => ({ status: 0, stdout: 'p4242\ncnode\n' })), { free: false, owner: 'process 4242 (node) listens on it' });
    assert.deepEqual(await portUse(port, () => ({ error: { code: 'ENOENT' } })), { free: false, owner: 'its process is not known (lsof is not available or gave nothing)' });
  } finally { await new Promise((r) => s.close(r)); }
  assert.deepEqual(await portUse(port, () => ({ status: 1 })), { free: true, owner: null });
});

/** keys, apps and the software authenticator; then `run` with the given answers. */
async function provisioned(gw, m, answers = {}) {
  assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
  assert.equal((await provision(gw, m, ['apps'])).code, 0);
  return provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes', ...answers } });
}

test('approver-3 step: the hosts lines missing: the lines and the command printed, Enter awaited, measured again (the operator ran it); still missing after Enter: E_APPROVER_HOSTS; the provisioning never writes the hosts file', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    writeFileSync(m.hostsFile, '127.0.0.1 localhost\n');
    let before = null;
    const run = await provisioned(gw, m, { 'Press Enter after the hosts command': () => { before = readFileSync(m.hostsFile, 'utf8'); appendFileSync(m.hostsFile, `127.0.0.1 ${RP}\n::1 ${RP}\n`); return ''; } });
    assert.equal(run.code, 0, run.err);
    assert.equal(before, '127.0.0.1 localhost\n', 'the provisioning did not touch the hosts file');
    assert.match(run.out, new RegExp(`approver hosts: ${RP.replace(/\./g, '\\.')} does not resolve to 127\\.0\\.0\\.1 and ::1 \\(lookup: no address\\)\\.`));
    assert.ok(run.out.includes(`    127.0.0.1 ${RP}\n    ::1 ${RP}\n`));
    assert.ok(run.out.includes(`    ${hostsCommand(RP, m.hostsFile)}\n`));
    assert.match(run.out, /approver hosts: approve\.riftseal\.invalid resolves to 127\.0\.0\.1 and ::1\n/);
    // a second machine whose operator presses Enter without running it
    const m2 = await machine(gw);
    try {
      writeFileSync(m2.hostsFile, '');
      const r2 = await provisioned(gw, m2, { 'Press Enter after the hosts command': '' });
      assert.equal(r2.code, 1);
      assert.match(r2.err, /^E_APPROVER_HOSTS: approve\.riftseal\.invalid still does not resolve to 127\.0\.0\.1 and ::1 \(lookup: no address; hosts file: 127\.0\.0\.1 missing, ::1 missing\); run: grep -qxF/);
      assert.equal(readFileSync(m2.hostsFile, 'utf8'), '');
    } finally { m2.cleanup(); }
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3 step: issues the page and the client certificate, measures the trust (verified: no trust command), the start and enroll commands; a rerun keeps the valid files; a wrong-name or expired certificate is replaced with the reason; the env holds the approver variables; status names every part and that the solo approver is still the software authenticator', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    const run = await provisioned(gw, m);
    assert.equal(run.code, 0, run.err);
    const page = new X509Certificate(readFileSync(join(m.baseDir, APPROVER_FILES.tlsCert)));
    assert.equal(page.subjectAltName, `DNS:${RP}`);
    const client = new X509Certificate(readFileSync(join(m.baseDir, APPROVER_FILES.clientCert)));
    assert.equal(client.subjectAltName, `URI:${APPROVER_SPIFFE}`);
    for (const f of [APPROVER_FILES.tlsKey, APPROVER_FILES.clientKey, APPROVER_FILES.clientCert]) assert.equal((await import('node:fs')).statSync(join(m.baseDir, f)).mode & 0o777, 0o600, f);
    assert.match(run.out, /approver page certificate: issued: \.coderifts\/keys\/approver-tls\.cert\.pem, self-signed leaf for approve\.riftseal\.invalid, valid until .*, sha256 [0-9a-f]{64}/);
    // approver-3b: verified on the first measurement: the verified line only, no trust command (m4)
    assert.equal(run.out.includes('add-trusted-cert'), false);
    assert.ok(run.out.includes(`${'approver trust: verified (security verify-cert: ...certificate verification successful.; the user trust setting has no host-name restriction)'}\n`));
    // approver-3c: the closing lines open the page with a command (a hand-typed .invalid address may become a search)
    assert.ok(run.out.includes(`approver: open the page with one of these (a .invalid name typed by hand into the address bar may be taken as a search (measured in Chrome)):\n    open -a "Google Chrome" ${m.env.RIFTSEAL_APPROVAL_ORIGIN}\n    open -a Safari ${m.env.RIFTSEAL_APPROVAL_ORIGIN}\n`));
    assert.match(run.out, /approver client certificate: issued: \.coderifts\/keys\/approver-client\.cert\.pem, spiffe:\/\/riftseal\.com\/workload\/approver, from the deployment CA/);
    assert.match(run.out, /approver: start the service with: node bin\/riftseal-approver\.js serve --env runtime\/riftseal\.env/);
    assert.match(run.out, /approver: the hardware keys: node bin\/riftseal-approver\.js enroll --env runtime\/riftseal\.env \(each key is appended to runtime\/approver-credentials\.json; add the owner credential to that file\), then riftseal-provision run --credentials runtime\/approver-credentials\.json re-signs the mandate/);
    const env = readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8');
    for (const k of ['PORT', 'AGENT_PORT', 'TLS_CERT', 'TLS_KEY', 'ISSUER', 'CLIENT_CERT', 'CLIENT_KEY', 'MANDATE', 'CREDENTIALS', 'MDS']) assert.match(env, new RegExp(`^RIFTSEAL_RUNTIME_APPROVER_${k}=`, 'm'), k);
    // a rerun of the step keeps the valid files
    const sha = readFileSync(join(m.baseDir, APPROVER_FILES.tlsCert), 'utf8');
    const again = await provision(gw, m, ['approver']);
    assert.equal(again.code, 0, again.err);
    assert.match(again.out, /approver page certificate: kept: /);
    assert.match(again.out, /approver client certificate: kept: /);
    assert.equal(readFileSync(join(m.baseDir, APPROVER_FILES.tlsCert), 'utf8'), sha);
    // a certificate for another name: replaced, the reason printed
    const k = p256();
    writeFileSync(join(m.baseDir, APPROVER_FILES.tlsCert), approverPageCertificate(k.material, 'approve.riftseal.com', gw.now()));
    writeFileSync(join(m.baseDir, APPROVER_FILES.tlsKey), privatePem(k.privateKey));
    const renamed = await provision(gw, m, ['approver']);
    assert.match(renamed.out, /approver page certificate: replaced: it is not for approve\.riftseal\.invalid \(its DNS names: approve\.riftseal\.com\)\napprover page certificate: issued: /);
    // expired: replaced
    writeFileSync(join(m.baseDir, APPROVER_FILES.tlsCert), approverPageCertificate(k.material, RP, gw.now() - 500 * 86400, 30 * 86400));
    const expired = await provision(gw, m, ['approver']);
    assert.match(expired.out, /approver page certificate: replaced: it is not valid now \(valid .* to .*\)\napprover page certificate: issued: /);
    // the trust not established: the step does not block, the status says it
    m.seams.exec = () => ({ status: 1, stdout: '', stderr: 'Cert Verify Result: CSSMERR_TP_NOT_TRUSTED\n' });
    const untrusted = await provision(gw, m, ['approver'], { answers: { 'Press Enter after the trust command': '' } });
    assert.equal(untrusted.code, 0, untrusted.err);
    const st = await provision(gw, m, ['status']);
    for (const re of [
      /^approver: done$/m, /^approver hosts: measured \(127\.0\.0\.1 and ::1\)$/m, /^approver page certificate: \.coderifts\/keys\/approver-tls\.cert\.pem, valid until /m,
      /^approver trust: not trusted \(security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED\)$/m, /^approver client certificate: \.coderifts\/keys\/approver-client\.cert\.pem \(spiffe:\/\/riftseal\.com\/workload\/approver\)$/m,
      /^approver environment: the approver variables are in runtime\/riftseal\.env$/m,
      /^solo approver: 2 hardware keys \(key_class A\) in the signed mandate$/m,
    ]) assert.match(st.out, re);
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3 status: a mandate signed with the software authenticator says that the solo approver is still the software authenticator, not a hardware key, and how the hardware keys come in', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const stateDir = (await import('node:fs')).mkdtempSync(join((await import('node:os')).tmpdir(), 'rs-authenticator-'));
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', join(stateDir, 'sa.json')])).code, 0);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    const st = await provision(gw, m, ['status']);
    assert.match(st.out, /^solo approver: still the software authenticator, not a hardware key \(0 of 2 hardware keys in the signed mandate; enroll them with riftseal-approver enroll, then riftseal-provision run --credentials re-signs\)$/m);
  } finally { (await import('node:fs')).rmSync(stateDir, { recursive: true, force: true }); m.cleanup(); await gw.close(); }
});

test('provision-fix-1 (6) the approver credentials marker follows the signed mandate: after the software authenticator\'s credentials step and its signature the status and the environment file name the software authenticator; after run --credentials re-signs with key_class A approvers, the status\'s approver credentials line and the environment file\'s comment name the mandate\'s hardware keys and the credentials file, not the software marker', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const fs = await import('node:fs');
  const stateDir = fs.mkdtempSync(join((await import('node:os')).tmpdir(), 'rs-authenticator-'));
  const envComment = () => /^# approver credentials: (.*)$/m.exec(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8'))?.[1];
  const statusLine = async () => /^approver credentials: (.*)$/m.exec((await provision(gw, m, ['status'])).out)?.[1];
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', join(stateDir, 'sa.json')])).code, 0);
    let r = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(r.code, 0, r.err);
    const software = await statusLine();
    assert.match(software, /^software authenticator, not a passkey \(state: .*sa\.json\)$/);
    assert.equal(envComment(), software);
    r = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(r.code, 0, r.err);
    const hardware = '2 hardware key(s) (key_class A) in the signed mandate (credentials file credentials.json)';
    assert.deepEqual([await statusLine(), envComment()], [hardware, hardware]);
    assert.match(r.out, /^env: inputs changed \(file runtime\/mandate\.cose, header approver credentials\); the environment file is written again$/m);
    assert.match((await provision(gw, m, ['status'])).out, /^solo approver: 2 hardware keys \(key_class A\) in the signed mandate$/m);
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); m.cleanup(); await gw.close(); }
});

test('approver-3 issuer side, measured: the service\'s client certificate from the deployment CA is all POST /v1/approval asks for (no workload scope there; the Permit request with its SPIFFE scope is the agent\'s); a certificate of another CA is refused by TLS', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const w = makeWorld();
  let srv = null;
  try {
    assert.equal((await provisioned(gw, m)).code, 0);
    srv = createIssuerServer(w.iss, { key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: readFileSync(join(m.baseDir, ISSUER_TLS_PUBLIC.clientCa)) }, { routes: OPEN_ROUTES });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const client = (key, cert) => issuerClient({ port: srv.address().port, tls: { key, cert, ca: pem('ca.cert.pem') } });
    const approver = client(readFileSync(join(m.baseDir, APPROVER_FILES.clientKey)), readFileSync(join(m.baseDir, APPROVER_FILES.clientCert)));
    const r = await approver.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    assert.equal(r.status, 200);
    assert.equal(r.body.get('nonce').length > 0, true);
    await assert.rejects(() => client(pem('client-in-scope.key.pem'), pem('client-in-scope.cert.pem')).call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])));
  } finally { if (srv) { srv.closeAllConnections?.(); await new Promise((r) => srv.close(r)); } m.cleanup(); await gw.close(); }
});

const VERIFIED = { status: 0, stdout: '...certificate verification successful.\n', stderr: '' };
// the output of a failing verify-cert as measured on 2026-11-21 starts with a line of dashes
const NOT_TRUSTED = { status: 1, stdout: '---\nCert Verify Result: CSSMERR_TP_NOT_TRUSTED\n', stderr: '' };

test('approver-3b trust detail: the verdict line of the output, not a line of dashes (measured: "not trusted (security verify-cert: ---)")', () => {
  assert.equal(outputLine('---\nCert Verify Result: CSSMERR_TP_NOT_TRUSTED\n'), 'Cert Verify Result: CSSMERR_TP_NOT_TRUSTED');
  assert.equal(outputLine('...certificate verification successful.\n'), '...certificate verification successful.');
  assert.equal(outputLine('---\n\n'), '');
  assert.deepEqual(measureTrust('darwin', '/c.pem', RP, () => NOT_TRUSTED), { state: 'not_trusted', detail: 'security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED' });
});

test('approver-3b trust: not trusted on the first measurement: the state, the command, Enter awaited, measured again (verified); still not trusted after Enter stays "not trusted" and exits 0; verified at once prints no command', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    let keychain = macTrustExec({ trusted: false });
    m.seams.exec = (c, a) => keychain(c, a);
    const run = await provisioned(gw, m, { 'Press Enter after the trust command': () => { keychain = macTrustExec(); return ''; } });
    assert.equal(run.code, 0, run.err);
    const cmd = trustCommand('darwin', join(m.baseDir, APPROVER_FILES.tlsCert), RP).command;
    const at = (t) => run.out.indexOf(t);
    assert.ok(at('approver trust: not trusted (security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED)') >= 0);
    assert.ok(at(`    ${cmd}\n`) > at('approver trust: not trusted'));
    assert.ok(at('approver trust: verified (security verify-cert: ...certificate verification successful.; the user trust setting has no host-name restriction)') > at(`    ${cmd}\n`), 'measured again after the Enter');
    // still not trusted after the Enter: the step does not block, the status and the preflight say it
    m.seams.exec = macTrustExec({ trusted: false });
    const still = await provision(gw, m, ['approver'], { answers: { 'Press Enter after the trust command': '' } });
    assert.equal(still.code, 0, still.err);
    assert.ok(still.out.trimEnd().split('\n').includes('approver trust: not trusted (security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED)'));
    assert.match((await provision(gw, m, ['status'])).out, /^approver trust: not trusted \(security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED\)$/m);
    // verified at once (m4): only the verified line; no question is asked (an unexpected question fails the run)
    m.seams.exec = macTrustExec();
    const ok = await provision(gw, m, ['approver']);
    assert.equal(ok.code, 0, ok.err);
    assert.equal(ok.out.includes('add-trusted-cert'), false);
    assert.equal(ok.out.split('\n').filter((l) => l.startsWith('approver trust:')).join('\n'), 'approver trust: verified (security verify-cert: ...certificate verification successful.; the user trust setting has no host-name restriction)');
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3b no terminal: without a TTY the trust part prints the command, does not wait for Enter (says so) and stands on its one measurement, exit 0; the hosts part does not wait either and stops with E_APPROVER_HOSTS', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    m.seams.interactive = false;
    m.seams.exec = macTrustExec({ trusted: false });
    const run = await provisioned(gw, m); // no answer for an Enter question: asking one would fail the run
    assert.equal(run.code, 0, run.err);
    // in order: the measurement, the command, no wait, the same measurement (then the status block of run)
    const lines = run.out.split('\n');
    const nt = 'approver trust: not trusted (security verify-cert: Cert Verify Result: CSSMERR_TP_NOT_TRUSTED)';
    const i = lines.indexOf(nt);
    assert.ok(i >= 0);
    assert.ok(lines[i + 1].startsWith('approver trust: mark the page certificate trusted'));
    assert.ok(lines[i + 2].includes('security add-trusted-cert'));
    assert.deepEqual(lines.slice(i + 3, i + 5), ['approver trust: no terminal (stdin is not a TTY), so the step did not wait for the command; measured once', nt]);
    writeFileSync(m.hostsFile, '');
    const hosts = await provision(gw, m, ['approver']);
    assert.equal(hosts.code, 1);
    assert.ok(hosts.out.includes('approver hosts: no terminal (stdin is not a TTY), so the step did not wait for the command; measured once\n'));
    assert.match(hosts.err, /^E_APPROVER_HOSTS: approve\.riftseal\.invalid still does not resolve/);
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3 env: a port in use is E_ENV with the measured process; the provisioning never moves to another port', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const busy = createServer();
  try {
    // audit-5 F1 (M23): the busy listener on port 0 first, and the machine's agent port is that one (not a port chosen before)
    const port = await listenZero(busy);
    m.env.RIFTSEAL_APPROVER_AGENT_PORT = String(port);
    m.seams.exec = (cmd) => (cmd === 'lsof' ? { status: 0, stdout: 'p777\ncriftseal-approver\n' } : { status: 0, stdout: 'ok' });
    const run = await provisioned(gw, m);
    assert.equal(run.code, 1);
    assert.equal(run.err, `E_ENV: RIFTSEAL_APPROVER_AGENT_PORT ${port} is in use: process 777 (riftseal-approver) listens on it; stop it or choose another port (RIFTSEAL_APPROVAL_ORIGIN, RIFTSEAL_APPROVER_AGENT_PORT)\n`);
    assert.equal(existsSync(join(m.runtimeDir, ENV_FILE)), false);
  } finally { await new Promise((r) => busy.close(r)); m.cleanup(); await gw.close(); }
});

test('approver-3 sign: a done sign step is signed again when the given credentials file differs from the signed one (the enrolled hardware keys), with the next mandate_version; the same file is adopted', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provisioned(gw, m)).code, 0);
    const version = () => decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, RUNTIME_FILES.mandate))))[2]).get('mandate_version');
    assert.equal(version(), 1);
    const same = await provision(gw, m, ['sign', '--credentials', 'credentials.json']);
    assert.match(same.out, /sign: done .*adopting the existing result/);
    // a credentials file with one more approver (as the enroll command appends it)
    const list = JSON.parse(readFileSync(join(m.baseDir, 'credentials.json'), 'utf8'));
    writeFileSync(join(m.baseDir, 'credentials-2.json'), JSON.stringify([...list, { ...list[0], credential_id_hex: 'ab'.repeat(16) }]));
    const re = await provision(gw, m, ['sign', '--credentials', 'credentials-2.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(re.code, 0, re.err);
    assert.match(re.out, /sign: credentials-2\.json is not the credentials file signed before; the mandate is signed again with it/);
    assert.equal(version(), 2);
  } finally { m.cleanup(); await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
