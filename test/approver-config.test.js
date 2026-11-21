// Covers: no CONF row; the approver service configuration of approver-2 (src/approver/config.js, D2: https://approve.riftseal.invalid:PORT,
// RP ID approve.riftseal.invalid): the origin is https, its host is the RP ID and its port the service's, the agent API is another
// port; the preflight approver check (the page certificate is a valid leaf for the RP ID with the configured key, FAIL lines with the
// fix); riftseal-approver: usage, configuration and a port in use exit 2 (it never moves to another port).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { approverConfig, ApproverConfigError, originIssue } from '../src/approver/config.js';
import { approverCheck, formatLine } from '../src/issuer/github/preflight.js';
import { runApproverCli } from '../src/approver/service-cli.js';
import { approverPageCertificate, caCertificate, p256, privatePem } from '../src/provision/material.js';
import { ISSUER_TLS_PUBLIC, RUNTIME_FILES } from '../src/issuer/github/runtime.js';
import { makeWorld } from './p2a/world.js';
import { pem } from './p3/github-mock.js';

const RP = 'approve.riftseal.invalid';
const NOW = 1795000000;
const base = (port = 8444) => ({
  RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: `https://${RP}:${port}`, RIFTSEAL_RUNTIME_RP_ID: RP, RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_RUNTIME_DIR: 'runtime',
  RIFTSEAL_RUNTIME_APPROVER_PORT: String(port), RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT: String(port + 1),
  RIFTSEAL_RUNTIME_APPROVER_TLS_CERT: 'approver.cert.pem', RIFTSEAL_RUNTIME_APPROVER_TLS_KEY: 'approver.key.pem',
  RIFTSEAL_RUNTIME_APPROVER_ISSUER: '127.0.0.1:1', RIFTSEAL_RUNTIME_APPROVER_CLIENT_CERT: 'client.cert.pem', RIFTSEAL_RUNTIME_APPROVER_CLIENT_KEY: 'client.key.pem',
  RIFTSEAL_RUNTIME_APPROVER_MANDATE: 'runtime/mandate.cose',
});
const freePort = () => new Promise((resolve) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

test('approver-2 config: the origin is https://<RP ID>:<port of the service>; the agent API is another port; every rule exits with a reason', () => {
  assert.deepEqual([approverConfig(base()).origin, approverConfig(base()).port, approverConfig(base()).agentPort], [`https://${RP}:8444`, 8444, 8445]);
  assert.equal(originIssue(`https://${RP}:8444`, RP, 8444), null);
  const bad = (edit) => { try { approverConfig({ ...base(), ...edit }); return null; } catch (e) { assert.ok(e instanceof ApproverConfigError); return e.message; } };
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: `http://${RP}:8444` }), /is not https:\/\/ \(MIP-SOLO-9\)/);
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: 'https://approve.riftseal.com:8444' }), /the host of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN \(approve\.riftseal\.com\) is not RIFTSEAL_RUNTIME_RP_ID \(approve\.riftseal\.invalid\)/);
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: `https://${RP}:9000` }), /the port of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN \(9000\) is not RIFTSEAL_RUNTIME_APPROVER_PORT \(8444\)/);
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: `https://${RP}` }), /the port of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN \(443\) is not RIFTSEAL_RUNTIME_APPROVER_PORT \(8444\)/);
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT: '8444' }), /must differ from RIFTSEAL_RUNTIME_APPROVER_PORT/);
  assert.match(bad({ RIFTSEAL_RUNTIME_APPROVER_TLS_KEY: undefined }), /RIFTSEAL_RUNTIME_APPROVER_TLS_KEY must be the path of the approver page key/);
  // the default port is 8444 (the origin still has to say it)
  const { RIFTSEAL_RUNTIME_APPROVER_PORT: _port, ...noPort } = base();
  assert.equal(approverConfig(noPort).port, 8444);
});

test('approver-2 preflight: not configured passes and says so; a configured service passes with a valid leaf for the RP ID; a wrong name, a CA, an expired certificate or a foreign key fail with the fix', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-approver-pf-'));
  try {
    const now = () => NOW;
    assert.equal(formatLine(approverCheck({}, { baseDir: dir, now })), 'PASS approver: no approver service configured (the approvals go through riftseal-approve or the selftest)');
    const k = p256();
    const put = (cert, key = k) => { writeFileSync(join(dir, 'approver.cert.pem'), cert); writeFileSync(join(dir, 'approver.key.pem'), privatePem(key.privateKey)); };
    put(approverPageCertificate(k.material, RP, NOW));
    assert.match(formatLine(approverCheck(base(), { baseDir: dir, now })), /^PASS approver: https:\/\/approve\.riftseal\.invalid:8444 \(RP ID approve\.riftseal\.invalid\), the page certificate is a leaf for approve\.riftseal\.invalid, valid until /);
    const fix = 'issue a self-signed leaf certificate for approve.riftseal.invalid with its key into approver.cert.pem and approver.key.pem (the provision approver step is the next round)';
    put(approverPageCertificate(k.material, 'approve.riftseal.com', NOW));
    assert.equal(formatLine(approverCheck(base(), { baseDir: dir, now })), `FAIL approver: the certificate approver.cert.pem is not for approve.riftseal.invalid (its DNS names: approve.riftseal.com); ${fix}`);
    put(caCertificate(k.material, NOW));
    assert.match(formatLine(approverCheck(base(), { baseDir: dir, now })), /^FAIL approver: the certificate approver\.cert\.pem is (not for approve\.riftseal\.invalid|a CA certificate)/);
    put(approverPageCertificate(k.material, RP, NOW - 400 * 86400, 30 * 86400));
    assert.match(formatLine(approverCheck(base(), { baseDir: dir, now })), /^FAIL approver: the certificate approver\.cert\.pem is not valid now \(valid .* to .*\); issue a self-signed leaf/);
    put(approverPageCertificate(k.material, RP, NOW), p256());
    assert.equal(formatLine(approverCheck(base(), { baseDir: dir, now })), `FAIL approver: the key approver.key.pem is not the key of approver.cert.pem; ${fix}`);
    assert.match(formatLine(approverCheck({ ...base(), RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: `https://${RP}:9` }, { baseDir: dir, now })), /^FAIL approver: the port of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN \(9\) is not RIFTSEAL_RUNTIME_APPROVER_PORT \(8444\); fix the approver variables/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('approver-2 riftseal-approver: usage and configuration errors exit 2; a port in use exits 2 and names the port, it never moves to another port', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-approver-cli-'));
  try {
    const run = async (args, env) => { let out = ''; let err = ''; const code = await runApproverCli(args, { env, baseDir: dir, now: () => NOW, out: (t) => { out += t; }, err: (t) => { err += t; }, stop: Promise.resolve() }); return { code, out, err }; };
    assert.equal((await run([], {})).code, 2);
    assert.equal((await run(['serve', '--bogus'], {})).code, 2);
    const cfg = await run(['serve'], { ...base(), RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: 'https://approve.riftseal.com:8444' });
    assert.equal(cfg.code, 2);
    assert.match(cfg.err, /^configuration: the host of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN/);
    // the full file set of a service, then its port taken
    const w = makeWorld({ config: { profile: 'solo', approvalOrigin: 'https://approve.riftseal.invalid:1', rpId: RP } });
    mkdirSync(join(dir, 'runtime')); mkdirSync(join(dir, '.coderifts', 'keys'), { recursive: true });
    writeFileSync(join(dir, 'runtime', RUNTIME_FILES.policy), w.policyBytes);
    writeFileSync(join(dir, 'runtime', RUNTIME_FILES.mandate), w.mandateBytes);
    writeFileSync(join(dir, 'runtime', RUNTIME_FILES.ownerKey), w.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
    writeFileSync(join(dir, ISSUER_TLS_PUBLIC.clientCa), pem('ca.cert.pem'));
    const k = p256();
    writeFileSync(join(dir, 'approver.cert.pem'), approverPageCertificate(k.material, RP, NOW));
    writeFileSync(join(dir, 'approver.key.pem'), privatePem(k.privateKey));
    writeFileSync(join(dir, 'client.cert.pem'), pem('client-in-scope.cert.pem'));
    writeFileSync(join(dir, 'client.key.pem'), pem('client-in-scope.key.pem'));
    const port = await freePort();
    const blocker = createServer();
    await new Promise((r) => blocker.listen(port, '127.0.0.1', r));
    try {
      const busy = await run(['serve'], { ...base(port), RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT: String(await freePort()) });
      assert.equal(busy.code, 2, busy.err);
      assert.match(busy.err, new RegExp(`^listen 127\\.0\\.0\\.1 port ${port}: EADDRINUSE: the approver service did not start \\(it never moves to another port\\)$`, 'm'));
    } finally { await new Promise((r) => blocker.close(r)); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
