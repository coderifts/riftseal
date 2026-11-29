// installer-1: `riftseal-provision tunnel`: the Cloudflare Tunnel in front of the webhook listen address. The step writes the
// tunnel's config.yml into the provisioning's own directory (<runtime>/cloudflared/config.yml): the tunnel name, protocol http2
// (the run-parameters page: auto is quic with an http2 fallback; the 2026-11-21 outage note), and one ingress rule from the public
// URL's hostname to https://<listen> with the webhook certificate as the origin's CA (no TLS verification is switched off), then a
// 404 for everything else. It never installs cloudflared, never runs it and never escalates: when cloudflared is on the PATH it
// prints the service install command (with sudo, for the operator to run); without it, where to get it. Then it measures: the check
// App's webhook URL is the public URL, and the public URL reaches this deployment (the preflight's webhook probe: an unsigned POST
// answered 401 with the echo only a holder of the webhook secret gives). On a failed probe it waits for the operator's Enter and
// probes once more; a second failure is E_TUNNEL.
import { EXEC_TIMEOUT_MS, timedOut, timedSpawn } from '../timed-exec.js';
import { join } from 'node:path';
import { publicUrlIssue } from '../issuer/github/config.js';
import { appClients } from '../issuer/github/live.js';
import { webhookCheck } from '../issuer/github/webhook-check.js';
import { ProvisionError } from './journal.js';
import { PUBLIC_URL, WEBHOOK_TLS, provisionConfig, put, value } from './steps.js';

/** The tunnel step's code (hygiene-2 (7): its cloudflared timeout too). */
const E_TUNNEL = 'E_TUNNEL';

export const TUNNEL_CONFIG = 'cloudflared/config.yml';
const TUNNEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** The config.yml text. */
export function tunnelConfig({ name, hostname, listen, caPool }) {
  const host = listen.host.includes(':') ? `[${listen.host}]` : listen.host;
  return ['# Cloudflare Tunnel of the RiftSeal webhook, written by riftseal-provision tunnel',
    `tunnel: ${name}`, 'protocol: http2', 'ingress:', `  - hostname: ${hostname}`, `    service: https://${host}:${listen.port}`,
    '    originRequest:', `      caPool: ${caPool}`, '      originServerName: localhost', '  - service: http_status:404', ''].join('\n');
}

/** cloudflared's version line, or null when it is not on the PATH (measured with `cloudflared --version`, nothing installed). */
export function cloudflaredVersion(exec = timedSpawn(EXEC_TIMEOUT_MS)) {
  const r = exec('cloudflared', ['--version']);
  // hygiene-2 (7): a cloudflared that does not answer within the limit stops the step by name (not "not on the PATH")
  if (timedOut(r)) throw new ProvisionError(E_TUNNEL, `cloudflared --version gave no answer within ${EXEC_TIMEOUT_MS / 1000} s (the time limit, then SIGTERM): it is on the PATH but does not answer; check the binary`);
  return r?.status === 0 ? String(r.stdout ?? '').trim().split('\n')[0] || 'cloudflared' : null;
}

/** What the operator runs: the service install (sudo, the operator's) by platform, and the foreground run. */
export function tunnelCommands(platform, configPath, name) {
  const run = `cloudflared tunnel --config ${configPath} run ${name}`;
  if (platform === 'linux') return [`sudo cloudflared --config ${configPath} service install`, 'sudo systemctl start cloudflared', `(or in the foreground: ${run})`];
  if (platform === 'darwin') return ['sudo mkdir -p /etc/cloudflared', `sudo cp ${configPath} /etc/cloudflared/config.yml`, 'sudo cloudflared service install', `(or in the foreground: ${run})`];
  return [run];
}

export async function tunnelStep(ctx) {
  const { journal } = ctx;
  if (!journal.done('apps')) throw new ProvisionError('E_STEP_ORDER', 'tunnel needs apps done first (the check App\'s webhook URL is measured)');
  const url = await value(ctx, PUBLIC_URL, `public https:// URL GitHub delivers the webhooks to, on the tunnel's hostname (${PUBLIC_URL})`, publicUrlIssue);
  const name = await value(ctx, 'cloudflare_tunnel', 'Cloudflare Tunnel name or UUID (cloudflared tunnel create <name>; its DNS name: cloudflared tunnel route dns <name> <hostname>)', (v) => (TUNNEL_NAME.test(v ?? '') ? null : 'a tunnel name or UUID'));
  const config = provisionConfig(journal);
  const listen = config.webhook.listen;
  const hostname = new URL(url).hostname;
  const configPath = join(ctx.runtimeDir, TUNNEL_CONFIG);
  put(configPath, tunnelConfig({ name, hostname, listen, caPool: join(ctx.baseDir, WEBHOOK_TLS.cert) }), 0o644);
  ctx.out(`tunnel: ${configPath}: ${hostname} → https://${listen.host}:${listen.port} over http2, the webhook certificate as the origin's CA\n`);
  const version = cloudflaredVersion(ctx.exec);
  const cmds = tunnelCommands(ctx.platform ?? process.platform, configPath, name);
  ctx.out(version
    ? [`tunnel: ${version} is installed; run the service install yourself (this step runs nothing as root):`, ...cmds.map((c) => `    ${c}`), ''].join('\n')
    : ['tunnel: cloudflared is not on the PATH; install it from Cloudflare (developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/, this step installs nothing), then:', ...cmds.map((c) => `    ${c}`), ''].join('\n'));
  const clients = appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport });
  const probeConfig = { ...config, webhook: { ...config.webhook, publicUrl: url } };
  const probe = () => webhookCheck(clients, probeConfig, { baseDir: ctx.baseDir, ca: ctx.transport?.webhookCa });
  let r = await probe();
  if (!r.ok) {
    ctx.out(`tunnel: not reached yet: ${r.detail}\n`);
    await ctx.ask(`Press Enter when the tunnel runs (the public URL ${url} is probed again): `);
    r = await probe();
    if (!r.ok) throw new ProvisionError(E_TUNNEL, r.detail);
  }
  const entry = { config: configPath, hostname, service: `https://${listen.host}:${listen.port}`, cloudflared: version, measured_at: ctx.now() };
  journal.recordTunnel(entry);
  ctx.out(`tunnel: measured: ${r.detail}\n`);
  return entry;
}

