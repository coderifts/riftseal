// installer-1: `riftseal-provision tunnel`: the Cloudflare Tunnel in front of the webhook listen address. The step writes the
// tunnel's config.yml into the provisioning's own directory (<runtime>/cloudflared/config.yml): the tunnel name, protocol http2
// (the run-parameters page: auto is quic with an http2 fallback; the 2026-11-21 outage note), and one ingress rule from the public
// URL's hostname to https://<listen> with the webhook certificate as the origin's CA (no TLS verification is switched off), then a
// 404 for everything else. It never installs cloudflared, never runs the tunnel and never escalates: when cloudflared is on the PATH it
// prints the service install command (with sudo, for the operator to run); without it, where to get it. Then it measures: the check
// App's webhook URL is the public URL, and the public URL reaches this deployment (the preflight's webhook probe: an unsigned POST
// answered 401 with the echo only a holder of the webhook secret gives). On a failed probe it waits for the operator's Enter and
// probes once more; a second failure is E_TUNNEL.
// provision-fix-1: the config names the tunnel's credentials file (credentials-file, the absolute path in the operator's
// ~/.cloudflared, <tunnel UUID>.json): the service runs as root and does not look in the operator's home. The UUID is the operator's
// value when it is one, otherwise the one row of `cloudflared tunnel list --name <name> --output json`; a missing credentials file
// is E_TUNNEL before the config is written. On macOS the service install of cloudflared 2026.11.1 writes a LaunchDaemon whose
// ProgramArguments is the binary alone (the daemon exits telling to use cloudflared tunnel run): provision-fix-1-f1: one printed
// conditional line adds --config /etc/cloudflared/config.yml tunnel run <name> with PlistBuddy and reloads the daemon, only when
// the plist could be read and holds no <string>tunnel</string> (sudo, the operator's; run again, it changes nothing).
import { EXEC_TIMEOUT_MS, timedOut, timedSpawn } from '../timed-exec.js';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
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
const TUNNEL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/**
 * The LaunchDaemon `sudo cloudflared service install` writes on macOS: measured in the live re-provision of 2026-12-07 with
 * cloudflared 2026.11.1 (this path, its ProgramArguments the binary alone, fixed with PlistBuddy and these five arguments).
 */
export const MAC_DAEMON_PLIST = '/Library/LaunchDaemons/com.cloudflare.cloudflared.plist';
/** Where the darwin commands copy the config (the daemon's --config). */
const MAC_CONFIG = '/etc/cloudflared/config.yml';

/**
 * provision-fix-1: the tunnel's UUID: the operator's value when it is a UUID (nothing run), otherwise the one row of
 * `cloudflared tunnel list --name <name> --output json` whose name is the value (the --version time limit). Anything else is E_TUNNEL.
 */
export function tunnelId(name, exec = timedSpawn(EXEC_TIMEOUT_MS)) {
  if (TUNNEL_UUID.test(name)) return name.toLowerCase();
  const r = exec('cloudflared', ['tunnel', 'list', '--name', name, '--output', 'json']);
  if (timedOut(r)) throw new ProvisionError(E_TUNNEL, `cloudflared tunnel list gave no answer within ${EXEC_TIMEOUT_MS / 1000} s (the time limit, then SIGTERM); give the tunnel's UUID instead of its name, or check cloudflared`);
  if (r?.status !== 0) throw new ProvisionError(E_TUNNEL, `cloudflared tunnel list --name ${name} --output json failed (status ${r?.status ?? 'none'}${r?.error?.code ? `, ${r.error.code}` : ''}): the tunnel name is not resolved to its UUID; give the UUID (cloudflared tunnel list), or log in with cloudflared tunnel login`);
  let rows;
  try { rows = JSON.parse(String(r.stdout ?? '')); } catch { throw new ProvisionError(E_TUNNEL, `cloudflared tunnel list --name ${name} --output json did not answer JSON`); }
  const hits = Array.isArray(rows) ? rows.filter((row) => row?.name === name && TUNNEL_UUID.test(String(row?.id ?? ''))) : [];
  if (hits.length !== 1) throw new ProvisionError(E_TUNNEL, `cloudflared tunnel list --name ${name} named ${hits.length} tunnel(s) of that name with a UUID, not one; give the UUID`);
  return String(hits[0].id).toLowerCase();
}

/** The credentials file of tunnel `id` that cloudflared tunnel create wrote in the operator's ~/.cloudflared. */
export const tunnelCredentialsFile = (home, id) => join(home, '.cloudflared', `${id}.json`);

/** The config.yml text. */
export function tunnelConfig({ name, hostname, listen, caPool, credentialsFile }) {
  const host = listen.host.includes(':') ? `[${listen.host}]` : listen.host;
  return ['# Cloudflare Tunnel of the RiftSeal webhook, written by riftseal-provision tunnel',
    `tunnel: ${name}`, `credentials-file: ${credentialsFile}`, 'protocol: http2', 'ingress:', `  - hostname: ${hostname}`, `    service: https://${host}:${listen.port}`,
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
  if (platform === 'darwin') {
    const add = ['--config', MAC_CONFIG, 'tunnel', 'run', name].map((a) => `-c 'Add :ProgramArguments: string ${a}'`).join(' ');
    // grep's exit 1: the plist was read and holds no <string>tunnel</string>; 0 (there) and 2 (not readable) change nothing
    const fix = `grep -q '<string>tunnel</string>' ${MAC_DAEMON_PLIST}; [ $? -eq 1 ] && { sudo /usr/libexec/PlistBuddy ${add} ${MAC_DAEMON_PLIST} && { sudo launchctl bootout system ${MAC_DAEMON_PLIST}; sudo launchctl bootstrap system ${MAC_DAEMON_PLIST}; }; }`;
    return ['sudo mkdir -p /etc/cloudflared', `sudo cp ${configPath} ${MAC_CONFIG}`, 'sudo cloudflared service install', fix,
      `/usr/libexec/PlistBuddy -c 'Print :ProgramArguments' ${MAC_DAEMON_PLIST}`, `(or in the foreground: ${run})`];
  }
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
  const version = cloudflaredVersion(ctx.exec);
  if (!version && !TUNNEL_UUID.test(name)) throw new ProvisionError(E_TUNNEL, `cloudflared is not on the PATH, so the tunnel name ${name} is not resolved to its UUID (the credentials file is <UUID>.json): install cloudflared (developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/), or give the tunnel's UUID; nothing was written`);
  // provision-fix-1: the credentials file, measured before the config is written (the operator's home: HOME of the environment)
  const id = tunnelId(name, ctx.exec ?? timedSpawn(EXEC_TIMEOUT_MS));
  const credentialsFile = tunnelCredentialsFile(ctx.env?.HOME || homedir(), id);
  if (!existsSync(credentialsFile)) throw new ProvisionError(E_TUNNEL, `the tunnel's credentials file ${credentialsFile} is missing (cloudflared tunnel create writes it in the operator's ~/.cloudflared; the config names it with credentials-file so the root service reads it); nothing was written`);
  put(configPath, tunnelConfig({ name, hostname, listen, caPool: join(ctx.baseDir, WEBHOOK_TLS.cert), credentialsFile }), 0o644);
  ctx.out(`tunnel: ${configPath}: ${hostname} → https://${listen.host}:${listen.port} over http2, the webhook certificate as the origin's CA, credentials ${credentialsFile}\n`);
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

