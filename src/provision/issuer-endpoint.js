// installer-2: the issuer endpoint's address and certificate names, the journal's recorded decision. `issuer.listen` is the
// host:port the issuer listens on (RIFTSEAL_ISSUER_LISTEN, the value the env step writes into runtime/riftseal.env and serve reads);
// `issuer.san` the names an agent on another machine reaches it under (DNS names and IPv4 addresses, RIFTSEAL_ISSUER_SAN). The
// endpoint certificate names 127.0.0.1 and localhost always, the listen host when it is an IPv4 address or a DNS name (a 0.0.0.0
// wildcard is not a certificate name), and every issuer.san entry. An IPv6 listen address, the [::] wildcard included, is refused:
// the certificate carries IPv4 addresses and DNS names, and an IPv6 listen address is not supported.
// A new provisioning asks both (the defaults, 127.0.0.1:8443 and no names, are today's loopback-only deployment); a journal of an
// earlier version without the record adopts the listen address it already runs on (one journal write, the status names it). A
// certificate whose names differ from the journal's is shown as a difference and issued again after "yes", with the same TLS key.
// The agent's issuer address is the first DNS name of issuer.san, else its first address, else the listen host; the agent checks
// the certificate's SAN against that address (src/executor/client.js), with the deployment CA it holds.
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { parseListen } from '../issuer/github/config.js';
import { ISSUER_TLS_PUBLIC, RUNTIME_KEYS } from '../issuer/github/runtime.js';
import { ProvisionError } from './journal.js';
import { materialOf, serverCertificate } from './material.js';

/** The default listen address of a new provisioning: loopback only (today's deployment). */
export const ISSUER_DEFAULT_LISTEN = '127.0.0.1:8443';
/** The names every endpoint certificate carries (the deployment's own loopback clients: the approver service, the self-test). */
export const ISSUER_BASE_SAN = Object.freeze([{ ip: '127.0.0.1' }, { dns: 'localhost' }]);
const WILDCARD = new Set(['0.0.0.0', '::']);
const DNS = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/** A listen host is loopback when it is localhost, ::1, or an IPv4 address whose first octet is 127. A string that is not an IPv4 address is not 127/8. */
export const isLoopback = (host) => host === 'localhost' || host === '::1' || (isIP(host) === 4 && Number(host.split('.')[0]) === 127);

/** RIFTSEAL_ISSUER_SAN: comma-separated DNS names and IPv4 addresses (the certificate encodes IPv4 only). A DNS name is stored in lower case. @returns { list } | { error } */
export function parseSan(v) {
  const items = String(v ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const dotted = (x) => /^[0-9.]+$/.test(x);
  // 0.0.0.0 is an IPv4 address and is still refused; so is every digit-and-dot token Node does not accept as IPv4
  const badIp = items.filter((x) => x === '0.0.0.0' || (dotted(x) && isIP(x) !== 4));
  if (badIp.length) return { error: `${badIp.join(', ')}: not an IPv4 address` };
  const bad = items.filter((x) => !(isIP(x) === 4 || (isIP(x) === 0 && DNS.test(x))));
  if (bad.length) return { error: `${bad.join(', ')}: not a DNS name or an IPv4 address (comma-separated)` };
  return { list: [...new Set(items.map((x) => (isIP(x) === 4 ? x : x.toLowerCase())))] };
}

/** The listen address is IPv6 (the [::] wildcard included). The certificate cannot name it. @returns a message, or null. */
export function ipv6ListenProblem(listen) {
  const parsed = parseListen(listen);
  if (!parsed || isIP(parsed.host) !== 6) return null;
  return `${listen} is an IPv6 address: the certificate carries IPv4 addresses and DNS names; an IPv6 listen address is not supported`;
}

const refuseIpv6 = (listen) => {
  const problem = ipv6ListenProblem(listen);
  if (problem) throw new ProvisionError('E_OPERATOR_INPUT', `RIFTSEAL_ISSUER_LISTEN: ${problem}`);
};

const entry = (x) => (isIP(x) === 4 ? { ip: x } : { dns: x.toLowerCase() });
export const sanText = (n) => (n.ip ? `IP:${n.ip}` : `DNS:${n.dns}`);

/** The certificate's names for a record: 127.0.0.1, localhost, the listen host (not a wildcard), issuer.san; once each. */
export function issuerSan({ listen, san }) {
  const host = parseListen(listen).host;
  const all = [...ISSUER_BASE_SAN, ...(WILDCARD.has(host) || isIP(host) === 6 ? [] : [entry(host)]), ...san.map(entry)];
  return all.filter((n, i) => all.findIndex((x) => sanText(x) === sanText(n)) === i);
}

/** The address an agent on another machine uses: the first DNS name of issuer.san, else its first address, else the listen host. */
export function agentAddress({ listen, san }) {
  const { host, port } = parseListen(listen);
  const name = san.find((x) => isIP(x) === 0) ?? san.find((x) => isIP(x) === 4) ?? (WILDCARD.has(host) ? null : host);
  return name ? `${name}:${port}` : null;
}

/** The names of a certificate (PEM), as sanText strings. */
export function certSan(pem) {
  const alt = new X509Certificate(pem).subjectAltName ?? '';
  return alt.split(', ').filter(Boolean).map((x) => x.replace(/^IP Address:/, 'IP:'));
}

/** The status line of the issuer endpoint. */
export function issuerStatusLine(record) {
  if (!record) return 'issuer endpoint: not recorded yet (riftseal-provision keys records it; env adopts the listen address of an earlier journal)';
  const host = parseListen(record.listen).host;
  const where = isLoopback(host) ? 'loopback: agents on this machine only' : `network: agents reach it at ${agentAddress(record) ?? 'no address (a wildcard listen address needs RIFTSEAL_ISSUER_SAN)'}`;
  return `issuer endpoint: ${record.listen} (${where}); certificate names ${issuerSan(record).map(sanText).join(', ')}${record.adopted ? '; adopted from the earlier journal (the listen address it runs on, no extra names)' : ''}`;
}

/**
 * The operator's inputs of a new provisioning (the keys step): the listen address and the extra names. @param value the
 * provisioning's value() (option, environment, journal, question). @returns the record { listen, san }
 */
export async function issuerInputs(ctx, value) {
  const listen = await value(ctx, 'RIFTSEAL_ISSUER_LISTEN', 'Issuer endpoint listen address for the agents (host:port; another machine\'s agent needs a non-loopback address)', (v) => (parseListen(v) ? ipv6ListenProblem(v) : '"host:port"'), ISSUER_DEFAULT_LISTEN);
  const san = await value(ctx, 'RIFTSEAL_ISSUER_SAN', 'Names the agents of other machines reach the issuer under, for its certificate (DNS names and IPv4 addresses, comma-separated)', (v) => parseSan(v).error ?? null, '');
  const record = { listen, san: parseSan(san).list };
  if (!agentAddress(record)) throw new ProvisionError('E_OPERATOR_INPUT', `RIFTSEAL_ISSUER_LISTEN ${listen} is a wildcard address: RIFTSEAL_ISSUER_SAN names the address the agents use`);
  return record;
}

/**
 * The env step's record: the journal's; an earlier journal without one adopts the listen address its keys step recorded (the
 * deployment runs on it) with no extra names: the one journal write. An operator input that differs from the record (a new
 * RIFTSEAL_ISSUER_LISTEN or RIFTSEAL_ISSUER_SAN) is the new record, written by commitIssuerRecord. @returns { record, changed }
 */
export function issuerRecord(ctx, given) {
  const { journal } = ctx;
  let record = journal.issuer();
  if (!record) {
    const listen = journal.result('keys')?.issuer_listen ?? journal.answer('RIFTSEAL_ISSUER_LISTEN');
    if (!parseListen(listen)) throw new ProvisionError('E_STEP_ORDER', 'the issuer endpoint has no listen address recorded: riftseal-provision keys first');
    refuseIpv6(listen);
    record = { listen, san: [], adopted: true, at: ctx.now() };
    journal.recordIssuer(record);
    ctx.out(`issuer endpoint: adopted from the earlier journal: ${listen}, no extra names (recorded once; set RIFTSEAL_ISSUER_LISTEN / RIFTSEAL_ISSUER_SAN to change it)\n`);
  }
  const wantListen = given(ctx, 'RIFTSEAL_ISSUER_LISTEN');
  const wantSan = ctx.options.RIFTSEAL_ISSUER_SAN ?? ctx.env.RIFTSEAL_ISSUER_SAN;
  const next = {
    listen: wantListen && wantListen !== record.listen ? wantListen : record.listen,
    san: wantSan !== undefined ? parseSan(wantSan).list : record.san,
  };
  if (!parseListen(next.listen)) throw new ProvisionError('E_OPERATOR_INPUT', 'RIFTSEAL_ISSUER_LISTEN: "host:port"');
  refuseIpv6(next.listen);
  if (wantSan !== undefined && parseSan(wantSan).error) throw new ProvisionError('E_OPERATOR_INPUT', `RIFTSEAL_ISSUER_SAN: ${parseSan(wantSan).error}`);
  if (!agentAddress(next)) throw new ProvisionError('E_OPERATOR_INPUT', `RIFTSEAL_ISSUER_LISTEN ${next.listen} is a wildcard address: RIFTSEAL_ISSUER_SAN names the address the agents use`);
  // a changed decision is recorded by commitIssuerRecord after the certificate names it (a refused certificate records nothing)
  const changed = next.listen !== record.listen || next.san.join(',') !== record.san.join(',');
  return { record: changed ? { listen: next.listen, san: next.san, at: ctx.now() } : record, changed };
}

/** The changed record into the journal (after the certificate names it): the record and the listen answer, one save. */
export function commitIssuerRecord(ctx, { record, changed }) {
  if (!changed) return;
  // a throw here is after the record is staged and before the save: the journal file stays the previous decision
  ctx.journal.recordIssuerDecision(record, () => ctx.faults?.at?.('issuer:after-record'));
  ctx.out(`issuer endpoint: recorded ${record.listen}, names ${record.san.join(', ') || 'none extra'}\n`);
}

/**
 * The endpoint certificate against the record: the same names, kept; another set, the difference is printed and, after "yes", the
 * certificate is issued again by the deployment CA for the same TLS key (no key is generated, read only to sign; nothing printed).
 */
export async function issuerCertificate(ctx, record, { put, caKeyPath }) {
  const certPath = join(ctx.baseDir, ISSUER_TLS_PUBLIC.cert);
  const want = issuerSan(record);
  const have = existsSync(certPath) ? certSan(readFileSync(certPath)) : [];
  const wantText = want.map(sanText);
  const diff = [...have.filter((x) => !wantText.includes(x)).map((x) => `- ${x}`), ...wantText.filter((x) => !have.includes(x)).map((x) => `+ ${x}`)];
  if (!diff.length) return { names: have, issued: false };
  ctx.out([`issuer endpoint: the certificate ${ISSUER_TLS_PUBLIC.cert} names ${have.join(', ') || 'nothing'}; the record needs (- in the certificate only, + to add):`, ...diff, ''].join('\n'));
  const yes = (await ctx.ask(`Type "yes" to issue the issuer endpoint certificate again for ${wantText.join(', ')} (the same TLS key, the deployment CA): `)).trim();
  if (yes !== 'yes') throw new ProvisionError('E_NOT_CONFIRMED', 'the issuer endpoint certificate is not issued again: the answer was not "yes"');
  let ca; let tls;
  try { ca = materialOf(createPrivateKey(readFileSync(caKeyPath))); tls = materialOf(createPrivateKey(readFileSync(join(ctx.baseDir, RUNTIME_KEYS.issuerTlsKey)))); } catch {
    throw new ProvisionError('E_KEY_PLACEMENT', `the deployment CA key or the issuer TLS key cannot be read (${RUNTIME_KEYS.issuerTlsKey}): the certificate is not issued again`);
  }
  put(certPath, serverCertificate(ca, tls, want, ctx.now()), 0o644);
  ctx.out(`issuer endpoint: certificate issued again for ${wantText.join(', ')}; restart serve so the endpoint presents it\n`);
  return { names: wantText, issued: true };
}
