// The configuration of the approver service (bin/riftseal-approver.js, approver-2), from the deployment environment. The approver
// page's origin and RP ID are the issuer's measurement point (RIFTSEAL_RUNTIME_APPROVAL_ORIGIN, RIFTSEAL_RUNTIME_RP_ID, MIP-SOLO-9);
// the service reads the same two values and refuses to start unless the origin is https://, its host is the RP ID and its port is
// the service's own port (Peter's decision D2: https://approve.riftseal.invalid:PORT, RP ID approve.riftseal.invalid, the hosts file
// points the name at 127.0.0.1 and ::1). Every value is required unless it has a stated default; a missing or malformed one is an
// ApproverConfigError (exit 2), never a silent default.
//   RIFTSEAL_RUNTIME_APPROVER_PORT         the port of the approver page (default 8444), on 127.0.0.1 and ::1
//   RIFTSEAL_RUNTIME_APPROVER_TLS_CERT     the page's certificate (a self-signed leaf for the RP ID name), relative to the base dir
//   RIFTSEAL_RUNTIME_APPROVER_TLS_KEY      its private key
//   RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT   the agent's loopback API (mTLS, the agent's client certificate from the deployment CA); default 8445
//   RIFTSEAL_RUNTIME_APPROVER_ISSUER       the issuer endpoint "host:port" (the service's own mTLS client)
//   RIFTSEAL_RUNTIME_APPROVER_CLIENT_CERT  the service's client certificate for the issuer, and
//   RIFTSEAL_RUNTIME_APPROVER_CLIENT_KEY   its key (the deployment CA is the issuer's client CA, issuer-client-ca.pem)
//   RIFTSEAL_RUNTIME_APPROVER_MANDATE      the owner-signed mandate (its approver credentials are allowCredentials)
//   RIFTSEAL_RUNTIME_APPROVER_MDS          enroll: the FIDO MDS3-derived authenticator entries (aaguid, types, hardware, roots)
//   RIFTSEAL_RUNTIME_APPROVER_CREDENTIALS  enroll: the credentials JSON file the provision sign step reads
import { LIVE_KEY_DIR, parseListen } from '../issuer/github/config.js';

export const APPROVER_DEFAULT_PORT = 8444;
export const APPROVER_DEFAULT_AGENT_PORT = 8445;
/**
 * The approver files of a provisioned deployment (their issuance and the browser trust step are the next round): the page
 * certificate (a self-signed leaf for the RP ID) and its key, the service's issuer client certificate (from the deployment CA) and
 * its key. The provision env step writes the approver variables only when all four exist.
 */
export const APPROVER_FILES = Object.freeze({
  tlsCert: `${LIVE_KEY_DIR}/approver-tls.cert.pem`, tlsKey: `${LIVE_KEY_DIR}/approver-tls.key.pem`,
  clientCert: `${LIVE_KEY_DIR}/approver-client.cert.pem`, clientKey: `${LIVE_KEY_DIR}/approver-client.key.pem`,
});

export class ApproverConfigError extends Error {
  constructor(message) { super(message); this.name = 'ApproverConfigError'; }
}

const PORT = (v) => (/^[0-9]{1,5}$/.test(v ?? '') && Number(v) >= 1 && Number(v) <= 65535 ? Number(v) : null);

/** Whether the deployment configures the approver service at all (the preflight and the selftest choose their path from it). */
export const approverConfigured = (env) => Object.keys(env).some((k) => k.startsWith('RIFTSEAL_RUNTIME_APPROVER_'));

/**
 * The origin rule (D2): https, the host is the RP ID, the port is the service's port (explicit in the origin).
 * @returns null or the English reason
 */
export function originIssue(origin, rpId, port) {
  let u;
  try { u = new URL(origin); } catch { return `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN (${origin}) is not an origin`; }
  if (u.origin !== origin) return `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN (${origin}) is not an origin (no path, no query, no trailing slash)`;
  if (u.protocol !== 'https:') return `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN (${origin}) is not https:// (MIP-SOLO-9)`;
  if (u.hostname !== rpId) return `the host of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN (${u.hostname}) is not RIFTSEAL_RUNTIME_RP_ID (${rpId})`;
  if (Number(u.port || 443) !== port) return `the port of RIFTSEAL_RUNTIME_APPROVAL_ORIGIN (${u.port || 443}) is not RIFTSEAL_RUNTIME_APPROVER_PORT (${port})`;
  return null;
}

/** @param env @param o { enroll: the enrollment command (its MDS and credentials files instead of the agent API) } @returns the configuration */
export function approverConfig(env, { enroll = false } = {}) {
  const need = (k, test, what) => {
    const v = test(env[k]);
    if (v === null || v === undefined || v === false) throw new ApproverConfigError(`${k} must be ${what}`);
    return v;
  };
  const path = (v) => (typeof v === 'string' && v.length > 0 ? v : null);
  const origin = need('RIFTSEAL_RUNTIME_APPROVAL_ORIGIN', path, 'the https:// origin of the approver page');
  const rpId = need('RIFTSEAL_RUNTIME_RP_ID', (v) => (/^[a-z0-9.-]{1,253}$/i.test(v ?? '') ? v.toLowerCase() : null), 'a WebAuthn RP ID (a host name)');
  const profile = need('RIFTSEAL_RUNTIME_PROFILE', (v) => (['team', 'solo'].includes(v) ? v : null), '"team" or "solo"');
  const port = env.RIFTSEAL_RUNTIME_APPROVER_PORT === undefined ? APPROVER_DEFAULT_PORT : need('RIFTSEAL_RUNTIME_APPROVER_PORT', PORT, 'a port (1-65535)');
  const issue = originIssue(origin, rpId, port);
  if (issue) throw new ApproverConfigError(issue);
  const base = {
    origin, rpId, profile, port, hosts: ['127.0.0.1', '::1'],
    tlsCert: need('RIFTSEAL_RUNTIME_APPROVER_TLS_CERT', path, 'the path of the approver page certificate'),
    tlsKey: need('RIFTSEAL_RUNTIME_APPROVER_TLS_KEY', path, 'the path of the approver page key'),
    mandate: need('RIFTSEAL_RUNTIME_APPROVER_MANDATE', path, 'the path of the owner-signed mandate'),
    runtimeDir: need('RIFTSEAL_RUNTIME_DIR', path, 'the runtime directory (the policy and the owner key pin)'),
  };
  if (enroll) {
    return {
      ...base,
      mds: need('RIFTSEAL_RUNTIME_APPROVER_MDS', path, 'the path of the MDS3-derived authenticator entries'),
      credentials: need('RIFTSEAL_RUNTIME_APPROVER_CREDENTIALS', path, 'the path of the credentials JSON file'),
    };
  }
  // issuer-sweep-1 (8): the agent API's default port, as the page port has its default (the env step writes it, README)
  const agentPort = env.RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT === undefined ? APPROVER_DEFAULT_AGENT_PORT : need('RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT', PORT, 'a port (1-65535) for the agent API');
  if (agentPort === port) throw new ApproverConfigError('RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT must differ from RIFTSEAL_RUNTIME_APPROVER_PORT (the agent never reaches the page)');
  return {
    ...base, agentPort,
    issuer: need('RIFTSEAL_RUNTIME_APPROVER_ISSUER', parseListen, '"host:port" (the issuer endpoint)'),
    clientCert: need('RIFTSEAL_RUNTIME_APPROVER_CLIENT_CERT', path, 'the path of the service client certificate'),
    clientKey: need('RIFTSEAL_RUNTIME_APPROVER_CLIENT_KEY', path, 'the path of the service client key'),
  };
}
