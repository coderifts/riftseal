// The runtime of the hosted path for one process (bin/riftseal-github.js serve --runtime src/issuer/github/runtime.js): the issuer,
// the persisted store, the consumption point and the receipt writer, built from files. Every value is required and a missing one
// is a GithubConfigError (fail closed); the secret files get the placement, mode and owner measurement of the live configuration
// (src/issuer/github/live.js).
//
// Configuration (environment):
//   RIFTSEAL_RUNTIME_DIR             the runtime directory: policy.cose, mandate.cose, mandate-history.cose (owner-signed),
//                                    store-reattestation.cose (the owner's signed re-attestation of the store indexes, MIP-PROTO-43),
//                                    owner-public.pem (the pin of the owner signing key); the store under store/, the receipts under
//                                    receipts/
//   RIFTSEAL_RUNTIME_STORE_BACKEND   `soft`: the software store persisted to files (src/store/soft/file-store.js). It does not
//                                    attest, so the hosted path is `enforcement: observe` (MIP-GIT-17); the service says so in its log
//   RIFTSEAL_RUNTIME_PROFILE         `team` or `solo` (the issuer deployment data, 2.1); `solo` needs the approval origin (MIP-SOLO-9)
//   RIFTSEAL_RUNTIME_APPROVAL_ORIGIN the https:// origin of the approver app
//   RIFTSEAL_RUNTIME_RP_ID           the WebAuthn RP ID of the approver app
//   RIFTSEAL_RUNTIME_WORKLOAD_ID     the SPIFFE ID of the hosted check (in the mandate's scope.workloads)
//   RIFTSEAL_RUNTIME_TSA_URL         (optional, semakor-a-4) the http(s) URL of the RFC 3161 TSA the policy's anchor_sources tsa element
//                                    pins; without it a policy tsa source gives no token (an anchor_unavailable alert)
//   RIFTSEAL_RUNTIME_TSA_AUTH        (optional, tsa-basic-auth) `user:password` of the TSA's HTTP Basic authentication, sent only to
//                                    an https:// TSA URL (with an http:// one the start stops); empty or absent: no Authorization header.
//                                    The value is never printed, logged, alerted or written anywhere but this environment file
//   RIFTSEAL_RUNTIME_NTS_SOURCES_FILE (optional) the NTS source table, JSON [{ name, host, port?, operator, asn }], relative to the base
//                                    directory (docs/operations.md); without it the demo deployment's two sources (src/time/nts-client.js)
//   RIFTSEAL_ISSUER_LISTEN           host:port of the issuer endpoint (HTTPS, mTLS, MIP-WIRE-18): POST /v1/permit for the agent,
//                                    POST /v1/approval (the approval nonce, U-179) and the read-only snapshot GETs; activation, countersignature, anchoring and owner objects stay
//                                    in this process and are not opened
// Keys (secret files): .coderifts/keys/issuer-signing.pem (Ed25519 or P-256), .coderifts/keys/executor-signing.pem (P-256: the
// receipt is ESP256), .coderifts/keys/issuer-tls.key.pem (the endpoint's TLS key). Not secret, but required:
// .coderifts/keys/issuer-tls.cert.pem (the endpoint certificate) and .coderifts/keys/issuer-client-ca.pem (the CA that issues the
// agent's client certificate; the workload identity is the certificate's SPIFFE URI SAN and must be in scope.workloads, MIP-PROTO-7).
// The owner signing key is not one of them (MIP-DIV-21, MIP-CONF-768): owner-public.pem holds a public key only, and no private key
// of this process is the owner key (ownerKeyIssues); otherwise the start is a configuration error.
//
// On the first start the store directory is empty: the runtime provisions the store, writes its files, prints the counter_id and
// chain_id the owner has to sign (store-reattestation.cose) and stops (E_REATTESTATION_REQUIRED). On every later start the store is
// loaded and checked (E_STORE_ROLLBACK on a store file put back), and the controller continues from its epoch. The issuer's epochs
// and the Permits it issued persist next to the store (mip-window-1, U-208: epochs.json, issued-permits.json): a Permit in the book
// can be activated after a restart, and one that the store has a record of, or whose activated bit the book carries
// (mip-window-1b), comes back activated (a second consuming activation is refused); the bindings and the other registers live in
// the process; the consume records and binding uniqueness persist in the store.
import { createHash, createPublicKey, createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { isIP } from 'node:net';
import { join, resolve } from 'node:path';
import { encode, decode } from '../../cbor.js';
import { lowS, verify as coseVerify } from '../../cose.js';
import { digest } from '../../digest.js';
import { thumbprint, coseKeyFromKeyObject } from '../../thumbprint.js';
import { DEFAULT_CONFIG, Issuer } from '../issuer.js';
import { Rejection, CODES as REJECTION_CODES } from '../rejection.js';
import { LEEWAY, PERMIT_MAX_TTL } from '../constants.js';
import { activateInProcess, openPermit } from '../activation.js';
import { EPOCHS_FILE, EpochFileError, readEpochs, currentEpochs, steppedHistory, writeEpochs } from '../epochs.js';
import { ISSUED_PERMITS_FILE, PermitBook, restoreIssuedPermits } from '../permit-book.js';
import { closeServer } from '../../server-close.js';
import { syncDir, writeDurable, writeSynced } from '../../durable-file.js';
import { LIVE_KEY_DIR, GithubConfigError, appNamesOf, parseListen } from './config.js';
import { createIssuerServer } from '../server.js';
import { agentWorkdirs, secretFileIssues, workdirPlacement } from './live.js';
import { openFileStore } from '../../store/soft/file-store.js';
import { loadWriterBaseline, WriterBaselineError, WRITER_BASELINE_FILE } from './writer-baseline.js';
import { Controller, E_LEASE_HELD } from '../../store/soft/controller.js';
import { holdPidFile, releasePidFile } from '../../store-lock.js';
import { ConsumptionPoint } from '../../executor/consumption-point.js';
import { signReceipt } from '../../executor/receipt.js';
import { assembleBundle } from '../../executor/stub.js';
import { hostedReceiptPayload } from '../../executor/github-hook/receipt.js';
import { verifyBundle } from '../../verifier/index.js';
import { pinnedRegistry } from '../../xlt/pinned.js';
import { changedPaths, commitTreeOid, fetchTree, fetchTreeListing, treeSha256 } from '../../executor/github-hook/tree.js';
import { OBSERVE_FILE } from '../../executor/github-hook/observer.js';
import { SignCountBook, SIGN_COUNT_FILE } from '../sign-counts.js';
import { approverConfig, approverConfigured, ApproverConfigError } from '../../approver/config.js';
import { executorRoutes } from './executor-api.js';
import { OWNER_ROOT_PUBLIC, readHistoryArchive, readKeyChanges, readRecoveryPin } from './owner-chain.js';
import { bundleFileBytes, bundleFiles, loadBundleFile, BUNDLE_FILE_NAME } from '../../verifier/bundle-file.js';
import { publishReceiptBundle, publishSidecar as publishSidecarFile, publishDeployFile } from '../../executor/github-hook/receipt-ref.js';
import { DEPLOY_FILE, DEPLOY_PENDING_FILE, DEPLOY_POINT_ID, deployWaitOf, pendingActionDigest, deployMaterial, deployDomain } from '../../executor/github-hook/deploy-gate.js';
import { isDeployTarget } from '../permit.js';
import { isOid } from '../../git-oid.js';
import { deployActionDigest } from '../../executor/package.js';
import { signSidecar, SIDECAR_FILE } from '../../executor/github-hook/sidecar.js';
import { httpOf } from './rest.js';
import { liveClock, readSourceTable } from '../../time/nts-client.js';
import { appendJsonl, eventJournal } from '../event-journal.js';
import { CheckpointError, openReceiptCheckpoints, RECEIPT_CHECKPOINTS_FILE } from './receipt-checkpoint.js';
import { hasUserinfo, requestToken, userinfoText, withoutUserinfo } from './tsa-client.js';
import { withToken } from '../anchor-tsa.js';
import { verifyTsaToken } from '../../anchor-tsa.js';

export const RUNTIME_FILES = Object.freeze({
  policy: 'policy.cose', mandate: 'mandate.cose', mandateHistory: 'mandate-history.cose', reattestation: 'store-reattestation.cose', ownerKey: 'owner-public.pem',
});
export const RUNTIME_KEYS = Object.freeze({ issuer: `${LIVE_KEY_DIR}/issuer-signing.pem`, executor: `${LIVE_KEY_DIR}/executor-signing.pem`, issuerTlsKey: `${LIVE_KEY_DIR}/issuer-tls.key.pem` });
/** The endpoint's certificate and the client CA: not secret, but required and placed outside the agent working directories. */
export const ISSUER_TLS_PUBLIC = Object.freeze({ cert: `${LIVE_KEY_DIR}/issuer-tls.cert.pem`, clientCa: `${LIVE_KEY_DIR}/issuer-client-ca.pem` });
/** The routes the hosted runtime opens: the agent's Permit request, the approval nonce (U-179) and the read-only snapshots. */
export const OPEN_ROUTES = Object.freeze(['/v1/permit', '/v1/approval', 'snapshots']);
export const STORE_ID = 'hosted-store-1';
export const CONSUMPTION_POINT_ID = 'cp-hosted-1';
/** fix-050: the pages of 100 deployments the deploy translator's base is looked for in (newest first by created_at). */
export const DEPLOY_BASE_PAGES = 3;
// hotfix-011: the lease's renewal margin in seconds (it was named TIME_ERROR_BOUND and also written, as 120 ms, into every receipt's
// time_error_bound; the receipt's bound now comes from the trusted clock)
const LEASE_MARGIN_S = 120;
/** hotfix-011: the trusted-time failures that are configuration (the next start decides); the others are retried with the receipt. */
const TIME_CONFIG_CODES = Object.freeze(['E_NTS_SOURCES', 'E_NTS_INDEPENDENCE', 'E_NTS_TABLE']);
/** hotfix-011: the hosted runtime has no trusted clock (no clock was given, and none could be built): it does not start. */
export const E_NTS_CLOCK = 'E_NTS_CLOCK';
const LEASE_SECONDS = 3600;

export class RuntimeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'RuntimeError'; this.code = code; }
}

const hex = (b) => Buffer.from(b).toString('hex');

/** installer-2: the code of a missing issuer endpoint address (serve and the preflight's issuer-endpoint line). */
export const E_ISSUER_LISTEN = 'E_ISSUER_LISTEN';

/** The runtime configuration from the environment; every value required. */
export function runtimeConfig(env, baseDir) {
  const need = (k, test, what) => {
    const v = env[k];
    if (!test(v)) throw new GithubConfigError(`${k} must be ${what}`);
    return v;
  };
  const dir = resolve(baseDir, need('RIFTSEAL_RUNTIME_DIR', (v) => typeof v === 'string' && v.length > 0, 'the runtime directory'));
  const backend = need('RIFTSEAL_RUNTIME_STORE_BACKEND', (v) => v === 'soft' || v === 'tpm', '"soft" or "tpm"');
  if (backend === 'tpm') throw new GithubConfigError('RIFTSEAL_RUNTIME_STORE_BACKEND=tpm: this runtime has no TPM store yet (the hosted path enforces only with a TPM store, MIP-GIT-17); use "soft", which is observe-only');
  const profile = need('RIFTSEAL_RUNTIME_PROFILE', (v) => v === 'team' || v === 'solo', '"team" or "solo"');
  const approvalOrigin = need('RIFTSEAL_RUNTIME_APPROVAL_ORIGIN', (v) => { try { const u = new URL(v); return u.protocol === 'https:' && u.origin === v; } catch { return false; } }, 'an https:// origin');
  const rpId = need('RIFTSEAL_RUNTIME_RP_ID', (v) => /^[a-z0-9.-]{1,253}$/i.test(v ?? ''), 'a WebAuthn RP ID (a host name)');
  const workloadId = need('RIFTSEAL_RUNTIME_WORKLOAD_ID', (v) => /^spiffe:\/\/[^/\s]+\/\S+$/.test(v ?? ''), 'a SPIFFE ID');
  // installer-2: the address is the provisioning journal's recorded decision, written into the environment file; without the line
  // serve stops, it never falls back to a loopback address
  if (env.RIFTSEAL_ISSUER_LISTEN === undefined || env.RIFTSEAL_ISSUER_LISTEN === '') throw new GithubConfigError(`${E_ISSUER_LISTEN}: RIFTSEAL_ISSUER_LISTEN is not in the environment: the issuer endpoint has no address (riftseal-provision env writes it into runtime/riftseal.env from the journal); serve does not fall back to a loopback address`);
  const issuerListen = parseListen(env.RIFTSEAL_ISSUER_LISTEN);
  // GithubConfigError carries no code field (the class is not coded elsewhere): the code is the start of the message
  if (!issuerListen) throw new GithubConfigError(`${E_ISSUER_LISTEN}: RIFTSEAL_ISSUER_LISTEN must be "host:port" (the issuer endpoint)`);
  if (isIP(issuerListen.host) === 6) throw new GithubConfigError(`${E_ISSUER_LISTEN}: RIFTSEAL_ISSUER_LISTEN ${env.RIFTSEAL_ISSUER_LISTEN} is an IPv6 address: the certificate carries IPv4 addresses and DNS names; an IPv6 listen address is not supported`);
  // hotfix-011: the deployment's NTS source table (optional; without it the demo deployment's two sources)
  const ntsSourcesFile = env.RIFTSEAL_RUNTIME_NTS_SOURCES_FILE ? resolve(baseDir, env.RIFTSEAL_RUNTIME_NTS_SOURCES_FILE) : null;
  // semakor-a-4 (T4b): the TSA's URL; the policy's tsa element pins its key, not its address (2.1)
  const tsaUrl = env.RIFTSEAL_RUNTIME_TSA_URL || null;
  // fix-041: a TSA URL with a user name or password stops the start (the credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH); the message
  // names the URL without them
  if (tsaUrl !== null && hasUserinfo(tsaUrl)) throw new GithubConfigError(`RIFTSEAL_RUNTIME_TSA_URL ${withoutUserinfo(tsaUrl)} carries ${userinfoText(tsaUrl)}: the TSA credentials belong in ${TSA_AUTH_VAR}, sent only to an https:// URL`);
  if (tsaUrl !== null && !/^https?:\/\/[^\s/]+(\/\S*)?$/.test(tsaUrl)) throw new GithubConfigError(`RIFTSEAL_RUNTIME_TSA_URL ${tsaUrl} is not an http:// or https:// URL`);
  const tsaAuth = tsaAuthOf(env, tsaUrl);
  // deploy-gate-1 (MIP 1.2az): the deployment gate's own window for a decision (RIFTSEAL_RUNTIME_DEPLOY_WAIT_S, 1 to 86400 s)
  let deployWaitS;
  try { deployWaitS = deployWaitOf(env.RIFTSEAL_RUNTIME_DEPLOY_WAIT_S); } catch (e) { throw new GithubConfigError(e.message); }
  const rc = { deployWaitS, dir, backend, profile, approvalOrigin, rpId, workloadId, issuerListen, ntsSourcesFile, tsaUrl, tsaAuthSet: tsaAuth !== null, storeDir: join(dir, 'store'), receiptDir: join(dir, 'receipts') };
  // tsa-basic-auth: the credentials are a non-enumerable property, so that no printout, JSON or inspection of the configuration shows them
  Object.defineProperty(rc, 'tsaAuth', { value: tsaAuth, enumerable: false });
  return rc;
}

/** tsa-basic-auth: the environment variable of the TSA's Basic authentication (`user:password`). */
export const TSA_AUTH_VAR = 'RIFTSEAL_RUNTIME_TSA_AUTH';

/**
 * tsa-basic-auth: RIFTSEAL_RUNTIME_TSA_AUTH, `user:password` (RFC 7617: the user without a colon, the password after the first
 * one); empty or absent is none. Set beside an http:// TSA URL it stops the start: a password is not sent in cleartext. No message
 * carries the value. @returns the `user:password` string or null
 */
function tsaAuthOf(env, tsaUrl) {
  const v = env[TSA_AUTH_VAR];
  if (v === undefined || v === '') return null;
  // fix-041: the password may hold any character but a control character (a space or a quote too, written in the quoted form of the
  // environment file, src/provision/env-file.js); the user stays without a colon and without whitespace (RFC 7617)
  if (typeof v !== 'string' || !/^[^:\s]+:[^\x00-\x1f\x7f]+$/.test(v)) throw new GithubConfigError(`${TSA_AUTH_VAR} must be user:password (a user without a colon or whitespace, a password without a control character); the value is not shown`);
  if (tsaUrl !== null && !tsaUrl.startsWith('https://')) throw new GithubConfigError(`${TSA_AUTH_VAR} is set, but RIFTSEAL_RUNTIME_TSA_URL ${tsaUrl} is not https://: the TSA password is not sent in cleartext; name the TSA's https:// URL or remove ${TSA_AUTH_VAR}`);
  return v;
}

/** The files the runtime reads, with whether they are secret (mode, owner, placement) or only must exist. */
export function runtimeFiles(rc) {
  return [
    ...Object.values(RUNTIME_KEYS).map((path) => ({ path, secret: true })),
    ...Object.values(ISSUER_TLS_PUBLIC).map((path) => ({ path, secret: false })),
    // the re-attestation is not required up front: the first start provisions the store whose indexes the owner then signs
    ...Object.entries(RUNTIME_FILES).filter(([k]) => k !== 'reattestation').map(([, f]) => ({ path: join(rc.dir, f), secret: false })),
  ];
}

/** A COSE signer from a private key: Ed25519 → alg -19, P-256 → -9 (ESP256), kid = RFC 9679 thumbprint. */
export function signerOf(privateKey) {
  const publicKey = createPublicKey(privateKey);
  const coseKey = coseKeyFromKeyObject(publicKey);
  const ed = privateKey.asymmetricKeyType === 'ed25519';
  if (!ed && !(privateKey.asymmetricKeyType === 'ec' && privateKey.asymmetricKeyDetails?.namedCurve === 'prime256v1')) throw new GithubConfigError('a signing key is Ed25519 or P-256');
  // audit-9-f1 (2): the ESP256 signature in its low-S form (S above n/2 written as n − S, src/cose.js lowS), as the COSE signer writes it
  const signRaw = ed ? (m) => new Uint8Array(cryptoSign(null, m, privateKey)) : (m) => lowS(new Uint8Array(cryptoSign('sha256', m, { key: privateKey, dsaEncoding: 'ieee-p1363' })));
  return { alg: ed ? -19 : -9, kid: thumbprint(coseKey), signRaw, publicKey, coseKey };
}

/**
 * MIP-DIV-21 (MIP-CONF-768): the owner signing key is not on the machine of the executor, which is this process. What the process
 * can measure: the owner pin file holds a public key only (a private key PEM there also yields the public key, and the runtime
 * would run with the owner's private key beside it), and no private key this process is configured with (the issuer, executor and
 * issuer TLS keys, the four App keys, the webhook TLS key) is the owner key. A key file that cannot be read is an issue (fail closed).
 * The runtime directory holds no private key at all (`scanDirs`: every regular file at its top level is read; a PEM private key
 * block in any of them is an issue, whoever's key it is), so the owner key copied next to the owner-signed objects is caught too.
 * Not measured: other files of the machine, the agent's machine, and whether the owner key lives in an HSM or an OS key store.
 * @param o { ownerPem (the bytes of owner-public.pem), ownerKey (its public KeyObject), keyFiles ([path] relative to baseDir), baseDir,
 *   scanDirs ([absolute directory]: the runtime directory) }
 * @returns [string] the issues (empty: none of the measured places holds the owner key)
 */
export function ownerKeyIssues({ ownerPem, ownerKey, keyFiles, baseDir, scanDirs = [] }) {
  const out = [];
  const text = Buffer.from(ownerPem).toString('utf8');
  let privateInPin = PRIVATE_PEM.test(text);
  if (!privateInPin) { try { createPrivateKey(text); privateInPin = true; } catch { /* a public key only: expected */ } }
  if (privateInPin) out.push(`${RUNTIME_FILES.ownerKey} holds a private key: the owner signing key is on the executor machine`);
  const spki = (k) => k.export({ type: 'spki', format: 'der' });
  const owner = spki(ownerKey);
  for (const path of keyFiles) {
    let pub;
    try { pub = createPublicKey(createPrivateKey(readFileSync(resolve(baseDir, path)))); } catch { out.push(`${path}: the key cannot be read`); continue; }
    if (pub.asymmetricKeyType === ownerKey.asymmetricKeyType && Buffer.compare(spki(pub), owner) === 0) out.push(`${path} is the owner signing key`);
  }
  for (const dir of scanDirs) {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (!e.isFile() || e.name === RUNTIME_FILES.ownerKey) continue;
      let body;
      try { body = readFileSync(join(dir, e.name)); } catch { out.push(`${join(dir, e.name)}: cannot be read`); continue; }
      if (PRIVATE_PEM.test(body.toString('latin1'))) out.push(`${join(dir, e.name)} holds a private key: the runtime directory holds no private key`);
    }
  }
  return out;
}
const PRIVATE_PEM = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

export function readKey(baseDir, path) {
  try { return createPrivateKey(readFileSync(resolve(baseDir, path))); } catch { throw new GithubConfigError(`the key ${path} cannot be read`); }
}

/** The receipt chain of the consumption point from the receipt directory: { seq, previousCoreDigest } of the next receipt. */
/**
 * sweep-1 (3): the receipt directory this runtime wrote before for the Permit's jti, taken over by the retry: its permit.cose is the
 * Permit's bytes, its bundle.cbor carries its receipt.cose, and its stored verifier-output.json is the verifier's current output. More
 * than one directory for the jti, or one with other Permit bytes, is E_RECEIPT_DUPLICATE (a jti has one receipt). sweep-1b: a receipt
 * directory that cannot be read (its permit.cose, so its jti is unknown; or, for this jti, a missing or undecodable file, a bundle
 * that does not carry its receipt, a stored output that is not the verifier's) is E_RECEIPT_DIR_DAMAGED: fail-closed, the directory
 * stays where it is, no second receipt is written, and the decision is the operator's. hygiene-2 (2): `index` ({ directory name → jti
 * hex }, RECEIPT_INDEX_FILE) gives the jti of the directories it names without reading them; a directory it does not name (written
 * before the index, a crash between the directory and the index, a copy put there by hand) is read as before, and `onDecoded(name,
 * jti)` is told of it. Without an index every directory is read (the deployment before hygiene-2). @returns { name, result } | null
 */
export function earlierReceipt(receiptDir, permit, { index = null, onDecoded = () => {} } = {}) {
  const jti = hex(permit.payload.get(7));
  if (!existsSync(receiptDir)) return null;
  const damaged = (name, why) => new RuntimeError(E_RECEIPT_DIR_DAMAGED, `the receipt directory ${join(receiptDir, name)} ${why}; it stays where it is and no second receipt is written for jti ${jti}: repair it or move it out of ${receiptDir} by hand (a decision of the operator)`);
  const mine = readdirSync(receiptDir).filter((n) => /^[0-9]{8}-[0-9a-f]{64}$/.test(n)).filter((n) => {
    if (index && typeof index[n] === 'string') return index[n] === jti;
    let of;
    try { of = hex(decode(decode(new Uint8Array(readFileSync(join(receiptDir, n, 'permit.cose'))))[2]).get(7)); } catch (e) {
      throw damaged(n, `has no readable permit.cose (${e.code ?? e.message}), so its jti is unknown and it may be this jti's receipt`);
    }
    onDecoded(n, of);
    return of === jti;
  }).sort();
  if (mine.length === 0) return null;
  if (mine.length > 1) throw new RuntimeError(E_RECEIPT_DUPLICATE, `${mine.length} receipt directories for jti ${jti} (${mine.join(', ')}): a jti has one receipt; keep the one its receipt ref names and move the others out of ${receiptDir}`);
  const dir = join(receiptDir, mine[0]);
  const read = (f) => new Uint8Array(readFileSync(join(dir, f)));
  if (Buffer.compare(Buffer.from(read('permit.cose')), Buffer.from(permit.bytes)) !== 0) throw new RuntimeError(E_RECEIPT_DUPLICATE, `the receipt directory ${mine[0]} names jti ${jti} with other Permit bytes: a jti has one receipt`);
  let bytes; let bundleBytes; let bundle; let stored; let countersignature;
  try {
    bytes = read('receipt.cose');
    bundleBytes = read(BUNDLE_FILE_NAME);
    bundle = loadBundleFile(bundleBytes);
    stored = readFileSync(join(dir, 'verifier-output.json'), 'utf8');
    countersignature = existsSync(join(dir, 'countersignature.cose')) ? read('countersignature.cose') : null;
  } catch (e) {
    throw damaged(mine[0], `is damaged (${e.code === 'ENOENT' ? `missing ${e.path?.split('/').pop()}` : e.message})`);
  }
  if (Buffer.compare(Buffer.from(bundle.receipt ?? []), Buffer.from(bytes)) !== 0) throw damaged(mine[0], `is damaged (its ${BUNDLE_FILE_NAME} does not carry its receipt.cose)`);
  const v = verifyBundle(bundle);
  // sweep-1b: the stored verifier output is the one written with the receipt; the takeover needs it to be the verifier's current
  // output, byte for byte (a stored exit code 9 beside a current 0 is not taken over silently)
  if (stored !== `${JSON.stringify(v.output)}\n`) throw damaged(mine[0], `is damaged (its verifier-output.json is not the verifier's current output of its ${BUNDLE_FILE_NAME}; the verifier now gives exit ${v.exitCode})`);
  let marked; let payload;
  try {
    marked = countersignature ? (decode(decode(countersignature)[2]).get('issuer_verified') ?? []).includes('new_tip_oid') : false;
    payload = decode(decode(bytes)[2]);
  } catch (e) {
    throw damaged(mine[0], `is damaged (${e.message})`);
  }
  // t6a-collect: the evidence written with that receipt, when it was (no part of the receipt: a missing or unreadable one is none)
  let evidence = null;
  try { evidence = JSON.parse(readFileSync(join(dir, EVIDENCE_FILE), 'utf8')); } catch { evidence = null; }
  // t6b-sidecar: the sidecar written with that receipt, when it was (no part of the receipt; the takeover publishes these bytes, it
  // signs no second one)
  const sidecar = existsSync(join(dir, SIDECAR_FILE)) ? new Uint8Array(readFileSync(join(dir, SIDECAR_FILE))) : null;
  // deploy-gate-1: the deployment data written with that receipt, when it was
  const deploy = existsSync(join(dir, DEPLOY_FILE)) ? new Uint8Array(readFileSync(join(dir, DEPLOY_FILE))) : null;
  return { name: mine[0], result: { bytes, payload, countersignature, issuerVerified: { new_tip_oid: marked }, paired: null, verifier: { exitCode: v.exitCode, output: v.output, reason: v.detail.reasons[0] ?? null }, path: dir, bundleBytes, takenOver: true, ...(evidence ? { evidence } : {}), ...(sidecar ? { sidecar } : {}), ...(deploy ? { deploy } : {}) } };
}

/** sweep-1 (3): two receipt directories for one jti, or one with other Permit bytes. */
export const E_RECEIPT_DUPLICATE = 'E_RECEIPT_DUPLICATE';
/** sweep-1b: a receipt directory that cannot be read or whose files disagree: fail-closed, the operator decides by hand. */
export const E_RECEIPT_DIR_DAMAGED = 'E_RECEIPT_DIR_DAMAGED';

const RECEIPT_DIR_NAME = /^[0-9]{8}-[0-9a-f]{64}$/;
const receiptDirs = (receiptDir) => (existsSync(receiptDir) ? readdirSync(receiptDir).filter((n) => RECEIPT_DIR_NAME.test(n)).sort() : []);
const coreDigestOf = (receiptDir, name) => digest('receipt-core', decode(new Uint8Array(readFileSync(join(receiptDir, name, 'receipt.cose'))))[2]);

/** hosted-sweep-1 (8): the runtime's record of its receipt chain, next to the store (the head after the last receipt it wrote). */
export const RECEIPT_CHAIN_FILE = 'receipt-chain.json';
/** audit-6 follow-up 1: the running serve's process id in the store directory (written after the start, removed at the close). */
export const SERVE_PID_FILE = 'serve.pid';

/**
 * hygiene-2 (2): the runtime's index of its receipt directories, next to the store: { format: 1, dirs: { directory name → jti hex } },
 * written after each receipt directory, so that earlierReceipt reads only the directories it does not name. A missing or unreadable
 * index is null: every directory is read (as before), the log says so, and the index is written from that read.
 */
export const RECEIPT_INDEX_FILE = 'receipt-index.json';
export function readReceiptIndex(file) {
  if (!existsSync(file)) return { index: null, why: 'missing (a deployment from before hygiene-2)' };
  try {
    const doc = JSON.parse(readFileSync(file, 'utf8'));
    if (doc?.format !== 1 || typeof doc.dirs !== 'object' || doc.dirs === null || Object.entries(doc.dirs).some(([n, j]) => !RECEIPT_DIR_NAME.test(n) || !/^[0-9a-f]{32}$/.test(j))) return { index: null, why: 'not a receipt index (format 1)' };
    return { index: doc.dirs, why: null };
  } catch (e) { return { index: null, why: `unreadable (${e.message})` }; }
}
export function writeReceiptIndex(file, dirs) {
  writeDurable(file, `${JSON.stringify({ format: 1, dirs }, null, 2)}\n`); // audit-6 (M6, U-216): fsync, rename, directory fsync
}

/**
 * The receipt chain of the consumption point: { seq, previousCoreDigest } of the next receipt. hosted-sweep-1 (8): from the runtime's
 * record (RECEIPT_CHAIN_FILE: { seq, previous_core_digest, last }), not from the directory's contents; the receipt directory must
 * continue it: its last receipt is the recorded `last`, or one step further (a crash between the receipt directory and the record:
 * the directory named seq `seq`, whose receipt's previous_receipt_core_digest is the recorded head, is taken as the continuation).
 * Another directory (a receipt moved out, or one the record does not know) is E_RECEIPT_DIR_DAMAGED, fail-closed: no receipt is
 * written until the operator restores it. Without the record (a deployment from before this round) the chain is the directory's,
 * as before.
 */
function receiptChain(receiptDir, chainFile) {
  const done = receiptDirs(receiptDir);
  const fromDir = () => (done.length ? { seq: Number(done.at(-1).slice(0, 8)) + 1, previousCoreDigest: coreDigestOf(receiptDir, done.at(-1)), last: done.at(-1) } : { seq: 0, previousCoreDigest: null, last: null });
  if (!existsSync(chainFile)) return fromDir();
  let rec;
  try {
    const j = JSON.parse(readFileSync(chainFile, 'utf8'));
    if (!Number.isSafeInteger(j.seq) || j.seq < 0 || !(j.previous_core_digest === null || /^[0-9a-f]{64}$/.test(j.previous_core_digest)) || !(j.last === null || RECEIPT_DIR_NAME.test(j.last))) throw new Error('not { seq, previous_core_digest, last }');
    rec = { seq: j.seq, previousCoreDigest: j.previous_core_digest === null ? null : new Uint8Array(Buffer.from(j.previous_core_digest, 'hex')), last: j.last };
  } catch (e) {
    throw new RuntimeError(E_RECEIPT_DIR_DAMAGED, `${chainFile} cannot be read (${e.message}); no receipt is written until it is repaired (a decision of the operator)`);
  }
  const last = done.at(-1) ?? null;
  if (last === rec.last) return rec;
  // one step ahead: the receipt written, the record not yet (its receipt continues the recorded head)
  if (last && last !== rec.last && Number(last.slice(0, 8)) === rec.seq && (done.length < 2 ? rec.last === null : done.at(-2) === rec.last)) {
    const p = decode(decode(new Uint8Array(readFileSync(join(receiptDir, last, 'receipt.cose'))))[2]);
    const prev = p.get('previous_receipt_core_digest') ?? null;
    if (p.get('receipt_seq') === rec.seq && ((prev === null && rec.previousCoreDigest === null) || (prev instanceof Uint8Array && rec.previousCoreDigest && Buffer.compare(Buffer.from(prev), Buffer.from(rec.previousCoreDigest)) === 0))) {
      return { seq: rec.seq + 1, previousCoreDigest: coreDigestOf(receiptDir, last), last };
    }
  }
  throw new RuntimeError(E_RECEIPT_DIR_DAMAGED, `the receipt directory ${receiptDir} does not continue the receipt chain this runtime recorded (${chainFile}: last ${rec.last ?? 'none'}, next receipt_seq ${rec.seq}; the directory's last is ${last ?? 'none'}); no receipt is written until the directory is restored (a decision of the operator)`);
}

/**
 * semakor-a-4 (T4a): the receipt chain at the start, for the checkpoint record: { seq, previousCoreDigest (hex or null), lastIat }, or
 * null when the receipt directory does not continue the chain record (E_RECEIPT_DIR_DAMAGED, named again at the next receipt).
 */
export function chainAtStart(receiptDir, chainFile) {
  let chain;
  try { chain = receiptChain(receiptDir, chainFile); } catch (e) {
    if (e.code === E_RECEIPT_DIR_DAMAGED) return null;
    throw e;
  }
  const lastIat = chain.last ? decode(decode(new Uint8Array(readFileSync(join(receiptDir, chain.last, 'receipt.cose'))))[2]).get(6) : null;
  return { seq: chain.seq, previousCoreDigest: chain.previousCoreDigest ? hex(chain.previousCoreDigest) : null, lastIat };
}

/** Writes the recorded chain head after a receipt (a temporary file renamed: the record is whole or the previous one). */
function recordReceiptChain(chainFile, { seq, previousCoreDigest, last }) {
  // audit-6 (M6, U-216): fsync, rename, directory fsync
  writeDurable(chainFile, `${JSON.stringify({ seq, previous_core_digest: previousCoreDigest ? hex(previousCoreDigest) : null, last })}\n`);
}

/**
 * hosted-sweep-1 (1, 14): the jtis (hex) the receipt directory holds a receipt of (its permit.cose), and the names of the receipt
 * directories whose permit.cose cannot be read or decoded (their jti is not known: one of them may be any jti's receipt).
 * @returns { jtis: Set, unreadable: [name] }
 */
export function receiptJtisOf(receiptDir) {
  const jtis = new Set(); const unreadable = [];
  for (const n of receiptDirs(receiptDir)) {
    try { jtis.add(hex(decode(decode(new Uint8Array(readFileSync(join(receiptDir, n, 'permit.cose'))))[2]).get(7))); } catch { unreadable.push(n); }
  }
  return { jtis, unreadable };
}

/**
 * MIP-XLT-10 on the hosted git path (U-180): the issuer recomputes the rendering of the binding from material it fetches itself. The
 * registry is the owner-pinned one (the same helper as the approver's); the material of a git binding (MIP-GIT-9 preimage) is
 * { repository_id, ref } of the runtime's own scope, the current head of the protected ref as `parent_oid`, and the `tree_sha256`
 * computed from the tree the issuer reads through the check App by the request's `git_tree_oid`. That OID is a pointer, not material:
 * a pointer to another tree gives another tree_sha256, and the render's material check against the sealed action_digest fails
 * (E_DIGEST_MISMATCH). Without a pointer, or when a fetch fails, there is no material and the issuance stops (E_NO_TRANSLATOR).
 */
/**
 * hygiene-1: the tree_sha256 the issuer computed at the Permit's issuance (the prefetch's read through the check App), kept for the
 * executor's activation evidence (POST /v1/executor/prepare) of the same Permit, so that the tree is not read twice. The key is the
 * Permit request's package digest and binding index (the jti does not exist yet at the prefetch; the Permit carries the same two),
 * and the entry names its tree OID; it lives `ttl` seconds (the Permit's lifetime and the issuer's leeway), then the tree is read again.
 */
export function treeShaCache({ now, ttl }) {
  const entries = new Map();
  const key = (packageDigest, bindingIndex) => `${hex(packageDigest)}:${bindingIndex}`;
  const sweep = () => { for (const [k, e] of entries) if (now() >= e.expiresAt) entries.delete(k); };
  return {
    put(packageDigest, bindingIndex, treeOidHex, sha) { sweep(); entries.set(key(packageDigest, bindingIndex), { tree: treeOidHex, sha, expiresAt: now() + ttl }); },
    /** The cached tree_sha256 of this Permit's tree, or null (none, another tree OID, or expired). */
    get(packageDigest, bindingIndex, treeOidHex) {
      sweep();
      const e = entries.get(key(packageDigest, bindingIndex));
      return e && e.tree === treeOidHex ? e.sha : null;
    },
    size: () => { sweep(); return entries.size; },
  };
}

export function hostedMaterialSource({ iss, config, clients, log = () => {}, now = () => Math.floor(Date.now() / 1000), deploys = () => null }) {
  const registry = pinnedRegistry({ policy: iss.policy.payload, mandate: iss.mandate.payload });
  const fetched = new Map();
  const trees = treeShaCache({ now, ttl: (iss.config.permitTtl ?? 300) + LEEWAY });
  // live-pr-app-1: why a request has no material (the read that failed, with its HTTP status), one-shot like the material; the
  // refusal's hint and the issuer log carry it, so a missing material is named instead of only "no renderable canonical material"
  const failed = new Map();
  // path-scope-1 (MIP-PROTO-48): the changed paths of this request (the parent tree against the requested tree), one-shot, or why not
  const paths = new Map();
  // deploy-gate-1 (MIP-PROTO-46 deploy branch): the ref of the deployment a request's binding names, for the issuer's scope check
  const deployRefs = new Map();
  const { owner, repo, ref, repositoryId } = config.scope;
  const fail = (k, reason) => { if (k) failed.set(k, reason); log(`Permit request: no canonical material for the binding: ${reason} (MIP-XLT-10)`); };
  /**
   * deploy-gate-1: the deploy translator's material for a Permit request whose target_scope names an environment: the gate's pending
   * deployment whose action_digest is the request's binding's, its tree read through the check App (the issuer's own read, MIP-XLT-10),
   * and the difference against the commit of the environment's last successful deployment (GET deployments and their statuses), or the
   * whole tree's size when none is known.
   */
  /**
   * deploy-gate-2: the deploy translator's material of a pending deployment as the issuer reads it (its tree through the check App,
   * the difference against the commit of the environment's last successful deployment, or the whole tree's size when none is known):
   * the Permit request's prefetch and the agent's /v1/executor/deploys for one run (what the approvers are shown) read it the same way.
   * `matches(sha)` checks the tree_sha256 read against the caller's binding. @returns { material } or { error }
   */
  const deployMaterialFor = async (rec, { matches = (sha) => sha === rec.tree_sha256, mismatch = 'the record\'s' } = {}) => {
    let entries;
    try { entries = await fetchTree(clients.check, { owner, repo }, rec.tree_oid); } catch (e) { return { error: `the issuer's read of the tree ${rec.tree_oid} through the check App failed: ${e.message}` }; }
    const sha = hex(treeSha256(entries));
    if (!matches(sha)) return { error: `the issuer's read of the tree of ${rec.sha} gives tree_sha256 ${sha}, not ${mismatch}` };
    // fix-050: the base is the newest deployment of the environment (by created_at, at most DEPLOY_BASE_PAGES pages of 100) at another
    // commit whose latest status (by created_at) is success; a list or a statuses answer that cannot be read is a refusal that names
    // it (the render would otherwise show the whole tree as if no deployment were known)
    const at = (x) => { const t = Date.parse(x?.created_at ?? ''); return Number.isFinite(t) ? t : -Infinity; };
    const list = [];
    for (let page = 1; page <= DEPLOY_BASE_PAGES; page += 1) {
      const path = `/repos/${owner}/${repo}/deployments`;
      let r;
      try { r = await clients.check.call('GET', path, { query: { environment: rec.environment, per_page: 100, page } }); } catch (e) { r = { status: null, error: e.message }; }
      if (r.status !== 200 || !Array.isArray(r.body)) return { error: `the deployments of ${rec.environment} cannot be read (GET ${path} page ${page}: ${httpOf(r)}): the base of the difference is not known` };
      list.push(...r.body);
      if (r.body.length < 100) break;
    }
    let base = null;
    for (const d of list.filter((x) => isOid(x?.sha) && x.sha !== rec.sha).sort((x, y) => at(y) - at(x))) {
      const path = `/repos/${owner}/${repo}/deployments/${d.id}/statuses`;
      // hook-gate-1 (review-051): the statuses over at most DEPLOY_BASE_PAGES pages of 100, as the deployments (the latest by created_at
      // can be on any page: the docs name no order)
      const statuses = [];
      for (let page = 1; page <= DEPLOY_BASE_PAGES; page += 1) {
        let st;
        try { st = await clients.check.call('GET', path, { query: { per_page: 100, page } }); } catch (e) { st = { status: null, error: e.message }; }
        if (st.status !== 200 || !Array.isArray(st.body)) return { error: `the statuses of the deployment ${d.id} of ${rec.environment} cannot be read (GET ${path} page ${page}: ${httpOf(st)}): the base of the difference is not known` };
        statuses.push(...st.body);
        if (st.body.length < 100) break;
      }
      const latest = [...statuses].sort((x, y) => at(y) - at(x))[0];
      if (latest?.state === 'success') { base = d.sha; break; }
    }
    let changes = null;
    if (base) {
      try { changes = changedPaths(await fetchTreeListing(clients.check, { owner, repo }, await commitTreeOid(clients.check, { owner, repo }, base)), entries.map((e) => ({ path: e.path, mode: e.mode, oid: e.object }))); } catch (e) {
        return { error: `the tree of the last successful deployment ${base} of ${rec.environment} cannot be read (${e.message}): the difference is not known` };
      }
    }
    return { material: { kind: 'deploy', body: { ...deployMaterial(rec), base_sha: base, changes, files: entries.length } } };
  };
  const deployMaterialOf = async ({ body, k, ts, fail: no }) => {
    // fix-050: this request's ref is set anew (a ref of an earlier request with the same package is not read again)
    deployRefs.delete(k);
    const binding = (body.get('package').get('bindings') ?? [])[body.get('binding_index')];
    const want = binding instanceof Map ? binding.get('action_digest') : null;
    // the run is named by the binding's atomicity domain (two runs of one commit to one environment share the action_digest)
    const rec = (deploys()?.pending() ?? []).find((r) => r.environment === ts.get('environment') && want instanceof Uint8Array && Buffer.compare(Buffer.from(pendingActionDigest(r)), Buffer.from(want)) === 0
      && binding.get('atomicity_domain') === deployDomain({ owner, repo }, r.run_id, r.environment));
    if (!rec) { no(`no pending deployment of ${ts.get('environment')} is the binding (its action_digest over repository_id, environment, sha and tree_sha256, and its atomicity_domain naming the run)`); return; }
    deployRefs.set(k, rec.ref);
    const matches = (sha) => sha === rec.tree_sha256 && Buffer.compare(Buffer.from(deployActionDigest({ repositoryId, environment: rec.environment, sha: new Uint8Array(Buffer.from(rec.sha, 'hex')), treeSha256: new Uint8Array(Buffer.from(sha, 'hex')) })), Buffer.from(want)) === 0;
    const r = await deployMaterialFor(rec, { matches, mismatch: 'the binding\'s' });
    if (r.error) { no(r.error); return; }
    fetched.set(k, r.material);
  };
  return {
    registry, schemas: {},
    /** One-shot: the material prefetched for this request (package digest, binding index). */
    material: (packageDigest, bindingIndex) => {
      const k = `${hex(packageDigest)}:${bindingIndex}`;
      const m = fetched.get(k) ?? null;
      fetched.delete(k);
      // fix-050: the deployment's ref goes with its material (the scope check reads it before the render takes the material)
      deployRefs.delete(k);
      return m;
    },
    /** hygiene-1: the tree_sha256 computed at the issuance for this package, binding and tree OID, or null. */
    cachedTree: (packageDigest, bindingIndex, treeOidHex) => trees.get(packageDigest, bindingIndex, treeOidHex),
    /** path-scope-1, one-shot: { list: [{ path, change }] } or { error } for this request; null when the prefetch did not run. */
    pathChanges: (packageDigest, bindingIndex) => {
      const k = `${hex(packageDigest)}:${bindingIndex}`;
      const r = paths.get(k) ?? null;
      paths.delete(k);
      return r;
    },
    /** deploy-gate-2: the material of a pending deployment as the issuer reads it, for the agent (not cached). @returns { material } | { error } */
    deployMaterial: (rec) => deployMaterialFor(rec),
    /** deploy-gate-1: the ref of the pending deployment this request's binding names (not one-shot), or null. */
    deployRef: (packageDigest, bindingIndex) => deployRefs.get(`${hex(packageDigest)}:${bindingIndex}`) ?? null,
    /** One-shot: why the material of this request is missing, or null. */
    missing: (packageDigest, bindingIndex) => {
      const k = `${hex(packageDigest)}:${bindingIndex}`;
      const r = failed.get(k) ?? null;
      failed.delete(k);
      return r;
    },
    prefetch: async (body) => {
      if (!(body instanceof Map) || !(body.get('package') instanceof Map) || !Number.isSafeInteger(body.get('binding_index'))) return;
      let packageDigest;
      try { packageDigest = digest('package-hash', encode(body.get('package'))); } catch { return; }
      const k = `${hex(packageDigest)}:${body.get('binding_index')}`;
      const tree = body.get('git_tree_oid');
      // path-scope-1b: the path scope's read failure is the material's (one text, named once)
      const both = (why) => { fail(k, why); paths.set(k, { error: why }); };
      // deploy-gate-1 (MIP-OBJ-40 deploy target): the material of a pending deployment of the gate whose binding this is
      const ts = body.get('target_scope');
      if (isDeployTarget(ts)) { await deployMaterialOf({ body, k, ts, fail: (why) => fail(k, why) }); return; }
      if (!(tree instanceof Uint8Array) || tree.length !== 20) { both('the request carries no git_tree_oid of 20 bytes'); return; }
      const refPath = `/repos/${owner}/${repo}/git/ref/${ref.replace(/^refs\//, '')}`;
      const head = await clients.check.call('GET', refPath);
      if (head.status !== 200 || typeof head.body?.object?.sha !== 'string') { both(`the issuer's read of GET ${refPath} through the check App ${head.status ? 'answered ' : 'got '}${httpOf(head)}`); return; }
      let entries;
      try { entries = await fetchTree(clients.check, { owner, repo }, hex(tree)); } catch (e) {
        both(`the issuer's read of the tree ${hex(tree)} through the check App failed: ${e.message}`);
        return;
      }
      const sha = treeSha256(entries);
      trees.put(packageDigest, body.get('binding_index'), hex(tree), sha);
      // path-scope-1 (MIP-PROTO-48): the parent commit's tree, listed without blob contents, against the requested tree
      let changes;
      try {
        const parentTree = await commitTreeOid(clients.check, { owner, repo }, head.body.object.sha);
        changes = changedPaths(await fetchTreeListing(clients.check, { owner, repo }, parentTree), entries.map((e) => ({ path: e.path, mode: e.mode, oid: e.object })));
      } catch (e) {
        both(`the issuer's read of the parent tree of ${head.body.object.sha} through the check App failed: ${e.message}`);
        return;
      }
      paths.set(k, { list: changes });
      fetched.set(k, {
        kind: 'git', body: { repository_id: repositoryId, ref, parent_oid: head.body.object.sha, tree_sha256: hex(sha), changes },
      });
    },
  };
}

/**
 * audit-6 follow-up 2: this process's id into the serve's pid file. audit-7 (U-217, MIP-PROTO-9): a living other process's id there
 * is a serve on the same store, and this start stops (E_LEASE_HELD), before it opens the store, writes the epochs or saves the
 * book; the pid file stays as it is. audit-7-f2: the pid file is held exclusively for the serve's run (src/store-lock.js: created
 * with `wx`; a dead holder's file taken over exclusively), the owner's `book sign` holds the same file, so neither starts while the
 * other runs. @returns the file
 */
function writeServePid(storeDir, faults, log = () => {}) {
  const held = holdPidFile(storeDir, {
    name: SERVE_PID_FILE, at: faults?.at ?? null,
    held: (pid, file) => new RuntimeError(E_LEASE_HELD, `a serve or the owner's book sign runs on ${storeDir} (process ${pid}, ${file}): a second serve does not start on the same store (MIP-PROTO-9); nothing was written`),
  });
  // provision-fix-1: the takeover of a dead holder's pid file is one line of the runtime's free-text log (stderr), not a harness line
  if (held.tookOver !== null) log(`serve: took over the pid file of a dead process ${held.tookOver} (${held.file}; U-219)`);
  return held.file;
}

/** The serve's pid file removed, when it still names this process. */
const removeServePid = releasePidFile;

/**
 * @param o { config, clients, env = process.env, baseDir = process.cwd(), now = wall clock, uid = process uid, log (free text),
 *   step (a short identifier for the harness-shaped log) }
 * @returns { iss, cp, executorKey, attesting, writeReceipt, bind({ integ }), close(), issuerAddress, store, enforcement, storeFresh }
 * audit-6 follow-up 2: the serve writes its pid file at the start, before it opens the store and loads the issued-Permit book, so
 * that `book sign` sees a starting serve too (the issuer endpoint listened about 21 ms before the pid file of follow-up 1); a start
 * that stops after it removes the file again, and the close removes it.
 */
/**
 * hotfix-011 (MIP-PROTO-41): the clock of this start. A given clock (tests) is taken as it is, a given function (tests) builds it from
 * the loaded policy and the source table, with its sampler (no network); `null` is none: the start stops (E_NTS_CLOCK). Without either, the live clock: the policy's nts_sources looked up in the deployment's source table
 * (RIFTSEAL_RUNTIME_NTS_SOURCES_FILE, or the demo sources), sampled over the network (src/time/nts-client.js).
 * @returns { clock, sampler (null with a given clock) }
 */
function resolveClock({ givenClock, policy, rc, log }) {
  if (givenClock && typeof givenClock !== 'function') return { clock: givenClock, sampler: null };
  if (givenClock === null) throw new RuntimeError(E_NTS_CLOCK, 'no trusted clock was given: the hosted writer does not start without one (MIP-PROTO-41)');
  try {
    return (givenClock ?? liveClock)({ policy, table: readSourceTable(rc.ntsSourcesFile), log });
  } catch (e) { throw new RuntimeError(e.code ?? E_NTS_CLOCK, `the trusted clock cannot be built: ${e.message}`); }
}

/**
 * hotfix-011: the first sampling (the live clock), the background refresh, and the clock every reader of this process uses: a failed
 * reading is an alert (one per failure code, until a reading succeeds again) and is passed on (fail closed). @returns { read }
 */
async function trustedTime({ timeSource, iss, time, log }) {
  if (timeSource.sampler) {
    const first = await timeSource.sampler.refresh();
    log(`nts: ${first.ok} of ${timeSource.sampler.sources.length} source(s) sampled${first.failed.length ? `; no sample from ${first.failed.join(', ')}` : ''}`);
    timeSource.sampler.start();
    time?.attach?.(timeSource.sampler);
  }
  let alerted = null;
  const trusted = {
    read() {
      try {
        const t = timeSource.clock.read();
        alerted = null;
        return t;
      } catch (e) {
        if (e.code !== alerted) { alerted = e.code; iss.alert('trusted_time_unavailable', { code: e.code ?? null, message: e.message }); }
        throw e;
      }
    },
  };
  try { const t = trusted.read(); log(`trusted time: ${t.now}, time_error_bound ${t.timeErrorBound} ms`); } catch (e) {
    log(`trusted time: not available (${e.message}); no consumption and no receipt until it is (MIP-PROTO-41)`);
  }
  return trusted;
}

/**
 * hotfix-011-b2: the issuer's clock. `now()` is the process time outside a pinned call; `pinned(what, fn)` runs fn with one reading
 * of the trusted clock as the issuer's time (read at the first use inside the call, the same value for the rest of it). Before `up`
 * such a reading is E_NTS_CLOCK; a failed reading is refused by name: a Permit with the time error's own code (semakor-a-2: the
 * MIP-PROTO-8 list carries the MIP-PROTO-41 codes; a code outside it stays E_PRECONDITION_FAILED; retryable), an activation as an unreachable issuer (HTTP 503: retry allowed), a
 * countersignature as a failed receipt step (a configuration code is kept, so that one is not retried). The failed reading itself is
 * the guarded one, so it is the same single trusted_time_unavailable alert as at the consumption.
 */
function issuerScope(processNow) {
  let trusted = null; let scope = null;
  const refusal = (what, e) => {
    const why = `${e.code ?? 'E_TIME'}: the issuer's trusted time cannot be read (${e.message}); MIP-PROTO-41`;
    if (what === 'permit') {
      const code = REJECTION_CODES.includes(e.code) ? e.code : 'E_PRECONDITION_FAILED';
      return new Rejection(code, { fieldPath: 'issued_at', hint: "the issuer's trusted time cannot be read; MIP-PROTO-41; no Permit is issued", retryable: true, nextAction: 'retry' });
    }
    if (what === 'activation' || what === 'key status snapshot') return Object.assign(new Error(`${why}; no ${what}`), { status: 503 });
    const err = new Error(`no countersignature: ${why}`);
    if (TIME_CONFIG_CODES.includes(e.code)) err.code = e.code;
    return err;
  };
  return {
    now() {
      // the process time outside a pinned call, and inside the reading itself (the failed reading's alert dates itself with it)
      if (!scope || scope.reading) return processNow();
      if (!scope.t) {
        if (!trusted) throw new RuntimeError(E_NTS_CLOCK, `${scope.what}: the trusted clock is not up yet (MIP-PROTO-41)`);
        scope.reading = true;
        try { scope.t = trusted.read(); } catch (e) { throw refusal(scope.what, e); } finally { scope.reading = false; }
      }
      return scope.t.now;
    },
    up(t) { trusted = t; },
    /** fix-083: `fn` with the reading `t`, which the caller already has, as the issuer's time. */
    at(t, fn) {
      const outer = scope;
      scope = { what: 'receipt', t, reading: false };
      try { return fn(); } finally { scope = outer; }
    },
    pinned(what, fn) {
      return (...args) => {
        const outer = scope;
        scope = { what, t: null, reading: false };
        try { return fn(...args); } finally { scope = outer; }
      };
    },
  };
}

/** hotfix-011: one reading for a receipt; a configuration failure keeps its code (not retried), the others none (retried). */
function receiptTime(trusted) {
  try { return trusted.read(); } catch (e) {
    const err = new Error(`no receipt: the trusted time is not available (${e.message}; MIP-PROTO-41)`);
    if (TIME_CONFIG_CODES.includes(e.code)) err.code = e.code;
    throw err;
  }
}

export default async function runtime(o) {
  const started = { pidFile: null };
  try { return await startRuntime(o, started); } catch (e) { removeServePid(started.pidFile); throw e; }
}

async function startRuntime({ config, clients, env = process.env, baseDir = process.cwd(), now = () => Math.floor(Date.now() / 1000), uid = process.getuid(), log = () => {}, step = () => {}, faults = null, clock: givenClock = undefined, time = null, tsaCa = null }, started) {
  const rc = runtimeConfig(env, baseDir);
  const workdirs = agentWorkdirs(env);
  const issues = runtimeFiles(rc).flatMap((f) => secretFileIssues(f.path, { baseDir, uid, workdirs, secret: f.secret }));
  // hygiene-1 (5): the working directory itself and a symlink into it count too (real paths on both sides, as the rotate measures)
  for (const d of [rc.storeDir, rc.receiptDir]) {
    for (const w of workdirs) {
      const at = workdirPlacement(d, w);
      if (at) issues.push(`${d}: ${at === 'same' ? 'is' : 'inside'} the agent or executor working directory ${w} (real paths)`);
    }
  }
  if (issues.length) throw new GithubConfigError(`runtime files: ${issues.join('; ')}`);
  const read = (f) => new Uint8Array(readFileSync(join(rc.dir, f)));
  let ownerKey;
  try { ownerKey = createPublicKey(readFileSync(join(rc.dir, RUNTIME_FILES.ownerKey))); } catch { throw new GithubConfigError(`${RUNTIME_FILES.ownerKey} is not a public key`); }
  // MIP-DIV-21 before any key of the process is used: the owner signing key is neither in the pin file nor one of these keys
  const keyFiles = [...Object.values(RUNTIME_KEYS), ...appNamesOf(config).map((n) => config.apps[n].keyPath), config.webhook.tlsKeyPath];
  const ownerIssues = ownerKeyIssues({ ownerPem: readFileSync(join(rc.dir, RUNTIME_FILES.ownerKey)), ownerKey, keyFiles, baseDir, scanDirs: [rc.dir] });
  if (ownerIssues.length) throw new GithubConfigError(`owner signing key (MIP-DIV-21): ${ownerIssues.join('; ')}`);
  // schema-4 (1.2at U-200, MIP-OBJ-46): after an owner key change the bundle pin's owner key is the chain root and the bundle carries the
  // key changes; the recovery key a keys step of 1.2at pinned goes into the pin (bundle format 1.2at)
  const rootKey = existsSync(join(rc.dir, OWNER_ROOT_PUBLIC)) ? createPublicKey(readFileSync(join(rc.dir, OWNER_ROOT_PUBLIC))) : ownerKey;
  const ownerPin = { kid: thumbprint(coseKeyFromKeyObject(rootKey)), coseKey: coseKeyFromKeyObject(rootKey) };
  let ownerChain;
  try { ownerChain = { keyChanges: readKeyChanges(rc.dir), recovery: readRecoveryPin(rc.dir) }; } catch (e) { throw new GithubConfigError(`owner key changes: ${e.message}`); }
  // schema-4b: the history up to the first head (the elements a key change kept), before the current one
  const historyArchive = readHistoryArchive(rc.dir);
  // MIP 1.2as U-188: the owner-signed writer baseline of the inventory (none: every selected installation counts as a writer; an
  // invalid one stops the start)
  let writerBaseline;
  try { writerBaseline = loadWriterBaseline(rc.dir, { ownerKey, scope: config.scope }); } catch (e) {
    if (e instanceof WriterBaselineError) throw new GithubConfigError(`${WRITER_BASELINE_FILE}: ${e.message}`);
    throw e;
  }
  // schema-3 (1.2as U-198): the baseline digest is the receipt's writer_baseline_digest (and in this start log)
  log(writerBaseline ? `writer baseline: signed by the owner, ${writerBaseline.payload.get('installations').length} installation(s), digest ${hex(writerBaseline.digest)}` : 'writer baseline: none (every App installation with contents: write counts as a writer)');
  const issuerSigner = signerOf(readKey(baseDir, RUNTIME_KEYS.issuer));
  const executorKey = readKey(baseDir, RUNTIME_KEYS.executor);
  if (executorKey.asymmetricKeyType !== 'ec') throw new GithubConfigError('the executor signing key is P-256 (the receipt is ESP256)');
  const executorSigner = signerOf(executorKey);

  // the issuer: deployment data, the owner-signed policy and mandate (the issuer state lives in this process)
  const enforcement = rc.backend === 'soft' ? 'observe' : 'required_check_post';
  // mip-window-1 (U-208): the epochs persisted next to the store (src/issuer/epochs.js); a damaged or backward file stops the start
  const epochsFile = join(rc.storeDir, EPOCHS_FILE);
  const epochHistory = issuerState(() => readEpochs(epochsFile));
  // hotfix-011-b2 (MIP-PROTO-41): the issuer's time. Inside a Permit issuance, a countersignature and an in-process activation it is
  // one reading of the trusted clock (pinned for the call); outside them, the process time. Before the clock is up such a call is
  // E_NTS_CLOCK; with an unreadable clock it is refused by name (issuerScope)
  const issuerTime = issuerScope(now);
  const iss = new Issuer({
    signer: issuerSigner, ownerKey, executorKeys: [executorSigner.coseKey], now: issuerTime.now,
    config: {
      aud: `${config.apps.check.appId}:${config.apps.check.installationId}`,
      // fix-081 (U-240): the merge queue's Permit stays 300 s (live-7b; a merge seen later is receipt_invalid), the deployment gate's lives
      // the TTL's ceiling
      permitTtl: DEFAULT_CONFIG.permitTtl, deployPermitTtl: PERMIT_MAX_TTL,
      enforcement, profile: rc.profile, approvalOrigin: rc.approvalOrigin, rpId: rc.rpId,
      // issuer-sweep-1 (3): unknown until the integration binds the App inventory (src/issuer/github/integration.js), not clean
      inventory: () => 'unknown',
      // deploy-gate-1 (MIP 1.2az): the deployment gate is a second consumption point on the same store (a fresh nonce, no git OIDs)
      consumptionPoints: { [CONSUMPTION_POINT_ID]: { kind: 'hosted_check', storeId: STORE_ID }, [DEPLOY_POINT_ID]: { kind: 'deploy_gate', storeId: STORE_ID } },
      // approver-2: the last sign count per credential survives a restart (the runtime's own file next to the store)
      signCounts: new SignCountBook({ file: join(rc.storeDir, SIGN_COUNT_FILE) }),
      epochs: currentEpochs(epochHistory),
    },
  });
  const policyBytes = read(RUNTIME_FILES.policy);
  const mandateBytes = read(RUNTIME_FILES.mandate);
  const historyBytes = read(RUNTIME_FILES.mandateHistory);
  iss.loadPolicy(policyBytes);
  iss.installMandate(mandateBytes);
  // hotfix-011 (MIP-PROTO-41): the trusted clock of the consumption point and of the receipt, resolved before the store is opened:
  // without one the runtime does not start
  const timeSource = resolveClock({ givenClock, policy: iss.policy.payload, rc, log });
  // deploy-gate-1: the gate is created by the service after the runtime; the material source and the executor surface read it late
  let deployGate = null;
  iss.config.xlt = hostedMaterialSource({ iss, config, clients, log, now, deploys: () => deployGate });
  if (!iss.mandate.payload.get('scope')?.get('workloads')?.includes(rc.workloadId)) throw new GithubConfigError(`RIFTSEAL_RUNTIME_WORKLOAD_ID ${rc.workloadId} is not in the mandate's scope.workloads (MIP-DEF-21)`);

  // audit-6 follow-up 2: the pid file before the store is opened and the book loaded (the owner's `book sign` stops on it)
  started.pidFile = writeServePid(rc.storeDir, faults, log);
  // semakor-a-4 (T4a, MIP-PROTO-49): the signed receipt-chain checkpoints, checked at the start against the chain record, before the store
  // is opened and the issuer endpoint listens; a record that does not verify or does not match stops the start (E_RECEIPT_CHECKPOINT).
  // A receipt directory that does not continue the chain record is E_RECEIPT_DIR_DAMAGED at the next receipt, as before; the record is
  // then checked on its own
  // hotfix-011: the issuer's alerts and audit records also into alerts.jsonl and audit.jsonl next to the store (event-journal.js)
  // fix-041: opened before the store and the re-attestation check: a record continued at this start is alerted also when the start
  // then stops (E_REATTESTATION_REQUIRED). fix-050 (review-041): opened before the checkpoints, and the alert of a continued record is
  // its own durable line written before the continued line (beforeContinue): when it cannot be written the start stops and nothing is
  // continued, so the next start finds the record as it was and alerts then
  const journal = eventJournal({ dir: rc.storeDir, onError: (e, stream) => log(`journal: a line of ${stream}.jsonl was not written (${e.message}); the record stays in memory`) });
  iss.config = { ...iss.config, journal };
  const checkpointFile = join(rc.storeDir, RECEIPT_CHECKPOINTS_FILE);
  // release-021-1: a checkpoint record continued at this start (missing over a chain with receipts, or one line behind) is one alert,
  // as anchor_unavailable is; the start goes on as before
  const beforeContinue = ({ kind, receipt_count: receiptCount, chain_head: chainHead }) => {
    const entry = { kind, detail: { receipt_count: receiptCount, chain_head: chainHead, message: kind === 'checkpoint_missing' ? `${checkpointFile} was missing; the record begins again at the current head` : `${checkpointFile} was one checkpoint behind the receipt chain; continued from the last receipt's iat` }, at: iss.now() };
    try { appendJsonl(journal.paths.alerts, entry); } catch (e) { throw new CheckpointError(`the ${kind} alert cannot be written (${journal.paths.alerts}: ${e.message}): the record is not continued`); }
    iss.alerts.push(entry);
  };
  const checkpoints = openReceiptCheckpoints({ storeDir: rc.storeDir, signer: issuerSigner, chain: chainAtStart(rc.receiptDir, join(rc.storeDir, RECEIPT_CHAIN_FILE)), log, beforeContinue });
  const pidFile = started.pidFile;
  // the persisted store, the controller from its epoch, the registration with the owner's re-attestation
  const { store, fresh } = openFileStore({
    dir: rc.storeDir, storeId: STORE_ID, signingKey: executorKey, now, anchorInterval: LEASE_SECONDS,
    verifyReattestation: (b) => Boolean(iss.openReattestation(b)), evidenceVerifier: (x) => iss.verifyEvidence(x),
  });
  const reattestation = existsSync(join(rc.dir, RUNTIME_FILES.reattestation)) ? read(RUNTIME_FILES.reattestation) : null;
  const r = reattestation ? iss.openReattestation(reattestation) : null;
  const ids = store.disk.registered;
  if (!r || hex(r.get('counter_id')) !== hex(ids.counterId) || hex(r.get('chain_id')) !== hex(ids.chainId)) {
    throw new RuntimeError('E_REATTESTATION_REQUIRED', `${fresh ? 'the store was provisioned now' : 'the store'}: the owner signs a re-attestation of counter_id ${hex(ids.counterId)} and chain_id ${hex(ids.chainId)} into ${join(rc.dir, RUNTIME_FILES.reattestation)} (MIP-PROTO-43)`);
  }
  const trusted = await trustedTime({ timeSource, iss, time, log });
  issuerTime.up(trusted);
  // the three entry points whose time is evidence: the Permit's issued_at / not_before / not_after, the countersignature's time
  const issueRequest = iss.requestPermit.bind(iss);
  iss.requestPermit = issuerTime.pinned('permit', issueRequest);
  const countersignReceipt = iss.countersign.bind(iss);
  iss.countersign = issuerTime.pinned('countersign', countersignReceipt);
  // fix-083 (U-242): the age of a key status snapshot is what lies between its signed time and the trusted clock, at the endpoint, at
  // the receipt (below, with the receipt's own reading) and at the countersignature; the process's time does not come into it
  const snapshotOf = iss.snapshot.bind(iss);
  const keyStatusNow = issuerTime.pinned('key status snapshot', () => snapshotOf('key-status'));
  iss.snapshot = (kind) => (kind === 'key-status' ? keyStatusNow() : snapshotOf(kind));
  const controller = new Controller({ now, leaseSeconds: LEASE_SECONDS, verifyReattestation: (b) => Boolean(iss.openReattestation(b)) });
  controller.resume(STORE_ID, store.disk.epoch);
  await faults?.at?.('start:before-book');
  persistIssuerState(iss, { store, epochsFile, epochHistory, permitsFile: join(rc.storeDir, ISSUED_PERMITS_FILE), now, log });
  // live-5: the writer epoch steps only when the service has its listen (startWriter, called by the service after it); a failed
  // listen (EADDRINUSE) leaves the persisted epoch as it was (MIP-PROTO-9: the epoch increases on a writer switch)
  let lease = null;
  const startWriter = () => {
    if (lease) return lease;
    lease = controller.acquire(STORE_ID, `hosted-writer-${process.pid}`, { store });
    iss.registerStore({ storeId: STORE_ID, reattestation, epoch: lease.epoch });
    const h = store.lastHead;
    iss.setInitialAnchor(STORE_ID, { size: h.size, root: h.storeRoot, counter: h.counter, chain: h.chain });
    log(`store ${STORE_ID}: ${fresh ? 'provisioned' : 'loaded'}, ${store.records.length} records, writer epoch ${lease.epoch}, backend ${rc.backend}, enforcement ${enforcement}`);
    return lease;
  };
  const writerEpochNote = (why) => log(`store ${STORE_ID}: writer epoch stays ${store.disk.epoch} (${why})`);

  const targetScope = new Map([['repository_id', config.scope.repositoryId], ['installation_id', config.apps.check.installationId], ['ref', config.scope.ref], ['repository_full_name', `${config.scope.owner}/${config.scope.repo}`]]);
  const cp = new ConsumptionPoint({
    id: CONSUMPTION_POINT_ID, store,
    lease: () => {
      if (!lease) throw new RuntimeError('E_NO_LEASE', 'the store writer has no lease before the service listens (MIP-PROTO-9)');
      if (now() >= lease.expiresAt - LEASE_MARGIN_S) lease = controller.acquire(STORE_ID, lease.holder, { store });
      return lease;
    },
    now, clock: trusted, anchorGrace: iss.policy.payload.get('anchor_grace'), mandateDigest: iss.mandate.digest, mandate: iss.mandate.payload, targetScope,
    // fix-050 (MIP-PROTO-24): the consumer's own aud, matched to the Permit's at the consumption (the deployment gate's too; the merge
    // path's hosted check matches it as well)
    aud: `${config.apps.check.appId}:${config.apps.check.installationId}`,
    activate: async (m) => {
      // live-6: the issuer's reason goes to the issuer side's own log only, never to the consumption point or the check run (the
      // reason can name a canary hit, MIP-PROTO-17); no jti and no task_id in the line, as in the permit rejected line
      const { status, body, hint } = issuerTime.pinned('activation', () => activateInProcess(iss, m))();
      if (hint) log(`activation rejected (issuer): ${status === 200 ? 'activation_denied' : `HTTP ${status}`}${status === 200 ? ` retry ${body.get('retry')}` : ''}: ${String(hint).replace(/\b[0-9a-f]{32}\b/g, '<jti>')}`);
      return { status, body };
    },
  });

  // live-7c: one listener for an issued Permit (the service sets it: the probe of the public webhook URL, MIP 1.2as U-189)
  let permitIssued = () => {};
  // the issuer endpoint for the agent (MIP-WIRE-18, MIP-PROTO-7): mTLS with a mandatory client certificate, only the open routes
  const readPem = (path) => { try { return readFileSync(resolve(baseDir, path)); } catch { throw new GithubConfigError(`${path} cannot be read`); } };
  // agent-auth-3 (D6 b, MIP-GIT-15): the executor surface for the enrolled agent on the same mTLS endpoint: the deployment data, the
  // PR App token narrowed to the work repo, and the Permit published with the executor App plus the activation evidence (the agent
  // holds no GitHub credential and no executor key)
  let approver = null;
  if (approverConfigured(env)) {
    let cfg;
    try { cfg = approverConfig(env); } catch (e) {
      if (e instanceof ApproverConfigError) throw new GithubConfigError(`approver service: ${e.message}`);
      throw e;
    }
    approver = { agent_port: cfg.agentPort, rp_id: cfg.rpId, origin: cfg.origin, ca: readPem(cfg.tlsCert).toString('utf8') };
  }
  const executor = executorRoutes({
    iss, config, clients, executorKey, executorCoseKey: executorSigner.coseKey, targetScope, consumptionPointId: CONSUMPTION_POINT_ID, deploys: () => deployGate, deployMaterial: (rec) => iss.config.xlt.deployMaterial(rec),
    policyBytes, mandateBytes, approver, now, log, step, cachedTree: iss.config.xlt.cachedTree,
  });
  const issuerServer = createIssuerServer(iss, { key: readPem(RUNTIME_KEYS.issuerTlsKey), cert: readPem(ISSUER_TLS_PUBLIC.cert), ca: readPem(ISSUER_TLS_PUBLIC.clientCa) }, {
    routes: OPEN_ROUTES, executor, log, // issuer-sweep-1 (7): a slow body's closed connection is named in the runtime log
    onPermit: (r) => {
      step(r.ok ? 'permit.issued' : `permit.rejected.${r.code}`);
      if (r.ok) permitIssued();
      // the reason stays on the issuer side, in the runtime's free-text log (not the harness log): code, field_path and hint only
      if (!r.ok) log(`permit rejected: ${r.code}${r.fieldPath ? ` field_path ${r.fieldPath}` : ''}${r.hint ? `: ${r.hint}` : ''}`);
    },
  });
  try {
    await new Promise((done, fail) => { issuerServer.once('error', fail); issuerServer.listen(rc.issuerListen.port, rc.issuerListen.host, done); });
  } catch (e) {
    writerEpochNote(`the issuer endpoint listen on ${rc.issuerListen.host}:${rc.issuerListen.port} failed: ${e.code ?? e.message}`);
    throw e;
  }
  step('issuer.listening');
  // ci-flake-3: the issuer endpoint's close is bounded (src/server-close.js): a connection still open is closed after the grace
  // audit-6 follow-up 1: the serve's process id next to the store while it runs (SERVE_PID_FILE), so that the owner's `book sign`
  // does not write the issued-Permit book under a running serve; written at the start (follow-up 2), removed at the close, when it
  // is still this process's
  const closeIssuer = async ({ graceMs } = {}) => {
    timeSource.sampler?.stop();
    removeServePid(pidFile);
    return closeServer(issuerServer, { what: 'the issuer endpoint', graceMs, note: (m) => log(m) });
  };

  let integ = null;
  mkdirSync(rc.receiptDir, { recursive: true, mode: 0o700 });
  /** The hosted receipt (observe from the software store), countersigned by the issuer with its own fetch, verified, and written. */
  const chainFile = join(rc.storeDir, RECEIPT_CHAIN_FILE);
  const indexFile = join(rc.storeDir, RECEIPT_INDEX_FILE);
  // semakor-a-4 (T4b, MIP-PROTO-50): the RFC 3161 token over a receipt's signature, before the receipt is written, when the policy names a
  // tsa source; a token that cannot be had or does not verify leaves the receipt as it is (self_asserted countersignature) and raises one
  // anchor_unavailable alert per cause until a token is had again; it never stops the consumption (the receipt follows COMMITTED)
  let anchorAlerted = null;
  const anchorWithTsa = async (receiptBytes) => {
    const sources = iss.policy.payload.get('anchor_sources') ?? [];
    if (!sources.some((x) => x instanceof Map && x.get('kind') === 'tsa')) return receiptBytes;
    try {
      // tsa-basic-auth: the Basic credentials (https only) and, in tests only, the CA of the loopback TSA's certificate
      const signatureField = decode(receiptBytes)[3];
      const token = await requestToken({ url: rc.tsaUrl, auth: rc.tsaAuth, ca: tsaCa, signatureField, anchorSources: sources });
      anchorAlerted = null;
      // gate-provision-1 (MIP 1.2bj U-245, MIP-PROTO-50): a successful anchoring is seen too: one step and one line, the source's name
      // in the policy and the token's time (no URL, no key)
      const { source, time: tokenTime } = verifyTsaToken(token, signatureField, sources);
      step('receipt.anchored');
      log(`receipt anchor: RFC 3161 token of ${JSON.stringify(source ?? null)}, token time ${new Date(tokenTime * 1000).toISOString().replace('.000Z', 'Z')}`);
      return withToken(receiptBytes, token);
    } catch (e) {
      const code = e.code ?? 'E_TSA_UNAVAILABLE';
      if (code !== anchorAlerted) { anchorAlerted = code; iss.alert('anchor_unavailable', { code, message: e.message }); }
      log(`receipt anchor: no RFC 3161 token (${e.message}); the receipt is written without one`);
      return receiptBytes;
    }
  };
  // t6a-collect: one evidence_degraded alert per cause (a call kind and its answer, evidence.js) until that kind of call answers
  // again, as anchor_unavailable is alerted; the receipt is written either way
  const evidenceAlerted = new Set();
  const evidenceReport = ({ degraded = [], answered = [] }) => {
    for (const cause of [...evidenceAlerted]) if (answered.includes(cause.split(' ')[0])) evidenceAlerted.delete(cause);
    for (const d of degraded) {
      if (evidenceAlerted.has(d.cause)) continue;
      evidenceAlerted.add(d.cause);
      iss.alert('evidence_degraded', { cause: d.cause, message: d.message });
    }
  };
  // fix-041: the jtis whose sidecar could not be signed in this process (their `not signed` alert is written once)
  const sidecarNotSigned = new Set();
  const writeReceipt = async ({ permit, outcome, newTipOid, observedVia = null, enforcement: mode, prCount, inventory, writers = null, observation = null, evidence = undefined, deploy = null }) => {
    const deployText = deploy ? `${JSON.stringify(deploy)}\n` : null;
    // sweep-1 (3): a receipt this runtime wrote for the jti before (the attempt that failed after the disk write) is taken over, not
    // written again: one receipt directory per jti; the publication alone is the step that is repeated
    // hygiene-2 (2): the index names the directories' jtis; the ones it does not name are read, and added to it
    const { index, why } = readReceiptIndex(indexFile);
    const decoded = {};
    const earlier = earlierReceipt(rc.receiptDir, permit, { index, onDecoded: (n, j) => { decoded[n] = j; } });
    // a missing index over an empty receipt directory is a new deployment (nothing to read); an unreadable one is always named
    const readAll = Object.keys(decoded).length;
    if (!index && (readAll > 0 || existsSync(indexFile))) log(`receipt index ${indexFile}: ${why}; every receipt directory's permit.cose was read (${readAll}), and the index is written from that read`);
    const indexed = { ...(index ?? {}), ...decoded };
    if (!index || Object.keys(decoded).length) writeReceiptIndex(indexFile, indexed);
    if (earlier) {
      log(`receipt ${earlier.name}: taken over (written before for jti ${hex(permit.payload.get(7))}, the same Permit bytes); no second receipt`);
      return earlier.result;
    }
    // display_digest: the rendering the approvers signed ([decision, package_digest, display_digest], matched by the issuer against
    // the request); an automatic Permit carries no approval, and this runtime does not render on its own: no receipt then.
    // receipt-evidence-1 (3): a break-glass Permit carries approvals, but their content is [break_glass, package_digest, reason_code]
    // (MIP-PROTO-35), whose content[2] is no display_digest: no receipt either, and the message names that shape
    const approval = (permit.payload.get('approvals') ?? []).find((x) => x instanceof Map && Array.isArray(x.get('content')));
    const displayDigest = approval?.get('content')[2];
    if (!(displayDigest instanceof Uint8Array && displayDigest.length === 32)) throw new RuntimeError('E_DISPLAY_DIGEST', 'the Permit carries no approval whose content[2] is a 32-byte display_digest; a break-glass content is [break_glass, package_digest, reason_code], and this runtime writes no receipt');
    // receipt-evidence-1 (1): the receipt's translator_digests is the registry digest (src/xlt/registry.js translatorDigest) of the
    // translator that rendered this binding at the Permit's issuance; the issuer's package state keeps that render (src/issuer/permit.js,
    // st.render). A package state this process does not hold (a Permit issued before a restart) has no render: the field keeps the
    // fixed value then, and the log names it
    const rendered = iss.packages.get(hex(permit.payload.get('package_digest')))?.render?.translator?.digest ?? null;
    if (!rendered) log(`receipt for jti ${hex(permit.payload.get(7))}: this process holds no render of the package (issued before the start), so translator_digests keeps the fixed value`);
    const chain = receiptChain(rc.receiptDir, chainFile);
    // hosted-sweep-1 (7, MIP-OBJ-23): the receipt's store_id and writer_epoch are those of the consume record (its COMMITTED, written
    // under the writer that observed the transition), not of this run's writer: after a restart the lease's epoch is greater (the
    // controller steps it on every start), and a receipt written then from receipt_pending would claim the new one
    startWriter();
    const record = store.recordOf(permit.payload.get(7));
    if (record?.get('state') !== 'COMMITTED') throw new Error(`no receipt: the store's record of jti ${hex(permit.payload.get(7))} is ${record?.get('state') ?? 'missing'}, not COMMITTED`);
    // hotfix-011 (MIP-PROTO-41): the receipt's iat, its time_error_bound and the bundle's as_of are one reading of the trusted clock;
    // without one no receipt is written (an unreachable source or an exceeded bound is retried, a configuration error is not)
    const t = receiptTime(trusted);
    const kss = issuerTime.at(t, () => iss.latestKeyStatus(permit.payload.get(4) - permit.payload.get(6)));
    const kssId = decode(coseVerify(kss, issuerSigner.publicKey).payload).get('snapshot_id');
    const payload = hostedReceiptPayload({
      permit: permit.payload, outcome, iat: t.now, displayDigest, workloadId: rc.workloadId, keyStatusSnapshotId: kssId,
      storeId: STORE_ID, writerEpoch: record.get('writer_epoch'), timeErrorBound: t.timeErrorBound, maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'),
      // agent-auth-2a, schema-3 (1.2as U-198): the writer count at consumption is the receipt field and decides INVENTORY_CLEAN (an
      // unknown count, null, is not zero); the observed transition (the group head the ref reached, and the signal); the baseline digest
      inventoryAtConsumption: inventory, writersOutsideExecutor: writers,
      observedVia, writerBaselineDigest: writerBaseline?.digest ?? null, receiptSeq: chain.seq, previousCoreDigest: chain.previousCoreDigest, decision: 'approve', attestationDigest: null,
      enforcement: mode, newTipOid, prCount, solo: iss.soloDescriptor(permit.payload.get(7)), translatorDigests: rendered ? [rendered] : undefined,
    });
    const bytes = await anchorWithTsa(signReceipt(payload, executorKey));
    const cs = integ ? await integ.countersignVerified(bytes) : { countersignature: null, issuerVerified: false, paired: false };
    const bundle = assembleBundle({
      receipt: bytes, permit: permit.bytes, mandateBytes, policyBytes, register: iss.keyRegisterObject(), revocation: iss.revocationSnapshot(), keyStatus: iss.keyStatusSince(kss),
      countersignature: cs.countersignature, owner: ownerPin, issuer: issuerSigner, mandateHistory: [...historyArchive, historyBytes], asOf: { value: t.now, source: 'nts' }, ...ownerChain,
      // receipt-evidence-1-f1 (MIP-GIT-18): the writer baseline this runtime loaded, so the verifier checks the receipt's
      // writer_baseline_digest against the owner's signature and the payload digest; a deployment without a baseline adds nothing
      writerBaseline: writerBaseline?.bytes ?? null,
    });
    const v = verifyBundle(bundle);
    // receipt-ref-2 (D10): the bundle as one file, the bytes the receipt ref carries (and the receipt directory, a second copy)
    const bundleBytes = bundleFileBytes(bundleFiles(bundle));
    const sha = createHash('sha256').update(bytes).digest('hex');
    // t6a-collect: the evidence beside the receipt, completed with this receipt's own trusted reading: observed_at_ms before the cut
    // to whole seconds (the receipt's iat), and its time_error_bound; nothing of it is in the receipt or the bundle
    const collected = evidence ? { ...evidence, observed_at_ms: Number.isSafeInteger(t.nowMs) ? t.nowMs : t.now * 1000, time_error_bound: t.timeErrorBound } : null;
    // tests only (fix-041): the evidence replaced before it is serialized and signed (a value JSON cannot carry)
    const ev = (collected && faults?.at?.('receipt:evidence', collected)) || collected;
    // tests only: the receipt and bundle bytes before the disk write (t6a-collect: the same bytes with and without evidence)
    faults?.at?.('receipt:before-write', { bytes, bundleBytes });
    // t6b-sidecar (MIP-PROTO-51): the evidence signed by the executor key, naming this receipt (its jti, receipt-core digest and
    // receipt_seq); built after the receipt and its bundle, so their bytes do not depend on it. A sidecar that cannot be built is no
    // stop: the receipt is written without it, one sidecar_unpublished alert names the cause
    // fix-041: the JSON of evidence.json is made in the same try (an evidence value JSON cannot carry, a bigint, stopped the receipt's
    // write before); then neither evidence.json nor sidecar.cose is written, and the `not signed` alert is one per jti, also when a
    // later attempt for that jti fails the same way
    let sidecarBytes = null;
    let evidenceText = null;
    if (ev) {
      try {
        evidenceText = `${JSON.stringify(ev)}\n`;
        sidecarBytes = signSidecar({ jti: permit.payload.get(7), receiptPayloadBytes: decode(bytes)[2], receiptSeq: chain.seq, evidence: ev }, executorKey);
      } catch (e) {
        evidenceText = null;
        sidecarBytes = null;
        const jtiHex = hex(permit.payload.get(7));
        log(`receipt for jti ${jtiHex}: no evidence sidecar (${e.message}); the receipt is written without it`);
        if (!sidecarNotSigned.has(jtiHex)) {
          sidecarNotSigned.add(jtiHex);
          iss.alert('sidecar_unpublished', { jti: jtiHex, cause: 'not signed', message: e.message });
        }
      }
    }
    const out = join(rc.receiptDir, `${String(chain.seq).padStart(8, '0')}-${sha}`);
    // sweep-1 (3): the directory is written under a temporary name and renamed: the receipt directory is complete or absent;
    // hosted-sweep-1 (8): a failure on the way removes this run's temporary directory (no *.tmp-<pid> is left behind)
    const tmp = `${out}.tmp-${process.pid}`;
    rmSync(tmp, { recursive: true, force: true });
    try {
      mkdirSync(tmp, { mode: 0o700 });
      // audit-6 (M6, U-216): each file fsynced, then the temporary directory, the rename, and the receipt directory's fsync
      writeSynced(join(tmp, 'receipt.cose'), bytes);
      writeSynced(join(tmp, 'permit.cose'), permit.bytes);
      if (cs.countersignature) writeSynced(join(tmp, 'countersignature.cose'), cs.countersignature);
      writeSynced(join(tmp, 'verifier-output.json'), `${JSON.stringify(v.output)}\n`);
      writeSynced(join(tmp, BUNDLE_FILE_NAME), bundleBytes);
      // live-5: when and how the transition was observed, and when COMMITTED was written (the self-test reports the three times)
      if (observation) writeSynced(join(tmp, OBSERVATION_FILE), `${JSON.stringify(observationRecord(observation))}\n`);
      // t6a-collect: the unsigned copy (t6b-sidecar: kept beside sidecar.cose until T6d)
      if (evidenceText) writeSynced(join(tmp, EVIDENCE_FILE), evidenceText);
      if (sidecarBytes) writeSynced(join(tmp, SIDECAR_FILE), sidecarBytes);
      // deploy-gate-1 (MIP 1.2az): the deployment's data, unsigned, beside the receipt of a deployment (deploy.json)
      if (deployText) writeSynced(join(tmp, DEPLOY_FILE), deployText);
      // tests only (fix-041): a failure inside the write, after the sidecar step (the temporary directory is removed, the next attempt
      // builds the receipt again)
      faults?.at?.('receipt:in-write');
      syncDir(tmp);
      renameSync(tmp, out);
    } catch (e) {
      rmSync(tmp, { recursive: true, force: true });
      throw e;
    }
    syncDir(rc.receiptDir);
    // hygiene-2 (2): the new directory into the index (a crash before this leaves it unindexed: the next lookup reads it)
    writeReceiptIndex(indexFile, { ...indexed, [`${String(chain.seq).padStart(8, '0')}-${sha}`]: hex(permit.payload.get(7)) });
    // hosted-sweep-1 (8): the chain head is recorded after the receipt directory (a crash between the two is the one-step-ahead case)
    recordReceiptChain(chainFile, { seq: chain.seq + 1, previousCoreDigest: digest('receipt-core', decode(bytes)[2]), last: `${String(chain.seq).padStart(8, '0')}-${sha}` });
    // semakor-a-4 (T4a, MIP-PROTO-49): the signed checkpoint of the chain after this receipt, with the receipt's own trusted reading
    checkpoints.append({ receiptCount: chain.seq + 1, chainHead: hex(digest('receipt-core', decode(bytes)[2])), issuedAt: t.now });
    // tests only: a failure after the disk write and before the publication (the retry takes the directory over)
    faults?.at?.('receipt:after-write');
    log(`receipt ${chain.seq} ${sha}: verifier exit ${v.exitCode}, enforcement ${mode}`);
    return { bytes, payload, countersignature: cs.countersignature, issuerVerified: cs.issuerVerified, paired: cs.paired, verifier: { exitCode: v.exitCode, output: v.output, reason: v.detail.reasons[0] ?? null }, path: out, bundleBytes, ...(evidenceText ? { evidence: ev } : {}), ...(sidecarBytes ? { sidecar: sidecarBytes } : {}), ...(deployText ? { deploy: new TextEncoder().encode(deployText) } : {}) };
  };
  // receipt-ref-2 (MIP-GIT-30): the receipt bundle on the receipt ref of the Permit repository, with the executor's publishing App (its
  // contents: write on that repository, the same permission as the Permit chain); the observer retries it with the same bytes
  const publishReceipt = async ({ jti, bytes: bundleBytes }) => {
    const r = await publishReceiptBundle(clients.executor, config.scope.chain, { jti, bytes: bundleBytes });
    step(r.existing ? 'receipt.ref_present' : 'receipt.ref_published');
    return r;
  };
  // t6b-sidecar (MIP-PROTO-51, MIP-GIT-31): the evidence sidecar beside the bundle on the receipt ref, with the same App; no step id
  // of its own (the log names it), so that the steps of the bundle's path stay as they were
  const publishSidecar = async ({ jti, bytes }) => publishSidecarFile(clients.executor, config.scope.chain, { jti, bytes });
  const sidecarUnpublished = ({ jti, cause, message }) => iss.alert('sidecar_unpublished', { jti, cause, message });
  // deploy-gate-1 (MIP 1.2az): the deployment's data beside the bundle on the receipt ref, with the same App
  const publishDeploy = async ({ jti, bytes }) => publishDeployFile(clients.executor, config.scope.chain, { jti, bytes });

  return {
    iss, cp, executorKey, attesting: false, writeReceipt, publishReceipt, publishSidecar, publishDeploy, store,
    // deploy-gate-1 (MIP 1.2az): the gate's file, window and alerts; the service binds the gate it creates
    deployFile: join(rc.storeDir, DEPLOY_PENDING_FILE), deployWaitS: rc.deployWaitS, alert: (kind, detail) => iss.alert(kind, detail),
    issuerPublicKey: issuerSigner.publicKey, bindDeploy: (g) => { deployGate = g; }, enforcement, storeFresh: fresh, writerBaseline, note: (msg) => log(msg),
    // t6a-collect: the hosted check collects the evidence beside each receipt; its degraded causes are alerted here
    evidence: { report: evidenceReport, sidecarUnpublished },
    trustedClock: trusted, ntsSampler: timeSource.sampler,
    startWriter, writerStarted: () => lease !== null, writerEpochNote,
    // U-190: the pending transition observations next to the store (the runtime's own file, not a consume record)
    observeFile: join(rc.storeDir, OBSERVE_FILE),
    // hosted-sweep-1 (1): the jtis whose receipt the receipt directory holds (the observer's resume of a COMMITTED record)
    receiptJtis: () => receiptJtisOf(rc.receiptDir),
    bind: (o) => { integ = o.integ; },
    /** live-7c: `fn` runs after every issued Permit (one listener; a later call replaces it). */
    onPermitIssued: (fn) => { permitIssued = fn; },
    close: closeIssuer, issuerAddress: issuerServer.address(),
  };
}

/** The observation file of a receipt directory: the jti, the source and the two instants, ISO UTC. */
export const OBSERVATION_FILE = 'observation.json';
/** t6a-collect: the evidence file of a receipt directory (src/executor/github-hook/evidence.js), the unsigned copy of sidecar.cose. */
export const EVIDENCE_FILE = 'evidence.json';
const isoAt = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString() : null);
/** An issuer state file's error (E_EPOCH_FILE) as the runtime's named stop. */
function issuerState(f) {
  try { return f(); } catch (e) { if (e instanceof EpochFileError) throw new RuntimeError(e.code, e.detail); throw e; }
}

/**
 * mip-window-1 (U-208): before the service listens, the epochs this start loaded go into the epochs file (tmp + rename), and the
 * Permits issued before the restart come back from the issued-Permit book (activated when the store has a record of the jti or the
 * book its activated bit). An epoch below that of a Permit the book holds stepped
 * back (the file was replaced or lost): the start stops by name, the epochs are not taken from the file.
 */
function persistIssuerState(iss, { store, epochsFile, epochHistory, permitsFile, now, log }) {
  issuerState(() => {
    const book = new PermitBook({ file: permitsFile, openPermit: (b) => openPermit(iss, b), signer: iss.signer, now, leeway: LEEWAY }); // audit-6 (M6b): signed by the issuer key
    const high = book.highestEpochs();
    if (iss.policyEpoch < high.policy || iss.mandateEpoch < high.mandate) {
      throw new EpochFileError(`${epochsFile} gives policy epoch ${iss.policyEpoch} and mandate epoch ${iss.mandateEpoch}, below the ${high.policy} and ${high.mandate} of a Permit this issuer issued (${permitsFile}): the epochs stepped back`);
    }
    const history = steppedHistory(epochHistory, { policy: { epoch: iss.policyEpoch, digest: iss.epochDigests.policy }, mandate: { epoch: iss.mandateEpoch, digest: iss.epochDigests.mandate } });
    writeEpochs(epochsFile, history);
    // audit-1 (H4, MIP-OBJ-27): the revoked writer epochs back into the issuer (and its snapshot), and each new one into the file
    for (const e of history.revoked_writer_epochs ?? []) if (!iss.isRevokedEpoch(e.store_id, e.writer_epoch)) iss.revokedWriterEpochs.push({ ...e });
    iss.config = { ...iss.config, revokedWriterEpochsSink: (list) => issuerState(() => writeEpochs(epochsFile, { policy: history.policy, mandate: history.mandate, revoked_writer_epochs: list })) };
    // mip-window-1b (review note 6): the book is written only now, after the epoch comparison (a stop above leaves the file as it was)
    book.save();
    iss.config = { ...iss.config, permitBook: book };
    // a Permit the store has a record of, or whose activated bit the book carries (mip-window-1b), was activated before the restart:
    // the issuer's single-use guard (a second consuming activation is refused, MIP-PROTO-9) comes back with it; the MIP-UI-2 count
    // of the interactive ones is rebuilt from the book
    const restored = restoreIssuedPermits(iss, book, { recordOf: (jti) => store.recordOf(jti), storeId: STORE_ID });
    log(`issuer state: policy epoch ${iss.policyEpoch}, mandate epoch ${iss.mandateEpoch}${epochHistory ? '' : ' (a new epochs file)'}; ${restored.length} issued Permit(s) within their window kept from before the start`);
  });
}

export function observationRecord({ jti, observed_by: by, observed_at: at, committed_at: committed }) {
  return { jti, observed_by: by, observed_at: isoAt(at), committed_at: isoAt(committed) };
}

export { encode };
