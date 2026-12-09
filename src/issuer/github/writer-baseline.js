// MIP 1.2as U-188 (MIP-GIT-18): the owner-signed writer baseline of the work repo inventory. GitHub's REST API lists the App
// installations of an organization (GET /orgs/{org}/installations, with `repository_selection` and `updated_at`), but no endpoint lists
// the installations that reach one repository, and the repository list of another App's installation is readable only with the
// user's own token (GET /user/installations/{installation_id}/repositories; with an App token HTTP 403), measured 2026-11-19. So the
// owner measures the repository lists once with their own token (`riftseal-provision writers`) and signs the result; the inventory
// counts an installation with `repository_selection: selected` as not a writer only if the baseline names it as not reaching the work
// repo and its `updated_at` is unchanged (the field moves when the installation's repository selection changes). Everything else is a
// writer: `all`, a changed or unknown `updated_at`, an installation the baseline does not name, and a missing baseline.
// `updated_at` is compared as an instant (Date.parse), not as text: GitHub returns it in the user's time zone to a user token (the
// owner's measurement) and in UTC to an App token (the inventory), measured 2026-11-19 (2026-11-19T20:16:01.000+01:00 and
// 2026-11-19T19:16:01.000Z for the same installation). The baseline keeps the text GitHub gave; an unparseable value is a writer.
//
// The object: COSE_Sign1 (the owner signing key, typ application/vnd.riftseal.writer-baseline.v1+cwt), deterministic CBOR payload
// { 6: iat, work_repository_id, chain_repository_id, installations: [{ installation_id, app_id, app_slug, repository_selection,
// updated_at, reaches_work_repo, reaches_chain_repo }] }, in the runtime directory as writer-baseline.cose.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { digest } from '../../digest.js';
import { TYP } from '../constants.js';

export const WRITER_BASELINE_FILE = 'writer-baseline.cose';

export class WriterBaselineError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'WriterBaselineError'; this.code = code; }
}

const INSTALLATION_FIELDS = Object.freeze(['installation_id', 'app_id', 'app_slug', 'repository_selection', 'updated_at', 'reaches_work_repo', 'reaches_chain_repo']);

/** The payload's shape (the fields above, nothing else). @throws WriterBaselineError E_WRITER_BASELINE_SCHEMA */
function checkShape(p) {
  const bad = (m) => { throw new WriterBaselineError('E_WRITER_BASELINE_SCHEMA', m); };
  if (!(p instanceof Map)) bad('the payload is not a map');
  const keys = [...p.keys()].map(String).sort();
  if (keys.join(',') !== ['6', 'chain_repository_id', 'installations', 'work_repository_id'].sort().join(',')) bad(`the fields are iat (6), work_repository_id, chain_repository_id, installations (got ${keys.join(', ')})`);
  if (!Number.isSafeInteger(p.get(6)) || !Number.isSafeInteger(p.get('work_repository_id')) || !Number.isSafeInteger(p.get('chain_repository_id'))) bad('iat and the repository ids are integers');
  if (!Array.isArray(p.get('installations'))) bad('installations is an array');
  for (const [i, e] of p.get('installations').entries()) {
    if (!(e instanceof Map) || [...e.keys()].sort().join(',') !== [...INSTALLATION_FIELDS].sort().join(',')) bad(`installations[${i}] has the fields ${INSTALLATION_FIELDS.join(', ')}`);
    if (!Number.isSafeInteger(e.get('installation_id')) || !Number.isSafeInteger(e.get('app_id')) || typeof e.get('app_slug') !== 'string') bad(`installations[${i}]: installation_id and app_id are integers, app_slug is text`);
    if (!['all', 'selected'].includes(e.get('repository_selection')) || typeof e.get('updated_at') !== 'string') bad(`installations[${i}]: repository_selection is all or selected, updated_at is text`);
    if (typeof e.get('reaches_work_repo') !== 'boolean' || typeof e.get('reaches_chain_repo') !== 'boolean') bad(`installations[${i}]: reaches_work_repo and reaches_chain_repo are booleans`);
  }
}

/**
 * Opens the writer baseline: the owner's signature, the shape, and the two repositories of the deployment.
 * @param bytes the COSE_Sign1 bytes @param o { ownerKey (the pinned owner public key), scope { repositoryId, chain { repositoryId } } }
 * @returns { payload, digest (the 2.2 `input` digest of the payload bytes), byInstallation: Map<installation_id, entry>, bytes (the
 *   COSE_Sign1 bytes as read: receipt-evidence-1-f1, the hosted bundle's writer-baseline.cose element) }
 */
export function openWriterBaseline(bytes, { ownerKey, scope }) {
  let opened;
  try { opened = coseVerify(bytes, ownerKey, { expectedTyp: TYP['writer-baseline'] }); } catch (e) {
    throw new WriterBaselineError('E_WRITER_BASELINE_SIGNATURE', `the writer baseline is not signed by the owner key (${e.code ?? e.message})`);
  }
  let payload;
  try { payload = decode(opened.payload); } catch { throw new WriterBaselineError('E_WRITER_BASELINE_SCHEMA', 'the payload is not CBOR'); }
  checkShape(payload);
  if (payload.get('work_repository_id') !== scope.repositoryId || payload.get('chain_repository_id') !== scope.chain?.repositoryId) {
    throw new WriterBaselineError('E_WRITER_BASELINE_SCOPE', `the writer baseline is for repositories ${payload.get('work_repository_id')} / ${payload.get('chain_repository_id')}, not ${scope.repositoryId} / ${scope.chain?.repositoryId}`);
  }
  return { payload, digest: digest('input', opened.payload), byInstallation: new Map(payload.get('installations').map((e) => [e.get('installation_id'), e])), bytes };
}

/** The baseline of a runtime directory: null when there is none; a present but invalid one throws (fail closed). */
export function loadWriterBaseline(dir, { ownerKey, scope }) {
  const path = join(dir, WRITER_BASELINE_FILE);
  if (!existsSync(path)) return null;
  return openWriterBaseline(new Uint8Array(readFileSync(path)), { ownerKey, scope });
}

const instant = (v) => (typeof v === 'string' ? Date.parse(v) : NaN);
/** An `updated_at` in ISO UTC for the messages, or the unparseable text as given. */
const isoUtc = (v) => (Number.isFinite(instant(v)) ? new Date(instant(v)).toISOString() : `unparseable ${JSON.stringify(v ?? null)}`);

/** U-188: two `updated_at` values are the same instant (both parse; Date.parse is millisecond-exact). */
export function sameInstant(a, b) {
  const x = instant(a); const y = instant(b);
  return Number.isFinite(x) && Number.isFinite(y) && x === y;
}

/**
 * The writer rule of an App installation with `contents: write` that is not one of the deployment's own Apps (U-188):
 * `all` is a writer; `selected` is not a writer only when the baseline names the installation as not reaching the repository and
 * its `updated_at` is unchanged. @param i the installation from GET /orgs/{org}/installations @param which 'work' | 'chain'
 * @returns { writer: bool, reason }
 */
export function installationWriter(i, baseline, which = 'work') {
  if (i.repository_selection !== 'selected') return { writer: true, reason: `repository_selection ${i.repository_selection ?? 'unknown'}` };
  if (!baseline) return { writer: true, reason: 'no owner-signed writer baseline' };
  const e = baseline.byInstallation.get(i.id);
  if (!e) return { writer: true, reason: 'not in the writer baseline' };
  if (!sameInstant(e.get('updated_at'), i.updated_at)) return { writer: true, reason: `updated_at changed since the writer baseline (${isoUtc(e.get('updated_at'))} → ${isoUtc(i.updated_at)})` };
  if (e.get(which === 'chain' ? 'reaches_chain_repo' : 'reaches_work_repo')) return { writer: true, reason: `the writer baseline records it as reaching the ${which} repo` };
  return { writer: false, reason: 'selected, not reaching the repo per the writer baseline, updated_at unchanged' };
}

/**
 * The owner's fix for App writers (the preflight inventory line and the hosted runtime's start log): per writer the slug and the
 * repository selection, and what to do. @param o { org, appWriters ([{ app_slug, repository_selection, reason }]), baseline }
 */
export function writerAdvice({ org, appWriters, baseline }) {
  if (!appWriters.length) return '';
  const each = appWriters.map((i) => `${i.app_slug} (repository_selection ${i.repository_selection ?? 'unknown'}: ${i.reason})`).join(', ');
  const fix = `Narrow each installation to "Only select repositories" without the work repository at https://github.com/organizations/${org}/settings/installations, then run riftseal-provision writers again.`;
  return `App writers: ${each}. ${fix}${baseline ? '' : ' There is no owner-signed writer baseline (writer-baseline.cose in the runtime directory): run riftseal-provision writers.'}`;
}
