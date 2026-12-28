// receipt-ref-2 (D10, MIP 1.2at U-201, MIP-GIT-30): the receipt bundle on the Permit repository. After the hosted runtime wrote a
// receipt, its bundle.cbor (src/verifier/bundle-file.js) is published on the branch RECEIPT_REF of the Permit repository, append-only
// with the CAS pattern of the Permit chain (MIP-GIT-7): a `force: false` ref update, rebuilt on the new head after HTTP 422, at most
// PUBLISH_RETRIES times. Each commit's tree is the previous one with one more entry, receipts/<jti hex>/bundle.cbor (flat, as the chain's
// index); the commit's single parent is the previous head. A publication of the same bytes for the same jti is a no-op (the bytes
// already at the path have the same SHA-256: no second element for a jti, also on a CAS retry); other bytes for a published jti are
// refused. audit-8 (1): the identity is the SHA-256 of the downloaded content (the value the commit message names), not the SHA-1 blob
// OID of the contents answer; the blob OID stays the key of the API calls. The writer is the executor's publishing App (contents: write
// on the Permit repository only, the same as the chain).
import { createHash } from 'node:crypto';
import { ChainError, PUBLISH_RETRIES, RECEIPT_BRANCH, gitBlobOid } from './permit-chain.js';
import { httpOf } from '../../issuer/github/rest.js';

/**
 * hygiene-2 (1): a refusal that does not change on its own (a 4xx answer other than 408, 409, 422 and 429; another bundle for the
 * jti) is `final`: the observer does not retry it on every poll. Any other failure stays transient.
 */
const finalStatus = (status) => Number.isInteger(status) && status >= 400 && status < 500 && ![408, 409, 422, 429].includes(status);
const failed = (message, r) => Object.assign(new ChainError(message), { httpStatus: r?.status, final: finalStatus(r?.status) });

/** The receipt ref, a branch of the Permit repository (GitHub rulesets protect refs/heads/ patterns only, U-187). */
export const RECEIPT_REF = RECEIPT_BRANCH;
export const receiptPath = (jtiHex) => `receipts/${jtiHex}/bundle.cbor`;
/** t6b-sidecar (MIP-GIT-31): the evidence sidecar of the receipt, beside its bundle. */
export const sidecarPath = (jtiHex) => `receipts/${jtiHex}/sidecar.cose`;
/** deploy-gate-1 (MIP 1.2az): the deployment data of a deployment receipt, beside its bundle (unsigned). */
export const deployPath = (jtiHex) => `receipts/${jtiHex}/deploy.json`;
/** The default web address of the repositories (the commit and blob URLs of the check run summary). */
export const GITHUB_WEB = 'https://github.com';

const refName = RECEIPT_REF.replace(/^refs\//, '');
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * audit-8 (1): the bytes of a contents answer (GET /repos/{owner}/{repo}/contents/{path}: `encoding` "base64", `content` the base64 of
 * the file in lines of 60 characters, `size` its length in bytes), or null when the answer does not carry them: another encoding (a file
 * over 1 MB comes with "none" and an empty content), a character outside the base64 alphabet (Buffer.from would skip it), a length that
 * is not a multiple of 4, or a decoded length other than `size`.
 */
export function contentsBytes(body, { max = null } = {}) {
  if (body?.encoding !== 'base64' || typeof body.content !== 'string') return null;
  // fix-050 (review-041): with a ceiling, a stated size above it, or a content longer than the base64 of the ceiling (its line breaks
  // allowed), is no bytes before anything is decoded
  if (max !== null && (!(Number.isSafeInteger(body.size) && body.size <= max) || body.content.length > 4 * Math.ceil(max / 3) * (61 / 60) + 2)) return null;
  const b64 = body.content.replace(/\n/g, '');
  if (b64.length % 4 !== 0 || !BASE64.test(b64)) return null;
  const bytes = new Uint8Array(Buffer.from(b64, 'base64'));
  return Number.isSafeInteger(body.size) && bytes.length === body.size ? bytes : null;
}

/**
 * fix-050 (review-041): the most bytes the blob path reads (a file the contents API answers without its bytes, over 1 MB). The largest
 * bundle file of conformance/bundle-files is 10748 bytes; a receipt-ref file above this is not read into memory.
 */
export const BLOB_MAX = 8 * 1024 * 1024;

/**
 * fix-041: the bytes at a path whose contents answer does not carry them (a file over 1 MB comes with encoding "none"), read from the
 * Git blob API by the answer's blob OID (GET /repos/{owner}/{repo}/git/blobs/{sha}: base64 content of `size` bytes); the OID of the
 * bytes is checked against it. An answer that still carries no bytes, or other bytes, is a ChainError: the bytes at the path are not
 * known, which is neither the same file nor another one.
 */
async function blobBytes(app, base, path, sha) {
  if (typeof sha !== 'string' || !/^[0-9a-f]{40}$/.test(sha)) throw failed(`${path} on ${RECEIPT_REF}: the contents answer carries neither its bytes nor a blob OID`);
  const r = await app.call('GET', `${base}/git/blobs/${sha}`);
  if (r.status !== 200) throw failed(`the blob ${sha} of ${path} on ${RECEIPT_REF} cannot be read (${httpOf(r)})`, r);
  if (Number.isSafeInteger(r.body?.size) && r.body.size > BLOB_MAX) throw failed(`the blob ${sha} of ${path} on ${RECEIPT_REF} is ${r.body.size} bytes, above the ${BLOB_MAX} bytes this runtime reads`);
  const bytes = contentsBytes(r.body, { max: BLOB_MAX });
  if (bytes === null || gitBlobOid(bytes) !== sha) throw failed(`the blob ${sha} of ${path} on ${RECEIPT_REF}: the answer carries no base64 content of its stated size and OID`);
  return bytes;
}

/** The web URL of the published bundle at its commit. */
export const receiptUrl = (repo, commitOid, jtiHex, web = GITHUB_WEB) => `${web}/${repo.owner}/${repo.repo}/blob/${commitOid}/${receiptPath(jtiHex)}`;
/** t6b-sidecar: the web URL of the published sidecar at its commit. */
export const sidecarUrl = (repo, commitOid, jtiHex, web = GITHUB_WEB) => `${web}/${repo.owner}/${repo.repo}/blob/${commitOid}/${sidecarPath(jtiHex)}`;

const BUNDLE = { path: receiptPath, url: receiptUrl, label: 'receipt', file: 'bundle.cbor', other: 'refuse' };
const SIDECAR = { path: sidecarPath, url: sidecarUrl, label: 'sidecar', file: 'sidecar.cose', other: 'keep' };
/** deploy-gate-1: the web URL of the published deployment data at its commit. */
export const deployUrl = (repo, commitOid, jtiHex, web = GITHUB_WEB) => `${web}/${repo.owner}/${repo.repo}/blob/${commitOid}/${deployPath(jtiHex)}`;
const DEPLOY = { path: deployPath, url: deployUrl, label: 'deploy', file: 'deploy.json', other: 'keep' };

/**
 * Publishes the bundle of `jti` (with the executor's publishing App). @returns { commit (the commit that carries the bundle), blob,
 * path, url, attempts, existing (true: the same bytes were already published) }
 */
export async function publishReceiptBundle(app, repo, { jti, bytes, web = GITHUB_WEB }) {
  return publishFile(app, repo, { jti, bytes, web }, BUNDLE);
}

/**
 * t6b-sidecar (MIP-GIT-31): publishes the evidence sidecar of `jti` at receipts/<jti>/sidecar.cose, with the bundle's pattern (append
 * only, `force: false`, rebuilt after HTTP 422). One sidecar per jti: the same bytes again add no commit; other bytes for a jti whose
 * sidecar is published add no commit either, and the published one stands (more than one sidecar can be signed for a receipt, a reader
 * takes the published one): the result names it with `differs: true`. @returns as publishReceiptBundle, and `differs`
 */
export async function publishSidecar(app, repo, { jti, bytes, web = GITHUB_WEB }) {
  return publishFile(app, repo, { jti, bytes, web }, SIDECAR);
}

/**
 * deploy-gate-1 (MIP 1.2az): publishes the deployment data of `jti` at receipts/<jti>/deploy.json, with the sidecar's pattern (one per
 * jti, a published one stands). @returns as publishSidecar
 */
export async function publishDeployFile(app, repo, { jti, bytes, web = GITHUB_WEB }) {
  return publishFile(app, repo, { jti, bytes, web }, DEPLOY);
}

async function publishFile(app, repo, { jti, bytes, web }, kind) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      const r = await publishOnce(app, repo, { jti, bytes }, kind);
      return { ...r, url: kind.url(repo, r.commit, jti, web), attempts: attempt };
    } catch (e) {
      if (e instanceof ChainError && e.status === 422 && attempt >= PUBLISH_RETRIES) {
        throw Object.assign(new ChainError(`receipt ref update: HTTP 422 on all ${PUBLISH_RETRIES} attempts (the fast-forward was refused each time): ${RECEIPT_REF} did not move; each attempt created its blob, its tree and its commit in the repository, without a ref`), { status: 422 });
      }
      if (!(e instanceof ChainError && e.status === 422)) throw e;
    }
  }
}

/**
 * The commit on `head`'s line that first carries `path` with `blob` (the head itself when the path is new on it). issuer-sweep-1
 * (13): a commit or a contents read that fails is a ChainError (the carrier is not known), not the head named as the carrier.
 */
async function carrier(app, base, head, path, blob) {
  let oid = head;
  for (let n = 0; n < 1000; n += 1) {
    const c = await app.call('GET', `${base}/git/commits/${oid}`);
    if (c.status !== 200) throw failed(`the commit ${oid} of ${RECEIPT_REF} cannot be read (${httpOf(c)}): the commit that carries ${path} is not known`, c);
    const parent = c.body.parents?.[0]?.sha;
    if (!parent) return oid;
    const p = await app.call('GET', `${base}/contents/${path}`, { query: { ref: parent } });
    if (![200, 404].includes(p.status)) throw failed(`${path} at ${parent} cannot be read (${httpOf(p)}): the commit that carries it is not known`, p);
    if (p.status !== 200 || p.body?.sha !== blob) return oid;
    oid = parent;
  }
  return oid;
}

async function publishOnce(app, repo, { jti, bytes }, kind) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const path = kind.path(jti);
  const blob = gitBlobOid(bytes);
  const want = sha256(bytes);
  const cur = await app.call('GET', `${base}/git/ref/${refName}`);
  if (![200, 404].includes(cur.status)) throw failed(`the receipt ref cannot be read (${httpOf(cur)})`, cur);
  const head = cur.status === 200 ? cur.body.object.sha : null;
  let baseTree = null;
  if (head) {
    const at = await app.call('GET', `${base}/contents/${path}`, { query: { ref: head } });
    if (at.status === 200) {
      // audit-8 (1): the same bytes by SHA-256; then the blob OID at the head is the OID of these bytes, and an ancestor with that OID
      // carries the same object (a repository holds one object per OID), so the carrier walk keeps comparing OIDs
      // fix-041: for the sidecar (keep) a contents answer without the bytes (a file over 1 MB) is read again from the blob, so the
      // same bytes are `existing` and only other bytes are `differs`; the bundle keeps the audit-8 refusal of such an answer
      const got = contentsBytes(at.body) ?? (kind.other === 'keep' ? await blobBytes(app, base, path, at.body?.sha) : null);
      const have = got === null ? null : sha256(got);
      if (have === want) return { commit: await carrier(app, base, head, path, blob), blob, path, existing: true };
      // t6b-sidecar: a published sidecar stands; another one for its jti adds no commit
      if (kind.other === 'keep') return { commit: await carrier(app, base, head, path, at.body?.sha), blob: at.body?.sha, path, existing: true, differs: true };
      const what = have === null ? `the contents answer carries no base64 content of its stated size (blob ${at.body?.sha})` : `sha256 ${have}, blob ${at.body?.sha}`;
      throw Object.assign(new ChainError(`${RECEIPT_REF} already carries another receipt bundle for jti ${jti} (${path}: ${what}, not sha256 ${want}); a jti has one receipt bundle`), { final: true });
    }
    if (at.status !== 404) throw failed(`${path} on ${RECEIPT_REF} cannot be read (${httpOf(at)})`, at);
    const c = await app.call('GET', `${base}/git/commits/${head}`);
    if (c.status !== 200) throw failed(`the receipt ref head (${head}) cannot be read (${httpOf(c)})`, c);
    baseTree = c.body.tree.sha;
  }
  const b = await app.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(bytes).toString('base64'), encoding: 'base64' } });
  if (b.status !== 201) throw failed(`blob ${path}: ${httpOf(b)}`, b);
  const entry = [{ path, mode: '100644', type: 'blob', sha: b.body.sha }];
  const t = await app.call('POST', `${base}/git/trees`, { body: baseTree ? { base_tree: baseTree, tree: entry } : { tree: entry } });
  if (t.status !== 201) throw failed(`tree: ${httpOf(t)}`, t);
  const c = await app.call('POST', `${base}/git/commits`, { body: { message: `${kind.label} ${jti}\n\n${kind.file} sha256 ${want}`, tree: t.body.sha, parents: head ? [head] : [] } });
  if (c.status !== 201) throw failed(`commit: ${httpOf(c)}`, c);
  const r = head
    ? await app.call('PATCH', `${base}/git/refs/${refName}`, { body: { sha: c.body.sha, force: false } })
    : await app.call('POST', `${base}/git/refs`, { body: { ref: RECEIPT_REF, sha: c.body.sha } });
  if (![200, 201].includes(r.status)) throw Object.assign(new ChainError(`receipt ref update: ${httpOf(r)}${r.status === 422 ? '' : `: ${RECEIPT_REF} did not move; this attempt created its blob, its tree and its commit ${c.body.sha} in the repository, without a ref`}`), { status: r.status, final: finalStatus(r.status) });
  return { commit: c.body.sha, blob, path, existing: false };
}
