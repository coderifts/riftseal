// A Permit-lánc (MIP-GIT-7, MIP-GIT-8, P3b): az append-only `refs/coderifts/permits` lánc-ref a munkarepótól KÜLÖN repóban.
// A lánc minden eleme egy commit, amelynek lapos fája három fájl: `permit.cose` (a Permit COSE_Sign1 bájtja), `package.cbor`
// (az EffectPackage determinisztikus CBOR-ja) és `previous` (az előző elem 40 hex OID-ja, az első elemnél üres); a commit
// egyetlen szülője az előző elem. Írni a végrehajtó publikáló Appja tud (Contents write csak ezen a repón); a hosztolt check
// olvassa, és a PR trailerének Permit-digestje (2.2 `permit-digest`, a Permit payloadján) szerint keresi meg az elemet.
import { decode, encode } from '../../cbor.js';
import { digest } from '../../digest.js';

export const CHAIN_REF = 'refs/coderifts/permits';
export const CHAIN_FILES = Object.freeze({ permit: 'permit.cose', package: 'package.cbor', previous: 'previous' });
/** A lánc bejárásának felső határa elemben: e fölött a keresés „nem található” (a check elutasít, nem ad hibás Permitet). */
export const CHAIN_WALK_MAX = 1000;

const hex = (b) => Buffer.from(b).toString('hex');

export class ChainError extends Error {
  constructor(message) { super(message); this.name = 'ChainError'; }
}

/** A Permit-digest: SHA-256 a 2.2 `permit-digest` prefixén és a Permit payloadjának (a CWT-claims map) bájtjain. */
export function permitDigest(permitBytes) {
  return digest('permit-digest', decode(permitBytes)[2]);
}

const refPath = (repo) => `/repos/${repo.owner}/${repo.repo}/git/ref/${CHAIN_REF.replace(/^refs\//, '')}`;

/** Ennyiszer próbál újra, ha a lánc-ref közben elmozdult (CAS: a frissítés `force: false`, egy másik publikáló megelőzte). */
export const PUBLISH_RETRIES = 5;

/**
 * Egy elem hozzáfűzése (a végrehajtó publikáló Appjával). A ref frissítése `force: false`: a lánc csak fast-forward nő; ha közben
 * egy másik publikáló hozzáfűzött (HTTP 422), az elem az új fejre épül újra. @returns { oid, previous, permitDigest, attempts }
 */
export async function publishPermit(app, repo, o) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return { ...(await publishOnce(app, repo, o)), attempts: attempt };
    } catch (e) {
      if (!(e instanceof ChainError && e.status === 422 && attempt < PUBLISH_RETRIES)) throw e;
    }
  }
}

async function publishOnce(app, repo, { permitBytes, packagePayload }) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const cur = await app.call('GET', refPath(repo));
  if (![200, 404].includes(cur.status)) throw new ChainError(`a lánc-ref nem olvasható (HTTP ${cur.status})`);
  const previous = cur.status === 200 ? cur.body.object.sha : null;
  const files = [[CHAIN_FILES.permit, Buffer.from(permitBytes)], [CHAIN_FILES.package, Buffer.from(encode(packagePayload))], [CHAIN_FILES.previous, Buffer.from(previous ?? '')]];
  const tree = [];
  for (const [path, bytes] of files) {
    const b = await app.call('POST', `${base}/git/blobs`, { body: { content: bytes.toString('base64'), encoding: 'base64' } });
    if (b.status !== 201) throw new ChainError(`blob ${path}: HTTP ${b.status}`);
    tree.push({ path, mode: '100644', type: 'blob', sha: b.body.sha });
  }
  const t = await app.call('POST', `${base}/git/trees`, { body: { tree } });
  if (t.status !== 201) throw new ChainError(`tree: HTTP ${t.status}`);
  const pd = hex(permitDigest(permitBytes));
  const c = await app.call('POST', `${base}/git/commits`, { body: { message: `permit ${pd}`, tree: t.body.sha, parents: previous ? [previous] : [] } });
  if (c.status !== 201) throw new ChainError(`commit: HTTP ${c.status}`);
  const r = previous
    ? await app.call('PATCH', `${base}/git/refs/${CHAIN_REF.replace(/^refs\//, '')}`, { body: { sha: c.body.sha, force: false } })
    : await app.call('POST', `${base}/git/refs`, { body: { ref: CHAIN_REF, sha: c.body.sha } });
  if (![200, 201].includes(r.status)) throw Object.assign(new ChainError(`a lánc-ref frissítése: HTTP ${r.status}`), { status: r.status });
  return { oid: c.body.sha, previous, permitDigest: pd };
}

async function element(app, repo, oid) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const c = await app.call('GET', `${base}/git/commits/${oid}`);
  if (c.status !== 200) throw new ChainError(`a lánc eleme (${oid}) nem olvasható (HTTP ${c.status})`);
  const t = await app.call('GET', `${base}/git/trees/${c.body.tree.sha}`);
  if (t.status !== 200) throw new ChainError(`a lánc elemének fája nem olvasható (HTTP ${t.status})`);
  const names = t.body.tree.map((e) => e.path).sort();
  if (names.join(',') !== [CHAIN_FILES.package, CHAIN_FILES.permit, CHAIN_FILES.previous].sort().join(',')) throw new ChainError(`a lánc eleme (${oid}) nem a három fájlt hordozza`);
  const blob = async (name) => {
    const e = t.body.tree.find((x) => x.path === name);
    const b = await app.call('GET', `${base}/git/blobs/${e.sha}`);
    if (b.status !== 200) throw new ChainError(`blob ${name}: HTTP ${b.status}`);
    return Buffer.from(b.body.content, 'base64');
  };
  const previous = (await blob(CHAIN_FILES.previous)).toString('utf8') || null;
  const parent = c.body.parents[0]?.sha ?? null;
  if (c.body.parents.length > 1 || previous !== parent) throw new ChainError(`a lánc eleme (${oid}) „previous” mezője nem a commit egyetlen szülője`);
  return { oid, previous, permit: () => blob(CHAIN_FILES.permit), package: () => blob(CHAIN_FILES.package) };
}

/**
 * A lánc integritás-bejárása (MIP 1.2ao, MIP-GIT-7): a `from` fejtől a `previous`-on visszafelé a `to` elemig (kizárólagosan; null:
 * a lánc elejéig), legfeljebb `max` elemig; minden elemen a három fájl és a `previous` = a commit egyetlen szülője.
 * @returns { ok, count, reason? }
 */
export async function walkChain(app, repo, { from, to = null, max = CHAIN_WALK_MAX }) {
  let oid = from; let count = 0;
  try {
    while (oid && oid !== to) {
      if (count >= max) return { ok: false, count, reason: `a lánc bejárása a ${max} elemes határt elérte` };
      oid = (await element(app, repo, oid)).previous; count += 1;
    }
  } catch (e) {
    if (e instanceof ChainError) return { ok: false, count, reason: e.message };
    throw e;
  }
  if (to && oid !== to) return { ok: false, count, reason: 'a lánc a korábbi fejig nem ér vissza' };
  return { ok: true, count };
}

/**
 * Keresés a láncon a Permit-digest szerint (a check olvasó jogával). A csomag digestje a Permit `package_digest`-je kell legyen.
 * @returns { permitBytes, permitPayload, packagePayload, oid, depth } vagy null (nincs a láncon, vagy a lánc a határon túl)
 */
export async function findPermit(app, repo, permitDigestHex, { max = CHAIN_WALK_MAX } = {}) {
  return findPermitBy(app, repo, (permitBytes) => hex(permitDigest(permitBytes)) === permitDigestHex, { max });
}

/**
 * Keresés a láncon tetszőleges egyezés szerint (P7: az önüzemeltetett hook a CodeRifts-Permit trailer jti-je szerint keres,
 * mert ott a Permit-Digest trailer nem kötelező, MIP-GIT-12); a bejárás és az elem-ellenőrzés a findPermit-é.
 * @param match (permitBytes) => bool
 */
export async function findPermitBy(app, repo, match, { max = CHAIN_WALK_MAX } = {}) {
  const head = await app.call('GET', refPath(repo));
  if (head.status === 404) return null;
  if (head.status !== 200) throw new ChainError(`a lánc-ref nem olvasható (HTTP ${head.status})`);
  let oid = head.body.object.sha;
  for (let depth = 0; oid && depth < max; depth += 1) {
    const e = await element(app, repo, oid);
    const permitBytes = new Uint8Array(await e.permit());
    if (match(permitBytes)) {
      const packageBytes = new Uint8Array(await e.package());
      const permitPayload = decode(decode(permitBytes)[2]);
      if (hex(digest('package-hash', packageBytes)) !== hex(permitPayload.get('package_digest'))) throw new ChainError(`a lánc eleme (${oid}) csomagja nem a Permit package_digest-je`);
      return { permitBytes, permitPayload, packagePayload: decode(packageBytes), oid, depth };
    }
    oid = e.previous;
  }
  return null;
}
