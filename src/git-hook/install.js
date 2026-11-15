// A hookok telepítése egy bare repóba: a `hooks/pre-receive` és a `hooks/post-receive` a bin/riftseal-git-hook.js-t hívja a
// szolgáltatás socketjével, és a repó beállításai a MIP szerint: a munkarepón `receive.advertisePushOptions = true` (MIP-GIT-2;
// alapértéke false), a Permit-repón az `uploadpack.allowTipSHA1InWant`, `allowReachableSHA1InWant`, `allowAnySHA1InWant` tiltva
// (MIP-GIT-8). A git-beállítás argv-vel fut; a hook-szkript az utakat egyszeres idézőjelben, escape-elve hordozza.
import { writeFileSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runGit } from './git.js';

export const HOOK_BIN = resolve(fileURLToPath(new URL('../../bin/riftseal-git-hook.js', import.meta.url)));
export const PERMIT_REPO_DENY = Object.freeze(['uploadpack.allowTipSHA1InWant', 'uploadpack.allowReachableSHA1InWant', 'uploadpack.allowAnySHA1InWant']);

const sq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/**
 * @param o { socketPath, node (a node bináris), hooks (alapérték: mindkettő), advertisePushOptions (alapérték true), certNonceSeed }
 * @returns a megírt hook-fájlok útja
 */
export function installHooks(bareDir, { socketPath, node = process.execPath, hooks = ['pre-receive', 'post-receive'], advertisePushOptions = true, certNonceSeed = null, receiveDenies = true }) {
  const written = hooks.map((h) => {
    const file = join(bareDir, 'hooks', h);
    writeFileSync(file, `#!/bin/sh\nexec ${sq(node)} ${sq(HOOK_BIN)} ${sq(h)} ${sq(socketPath)}\n`);
    chmodSync(file, 0o755);
    return file;
  });
  runGit(['config', 'receive.advertisePushOptions', advertisePushOptions ? 'true' : 'false'], { gitDir: bareDir });
  // MIP 1.2ap U-114 (MIP-GIT-13): a munkarepón a force push és a törlés git-szintű tiltása kötelező
  if (receiveDenies) for (const k of WORK_REPO_RECEIVE) runGit(['config', k, 'true'], { gitDir: bareDir });
  if (certNonceSeed) runGit(['config', 'receive.certNonceSeed', certNonceSeed], { gitDir: bareDir });
  return written;
}

/** MIP 1.2ap U-114 (MIP-GIT-13): a munkarepón kötelező git-szintű tiltás (a hosztolt `non_fast_forward` és `deletion` megfelelője). */
export const WORK_REPO_RECEIVE = Object.freeze(['receive.denyNonFastForwards', 'receive.denyDeletes']);

/** @returns a munkarepó hiányzó kötelező beállításai (üres: rendben; MIP-GIT-13). */
export function workRepoViolations(bareDir) {
  const get = (k) => { try { return runGit(['config', '--bool', '--get', k], { gitDir: bareDir }).toString('utf8').trim(); } catch { return null; } };
  return WORK_REPO_RECEIVE.filter((k) => get(k) !== 'true');
}

/** A lánc-ref append-only (MIP-GIT-7, MIP-GIT-8): a git beépített force push- és törlés-tiltása a Permit-repón. */
export const PERMIT_REPO_RECEIVE = Object.freeze(['receive.denyNonFastForwards', 'receive.denyDeletes']);

/** A Permit-repó beállítása (MIP-GIT-8): az OID-alapú want mindhárom formája tiltva, a lánc-ref force pusht és törlést nem fogad. */
export function configurePermitRepo(bareDir) {
  for (const k of PERMIT_REPO_DENY) runGit(['config', k, 'false'], { gitDir: bareDir });
  for (const k of PERMIT_REPO_RECEIVE) runGit(['config', k, 'true'], { gitDir: bareDir });
}

/** @returns a MIP-GIT-7/8-at sértő beállítások listája (üres: rendben). */
export function permitRepoViolations(bareDir) {
  const get = (k) => { try { return runGit(['config', '--bool', '--get', k], { gitDir: bareDir }).toString('utf8').trim(); } catch { return null; } };
  return [...PERMIT_REPO_DENY.filter((k) => get(k) === 'true'), ...PERMIT_REPO_RECEIVE.filter((k) => get(k) !== 'true')];
}
