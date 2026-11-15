// Installing the hooks into a bare repo: `hooks/pre-receive` and `hooks/post-receive` call bin/riftseal-git-hook.js with the service
// socket, and the repo settings follow the MIP: on the work repo `receive.advertisePushOptions = true` (MIP-GIT-2; default false),
// on the Permit repo `uploadpack.allowTipSHA1InWant`, `allowReachableSHA1InWant`, `allowAnySHA1InWant` are disabled (MIP-GIT-8).
// The git configuration runs with argv; the hook script carries the paths single-quoted and escaped.
import { writeFileSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runGit } from './git.js';

export const HOOK_BIN = resolve(fileURLToPath(new URL('../../bin/riftseal-git-hook.js', import.meta.url)));
export const PERMIT_REPO_DENY = Object.freeze(['uploadpack.allowTipSHA1InWant', 'uploadpack.allowReachableSHA1InWant', 'uploadpack.allowAnySHA1InWant']);

const sq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/**
 * @param o { socketPath, node (the node binary), hooks (default: both), advertisePushOptions (default true), certNonceSeed }
 * @returns the paths of the written hook files
 */
export function installHooks(bareDir, { socketPath, node = process.execPath, hooks = ['pre-receive', 'post-receive'], advertisePushOptions = true, certNonceSeed = null, receiveDenies = true }) {
  const written = hooks.map((h) => {
    const file = join(bareDir, 'hooks', h);
    writeFileSync(file, `#!/bin/sh\nexec ${sq(node)} ${sq(HOOK_BIN)} ${sq(h)} ${sq(socketPath)}\n`);
    chmodSync(file, 0o755);
    return file;
  });
  runGit(['config', 'receive.advertisePushOptions', advertisePushOptions ? 'true' : 'false'], { gitDir: bareDir });
  // MIP 1.2ap U-114 (MIP-GIT-13): git-level denial of force push and deletion is required on the work repo
  if (receiveDenies) for (const k of WORK_REPO_RECEIVE) runGit(['config', k, 'true'], { gitDir: bareDir });
  if (certNonceSeed) runGit(['config', 'receive.certNonceSeed', certNonceSeed], { gitDir: bareDir });
  return written;
}

/** MIP 1.2ap U-114 (MIP-GIT-13): the required git-level denial on the work repo (the counterpart of the hosted `non_fast_forward` and `deletion`). */
export const WORK_REPO_RECEIVE = Object.freeze(['receive.denyNonFastForwards', 'receive.denyDeletes']);

/** @returns the missing required settings of the work repo (empty: OK; MIP-GIT-13). */
export function workRepoViolations(bareDir) {
  const get = (k) => { try { return runGit(['config', '--bool', '--get', k], { gitDir: bareDir }).toString('utf8').trim(); } catch { return null; } };
  return WORK_REPO_RECEIVE.filter((k) => get(k) !== 'true');
}

/** The chain ref is append-only (MIP-GIT-7, MIP-GIT-8): git's built-in force push and deletion denial on the Permit repo. */
export const PERMIT_REPO_RECEIVE = Object.freeze(['receive.denyNonFastForwards', 'receive.denyDeletes']);

/** Permit repo setup (MIP-GIT-8): all three forms of OID-based want are disabled, the chain ref accepts no force push or deletion. */
export function configurePermitRepo(bareDir) {
  for (const k of PERMIT_REPO_DENY) runGit(['config', k, 'false'], { gitDir: bareDir });
  for (const k of PERMIT_REPO_RECEIVE) runGit(['config', k, 'true'], { gitDir: bareDir });
}

/** @returns the list of settings violating MIP-GIT-7/8 (empty: OK). */
export function permitRepoViolations(bareDir) {
  const get = (k) => { try { return runGit(['config', '--bool', '--get', k], { gitDir: bareDir }).toString('utf8').trim(); } catch { return null; } };
  return [...PERMIT_REPO_DENY.filter((k) => get(k) === 'true'), ...PERMIT_REPO_RECEIVE.filter((k) => get(k) !== 'true')];
}
