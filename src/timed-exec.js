// hygiene-2 (7): the time limits of the external commands the provisioning, the hook service and the TPM helper run synchronously.
// A command past its limit is killed (spawnSync / execFileSync `timeout`, SIGTERM) and its caller names the timeout instead of
// waiting forever or reading the killed run as an answer. The security command gets a generous limit: macOS may show a keychain
// dialog that waits for the user.
import { spawnSync } from 'node:child_process';

/** `gh auth token`, `lsof`, `cloudflared --version`, `cloudflared tunnel list` (provision-fix-1), `swtpm --version` (ms). */
export const EXEC_TIMEOUT_MS = 15000;
/** `security`, `plutil`, `certutil` of the trust measurement (ms): long enough for a keychain dialog, but finite. */
export const SECURITY_TIMEOUT_MS = 120000;
/** A git command of the hook service on the local bare repo (ms). */
export const GIT_TIMEOUT_MS = 60000;

/** spawnSync with a time limit: (cmd, args) → its result ({ status, stdout, stderr, error }; a timeout is error.code ETIMEDOUT). */
export const timedSpawn = (ms) => (cmd, args) => spawnSync(cmd, args, { encoding: 'utf8', timeout: ms });
/** Whether a spawnSync / execFileSync result or error is the time limit's kill. */
export const timedOut = (r) => r?.error?.code === 'ETIMEDOUT' || r?.code === 'ETIMEDOUT';
