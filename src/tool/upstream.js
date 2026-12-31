// tool-gate-1 (MIP 1.2be, MIP-TOOL-1, MIP-TOOL-4, MIP-TOOL-7): the real MCP server behind the tool gate, a child process of the serve,
// one per shim connection, on pipes. Its command, arguments, working directory and environment file are the serve's configuration. Its
// environment is PATH, HOME, LANG and TMPDIR of the serve and the variables of that file (src/provision/env-file.js: the strict KEY=value
// grammar, whose errors name the line and never a value); nothing of the shim's or the client's environment. The server is named by its
// command line: the 2.2 input digest of the JCS of [realpath(command), args, realpath(cwd)]; the file's SHA-256 is information beside it
// (U-234: an interpreter's file says nothing of the script it runs). The realpath is what is started, with the configured path as argv[0].
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { accessSync, constants, readFileSync, realpathSync, statSync } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';
import { boundedStop } from '../bounded-stop.js';
import { serverIdentityOf } from '../executor/package.js';
import { EnvFileError, readEnvPath } from '../provision/env-file.js';
import { LineReader, readHold } from './channel.js';

export const BASE_ENV = Object.freeze(['PATH', 'HOME', 'LANG', 'TMPDIR']);
const STOP_GRACE_MS = 2000;
const hex = (b) => Buffer.from(b).toString('hex');

export class UpstreamError extends Error {
  constructor(message) { super(message); this.name = 'UpstreamError'; }
}

/** The absolute path of a command: an absolute one, or a bare name found on PATH. @throws UpstreamError */
export function findCommand(cmd, path = process.env.PATH ?? '') {
  const candidates = isAbsolute(cmd) ? [cmd] : cmd.includes('/') ? [] : path.split(delimiter).filter(isAbsolute).map((d) => join(d, cmd));
  for (const c of candidates) {
    try { accessSync(c, constants.X_OK); if (statSync(c).isFile()) return c; } catch { /* the next one */ }
  }
  throw new UpstreamError(`the upstream command ${JSON.stringify(cmd)} is not an executable file (an absolute path, or a name on PATH)`);
}

/** The server as it is now on this machine. @returns { command (realpath), argv0, args, cwd (realpath), identityHash, commandDigest (hex) } */
export function resolveServer({ command, args, cwd }) {
  let real; let dir; let file;
  try { real = realpathSync(command); accessSync(real, constants.X_OK); file = readFileSync(real); } catch (e) { throw new UpstreamError(`the upstream command ${command} cannot be read as an executable (${e.code ?? e.message})`); }
  try { dir = realpathSync(cwd); if (!statSync(dir).isDirectory()) throw new Error('not a directory'); } catch (e) { throw new UpstreamError(`the upstream working directory ${cwd} (${e.code ?? e.message})`); }
  return Object.freeze({ command: real, argv0: command, args: Object.freeze([...args]), cwd: dir, identityHash: serverIdentityOf({ command: real, args, cwd: dir }), commandDigest: createHash('sha256').update(file).digest('hex') });
}

/** The upstream's environment: the four names of the serve's, then the environment file's variables. fix-080: a file others may read, or
 *  with any other mode bit than its owner's read and write, is refused (E_ENV). */
export function upstreamEnv({ envFile = null, env = process.env }) {
  let mode = 0;
  if (envFile) try { mode = statSync(envFile).mode & 0o777; } catch (e) { throw new EnvFileError(`the environment file ${envFile} cannot be read (${e.code ?? e.message})`); }
  if (mode & ~0o600) throw new EnvFileError(`the environment file ${envFile} is 0${mode.toString(8)}, wider than 0600 (chmod 600 ${envFile})`);
  return { ...Object.fromEntries(BASE_ENV.filter((k) => env[k] !== undefined).map((k) => [k, env[k]])), ...(envFile ? readEnvPath(envFile) : {}) };
}

/**
 * Starts the server. @param o { server (resolveServer), env, onLine (text), onBad (code, why), onErr (text), onExit (why: called once,
 * after the output is read), onHold (held: the server does not take its input: the client's lines wait; tool-gate-2) }
 * @returns { pid, commandDigest, alive (), send (line) → Promise<Error | null>, pause (), resume () (the reading of its output), stop () → Promise }
 */
export function startUpstream({ server, env, onLine, onBad, onErr, onExit, onHold = () => {} }) {
  const now = resolveServer({ command: server.argv0, args: server.args, cwd: server.cwd });
  if (hex(now.identityHash) !== hex(server.identityHash)) throw new UpstreamError(`the upstream command ${server.argv0} is now ${now.command}, not ${server.command}: another server than the serve started with; restart the serve`);
  const child = spawn(now.command, now.args, { argv0: now.argv0, cwd: now.cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
  let alive = true;
  let told = false;
  const tell = (why) => { alive = false; if (!told) { told = true; onExit(why); } };
  const reader = new LineReader({ onLine, onBad });
  const input = readHold(onHold);
  const resume = () => { child.stdout.resume(); child.stderr.resume(); };
  child.stdout.on('data', (d) => reader.push(d));
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (t) => onErr(t));
  child.stdin.on('error', () => {}); // the write's own callback carries it
  child.on('error', (e) => tell(`the server did not start (${e.code ?? e.message})`));
  child.on('exit', (code, signal) => {
    alive = false;
    resume(); // what is left is at most what the pipes hold
    const why = `the server ended (${signal ? `signal ${signal}` : `exit ${code}`})`;
    // the lines written before the exit are read first; a grandchild that keeps the pipe open is waited for a moment only
    const t = setTimeout(() => tell(why), STOP_GRACE_MS);
    child.once('close', () => { clearTimeout(t); tell(why); });
  });
  return {
    pid: child.pid, commandDigest: now.commandDigest,
    alive: () => alive,
    send: (line) => new Promise((ok) => {
      if (!alive) { ok(new Error('the server is not running')); return; }
      child.stdin.write(`${line}\n`, (e) => ok(e ?? null));
      input.wrote(child.stdin);
    }),
    pause: () => { if (alive) { child.stdout.pause(); child.stderr.pause(); } },
    resume,
    // the server's stdin closed and SIGTERM, then SIGKILL after the grace
    stop: () => (told && child.pid === undefined ? Promise.resolve() : boundedStop(child, { graceMs: STOP_GRACE_MS, begin: () => { child.stdin.end(); child.kill('SIGTERM'); } })),
  };
}
