// audit-3 (M10): the runtime environment file (riftseal.env) as data. riftseal-provision writes it, and every command that uses it
// reads it with `--env <file>` through readEnvText: riftseal-github preflight and serve, riftseal-approver serve and enroll,
// riftseal-selftest. It is never sourced. The grammar is strict: a line is empty, a `#` comment, or KEY=value with KEY of
// [A-Z][A-Z0-9_]* and a value of ENV_VALUE characters only, so a file that a shell reads after all (an operator who still runs
// `set -a; . riftseal.env`, the instruction the file's first line carried before audit-3) has no character the shell gives a
// meaning: no whitespace, quote, `$`, backtick, backslash, `;`, `|`, `&`, `<`, `>`, `(`, `)`, `{`, `}`, `[`, `]`, `*`, `?`, `!`,
// `~`, `#` or `^`. A line that does not follow it is E_ENV with its line number; the value is never in the message.
// audit-5 (M10b, M10c, MIP 1.2at U-214): a value does not begin with `=` (zsh expands a word that begins with `=` to a command's path:
// KEY==ls is /bin/ls there; bash and dash keep it literal); an `=` inside the value stays allowed. A value is at most ENV_VALUE_MAX
// characters (64 KiB). The grammar takes no `[`, `]`, `?` or `&`: an IPv6 listen address and a public URL with a query cannot be
// written into the file (`publicUrlIssue` and `parseListen` alone would take them; the env step refuses them with E_ENV by name).
import { readFileSync } from 'node:fs';

/** The characters a value may hold (none of them means anything to a POSIX shell inside an assignment). */
export const ENV_VALUE = /^(?!=)[A-Za-z0-9._:/@%+,=-]*$/;
/** The longest value (characters, which are bytes here: the grammar is ASCII), 64 KiB. */
export const ENV_VALUE_MAX = 64 * 1024;
const ENV_KEY = /^[A-Z][A-Z0-9_]*$/;

export class EnvFileError extends Error {
  constructor(message) { super(`E_ENV: ${message}`); this.name = 'EnvFileError'; this.code = 'E_ENV'; }
}

/** Why a value cannot be written into the environment file (null: it can). The value itself is not repeated. */
export const envValueIssue = (value) => {
  if (typeof value === 'string' && value.length > ENV_VALUE_MAX) return `the value is longer than ${ENV_VALUE_MAX} characters (64 KiB)`;
  if (typeof value === 'string' && value.startsWith('=')) return 'the value begins with = (zsh expands a word that begins with = to a command path)';
  return typeof value === 'string' && ENV_VALUE.test(value) ? null
    : 'the value holds a character outside [A-Za-z0-9._:/@%+,=-] (whitespace, a quote, or a character a shell gives a meaning)';
};

/**
 * The variables of an environment file's text. @param name the file's name for the messages
 * @throws EnvFileError E_ENV naming the line (a line that is not KEY=value, a value with a character outside ENV_VALUE, a key twice)
 */
export function readEnvText(text, name) {
  if (typeof text !== 'string') throw new EnvFileError(`${name} is not text`);
  const env = {};
  for (const [i, line] of text.split('\n').entries()) {
    if (line === '' || line.startsWith('#')) continue;
    const at = line.indexOf('=');
    const key = at > 0 ? line.slice(0, at) : null;
    if (!key || !ENV_KEY.test(key)) throw new EnvFileError(`${name} line ${i + 1} is not KEY=value (a key of A-Z, 0-9 and _); the line is not shown`);
    const issue = envValueIssue(line.slice(at + 1));
    if (issue) throw new EnvFileError(`${name} line ${i + 1} (${key}): ${issue}; the value is not shown`);
    if (Object.hasOwn(env, key)) throw new EnvFileError(`${name} line ${i + 1}: ${key} is set twice`);
    env[key] = line.slice(at + 1);
  }
  return env;
}

/**
 * cleanup-1: the variables of `keys` an existing environment file holds, [[key, value]] in the order of `keys` (none for a missing
 * file): the lines the env step keeps when it writes the file again. Only those lines are read, with the file's grammar
 * (readEnvText, the line numbers of the file); the other lines are the env step's own and are written again anyway.
 * @param name the file's name for the messages
 */
export function keptEnvVars(path, keys, name = path) {
  let text;
  try { text = readFileSync(path, 'utf8'); } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw new EnvFileError(`the environment file ${name} cannot be read (${e.code ?? e.message})`);
  }
  const lines = text.split('\n').map((line) => (keys.some((k) => line.startsWith(`${k}=`)) ? line : ''));
  const env = readEnvText(lines.join('\n'), name);
  return keys.filter((k) => Object.hasOwn(env, k)).map((k) => [k, env[k]]);
}

/** The variables of the environment file at `path` (readEnvText); a file that cannot be read is E_ENV too. */
export function readEnvPath(path) {
  let text;
  try { text = readFileSync(path, 'utf8'); } catch (e) { throw new EnvFileError(`the environment file ${path} cannot be read (${e.code ?? e.message})`); }
  return readEnvText(text, path);
}
