#!/usr/bin/env node
// The git server hook (pre-receive, post-receive): `riftseal-git-hook.js <hook> <socket>`. git passes the ref lines on stdin, the push
// options and the push certificate status in the environment; the hook service makes the decision (src/git-hook/ipc.js), and the
// exit code and stderr come from its reply.
import { callHookService, hookEnv, HOOKS } from '../src/git-hook/ipc.js';

const [hook, socketPath] = process.argv.slice(2);
if (!HOOKS.includes(hook) || !socketPath) {
  process.stderr.write('usage: riftseal-git-hook.js <pre-receive|post-receive> <socket>\n');
  process.exit(2);
}
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const res = await callHookService({ hook, socketPath, stdin: Buffer.concat(chunks).toString('utf8'), env: hookEnv(process.env, process.cwd()) });
if (res.stderr) process.stderr.write(res.stderr);
process.exit(Number.isSafeInteger(res.exit) ? res.exit : 1);
