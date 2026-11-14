#!/usr/bin/env node
// A git-szerver hookja (pre-receive, post-receive): `riftseal-git-hook.js <hook> <socket>`. A git a ref-sorokat a stdin-en, a push
// optionöket és a push-tanúsítvány állapotát a környezetben adja; a döntést a hook-szolgáltatás hozza (src/git-hook/ipc.js), a
// kilépési kód és a stderr a válaszé.
import { callHookService, hookEnv, HOOKS } from '../src/git-hook/ipc.js';

const [hook, socketPath] = process.argv.slice(2);
if (!HOOKS.includes(hook) || !socketPath) {
  process.stderr.write('használat: riftseal-git-hook.js <pre-receive|post-receive> <socket>\n');
  process.exit(2);
}
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const res = await callHookService({ hook, socketPath, stdin: Buffer.concat(chunks).toString('utf8'), env: hookEnv(process.env, process.cwd()) });
if (res.stderr) process.stderr.write(res.stderr);
process.exit(Number.isSafeInteger(res.exit) ? res.exit : 1);
