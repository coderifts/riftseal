#!/usr/bin/env node
// The approver service of a hosted deployment (src/approver/service-cli.js): `serve` (the approver page and the agent API) or
// `enroll` (the enrollment page of the approver hardware keys). The browser talks only to this service, never to the agent.
import { runApproverCli } from '../src/approver/service-cli.js';

// live-pr-app-1 (l14): every exit has a line on stderr and an exit code; only a stop (SIGINT, SIGTERM) exits 0
const die = (why, code) => { process.stderr.write(`approver: exiting: ${why}; exit ${code}\n`); process.exit(code); };
process.on('uncaughtException', (e) => die(`uncaught ${e?.name ?? 'error'}: ${e?.message ?? e}`, 70));
process.on('unhandledRejection', (e) => die(`unhandled rejection ${e?.name ?? 'error'}: ${e?.message ?? e}`, 70));
process.once('SIGHUP', () => die('SIGHUP (the terminal closed)', 129));
let release;
const stop = new Promise((r) => { release = r; });
for (const s of ['SIGINT', 'SIGTERM']) process.once(s, () => { process.stderr.write(`approver: stopping (${s})\n`); release(); });
const code = await runApproverCli(process.argv.slice(2), {
  env: process.env, baseDir: process.cwd(), now: () => Math.floor(Date.now() / 1000),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), stop,
});
process.exit(code);
