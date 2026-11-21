#!/usr/bin/env node
// The approver service of a hosted deployment (src/approver/service-cli.js): `serve` (the approver page and the agent API) or
// `enroll` (the enrollment page of the approver hardware keys). The browser talks only to this service, never to the agent.
import { runApproverCli } from '../src/approver/service-cli.js';

let release;
const stop = new Promise((r) => { release = r; });
for (const s of ['SIGINT', 'SIGTERM']) process.once(s, () => release());
const code = await runApproverCli(process.argv.slice(2), {
  env: process.env, baseDir: process.cwd(), now: () => Math.floor(Date.now() / 1000),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), stop,
});
process.exit(code);
