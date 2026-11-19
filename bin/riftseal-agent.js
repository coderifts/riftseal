#!/usr/bin/env node
// The agent machine's enrollment (src/provision/agent-cli.js): `enroll --dir <dir> --spiffe <id>` writes the agent key and the
// enrollment request and prints the pairing code for `riftseal-provision agent approve`. No network call.
import { runAgentCli } from '../src/provision/agent-cli.js';

const code = await runAgentCli(process.argv.slice(2), { baseDir: process.cwd(), out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t) });
process.exit(code);
