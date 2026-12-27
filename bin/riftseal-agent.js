#!/usr/bin/env node
// The agent machine's commands (src/provision/agent-cli.js): `enroll --dir <dir> --invite <file>` writes the agent key and the
// enrollment request for an invitation of `riftseal-provision agent invite` and prints the pairing code for `agent approve`
// (no network call; audit-3 H10: the code sealed to the invitation key, checked online by approve); agent-auth-3:
// `request --agent-dir <dir> --tree <dir> [--message <text>] [--branch <name>]` opens a PR of the directory's tree with a PR App token
// the executor issues to the enrolled agent over mTLS (src/agent/request.js); deploy-gate-2: `deploy --agent-dir <dir> [--run <run_id>
// --environment <env> [--decline]]` lists the deployment gate's pending deployments, asks for a Permit of one through the approver
// service and hands it to the gate, or declines it (src/agent/deploy.js). The agent holds no GitHub credential of its own.
import { runAgentCli } from '../src/provision/agent-cli.js';

// agent-auth-3: SIGINT / SIGTERM during a request revoke its PR tokens before the exit (130 / 143)
const code = await runAgentCli(process.argv.slice(2), { baseDir: process.cwd(), out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), signals: process, exit: (c) => process.exit(c) });
process.exit(code);
