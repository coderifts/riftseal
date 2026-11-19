#!/usr/bin/env node
// The approver's offline tool (src/approver/cli.js): `challenge` renders the sealed package's binding through the owner-pinned
// translator and prints the text, the display_digest and the WebAuthn challenge on the issuer nonce; `record` checks the
// authenticator's assertion and prints the MIP-DEF-20 approval record the Permit request carries. No network call.
import { readFileSync } from 'node:fs';
import { runApproveCli } from '../src/approver/cli.js';

const code = await runApproveCli(process.argv.slice(2), {
  readFile: (p) => readFileSync(p), baseDir: process.cwd(), out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t),
});
process.exit(code);
