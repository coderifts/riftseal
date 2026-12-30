// gitea-gate-2 (MIP 1.2bd): the package's commands, the docs of the Gitea gate and the README paragraph. The bin field names the
// commands (tool-gate-2: four, with riftseal-tool) and each file is there, starts with the node shebang and is executable (in the work tree and in git's index); the
// test:gitea-live script runs test/p12/gitea-live.test.js, whose SKIP names its three variables and the docs section of a local
// Gitea; riftseal-gitea check names the docs section of the Gitea side on a FAIL there; docs/gitea-gate.md keeps its prose within
// 105 characters, has no em dash, no curly quote and none of the forbidden words, states the ceiling (enforcement observe, proves
// at most decision, the merge observed and not consumed), names the bypasses, and quotes the Gitea pages with their URLs; the
// README has the Gitea gate's paragraph and the link, names the three commands, and still names the two GitHub gates.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { GITEA_SIDE_DOC } from '../src/forge/gitea/setup.js';

const ROOT = new URL('..', import.meta.url);
const read = (rel) => readFileSync(new URL(rel, ROOT), 'utf8');
const flat = (t) => t.replace(/\s*\n\s*/g, ' ');
const FORBIDDEN = ['PQC-ready', 'quantum-safe', 'compliant', 'compliance-ready', 'audit-ready', 'tamper-proof', 'immutable', 'trustless', 'zero-trust', 'enterprise-grade', 'guarantee'];

test('gitea-gate-2: the package.json bin field names riftseal-verify, riftseal-hook, riftseal-gitea and riftseal-tool; each file is there, starts with the node shebang and is executable in the work tree and in the git index; test:gitea-live runs the live test', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.deepEqual(pkg.bin, { 'riftseal-verify': 'bin/riftseal-verify.js', 'riftseal-hook': 'bin/riftseal-hook.js', 'riftseal-gitea': 'bin/riftseal-gitea.js', 'riftseal-tool': 'bin/riftseal-tool.js' });
  for (const file of Object.values(pkg.bin)) {
    assert.equal(read(file).split('\n')[0], '#!/usr/bin/env node', file);
    assert.ok((statSync(fileURLToPath(new URL(file, ROOT))).mode & 0o111) === 0o111, `${file} is executable`);
    assert.match(execFileSync('git', ['ls-files', '-s', file], { cwd: fileURLToPath(ROOT), encoding: 'utf8' }), /^100755 /, `${file} is 100755 in the index`);
  }
  assert.equal(pkg.scripts['test:gitea-live'], 'node --test --test-timeout=600000 test/p12/gitea-live.test.js');
  const live = read('test/p12/gitea-live.test.js');
  assert.ok(live.includes('RIFTSEAL_GITEA_URL, RIFTSEAL_GITEA_TOKEN and RIFTSEAL_GITEA_TLS_KEY are not all set: no live Gitea (see ${LOCAL_DOC})'));
  assert.ok(live.includes("const LOCAL_DOC = 'docs/gitea-gate.md#a-local-gitea-for-a-trial';"));
  assert.equal(GITEA_SIDE_DOC, 'docs/gitea-gate.md#the-gitea-side');
});

test('gitea-gate-2: docs/gitea-gate.md keeps its prose within 105 characters, without an em dash, a curly quote or a forbidden word; it states the ceiling and the bypasses, has the sections the check and the live test name, and quotes the Gitea pages with their URLs and the date', () => {
  const doc = read('docs/gitea-gate.md');
  for (const l of doc.split('\n')) if (!l.startsWith('|') && !l.startsWith('```') && !/^\s*"/.test(l)) assert.ok(l.length <= 105, l);
  assert.equal((doc.match(/\u2014/g) ?? []).length, 0);
  assert.equal((doc.match(/[\u201C\u201D\u2018\u2019]/g) ?? []).length, 0);
  for (const w of FORBIDDEN) assert.equal(doc.toLowerCase().includes(w.toLowerCase()), false, w);
  const f = flat(doc);
  for (const s of ['verifiable without contacting the vendor or the operator, with the operator\'s published keys', '`enforcement: observe` and `proves` at most `decision`',
    'The merge is observed, not consumed.', 'unless `block_admin_merge_override` is true', 'the users and teams of the bypass allowlist', 'The status context is not bound to an identity (U-230)']) assert.ok(f.includes(s), s);
  for (const h of ['## The Gitea side', '## A local Gitea for a trial', '## After a stop', '## Not measured', '## Forgejo']) assert.ok(doc.includes(`\n${h}\n`), h);
  for (const u of ['https://docs.gitea.com/installation/install-with-docker-rootless/', 'https://docs.gitea.com/administration/https-setup/', 'https://docs.gitea.com/administration/command-line/',
    'https://docs.gitea.com/administration/config-cheat-sheet/', 'https://docs.gitea.com/usage/access-control/protected-branches/', 'https://docs.gitea.com/development/oauth2-provider/',
    'https://docs.gitea.com/usage/repository/webhooks/', 'https://gitea.com/swagger.v1.json']) assert.ok(doc.includes(`${u}, 2026-12-29`), u);
  assert.ok(doc.includes('image: docker.gitea.com/gitea:29.0.0-rootless'));
  assert.ok(doc.includes('gitea admin user generate-access-token --scopes write:commitstatus,read:repository --raw'));
});

test('gitea-gate-2: the README has the Gitea gate paragraph with its ceiling, the bypasses and the link, names the commands, keeps the two GitHub gates, and does not say "approved before the merge"', () => {
  const readme = read('README.md');
  const f = flat(readme);
  for (const s of ['On a Gitea server the Gitea gate stands behind a required commit status', 'the merge is observed, not consumed', 'unless `block_admin_merge_override` is set',
    'the users and teams of the bypass allowlist merge without it', '[The Gitea gate](docs/gitea-gate.md)', '`riftseal-verify` (the verifier), `riftseal-hook` (the Claude Code hook gate), `riftseal-gitea` (the Gitea gate) and `riftseal-tool` (the MCP tool gate)',
    'On GitHub the receipt writer stands behind two gates, named: the merge queue', '[docs/gitea-gate.md](docs/gitea-gate.md)']) assert.ok(f.includes(s), s);
  assert.equal(f.includes('approved before the merge'), false);
  assert.equal((readme.match(/\u2014/g) ?? []).length, 0);
  assert.equal((readme.match(/[\u201C\u201D\u2018\u2019]/g) ?? []).length, 0);
});
