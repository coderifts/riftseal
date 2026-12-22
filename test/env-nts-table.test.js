// Covers: no CONF row; cleanup-1 (the gap of the provision-nts-1 report, point 4): the env step of riftseal-provision keeps a
// RIFTSEAL_RUNTIME_NTS_SOURCES_FILE line added by hand to runtime/riftseal.env when it writes the file again, reads the table it names
// as serve reads it (a missing or malformed table, or the line twice, stops the step and nothing is written), and the status names it.
// No network: the synthetic deployment runs against the P3 mock GitHub, and no time source is asked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { NTS_TABLE_VAR } from '../src/provision/nts-policy.js';
import { ENV_FILE } from '../src/provision/steps.js';
import { githubWorld } from './p3/github-world.js';
import { machine, provision, envFile } from './p5/provisioned.js';

const TABLE = [
  { name: 'a.time.example', host: 'a.time.example', operator: 'Operator A', asn: 64500 },
  { name: 'b.time.example', host: 'b.time.example', operator: 'Operator B', asn: 64501, port: 4460 },
];
const tableLines = (out) => out.split('\n').filter((l) => l.startsWith('nts source table:'));

async function provisioned(fn) {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    await fn({ gw, m, envPath: join(m.runtimeDir, ENV_FILE) });
  } finally { m.cleanup(); await gw.close(); }
}

test('cleanup-1 env: a RIFTSEAL_RUNTIME_NTS_SOURCES_FILE line added by hand survives the env step written again (changed inputs, an earlier record without inputs), the status names the table; without the line nothing changes', async () => {
  await provisioned(async ({ gw, m, envPath }) => {
    assert.equal(NTS_TABLE_VAR, 'RIFTSEAL_RUNTIME_NTS_SOURCES_FILE');
    // without the line: no status line, and the file does not carry the name
    assert.deepEqual(tableLines((await provision(gw, m, ['status'])).out), []);
    assert.equal(Object.hasOwn(envFile(m), NTS_TABLE_VAR), false);

    writeFileSync(join(m.baseDir, 'nts-sources.json'), `${JSON.stringify(TABLE)}\n`);
    appendFileSync(envPath, `${NTS_TABLE_VAR}=nts-sources.json\n`);
    // the hand-added line is an input the earlier run did not have: the file is written again, with the line
    const again = await provision(gw, m, ['env']);
    assert.equal(again.code, 0, again.err);
    assert.ok(again.out.includes(`env: ${NTS_TABLE_VAR}=nts-sources.json is kept from runtime/riftseal.env (the deployment's NTS source table)\n`), again.out);
    assert.match(again.out, new RegExp(`^env: inputs changed \\(${NTS_TABLE_VAR}\\); the environment file is written again$`, 'm'));
    const text = readFileSync(envPath, 'utf8');
    assert.equal(text.split('\n').filter((l) => l === `${NTS_TABLE_VAR}=nts-sources.json`).length, 1, text);
    assert.match(text, /^# RiftSeal hosted runtime environment, written by riftseal-provision/, 'the file is the env step\'s own');
    assert.equal(envFile(m)[NTS_TABLE_VAR], 'nts-sources.json');

    // adopted while unchanged; written again for another reason (an earlier record without inputs), the line still there
    assert.match((await provision(gw, m, ['env'])).out, /inputs unchanged, adopting the existing result/);
    const path = join(m.runtimeDir, JOURNAL_FILE);
    const j = JSON.parse(readFileSync(path, 'utf8'));
    writeFileSync(path, JSON.stringify({ ...j, steps: { ...j.steps, env: { ...j.steps.env, result: { file: j.steps.env.result.file, variables: j.steps.env.result.variables } } } }, null, 2));
    const rewritten = await provision(gw, m, ['env']);
    assert.equal(rewritten.code, 0, rewritten.err);
    assert.match(rewritten.out, /^env: inputs changed \(not recorded by the earlier run\); the environment file is written again$/m);
    assert.equal(envFile(m)[NTS_TABLE_VAR], 'nts-sources.json');

    // the status names the table, and says when the file it names is gone
    assert.deepEqual(tableLines((await provision(gw, m, ['status'])).out), [`nts source table: nts-sources.json (${NTS_TABLE_VAR} in runtime/riftseal.env)`]);
    // nts-sources show reads the same table
    assert.match((await provision(gw, m, ['nts-sources', 'show'])).out, new RegExp(`^source table: nts-sources\\.json \\(${NTS_TABLE_VAR}\\)$`, 'm'));
  });
});

test('cleanup-1 env: a kept line naming a missing or malformed table, or the line twice, stops the env step with the existing code and the file is not written; the status says the file is missing', async () => {
  await provisioned(async ({ gw, m, envPath }) => {
    const base = readFileSync(envPath, 'utf8');
    const refused = async (text, re, what) => {
      writeFileSync(envPath, text);
      const r = await provision(gw, m, ['env']);
      assert.equal(r.code, 1, what);
      assert.match(r.err, re, what);
      assert.equal(readFileSync(envPath, 'utf8'), text, `${what}: nothing written`);
    };
    await refused(`${base}${NTS_TABLE_VAR}=missing.json\n`, new RegExp(`^E_NTS_TABLE: ${NTS_TABLE_VAR} of runtime/riftseal\\.env: \\S*missing\\.json: .*; nothing was written\\n$`), 'missing');
    assert.deepEqual(tableLines((await provision(gw, m, ['status'])).out), [`nts source table: missing.json (${NTS_TABLE_VAR} in runtime/riftseal.env; the file is missing)`]);
    writeFileSync(join(m.baseDir, 'bad.json'), '[{"name":"only-a-name"}]\n');
    await refused(`${base}${NTS_TABLE_VAR}=bad.json\n`, new RegExp(`^E_NTS_TABLE: ${NTS_TABLE_VAR} of runtime/riftseal\\.env: entry 0 is not \\{ name, host, port\\?, operator, asn \\}`), 'malformed');
    writeFileSync(join(m.baseDir, 'nts-sources.json'), `${JSON.stringify(TABLE)}\n`);
    await refused(`${base}${NTS_TABLE_VAR}=nts-sources.json\n${NTS_TABLE_VAR}=nts-sources.json\n`, new RegExp(`^E_ENV: runtime/riftseal\\.env line \\d+: ${NTS_TABLE_VAR} is set twice; nothing was written\\n$`), 'twice');
    await refused(`${base}${NTS_TABLE_VAR}=a b.json\n`, new RegExp(`^E_ENV: runtime/riftseal\\.env line \\d+ \\(${NTS_TABLE_VAR}\\): the value holds a character outside`), 'grammar');
    // the line fixed: the step goes on and keeps it
    writeFileSync(envPath, `${base}${NTS_TABLE_VAR}=nts-sources.json\n`);
    const ok = await provision(gw, m, ['env']);
    assert.equal(ok.code, 0, ok.err);
    assert.equal(envFile(m)[NTS_TABLE_VAR], 'nts-sources.json');
  });
});
