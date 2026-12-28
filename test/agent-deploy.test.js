// Covers: MIP-CONF-947, MIP-CONF-948 and MIP-CONF-951 through the agent's command (deploy-gate-2, MIP 1.2az MIP-GIT-32…MIP-GIT-37):
// `riftseal-agent deploy` (src/agent/deploy.js) with the agent directory only, against the provisioned deployment of the agent
// request tests (the P3 mock GitHub with the deployment protection rule; serve and the approver service; the test plays the
// approvers' browser). The three executor routes of the gate are the command's: the pending deployments, the Permit through the
// approver service handed to the gate, the decline. The deployment from another branch stops in the agent before the approvals.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { envFile } from './p5/provisioned.js';
import { deployment } from './p5/agent-deployment.js';
import { approverConfig } from '../src/approver/config.js';
import { approverPageClient } from '../src/approver/client.js';
import { loadSoftwareAuthenticator, softwareAssertion } from '../src/provision/software-authenticator.js';
import { runAgentCli, AGENT_USAGE } from '../src/provision/agent-cli.js';
import { AWAITING_COMMENT, DECLINED_COMMENT } from '../src/executor/github-hook/deploy-gate.js';
import { RECEIPT_REF, contentsBytes, receiptPath } from '../src/executor/github-hook/receipt-ref.js';
import { SCOPE } from './p3/github-world.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';

const ENV = 'production';
const CHAIN = SCOPE.chain;
const rule = (gw, runId) => gw.mock.repo.runs.get(Number(runId)).rules.get(ENV);

/** `riftseal-agent deploy …` in this process (the command code of bin/riftseal-agent.js), the test approving the request it names. */
async function agentDeploy(m, statePath, args, { approve = true } = {}) {
  const cfg = approverConfig(envFile(m));
  const ca = readFileSync(join(m.baseDir, cfg.tlsCert));
  const creds = loadSoftwareAuthenticator(statePath);
  let out = ''; let err = ''; let approving = null; let asked = false;
  const onOut = (t) => {
    out += t;
    const id = /^approval request ([A-Za-z0-9_-]{16}): /m.exec(out)?.[1];
    if (id) asked = true;
    if (id && approve && !approving) {
      const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
      approving = (async () => { for (const who of ['approver1', 'approver2']) { const o = await page.options(id); await page.assertion(id, softwareAssertion(creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId })); } })();
    }
  };
  const code = await runAgentCli(['deploy', '--agent-dir', m.agentHome, ...args], { baseDir: m.baseDir, out: onOut, err: (t) => { err += t; } });
  await approving;
  return { code, out, err, asked };
}

async function deliver(gw, ref = 'refs/heads/main') {
  const run = gw.mock.deploymentRun({ environment: ENV, sha: gw.mock.ref('refs/heads/main'), ref });
  const res = await gw.mock.deliver('deployment_protection_rule', run.payload);
  assert.equal(JSON.parse(res.body || '{}').result?.state, 'PENDING');
  return String(run.runId);
}

test('MIP-CONF-947, MIP-CONF-948, MIP-CONF-951 through riftseal-agent deploy: the command lists the pending deployments, gets the Permit for one through the approver service with two approvals and hands it to the gate (the callback approved, the bundle on the receipt ref read by the verifier with exit 0), declines another (state rejected, nothing consumed), and stops a deployment from another branch with E_MANDATE_SCOPE before any approval is asked', async () => {
  await deployment({}, async ({ gw, m, statePath, svc }) => {
    const approved = await deliver(gw);
    const declined = await deliver(gw);
    // hook-gate-1 (review-051, MIP-CONF-982): a deployment from another ref is rejected at its event now; the agent's stop is measured
    // on a pending record of the feature branch kept from before (written as 0.5.1 wrote it)
    const feature = await deliver(gw);
    svc.deploy.records = { ...svc.deploy.records, [`${feature}:${ENV}`]: { ...svc.deploy.records[`${feature}:${ENV}`], ref: 'refs/heads/feature' } };

    // the list: the three pending deployments, each with its window
    const list = await agentDeploy(m, statePath, []);
    assert.equal(list.code, 0, list.err);
    for (const id of [approved, declined, feature]) assert.match(list.out, new RegExp(`^deploy: run ${id} on production: [0-9a-f]{40} \\(refs/heads/(main|feature)\\) ".*", the gate's window ends \\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$`, 'm'));

    // MIP-CONF-947: the Permit through the approver service, handed to the gate
    const a = await agentDeploy(m, statePath, ['--run', approved, '--environment', ENV]);
    assert.equal(a.code, 0, `${a.err}\n${a.out}`);
    assert.ok(a.asked);
    assert.match(a.out, /^permit: jti [0-9a-f]{32}, display_digest [0-9a-f]{64}, 2 approval\(s\)$/m);
    const jti = /^permit: jti ([0-9a-f]{32})/m.exec(a.out)[1];
    const url = new RegExp(`^deploy: run ${approved} on production approved under Permit ${jti}; receipt bundle (https://github.com/${CHAIN.owner}/${CHAIN.repo}/blob/[0-9a-f]{40}/receipts/${jti}/bundle.cbor)$`, 'm').exec(a.out)?.[1];
    assert.ok(url, a.out);
    assert.deepEqual(rule(gw, approved).posts.map((p) => p.state ?? null), [null, 'approved', null]);
    assert.equal(rule(gw, approved).posts[2].comment, `RiftSeal: receipt bundle ${url}`);
    const onRef = await gw.gh.executor.call('GET', `/repos/${CHAIN.owner}/${CHAIN.repo}/contents/${receiptPath(jti)}`, { query: { ref: RECEIPT_REF.replace(/^refs\/heads\//, '') } });
    assert.equal(onRef.status, 200);
    const v = verifyBundle(loadBundleFile(contentsBytes(onRef.body)));
    assert.equal(v.exitCode, 0, v.json);
    assert.equal(v.output.proves, 'decision');
    // the same run again: it is no longer pending, refused by name before any approval
    const again = await agentDeploy(m, statePath, ['--run', approved, '--environment', ENV]);
    assert.equal(again.code, 1);
    assert.equal(again.asked, false);
    assert.match(again.err, new RegExp(`^deploy: the pending deployment refused: HTTP 403 E_EXECUTOR_REFUSED: the deployment of run ${approved} on production is consumed \\(jti ${jti}\\), not pending$`, 'm'));

    // MIP-CONF-948: the decline
    const d = await agentDeploy(m, statePath, ['--run', declined, '--environment', ENV, '--decline']);
    assert.equal(d.code, 0, d.err);
    assert.match(d.out, new RegExp(`^deploy: run ${declined} on production declined: the gate answers the callback with state rejected; nothing is consumed$`, 'm'));
    assert.deepEqual(rule(gw, declined).posts.map((p) => [p.state ?? null, p.comment]), [[null, AWAITING_COMMENT], ['rejected', DECLINED_COMMENT]]);
    const twice = await agentDeploy(m, statePath, ['--run', declined, '--environment', ENV, '--decline']);
    assert.equal(twice.code, 1);
    assert.match(twice.err, new RegExp(`^deploy: the decline refused: HTTP 403 E_EXECUTOR_REFUSED: the deployment of run ${declined} on production is rejected, not pending: nothing was declined$`, 'm'));

    // MIP-CONF-951: another branch, stopped in the agent with the issuer's code before the approvals
    const f = await agentDeploy(m, statePath, ['--run', feature, '--environment', ENV]);
    assert.equal(f.code, 1);
    assert.equal(f.asked, false);
    assert.match(f.err, /^deploy: E_MANDATE_SCOPE: the deployment's ref refs\/heads\/feature is outside the mandate scope\.branch \(main\); no approval was asked$/m);
    assert.deepEqual(rule(gw, feature).posts.map((p) => p.state ?? null), [null], 'still pending, one status report');

    // the list after: only the feature branch's deployment is pending
    const after = await agentDeploy(m, statePath, []);
    assert.equal(after.code, 0, after.err);
    assert.equal((after.out.match(/^deploy: run /gm) ?? []).length, 1);
    assert.match(after.out, new RegExp(`^deploy: run ${feature} on production: `, 'm'));
  });
});

test('riftseal-agent deploy: usage: a run takes its environment, --decline names a run, an unknown option is refused (exit 2, the usage line)', async () => {
  for (const args of [['deploy'], ['deploy', '--agent-dir', 'a', '--run', '1'], ['deploy', '--agent-dir', 'a', '--environment', 'production'], ['deploy', '--agent-dir', 'a', '--decline'],
    ['deploy', '--agent-dir', 'a', '--tree', 't'], ['deploy', '--agent-dir', 'a', '--run', '1', '--environment', 'p', '--decline', '--decline']]) {
    let err = '';
    const code = await runAgentCli(args, { baseDir: process.cwd(), out: () => {}, err: (t) => { err += t; } });
    assert.equal(code, 2, args.join(' '));
    assert.equal(err, AGENT_USAGE);
  }
  assert.match(AGENT_USAGE, / \| deploy --agent-dir <dir> \[--run <run_id> --environment <env> \[--decline\]\]\n$/);
});
