// Covers: MIP-CONF-947 through the self-test (deploy-gate-2, fix-050, MIP 1.2az / 1.2ba MIP-GIT-32, MIP-GIT-36): the self-test's step (f),
// the deployment gate, against the P3 mock in the live shape (the executor PR App, the approver service, serve; the agent's commands
// as child processes). fix-050: moved from test/selftest.test.js into its own file (that file and these three tests together ran past
// the suite's 600 s per file under Node 22.23.2).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertPassed, prAppThroughApprover } from './p5/selftest-world.js';
import { boundedAfter } from './bounded-after.js';

/** deploy-gate-2: the (f) step's world: an environment with the check App's rule, the PR App with Actions write (each optional). */
// fix-050-f1: bypassIn 'none' by default (the docs' schemas of both answers carry no can_admins_bypass)
const deployWorld = ({ environment = true, actionsWrite = true, bypass = false, bypassIn = 'none', dispatchStatus = null } = {}) => (gw) => {
  if (environment) gw.mock.addEnvironment({ name: 'production', ruleAppId: gw.apps.check.appId, canAdminsBypass: bypass, bypassIn });
  if (dispatchStatus) gw.mock.dispatchStatus = dispatchStatus;
  if (actionsWrite) { const inst = gw.mock.installations.get(990111); inst.permissions = { ...inst.permissions, actions: 'write' }; }
};

test('MIP-CONF-947 deploy-gate-2 selftest (f): the deployment gate against the mock in the live shape: the workflow dispatched with the PR App, the deployment_protection_rule event, the pending deployment and the Permit by riftseal-agent deploy (a child process, the approvals through the approver service), the callback approved, the receipt bundle verified (proves decision, enforcement observe) and deploy.json on the receipt ref', async () => {
  const { result, gw } = await prAppThroughApprover({ after: deployWorld(), timeoutS: 60 });
  assertPassed(result);
  const f = /^PASS \(f\) the deployment gate \(riftseal-agent deploy\): (.*)$/m.exec(result.out)?.[1];
  assert.ok(f, result.out);
  assert.match(f, /^environment production \(the check App's rule \d+, administrators' bypass not in GitHub's answers \(GET \/repos\/o\/r\/environments, GET \/repos\/o\/r\/environments\/production\): not measured; disabling it is the deployment's obligation \(MIP-GIT-36\)\), riftseal-deploy\.yml dispatched \(HTTP 200\) on [0-9a-f]{40}, run (\d+); Permit jti [0-9a-f]{32} \(display_digest [0-9a-f]{64}\) by riftseal-agent deploy, the callback approved \(run status in_progress\); receipt bundle https:\/\/github\.com\/\S+\/receipts\/[0-9a-f]{32}\/bundle\.cbor: verifier exit 0, proves decision, enforcement observe; receipts\/[0-9a-f]{32}\/deploy\.json callback_status 204$/);
  const runId = Number(/run (\d+);/.exec(f)[1]);
  assert.deepEqual(gw.mock.dispatched, [runId]);
  assert.deepEqual(gw.mock.repo.runs.get(runId).rules.get('production').posts.map((p) => p.state ?? null), [null, 'approved', null]);
  assert.match(result.out, /^SUMMARY\n(?:.*\n)*(?:PASS|FAIL) \(e\) replay of the same Permit refused\nPASS \(f\) the deployment gate \(riftseal-agent deploy\)\n/m);
});

test('deploy-gate-2 selftest (f): no environment with the check App\'s rule is a SKIP said by name (the run PASSes without it); the PR App without Actions write is a SKIP naming the permission (the bypass cases: fix-050-f1 below)', async () => {
  const none = await prAppThroughApprover({});
  assertPassed(none.result);
  assert.match(none.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\): the work repository o\/r has no environment: the deployment gate is not set up \(docs\/operations\.md, "The deployment gate"\), nothing to run$/m);
  assert.match(none.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\)$/m);
  const noWrite = await prAppThroughApprover({ after: deployWorld({ actionsWrite: false }) });
  assertPassed(noWrite.result);
  assert.match(noWrite.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\): the environment production has the check App's rule, but the executor PR App carries no Actions: write, so the self-test cannot dispatch riftseal-deploy\.yml \(the gate itself needs no such permission\)$/m);
  assert.equal(noWrite.gw.mock.dispatched, undefined);
});

test('fix-050 selftest (f): the dispatch answered 200 (the docs\' status table) or 204 is a PASS; a PR App installation the self-test cannot read is the SKIP that names the permission', async () => {
  const d204 = await prAppThroughApprover({ after: deployWorld({ dispatchStatus: 204 }), timeoutS: 60 });
  assertPassed(d204.result);
  assert.match(d204.result.out, /^PASS \(f\) the deployment gate \(riftseal-agent deploy\): .*riftseal-deploy\.yml dispatched \(HTTP 204\) on /m);
  const unread = await prAppThroughApprover({ after: (gw) => { deployWorld()(gw); const prev = gw.mock.faults?.refuse; gw.mock.faults = { ...(gw.mock.faults ?? {}), refuse: (e, b) => (e.method === 'GET' && e.path === '/app/installations/990111' && gw.mock.unreadInstallation ? 403 : prev?.(e, b) ?? null) }; gw.mock.unreadInstallation = true; } });
  assertPassed(unread.result);
  assert.match(unread.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\): the environment production has the check App's rule, but the self-test cannot read the executor PR App's installation \(GET \/app\/installations\/990111: HTTP 403\), so it cannot tell that the App carries Actions: write to dispatch riftseal-deploy\.yml \(the gate itself needs no such permission\)$/m);
  assert.equal(unread.gw.mock.dispatched, undefined, 'nothing dispatched');
});

test('fix-050-f1 selftest (f): the administrators\' bypass in three cases: neither answer carries can_admins_bypass (the docs\' schemas) is a PASS that says it is not measured and that disabling it is the deployment\'s obligation; true in the list of environments is a FAIL naming the GET; false in Get an environment is a PASS naming that GET', async () => {
  const none = await prAppThroughApprover({ after: deployWorld({ bypassIn: 'none' }), timeoutS: 60 });
  assertPassed(none.result);
  assert.match(none.result.out, /^PASS \(f\) the deployment gate \(riftseal-agent deploy\): environment production \(the check App's rule \d+, administrators' bypass not in GitHub's answers \(GET \/repos\/o\/r\/environments, GET \/repos\/o\/r\/environments\/production\): not measured; disabling it is the deployment's obligation \(MIP-GIT-36\)\), riftseal-deploy\.yml dispatched /m);
  const listTrue = await prAppThroughApprover({ after: deployWorld({ bypassIn: 'list', bypass: true }) });
  assert.equal(listTrue.result.code, 1);
  assert.match(listTrue.result.out, /^FAIL \(f\) the deployment gate \(riftseal-agent deploy\): the environment production lets administrators bypass its protection rules \(can_admins_bypass true, GET \/repos\/o\/r\/environments\): the deployment gate requires the bypass disabled \(MIP-GIT-36\)$/m);
  assert.equal(listTrue.gw.mock.dispatched, undefined, 'nothing dispatched');
  const getFalse = await prAppThroughApprover({ after: deployWorld({ bypassIn: 'get', bypass: false }), timeoutS: 60 });
  assertPassed(getFalse.result);
  assert.match(getFalse.result.out, /^PASS \(f\) the deployment gate \(riftseal-agent deploy\): environment production \(the check App's rule \d+, administrators' bypass disabled \(GET \/repos\/o\/r\/environments\/production\)\), riftseal-deploy\.yml dispatched /m);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound
boundedAfter();
