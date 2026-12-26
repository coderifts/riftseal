// t6a-collect (backlog T6, the evidence sidecar): what the hosted path saw around a consumption, collected when its receipt is written
// and kept beside the receipt, never in it. The receipt, its bundle and the receipt ref carry the same bytes with or without it.
// The evidence goes into the `evidence` field of the consumption's entry in the observations file (observer-state.js) and into
// evidence.json in the receipt's directory (src/issuer/github/runtime.js EVIDENCE_FILE). Its fields:
//   pr_number, pr_url, pr_source, pr_reason: the PR of the merge group. From the pull_request payload of the reading check (webhook
//     or poll) when the hosted check saw it with a number and an html_url (pr_source `pull_request`); otherwise from GET
//     /repos/{o}/{r}/commits/{pr head}/pulls with the check App (pull_requests: read), the one pull request whose head is the PR
//     head (pr_source `commit_pulls`); otherwise null with the reason in pr_reason.
//   check_run_id: the hosted check's own consuming check run.
//   head_oid: the merge group head; pr_head_oid: its second parent; parent_oid and tree_oid: the Permit-Proof nonce
//     (parent_oid ‖ tree_oid), which the target check matched against the merge result's parents and tree.
//   other_checks: for the merge group head (`head`) and the PR head (`pr_head`): GET …/commits/{sha}/check-runs (filter all), each
//     run's name, app_id, status, conclusion, completed_at, html_url, without the check App's own runs; and GET …/commits/{sha}/status,
//     the combined state and the list of its contexts (context, state). A call that does not answer 200 leaves its field null with
//     the reason beside it (check_runs_reason, status_reason) and is one evidence_degraded cause (the runtime alerts once per cause).
//   writer_keys: the writers outside the executor at consumption (writersAtConsumption's keys).
//   observed_at_ms, time_error_bound: added by the runtime from the receipt's own trusted reading (observed_at_ms before the cut to
//     whole seconds; the receipt's iat stays the whole second).
// The evidence.json of this step is unsigned. t6b-sidecar (MIP-PROTO-51): sidecar.js signs the same fields with the executor key into
// sidecar.cose beside it, published on the receipt ref; evidence.json stays as the unsigned copy until T6d.
import { isOid } from '../../git-oid.js';

/** The page size and the page ceiling of the check-runs list (a list longer than the ceiling is kept with its reason). */
export const EVIDENCE_PAGE = 100;
export const EVIDENCE_MAX_PAGES = 10;

/**
 * The consumption's part of the evidence, taken when the hosted check hands the activation to the observer.
 * @param o { prHead, parent, tree (hex OIDs), pr: { number, html_url } | null (the reading check's pull_request payload) }
 */
export function evidenceSeed({ prHead, parent, tree, pr = null }) {
  const fromPayload = Number.isSafeInteger(pr?.number) && typeof pr?.html_url === 'string';
  return {
    pr_number: fromPayload ? pr.number : null, pr_url: fromPayload ? pr.html_url : null, pr_source: fromPayload ? 'pull_request' : null,
    pr_head_oid: isOid(prHead) ? prHead : null, parent_oid: isOid(parent) ? parent : null, tree_oid: isOid(tree) ? tree : null,
  };
}

/** One GET; a thrown call (no answer) is status null with its message. */
async function get(app, path, query) {
  try { return await app.call('GET', path, { query }); } catch (e) { return { status: null, body: null, error: e.message }; }
}
const answer = (r) => (r.status === null ? `no answer (${r.error})` : `HTTP ${r.status}`);

/** The check runs of `sha` without the check App's own; { runs, reason } or { runs: null, reason, cause }. */
async function checkRuns(app, base, sha, ownAppId) {
  const path = `${base}/commits/${sha}/check-runs`;
  const all = [];
  let total = null;
  for (let page = 1; page <= EVIDENCE_MAX_PAGES; page++) {
    const r = await get(app, path, { filter: 'all', per_page: EVIDENCE_PAGE, page });
    if (r.status !== 200 || !Array.isArray(r.body?.check_runs)) {
      const why = r.status === 200 ? 'HTTP 200 without a check_runs list' : answer(r);
      return { runs: null, reason: `GET ${path} answered ${why}`, cause: `check_runs ${r.status === null ? 'no answer' : `HTTP ${r.status}`}` };
    }
    all.push(...r.body.check_runs);
    total = Number.isSafeInteger(r.body.total_count) ? r.body.total_count : null;
    if (r.body.check_runs.length < EVIDENCE_PAGE || (total !== null && all.length >= total)) { total = total ?? all.length; break; }
  }
  const runs = all.filter((x) => x?.app?.id !== ownAppId).map((x) => ({
    name: x?.name ?? null, app_id: x?.app?.id ?? null, status: x?.status ?? null, conclusion: x?.conclusion ?? null,
    completed_at: x?.completed_at ?? null, html_url: x?.html_url ?? null,
  }));
  const short = total !== null && all.length < total ? `listed ${all.length} of ${total} check runs (${EVIDENCE_MAX_PAGES} pages of ${EVIDENCE_PAGE})` : null;
  return { runs, reason: short };
}

/** The combined commit status of `sha`; { status, reason } or { status: null, reason, cause }. */
async function combinedStatus(app, base, sha) {
  const path = `${base}/commits/${sha}/status`;
  const r = await get(app, path, { per_page: EVIDENCE_PAGE });
  if (r.status !== 200 || typeof r.body?.state !== 'string' || !Array.isArray(r.body?.statuses)) {
    const why = r.status === 200 ? 'HTTP 200 without a state and a statuses list' : answer(r);
    return { status: null, reason: `GET ${path} answered ${why}`, cause: `status ${r.status === null ? 'no answer' : `HTTP ${r.status}`}` };
  }
  const contexts = r.body.statuses.map((x) => ({ context: x?.context ?? null, state: x?.state ?? null }));
  const total = Number.isSafeInteger(r.body.total_count) ? r.body.total_count : contexts.length;
  return { status: { state: r.body.state, contexts }, reason: total > contexts.length ? `listed ${contexts.length} of ${total} statuses` : null };
}

/** The PR of the merge group from the PR head's associated pull requests; { number, url, reason, cause? }. */
async function commitPull(app, base, prHead) {
  const path = `${base}/commits/${prHead}/pulls`;
  const r = await get(app, path, { per_page: EVIDENCE_PAGE });
  if (r.status !== 200 || !Array.isArray(r.body)) {
    const why = r.status === 200 ? 'HTTP 200 without a list' : answer(r);
    return { number: null, url: null, reason: `GET ${path} answered ${why}`, cause: `commit_pulls ${r.status === null ? 'no answer' : `HTTP ${r.status}`}` };
  }
  const mine = r.body.filter((p) => p?.head?.sha === prHead && Number.isSafeInteger(p?.number));
  if (mine.length !== 1) return { number: null, url: null, reason: `GET ${path} lists ${mine.length} pull requests whose head is ${prHead}, not one` };
  const url = typeof mine[0].html_url === 'string' ? mine[0].html_url : null;
  return { number: mine[0].number, url, reason: url ? null : `the pull request #${mine[0].number} of GET ${path} carries no html_url` };
}

/**
 * The evidence of one observer entry, at its receipt's write. Every GitHub call is the check App's (`app`); none of them stops the
 * receipt: a failed call is its field's null and reason, and one `degraded` cause.
 * @param o { app (the check App client, its appId: the own runs left out), scope { owner, repo }, entry (the observer entry:
 *   head, check_run_id, writer_keys, evidence: the evidenceSeed of the consumption, absent in an entry written before t6a-collect) }
 * @returns { evidence (without observed_at_ms and time_error_bound), degraded: [{ cause, message }], answered: [call kind] }
 */
export async function collectEvidence({ app, scope, entry }) {
  const base = `/repos/${scope.owner}/${scope.repo}`;
  const seed = entry.evidence ?? {};
  const degraded = []; const answered = new Set(['check_runs', 'status', 'commit_pulls']);
  const note = (x) => {
    if (!x.cause) return;
    degraded.push({ cause: x.cause, message: x.reason });
    answered.delete(x.cause.split(' ')[0]);
  };
  const prHead = isOid(seed.pr_head_oid) ? seed.pr_head_oid : null;
  let pr;
  if (seed.pr_source === 'pull_request') pr = { number: seed.pr_number, url: seed.pr_url, source: 'pull_request', reason: null };
  else if (!prHead) {
    pr = { number: null, url: null, source: null, reason: entry.evidence ? 'the PR head was not read at consumption' : 'the entry was written before t6a-collect: no PR head recorded at consumption' };
    answered.delete('commit_pulls');
  } else {
    const c = await commitPull(app, base, prHead);
    note(c);
    pr = { number: c.number, url: c.url, source: c.number !== null ? 'commit_pulls' : null, reason: c.reason };
  }
  const checksOf = async (sha) => {
    if (!isOid(sha)) return { check_runs: null, check_runs_reason: 'no head recorded', status: null, status_reason: 'no head recorded' };
    const runs = await checkRuns(app, base, sha, app.appId);
    note(runs);
    const st = await combinedStatus(app, base, sha);
    note(st);
    return { check_runs: runs.runs, check_runs_reason: runs.reason, status: st.status, status_reason: st.reason };
  };
  const head = await checksOf(entry.head);
  const prChecks = await checksOf(prHead);
  const evidence = {
    pr_number: pr.number, pr_url: pr.url, pr_source: pr.source, pr_reason: pr.reason,
    check_run_id: entry.check_run_id ?? null,
    head_oid: isOid(entry.head) ? entry.head : null, pr_head_oid: prHead,
    parent_oid: isOid(seed.parent_oid) ? seed.parent_oid : null, tree_oid: isOid(seed.tree_oid) ? seed.tree_oid : null,
    other_checks: { head, pr_head: prChecks },
    writer_keys: [...(entry.writer_keys ?? [])],
  };
  // one cause once, though both heads gave it
  const causes = new Map(degraded.map((d) => [d.cause, d]));
  return { evidence, degraded: [...causes.values()], answered: [...answered] };
}
