// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-4, MIP-FORGE-7, U-230): gitea.json, the unsigned file beside a Gitea gate receipt (the pattern of
// hook.json, U-225): the pull request's data the 2.1 receipt has no field for. The receipt's own fields carry the outcome, the observed
// tip and observed_via; this file names the PR, its head, the status context and who the status's creator is as the gate read it back.
export const GITEA_FILE = 'gitea.json';
export const GITEA_FORMAT = 'riftseal-gitea/1';
export const GITEA_FIELDS = Object.freeze(['format', 'host', 'owner', 'repo', 'repository_id', 'pr_number', 'head_sha', 'base_ref', 'context',
  'status_creator', 'merged', 'merge_commit_sha', 'observed_via']);

/** The gitea.json object of a record. */
export function giteaRecord(rec, { host, owner, repo, context }) {
  return {
    format: GITEA_FORMAT, host, owner, repo, repository_id: rec.repository_id, pr_number: rec.pr_number, head_sha: rec.head_sha,
    base_ref: rec.ref, context, status_creator: rec.status_creator ?? null, merged: rec.merged === true, merge_commit_sha: rec.merge_commit_sha ?? null,
    observed_via: rec.observed_via ?? null,
  };
}

/** The sidecar's evidence of a record (the 13 fields of MIP-PROTO-51 with the PR's values; the GitHub-only ones null). */
export function giteaEvidence(rec, { htmlBase, writers }) {
  return {
    pr_number: rec.pr_number, pr_url: `${htmlBase}/pulls/${rec.pr_number}`, pr_source: 'gitea_pull_request', pr_reason: null,
    check_run_id: null, head_oid: rec.merge_commit_sha ?? null, pr_head_oid: rec.head_sha, parent_oid: rec.parent_oid, tree_oid: rec.tree_oid,
    other_checks: null, writer_keys: writers ?? [], observed_at_ms: Number.isSafeInteger(rec.observed_at) ? rec.observed_at * 1000 : null,
    time_error_bound: null,
  };
}
