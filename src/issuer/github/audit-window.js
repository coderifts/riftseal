// Supplementary window measurement of bypass detection in the observer summary (MIP-GIT-21): counted per window from the
// `protected_branch.policy_override` and `git.push` events of the GHEC audit log (`include=git`, with the inventory App
// installation token, MIP-GIT-29). Supplementary, not sufficient: with `bypass_mode: exempt` there is no bypass audit entry, so
// the summary carries `sufficient: false`; on an organization without an audit log (HTTP 404) the window cannot be measured, and
// the summary says so.

const EXEMPT_GAP = 'with bypass_mode: exempt there is no bypass audit entry (MIP-GIT-21)';

/**
 * @param app the inventory App client (Administration (organization) read)
 * @param o { scope: { org, owner, repo }, since, until (s), receipted: Set<commit OID> }
 * @returns { available, window, policy_override, git_push, push_without_receipt, sufficient, gap }
 */
export async function auditWindow(app, { scope, since, until, receipted = new Set() }) {
  const window = { since, until };
  const r = await app.call('GET', `/orgs/${scope.org}/audit-log`, { query: { include: 'git', phrase: `repo:${scope.owner}/${scope.repo}` } });
  if (r.status !== 200) return { available: false, status: r.status, window, policy_override: null, git_push: null, push_without_receipt: null, sufficient: false, gap: 'no audit log (not a GHEC organization)' };
  const repo = `${scope.owner}/${scope.repo}`;
  const events = r.body.filter((e) => e.repo === repo && e.created_at / 1000 >= since && e.created_at / 1000 < until);
  const pushes = events.filter((e) => e.action === 'git.push');
  return {
    available: true, window,
    policy_override: events.filter((e) => e.action === 'protected_branch.policy_override').length,
    git_push: pushes.length,
    push_without_receipt: pushes.filter((e) => !receipted.has(e.after)).length,
    sufficient: false, gap: EXEMPT_GAP,
  };
}
