// A bypass-észlelés kiegészítő ablak-mérése a megfigyelő összesítőben (MIP-GIT-21): a GHEC audit log (`include=git`, a
// leltár-App installation tokenjével, MIP-GIT-29) `protected_branch.policy_override` és `git.push` eseményeiből ablakonként
// számolva. Kiegészítő, nem elégséges: `bypass_mode: exempt` mellett nincs bypass audit-bejegyzés, ezért az összesítő
// `sufficient: false`-t hordoz; audit log nélküli szervezeten (HTTP 404) az ablak nem mérhető, és ezt is mondja.

const EXEMPT_GAP = 'bypass_mode: exempt mellett nincs bypass audit-bejegyzés (MIP-GIT-21)';

/**
 * @param app a leltár-App kliense (Administration (organization) read)
 * @param o { scope: { org, owner, repo }, since, until (s), receipted: Set<commit OID> }
 * @returns { available, window, policy_override, git_push, push_without_receipt, sufficient, gap }
 */
export async function auditWindow(app, { scope, since, until, receipted = new Set() }) {
  const window = { since, until };
  const r = await app.call('GET', `/orgs/${scope.org}/audit-log`, { query: { include: 'git', phrase: `repo:${scope.owner}/${scope.repo}` } });
  if (r.status !== 200) return { available: false, status: r.status, window, policy_override: null, git_push: null, push_without_receipt: null, sufficient: false, gap: 'nincs audit log (nem GHEC szervezet)' };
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
