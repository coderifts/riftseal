// hosted-sweep-1 (16), issuer-sweep-1 (11): the bounded paging of the GitHub compare API (`base...head`), in one place for its two
// readers: the hosted check's merge group PR count (hosted-check.js) and the post-merge reconciliation (src/issuer/github/reconcile.js).
// At most ceil(total_commits / COMPARE_PAGE) pages and never more than MAX_COMPARE_PAGES (a missing or unsafe total_commits:
// MAX_COMPARE_PAGES); without total_commits the list ends at a short page. What GitHub answers cannot make the loop longer.

/** The compare's page size (the REST maximum). */
export const COMPARE_PAGE = 100;
/**
 * The most compare pages either reader reads (1000 commits). A merge queue group is a handful of PRs, GitHub's own unpaginated
 * compare ends at 250 commits; a range beyond this ceiling is a truncated compare, not a longer wait.
 */
export const MAX_COMPARE_PAGES = 10;

/**
 * Reads the compare pages with `get(page)` → the HTTP answer. @returns { failed: null | { status, page, noList }, commits, total
 *   (a safe non-negative integer or null), truncated: null | the reason the list is not known to be complete }
 */
export async function readComparePages(get) {
  const commits = [];
  let total = null; let pages = MAX_COMPARE_PAGES; let ended = false;
  for (let page = 1; page <= pages; page += 1) {
    const r = await get(page);
    if (r.status !== 200 || !Array.isArray(r.body?.commits)) return { failed: { status: r.status, page, noList: r.status === 200 }, commits, total, truncated: null };
    if (page === 1) {
      total = Number.isSafeInteger(r.body.total_commits) && r.body.total_commits >= 0 ? r.body.total_commits : null;
      if (total !== null) pages = Math.min(Math.ceil(total / COMPARE_PAGE), MAX_COMPARE_PAGES);
    }
    commits.push(...r.body.commits);
    ended = total !== null ? commits.length >= total : r.body.commits.length < COMPARE_PAGE;
    if (ended || r.body.commits.length === 0) { ended = true; break; }
  }
  if (total !== null && commits.length < total) return { failed: null, commits, total, truncated: `lists ${commits.length} of its ${total} commits` };
  if (!ended) return { failed: null, commits, total, truncated: `lists ${commits.length} commits on ${MAX_COMPARE_PAGES} pages (MAX_COMPARE_PAGES) without an end and without total_commits` };
  return { failed: null, commits, total, truncated: null };
}
