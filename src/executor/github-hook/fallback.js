// live-7 (MIP 1.2as U-189): the poll fallback of the hosted check, and the probe of the public webhook URL. The webhook stays the
// primary event source. Every RIFTSEAL_GITHUB_POLL_S seconds (default 300) the runtime lists the open PRs of the protected branch
// (GET /pulls, If-None-Match: a 304 costs nothing) and the merge queue's group branches (GET matching-refs
// heads/gh-readonly-queue/<branch>/, If-None-Match) with the check App's token. For every head without a check run of the hosted check
// from the check App (in any status: queued, in progress, completed) it runs the hosted check a delivery would run: the reading
// check on a PR head, the consuming check on a group head. Idempotent: a head with such a check run is left alone, a head in flight
// (a delivery being handled) is not started twice (HostedCheck.once), and a head is a commit, so the process remembers the heads it
// has seen with a check run. Fail closed: a request that fails (another status, no answer) creates no check run; the tick logs
// E_POLL and the next tick retries. The transition of a group stays with the U-190 observer (the push event, the merge_group
// destroyed event, its own ref poll): the poll does not replace merge_group destroyed.
// Every RIFTSEAL_GITHUB_PROBE_S seconds (default 300) the public webhook URL is probed (probe.js); a failed probe logs
// webhook.unreachable with its code and runs a poll at once instead of waiting for the next tick.
// live-7b (Peter's decision; the merge queue's Permit lifetime stays 300 s, also in fix-081; the other gates' TTL is that of U-240): while the probe fails (E_WEBHOOK_UNREACHABLE, E_WEBHOOK_FOREIGN) the
// runtime is degraded: the poll and the probe both run every DEGRADED_INTERVAL_S (60 s, the allowed minimum), so the PR head poll and
// the group head poll take at most 120 s together plus the checks, inside the Permit's window of 5 min 30 s. At the first passing
// probe both go back to their configured intervals. Each change of mode is logged once.
// live-7d: openPullsMissingCheck is that open-PR read once, for the preflight (no queue read). A failed read is a sentence, not a code.
import { CHECK_NAME } from './hosted-check.js';
import { FALLBACK_DEFAULTS } from '../../issuer/github/config.js';

/** The interval of the poll and of the probe while the public webhook URL fails its probe: the allowed minimum, 60 s. */
export const DEGRADED_INTERVAL_S = FALLBACK_DEFAULTS.minS;

const SHA = /^[0-9a-f]{40}$/;
/** The code of a failed poll request in the runtime log (no check run is made from it; the next tick retries). */
export const E_POLL = 'E_POLL';
const PER_PAGE = 100;
const MAX_PAGES = 10;
/** A failed request as the log says it: the status, or why there was none (no installation token, a network error). */
const said = (r) => (r.status ? `answered ${r.status}` : `got no answer (${r.error ?? 'error'})`);
const outcome = (r) => (r?.state ? String(r.state).toLowerCase() : r?.ok === true ? 'ok' : r?.ok === false ? 'denied' : 'done').replace(/[^a-z0-9_]/g, '_');

export class FallbackPoller {
  /**
   * @param o { app (the check App client), scope { owner, repo, ref }, hook (HostedCheck), pollS, probeS, probe () => Promise<the
   *   probeWebhook result>, step (harness log step id), note (free text), timers { setTimeout, clearTimeout } (tests only: a fake
   *   scheduler) }
   */
  constructor({ app, scope, hook, pollS, probeS, probe, step = () => {}, note = () => {}, timers = { setTimeout, clearTimeout } }) {
    Object.assign(this, { app, scope, hook, pollS, probeS, probe, step, note });
    this.clock = timers;
    this.branch = scope.ref.replace(/^refs\/heads\//, '');
    this.etags = { pulls: null, queue: null };
    this.cache = { pulls: [], queue: [] };
    this.seen = new Set(); // `${kind}:${head}` with a check run of the hosted check (found, or made by this process)
    this.busy = null;
    this.probing = null;
    this.timers = { poll: null, probe: null };
    this.reachable = null; // the last probe: true, false, or null before the first one
  }

  /** Degraded while the last probe failed: both intervals at the minimum. */
  get degraded() { return this.reachable === false; }
  intervalOf(name) { return this.degraded ? DEGRADED_INTERVAL_S : name === 'poll' ? this.pollS : this.probeS; }

  #base() { return `/repos/${this.scope.owner}/${this.scope.repo}`; }

  /** A conditional list: the list on 200 (its ETag kept), the cached list on 304; anything else { error }. */
  async #list(which, path, query) {
    // more than one page: page 1's ETag does not cover the later pages, so the list is read again in full
    const conditional = this.etags[which] && this.cache[which].length < PER_PAGE;
    const first = await this.app.call('GET', path, { query, headers: conditional ? { 'if-none-match': this.etags[which] } : {} });
    if (first.status === 304 && conditional) return { list: this.cache[which] };
    if (first.status !== 200 || !Array.isArray(first.body)) return { error: `GET ${path} ${said(first)}` };
    const list = [...first.body];
    let last = first.body;
    for (let page = 2; query.per_page && last.length === PER_PAGE && page <= MAX_PAGES; page += 1) {
      const r = await this.app.call('GET', path, { query: { ...query, page } });
      if (r.status !== 200 || !Array.isArray(r.body)) return { error: `GET ${path} page ${page} ${said(r)}` };
      list.push(...r.body);
      last = r.body;
    }
    // audit-6 (H8, U-216): still a full page at the ceiling: the list is not read in full; the heads read are checked, the poll is
    // a named error (E_POLL in the log), and the list is not cached as whole
    if (query.per_page && last.length === PER_PAGE) return { list, error: `GET ${path}: more than ${MAX_PAGES} pages of ${PER_PAGE} (the list is not read in full)` };
    this.etags[which] = first.headers?.etag ?? null;
    this.cache[which] = list;
    return { list };
  }

  /** Whether `head` carries a check run of the hosted check from the check App, in any status; { error } when it cannot be read. */
  async #hasRun(head) {
    const r = await this.app.call('GET', `${this.#base()}/commits/${head}/check-runs`, { query: { check_name: CHECK_NAME, app_id: this.app.appId, filter: 'all', per_page: 1 } });
    if (r.status !== 200 || typeof r.body?.total_count !== 'number') return { error: `GET check-runs of ${head} ${said(r)}` };
    return { has: r.body.total_count > 0 };
  }

  /** The base of a group head: the merge base of the protected ref and the head (the PR count of the consuming check counts from it). */
  async #groupBase(head) {
    const ref = await this.app.call('GET', `${this.#base()}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status !== 200 || !SHA.test(ref.body?.object?.sha ?? '')) return { error: `GET the protected ref ${said(ref)}` };
    const c = await this.app.call('GET', `${this.#base()}/compare/${ref.body.object.sha}...${head}`, { query: { per_page: 1 } });
    const sha = c.body?.merge_base_commit?.sha;
    if (c.status !== 200 || !SHA.test(sha ?? '')) return { error: `GET compare of the group head ${head} ${said(c)}` };
    return { sha };
  }

  /** One head: left alone with a check run or in flight; otherwise the hosted check from the poll. */
  async #head(kind, head, meta, out) {
    if (!SHA.test(head ?? '')) { out.errors.push(`a ${kind === 'pr' ? 'PR' : 'merge group'} without a head commit`); return; }
    if (this.seen.has(`${kind}:${head}`) || this.hook.inFlight(kind, head)) return;
    const has = await this.#hasRun(head);
    if (has.error) { out.errors.push(has.error); return; }
    if (has.has) {
      // audit-5 (H7c, MIP 1.2at U-214): a group head with a check run whose consumption is still ATTEMPTED without an observer entry
      // (a stop between the check run and the observer) is run again; any other head with a check run is left alone
      let unsettled = false;
      if (kind === 'mg') {
        try { unsettled = (await this.hook.unsettledGroupHead?.(head)) === true; } catch (e) { out.errors.push(`the consumption of ${head} cannot be read: ${e.message}`); return; }
      }
      if (!unsettled) { this.seen.add(`${kind}:${head}`); return; }
    }
    let run;
    if (kind === 'pr') run = () => this.hook.pullRequest({ action: 'synchronize', pull_request: { number: meta.number, head: { sha: head } } });
    else {
      const base = await this.#groupBase(head);
      if (base.error) { out.errors.push(base.error); return; }
      run = () => this.hook.mergeGroup({ action: 'checks_requested', merge_group: { head_sha: head, base_sha: base.sha, head_ref: meta.ref, base_ref: this.scope.ref } });
    }
    let r;
    try { r = await this.hook.once(kind, head, run); } catch (e) { out.errors.push(`the hosted check on ${head} failed: ${e.message}`); return; }
    // audit-2 (H7): a consuming check whose trees could not be read yet posted no check run: the next poll runs the head again
    if (!r?.targetRetry) this.seen.add(`${kind}:${head}`);
    const what = kind === 'pr' ? `PR #${meta.number}` : `merge group ${meta.ref}`;
    out.found.push({ kind, head, what, outcome: outcome(r) });
    this.step(`poll.${kind === 'pr' ? 'pull_request' : 'merge_group'}.${outcome(r)}`);
    this.note(`poll: ${what} head ${head} had no ${CHECK_NAME} check run; the hosted check ran from the poll (${outcome(r)})`);
  }

  /** One tick (serialized: a tick asked for while one runs gets that one). @returns { found, errors } */
  tick() {
    if (!this.busy) this.busy = this.#tick().finally(() => { this.busy = null; });
    return this.busy;
  }

  async #tick() {
    const out = { found: [], errors: [] };
    const pulls = await this.#list('pulls', `${this.#base()}/pulls`, { state: 'open', base: this.branch, per_page: PER_PAGE });
    if (pulls.error) out.errors.push(pulls.error);
    const queue = await this.#list('queue', `${this.#base()}/git/matching-refs/heads/gh-readonly-queue/${this.branch}/`, {});
    if (queue.error) out.errors.push(queue.error);
    for (const pr of pulls.list ?? []) await this.#head('pr', pr?.head?.sha, { number: pr?.number }, out);
    for (const ref of queue.list ?? []) await this.#head('mg', ref?.object?.sha, { ref: ref?.ref }, out);
    if (out.errors.length) {
      this.step('poll.error');
      this.note(`poll: ${E_POLL}: ${out.errors.join('; ')}; no check run is made from a failed request, the next tick retries`);
    }
    return out;
  }

  /** One probe of the public webhook URL; a failed one logs webhook.unreachable and runs a poll at once. */
  probeOnce() {
    if (!this.probing) this.probing = this.#probe().finally(() => { this.probing = null; });
    return this.probing;
  }

  async #probe() {
    const r = await this.probe();
    const was = this.degraded;
    this.reachable = r.ok === true;
    if (r.ok) {
      if (was) {
        this.step('webhook.reachable');
        this.note(`webhook: ${r.detail}; the poll is back to every ${this.pollS} s`);
        this.#reschedule();
      }
      return r;
    }
    if (!was) {
      // live-7b: the change of mode is logged once; the poll runs at once and then every DEGRADED_INTERVAL_S
      this.step('webhook.unreachable');
      this.note(`webhook: ${r.code}: ${r.detail}; the poll runs every ${DEGRADED_INTERVAL_S} s until the public URL answers again (the first one now)`);
      this.#reschedule();
    }
    if (this.stopped) return r;
    await this.tick().catch((e) => this.note(`poll: ${E_POLL}: ${e.message}`));
    return r;
  }

  /** The next poll and probe from now, at the intervals of the current mode (after a change of mode). */
  #reschedule() {
    if (!this.running) return;
    for (const name of ['poll', 'probe']) { this.clock.clearTimeout(this.timers[name]); this.#loop(name); }
  }

  /** One timer per name: a fired timer schedules the next one only if a change of mode has not already done so. */
  #loop(name) {
    const fn = name === 'poll' ? () => this.tick() : () => this.probeOnce();
    this.timers[name] = this.clock.setTimeout(() => {
      this.timers[name] = null;
      fn().catch((e) => this.note(`${name}: ${e.message}`)).finally(() => { if (this.running && this.timers[name] === null) this.#loop(name); });
    }, this.intervalOf(name) * 1000);
    this.timers[name]?.unref?.();
  }

  /** The poll and the probe on the intervals of the current mode, and the probe at once; the timers do not keep the process alive. */
  start() {
    this.running = true;
    this.#loop('poll');
    this.#loop('probe');
    this.probeOnce().catch((e) => this.note(`probe: ${e.message}`));
  }

  /** Stops the timers; resolves when a tick or a probe in progress has finished. */
  async stop() {
    this.stopped = true;
    this.running = false;
    for (const k of Object.keys(this.timers)) { this.clock.clearTimeout(this.timers[k]); this.timers[k] = null; }
    await Promise.allSettled([this.busy, this.probing].filter(Boolean));
  }
}

/**
 * Open pull requests on the protected branch with no riftseal check run from the check App (live-7d).
 * The same list as the poll's first tick (per_page 100, at most 10 pages) and the same check-run read per head.
 * No merge-queue read. A failed read is { error, branch }, not a partial count.
 * @returns {{ missing: number, branch: string } | { error: string, branch: string }}
 */
export async function openPullsMissingCheck({ app, scope }) {
  const branch = scope.ref.replace(/^refs\/heads\//, '');
  const base = `/repos/${scope.owner}/${scope.repo}`;
  const path = `${base}/pulls`;
  const query = { state: 'open', base: branch, per_page: PER_PAGE };
  const first = await app.call('GET', path, { query });
  if (first.status !== 200 || !Array.isArray(first.body)) return { error: `GET ${path} ${said(first)}`, branch };
  const list = [...first.body];
  let last = first.body;
  for (let page = 2; last.length === PER_PAGE && page <= MAX_PAGES; page += 1) {
    const r = await app.call('GET', path, { query: { ...query, page } });
    if (r.status !== 200 || !Array.isArray(r.body)) return { error: `GET ${path} page ${page} ${said(r)}`, branch };
    list.push(...r.body);
    last = r.body;
  }
  // audit-6 (H8, U-216): still a full page at the ceiling is a failed read, not a partial count
  if (last.length === PER_PAGE) return { error: `GET ${path}: more than ${MAX_PAGES} pages of ${PER_PAGE} (the list is not read in full)`, branch };
  let missing = 0;
  for (const pr of list) {
    const head = pr?.head?.sha;
    if (!SHA.test(head ?? '')) return { error: 'a PR without a head commit', branch };
    const r = await app.call('GET', `${base}/commits/${head}/check-runs`, { query: { check_name: CHECK_NAME, app_id: app.appId, filter: 'all', per_page: 1 } });
    if (r.status !== 200 || typeof r.body?.total_count !== 'number') return { error: `GET check-runs of ${head} ${said(r)}`, branch };
    if (r.body.total_count === 0) missing += 1;
  }
  return { missing, branch };
}

/** The preflight's sentence for that forecast. A failure stays a sentence. */
export function forecastDetail(forecast) {
  if (forecast.error) return `the open pull requests on ${forecast.branch} could not be counted (${forecast.error}); the first poll retries`;
  return `${forecast.missing} open pull requests on ${forecast.branch} have no riftseal check run yet; the first poll will run the reading check on them`;
}
