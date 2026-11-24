# Live measurements

Measurements of a real deployment against the real GitHub, recorded as reported by the operator. This file is not generated and
not a test: it does not change the CONF coverage (`docs/reports/conf-coverage.md` counts a row only from a test under `test/` or
the verifier coverage). Each entry says what it shows and what it does not.

## 2026-11-20: the hosted self-test, six PASS (coderifts/demo)

The self-test (`bin/riftseal-selftest.js`) ran around 22:1x local time (CET, UTC+1) against the hosted solo deployment on the
`coderifts/demo` work repository and passed all six steps.

| Item | Value |
|---|---|
| jti | `bbd7d3b36817d3b5f21c9f4091a9054b` |
| PR | coderifts/demo#42 |
| Merge (the merge group head on `refs/heads/main`) | `3dd1a2cfc51024e4fc679432e41c02dfaca326dc` |
| Check runs (riftseal) | 136575470873 (PR head, reading check), 136576081087 (merge group, consuming check), 136576480275 (replay PR) |
| Receipt sha256 | `bcf132e1d0287946ecffb33db3785588936ac34359410baa22ffdbc8c4f306a7` |
| Verifier | exit 0, `proves: decision`, `enforcement: observe`, countersign `valid` |
| riftseal check completed (merge group head) | 2026-11-20T21:20:14Z |
| Transition observed | 2026-11-20T21:20:47Z, from the `push` event (+33 s) |
| COMMITTED | +33 s (the same instant as the observation) |
| Replay (the same Permit on a second PR) | refused by the hosted check with the MIP-PROTO-9 sentence ("a Permit is used once") |
| Required checks of the ruleset during the run | `CodeRifts / contract-gate` and `riftseal`; `CodeRifts / issuer` was taken out of the ruleset for the run and put back afterwards |

What it shows:

- The hosted path end to end on the real GitHub. A Permit over mTLS, the reading check on the PR head and the consuming check on
  the merge group. The merge queue merged after the check-run response. The transition was observed from the `push` event
  (MIP 1.2as U-190), and a receipt was written that the offline verifier accepts.
- The asynchronous merge, measured: 33 s from the consuming check's completion to the observed transition.
- The single use of the Permit (MIP-PROTO-9): the replay was refused.

What it does not show, stated:

- **The approvers' key was a software key.** It is marked `key_class` B, attestation `none` / `none` (U-186). Such a deployment
  is not MIP-SOLO-1 conformant, and the receipt's solo descriptor says so.
- **The enforcement was `observe`.** The store is the software store without a TPM (MIP-GIT-17), so the receipt proves at most
  `decision` (MIP-VER-18) and nothing about enforcement.
- **The ruleset was temporarily changed.** One required check (`CodeRifts / issuer`) was removed for this run. The run does not
  measure the full ruleset of the repository; it measures the two required checks named above.
- **No conformance row is covered by it.** See below for the two open consumption point rows it touches.

### Reference for the open rows MIP-CONF-223 and MIP-CONF-224

These rows have no test under `test/`, so they stay open in `docs/reports/conf-coverage.md`. This entry is their only live
reference, and it is partial:

- **MIP-CONF-223** (the required check saw only the PR tree, the merge result differs; no enforce, at most `proves: decision`,
  `outcome: TRANSITION_OBSERVED`): the run measured the outcome side on the real GitHub: `enforcement: observe`,
  `proves: decision`, the transition observed from the merge. It did not measure the negative case itself (a merge result that
  differs from the tree the check saw).
- **MIP-CONF-224** (`neutral` on the required check is not sufficient for the merge): not measured by this run. The `riftseal`
  check concluded `success`. On 2026-11-20 (PR #39) GitHub counted another App's `neutral` required check as satisfied, which is
  why the deployment's own check never concludes `neutral` (MIP-GIT-16 binds the hosted check's own conclusion only).

## 2026-11-21: the hosted self-test with all three required checks (coderifts/demo, run #43), and a control without the tunnel

The operator's run #43 of the self-test passed with the repository's full set of required checks.

Agent identity in these runs: the owner account's gh CLI token (measured 2026-11-22).

| Item | Value |
|---|---|
| PR | coderifts/demo#44 |
| Merge (the merge group head on `refs/heads/main`) | `5f16ce0fa04042682193b84582644ffbbdb52d9c` |
| Receipt sha256 | `eb5e3631f7415a5a82a558028506d0711edf852f9e94385b1fc52c2a28da8b14` |
| Required checks of the ruleset | `riftseal`, `CodeRifts / issuer`, `CodeRifts / contract-gate` (all three, nothing taken out) |
| `CodeRifts / issuer` | `neutral` on the PR head, `success` on the merge group head |
| Transition observed | from the `merge_group` `destroyed` event, +4 s after the consuming check completed |
| COMMITTED | +4 s |

What it shows: the full ruleset of the repository on the real GitHub, another App's `neutral` required check on the PR head
counted as satisfied (as measured on 2026-11-20, PR #39), and the transition observed from the second signal of U-190 (the
`destroyed` event), not the `push` event of the 2026-11-20 run.

What it does not show: the same as the 2026-11-20 entry, except the ruleset (software key, `key_class` B; `observe`; `proves`
at most `decision`).

### Control: the tunnel stopped

The tunnel that carries GitHub's webhooks to the runtime was stopped, and the self-test ran with `--timeout 300`.

| Item | Value |
|---|---|
| PR | coderifts/demo#46 |
| Steps | (a) and (b) PASS; (c) FAIL on the timeout |
| The runtime | received no event at all; its log has one line, `permit.issued` |
| Cleanup | the PR closed and the branch deleted |
| Permit `2a231b9e5c92d0670d37d8a215fe93c7` | abandoned (issued, never activated) |

What it shows: without webhooks nothing is consumed and nothing is committed; the self-test fails closed on the timeout and
cleans up after itself.

Open lessons (U-189), recorded here, no code change in this release:

- **The FAIL text does not name the cause.** The self-test's (c) FAIL line says that it timed out, not that no webhook reached the
  runtime.
- **The PR head check needs the polling fallback too.** The transition observation of U-190 polls only for the merge group; the
  hosted check on the PR head depends on the `pull_request` webhook alone.

Both are addressed in live-7 (MIP 1.2as U-189), after the measurement of 2026-11-21 below (#47): the self-test's FAIL line names
the cause from a probe of the public webhook URL, and `serve` polls the PR heads and the group heads as a fallback.

## 2026-11-21: the tunnel down, a missed run (coderifts/demo #47)

Recorded as the operator reported it (local time, CET).

Agent identity in these runs: the owner account's gh CLI token (measured 2026-11-22).

| Time | Event |
|---|---|
| 08:36 on | every delivery of the `riftseal-check` App got 530 from the tunnel's edge (Cloudflare: no active tunnel connection) |
| after 08:45 | the tunnel process stopped some time after its restart at 08:45: `pgrep` empty, the edge said "does not have any active connection"; `serve` itself answered on its listen address (401 to an unsigned request) |
| 17:10 | the self-test started; the Permit `5aa636d0…` was issued and PR #47 opened |
| 17:10–17:25 | nothing noticed it: `serve` did not measure its public reachability, and the self-test only waited for the hosted check |
| 17:30 | the tunnel restarted; `curl` to the public URL answered 401 |
| 17:34 | the `pull_request` `opened` delivery redelivered by hand (Recent Deliveries, Redeliver): it arrived, the hosted check ran, the issuer: "activation rejected (issuer): activation_denied retry none: expired Permit" |
| then | the self-test FAILed and cleaned up (#47 closed); the Permit `5aa636d0…` was abandoned |

What it shows: a webhook path that is down is silent on both sides, and a Permit (5 minutes at the issuer, plus 30 s of leeway)
does not survive a wait of more than its lifetime. The fix in live-7 (MIP 1.2as U-189): the poll fallback (the PR heads and the
group heads every 300 s), the probe of the public webhook URL by `serve` (every 300 s) and by the preflight's eighth line, and the
self-test's activation window and the cause in its FAIL line.

Closed in live-7b (the open point of live-7: a 300 s poll can come after a 300 s Permit has expired). The Permit lifetime stays
300 s (a security property). While the probe of the public URL fails, the poll and the probe run every 60 s, and the first passing
probe sets them back to 300 s. On the mock with a fake clock and no delivery at all, the PR head was checked at +60 s and the group
head consumed at +120 s, inside the Permit's 5 min 30 s; at the 300 s interval the group head poll came at +600 s and the
activation was denied (expired Permit). This is a mock measurement. Live on 2026-11-22 (the entry below): detection at the
configured interval, the degraded mode, and the recovery. Not live: the probe at Permit issuance, and a group-head poll with no
delivery (that run issued no Permit).

Closed further in live-7c: the probe also runs at every Permit issuance, so a webhook path that died after the last scheduled probe
(up to 300 s before) is found when the Permit is issued, not up to 300 s later. The worst case without any delivery, counted from
the issuance: the PR head poll at most 60 s, the group head poll at most another 60 s, plus the time of the checks and of the merge
queue's group build (within a minute twice on 2026-11-21, 12 minutes once on 2026-11-19: a group build that slow would outlast the
Permit with or without the poll). On the mock with a fake clock: the issuance probe failed, the PR head was checked at once and the
group head consumed at +120 s. Live on 2026-11-22 (the entry below): detection at the configured interval, the degraded mode, and
the recovery. The probe at Permit issuance and a group-head poll with no delivery stay mock-only: that run issued no Permit. The
executor PR App run of the same day (the last entry) issued a Permit with the tunnel up; a passing issuance probe logs nothing, so
it did not measure the probe either.

## 2026-11-22: the poll fallback live

Recorded as the operator reported it (Peter's machine, macOS, Cloudflare Tunnel, local time CET). `serve` ran the code from
`dbe8c57` through `cdbb8df`. The self-test did not run, and no Permit was issued.

### Provision and preflight

| Item | Value |
|---|---|
| `riftseal-provision env` | "inputs changed (RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL); the environment file is written again", 37 variables |
| GET /app/hook/config | the check App answered (the point live-7 had not measured) |
| Preflight | eight PASS |
| Line 8 | "the public URL reached this runtime (401 to an unsigned probe); https://hook.riftseal.com/webhook, answered by the preflight's own listener on 127.0.0.1:8787 (serve is not running)" |

### serve

| Time (CET) | Unix | Event |
|---|---|---|
| 07:48:16 | 1795330096 | issuer.listening. Store: 6 records. Writer epoch: 12 |
| 07:48:40 | 1795330120 | service.listening, 24 s later |
| 07:49:35 | | the tunnel process stopped (Ctrl+C) |
| 07:53:40 | 1795330420 | webhook.unreachable, exactly 300 s after service.listening. Quoted as reported, not reconstructed: "E_WEBHOOK_UNREACHABLE: … answered 530 …; the poll runs every 60 s until the public URL answers again (the first one now)" |
| 07:53:43–07:53:51 | 1795330423–1795330431 | the immediate poll, 8 s. Seven open pull requests on the demo repository that had never had a riftseal check run (#36, #33, #29, #28, #26, #5, #4) each got the reading check and a denied check run. `gh pr checks 36`: "riftseal fail" |
| 07:54:57 | | the tunnel was back |
| 07:55:41 | 1795330541 | webhook.reachable, 44 s after the tunnel was back and 121 s after the unreachable probe. "the poll is back to every 300 s" |

The startup probe logged nothing (it passed). The operator reported that with the start, not as its own timestamp. A clock time in
the table next to a unix value is that value in CET. 07:48:16, 07:53:40 and 07:55:41 are the operator's, and they match the
conversion. 07:48:40, 07:53:43 and 07:53:51 are the conversion of the unix values the operator gave.

What it shows, live:

- Detection at the scheduled interval. The probe that found the tunnel down ran 300 s after service.listening, the configured interval.
- The degraded mode. That probe logged webhook.unreachable, and the poll ran at once.
- The recovery. After the tunnel was back, webhook.reachable logged once and the poll returned to every 300 s.

What it does not show:

- The probe at Permit issuance. This run issued no Permit, so that probe did not run.
- A group-head poll with no delivery. No merge group was observed. The seven checks were reading checks on old open pull requests.
- A self-test. None ran.

The seven denied check runs are the required check on open pull requests that had no Permit and no riftseal check run. They are not a self-test cleanup. The eighth preflight line of this run did not name them: it is the line in the table above.

## 2026-11-21: six PASS with a live tunnel (coderifts/demo #48)

The self-test restarted at 17:36 with the tunnel running: six PASS within two minutes.

Agent identity in these runs: the owner account's gh CLI token (measured 2026-11-22).

| Item | Value |
|---|---|
| PR | coderifts/demo#48 |
| Merge (the merge group head on `refs/heads/main`) | `7117948109fbd08aa603d490c74f7685f0b8f80c` |
| Receipt sha256 | `f2e676512e60da38f559525073860761ba88348f9d351b1d485990bcd910ae64` |
| Required checks | three: `riftseal`, `CodeRifts / issuer`, `CodeRifts / contract-gate` |
| `CodeRifts / issuer` | `neutral` on the PR head, `success` on the group head with the summary "This check is required on main by the repository's rules" (that App, `cf864a03`, read the ruleset with Metadata read access, live) |
| Transition observed | from the `push` event, +34 s after the consuming check completed |
| COMMITTED | +34 s |
| Approvals | through the approver service (the self-test's (d) line), its first live run; see the approver service section below |

What it does not show: the approvers' key was the software authenticator's (`key_class` B), and the enforcement `observe` (the
software store), as in the entries above.

### The merge group build time

The merge queue built the group within a minute twice (#44 and #48, 2026-11-21). The 12 minutes measured once (2026-11-19) is the
exception, not the rule; the self-test keeps its 1800 s default for it.

## The approver service, first live run

### 2026-11-21: the provision approver step (macOS)

The operator ran `riftseal-provision approver` and `env` of the 1.2as release on macOS. Recorded as the operator reported it.

What worked:

| Part | Result |
|---|---|
| Hosts | measured after the operator ran the printed hosts command (the step waited for Enter and measured again) |
| Page certificate | issued: a self-signed leaf for `approve.riftseal.invalid`, 398 days, sha256 `7c9cd23cd709f10e5ae8f9bd30225538634820a91c48d9b7b96a6dc63efbcba6` |
| Client certificate | issued by the deployment CA |
| Second run | `kept` for both certificates |
| Trust (macOS) | `verified` (`security verify-cert: ...certificate verification successful.`) after the operator ran the printed `security add-trusted-cert` command: the login keychain, `-r trustRoot -p ssl -s <name>`, with the user password asked |

What failed, and the fix in approver-3b:

- **m1, two names for one input.** The first run stopped with `E_APPROVER`: "the approver origin https://approve.riftseal.com
  carries no port". The operator had exported the new values as `RIFTSEAL_APPROVAL_ORIGIN` and `RIFTSEAL_RP_ID`. The step read
  `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN` and found the older answer kept in the journal. Fix: the operator's names are
  `RIFTSEAL_<NAME>`, and the environment file carries `RIFTSEAL_RUNTIME_<NAME>`. A runtime name in the operator's environment is
  refused with the name to use.
- **m2, the env step adopted a stale file.** The env step printed "done (…), adopting the existing result" although the origin,
  the RP ID and the four approver files had changed. The file kept the old origin and RP ID, and no approver variable was written.
  Fix: the env step keeps a digest of its inputs and writes the file again when it differs, naming the changed inputs.
- **m3, the trust step did not wait.** It printed the `security add-trusted-cert` command and measured at once ("not trusted
  (security verify-cert: ---)"); the hosts part waited for Enter. The trust was verified only on a rerun after the command. Fix: the
  trust part waits for Enter like the hosts part, and the detail is the verdict line of the output, not the first line ("---").
- **m4, the command printed after verification.** In the verified state the step still printed the trust command. Fix: a
  verified first measurement prints only the verified line.

What it does not show: the approver service and the browser. `riftseal-approver serve`, the enrollment of the hardware keys and an
approval in the browser were not run; the next run supplies them.

### The service and the browser

#### 2026-11-21: the page in Safari and Chrome (macOS)

After the provision approver step of 6f5c06e, with the issuer `serve` and `riftseal-approver serve` running (the page on
127.0.0.1 and ::1 port 8444, the agent API on 8445). Recorded as the operator reported it.

| | Trust setting in the login keychain | Result |
|---|---|---|
| m5, Safari | `security add-trusted-cert -r trustRoot -p ssl -s approve.riftseal.invalid -k login.keychain-db` (the provision command of 6f5c06e); `security verify-cert`: verification successful | `https://approve.riftseal.invalid:8444` opened without a warning; the page showed "RiftSeal approval … No pending requests." |
| m6, Chrome | the same, at the same time, and after a full restart of Chrome | the "Your connection is not private" page (in the localized UI of the browser), `net::ERR_CERT_AUTHORITY_INVALID` |
| m7, Chrome | replaced by the setting without the host-name restriction: `security add-trusted-cert -r trustRoot -p ssl -k login.keychain-db <cert>`, then a Chrome restart | the lock icon, the page as in Safari |
| m8, Chrome | — | `https://approve.riftseal.invalid:8444` typed into the address bar of a new tab became a Google search; `open -a "Google Chrome" <url>` opened the page |
| m9, Firefox | the setting without the host-name restriction (m7) in the login keychain | the page opened without a warning (2026-11-21). Firefox's own handling of the macOS keychain (its enterprise roots setting) was not read: the Mozilla page could not be downloaded, so this row is the measurement only |

What it shows: Safari takes the host-name-restricted macOS trust setting and Chrome does not; Chrome takes the setting without
the restriction. `security verify-cert` passes in both cases, so it does not measure Chrome. This matches Chromium's
`net/cert/internal/trust_store_mac.cc`, which skips a trust setting that carries `kSecTrustSettingsPolicyString` (read
2026-11-21, main branch). The fix in approver-3c: the macOS command has no `-s`, the step reads the user trust setting and names
a restricted one, and the step prints `open` commands for the page.

What it does not show: an approval with a hardware key, the enrollment, and the self-test through the service.

#### 2026-11-21: the self-test through the approver service (coderifts/demo #48)

The first live run of the service path: the self-test's (d) line said "approvals: the approver service
https://approve.riftseal.invalid:8444", and the approver window's log recorded the two approvals and their single hand-over to the
agent. The run itself is the entry "2026-11-21: six PASS with a live tunnel" above. The approvals were made by the software
authenticator through the service's page API (`key_class` B), not by a hardware key.

#### The hardware key

Not measured yet.

## 2026-11-22: the executor PR App live

Recorded as the operator reported it (Peter's machine, macOS, Cloudflare Tunnel; the code of `83bbabc` for `serve` and the
approver; local time CET, the GitHub times in UTC). The first live run with the executor PR App (agent-auth-2a) as the agent's
GitHub identity: the App `coderifts-riftseal-pr`, app id 5872922, installation 184620505, on `coderifts/demo` only, with Contents
read and write, Pull requests read and write, Checks read, Commit statuses read and Metadata read.

### Provision

| Item | Value |
|---|---|
| apps step | "apps: inputs changed (not recorded by the earlier run); the App installations are measured again", then "the five existing App installations adopted (check, issuer, inventory, executor, pr)" |
| writers step, the gh CLI token (an OAuth app token) | the 403 that names the endpoint and the token it needs (live-pr-app-1) |
| writers step, `GH_TOKEN` a personal access token (classic) with only the `read:org` scope, 7 days, read once | passed: "not writer railway-app: selected, not reaching the repo…", "not writer cloudflare-workers-and-pages: …" |
| writers step, four runs that day | four signatures with four digests (`55da1c11…`, `659ccd43…`, `480ff4b9…`, `3cd82f87…`), the inventory unchanged ("updated_at unchanged"); each run asked for the token |
| env step | "inputs changed (header writer baseline)", 39 variables; `E_ENV` once (the approver was running on port 8444); then "all steps done" |
| preflight | nine PASS; line 1 "5 Apps" |

So `GET /user/installations/{installation_id}/repositories` answered a classic personal access token with `read:org` alone. That
is measured; the GitHub documentation names no scope for a classic token on this endpoint. The four signatures over an unchanged
inventory (each signature has its own `iat`, so its own digest) and the env rewrites they caused are closed in live-pr-app-2: an
unchanged inventory adopts the signed baseline without the owner token.

### serve and the approver

| Time (CET) | Unix | Event |
|---|---|---|
| 12:40:45 | 1795347645 | issuer.listening |
| 12:41:11 | 1795347671 | service.listening. Writer epoch 15, observe |

The approver ran the new code (live-pr-app-1). An earlier instance stopped on Ctrl+C with `EXIT:0`.

### The self-test, six PASS

| Item | Value |
|---|---|
| (a) agent identity | "the App installation 184620505 (coderifts-riftseal-pr), an installation token, not an account's" |
| (b) jti | `412767be9362e8fba17aee06319f4efd`, display_digest `fb06d1f9…`, activation window until 2026-11-22T11:51:18Z |
| (c) PR | coderifts/demo#51, check run 137197370519; required checks `CodeRifts / issuer` neutral, `CodeRifts / contract-gate` success, `riftseal` success |
| Merge (the merge group head) | `524dc40d82b63cf55af96bacf7085a1ce41a9d8e`, check run 137197621580; the riftseal check completed 11:47:30Z |
| (d) receipt sha256 | `52837aafe3b52d3e80205a8be18d9ae06987db57bffb403817c57672cae55fd7` |
| Verifier | exit 0, `proves: decision`, `enforcement: observe` |
| Transition | observed from `merge_group.destroyed`, +3 s; COMMITTED 11:47:33Z |
| Approvals | through the approver service |
| (e) replay | refused, check run 137197668770 |
| Cleanup | PR #52 closed, both branches deleted |

Measured on GitHub after the run:

| Object | Author / actor |
|---|---|
| PR #51 | author `app/coderifts-riftseal-pr` |
| PR head commit `329fd05` | author `coderifts-riftseal-pr[bot]` |
| Merge commit | author `coderifts-riftseal-pr[bot]`, committer `GitHub`, parents `7117948` and `329fd05` |
| mergedBy | `app/coderifts-riftseal-pr` |
| The owner login | nowhere on these objects |
| `enqueuePullRequest` (GraphQL) | passed with the App installation token |

What it shows, live:

- The agent's identity on GitHub is the App installation, not an account. GitHub names the App as the PR's author, the commits'
  author and the merger; the owner's login is not on them.
- The merge queue accepts the App installation token for `enqueuePullRequest`.
- The preflight's nine lines pass with the PR App, and the PR App's reads of its PR's check runs and commit statuses work on the
  work repository with its five permissions (the self-test waited on them).
- The `merge_group.destroyed` path of the transition observer (+3 s; the earlier runs saw the `push` event at +33 s and +34 s).
- The Permit's window, measured on #51: from the issuance (11:46:18Z: the activation window's end, 11:51:18Z, less the 300 s lifetime) to the consuming
  check's completion (11:47:30Z) 72 s, with two other Apps' required checks (`CodeRifts / issuer`, `CodeRifts / contract-gate`)
  closed inside it, well within the 300 s lifetime.

What it does not show:

- **The cause of `E_NO_TRANSLATOR`** (live-pr-app-1, l15). Before `83bbabc` the self-test's (b) step got it twice; with `83bbabc`
  the same self-test passed at its first try. The cause is not measured, and the hint line that names it did not run live.
- **The cause of the approver's exit** in live-pr-app-1 (l14). It did not recur; the new exit lines did not run live except the
  Ctrl+C stop (`EXIT:0`).
- **The probe of the public webhook URL at the Permit's issuance** (live-7c). This run issued a Permit with the tunnel up, so the
  code probed at the issuance, but a passing probe logs nothing: on its passing branch it is not measured live.
- **The form of a bypass actor live.** Whether an App listed as a ruleset bypass actor appears as `actor_type: Integration` with
  its App ID (the preflight's `pr-app` line assumes so) was not measured: the PR App is no bypass actor, so the line passed on the
  absence.
- The approvers' key was the software authenticator's (`key_class` B), and the enforcement `observe` (the software store), as in
  the entries above.

### Live status of the mock measurements (agent-auth series, live-7)

| Measured first on the mock | Live |
|---|---|
| agent-auth-1: the (a) line names the agent's identity | live on 2026-11-22 (this entry), the App installation; the account-token form of the line did not run live (the 2026-11-21 runs predate it; their identity was measured afterwards) |
| agent-auth-2a: the PR App as the agent (its installation token, no account token) | live on 2026-11-22 (this entry) |
| agent-auth-2a: the PR and the commits authored by the App | live on 2026-11-22: `app/coderifts-riftseal-pr` and `coderifts-riftseal-pr[bot]` |
| agent-auth-2a: `enqueuePullRequest` with an App installation token | live on 2026-11-22 |
| agent-auth-2a: the preflight's nine lines with the PR App | live on 2026-11-22, nine PASS |
| agent-auth-2a: the PR App's reads of check runs and commit statuses (Checks read, Commit statuses read) | live on 2026-11-22 on `coderifts/demo` (the work repo's visibility is not recorded in this entry) |
| agent-auth-2a: a PR App listed as a bypass actor fails the `pr-app` line by name | not live (mock only): the live run passed on its absence |
| agent-auth-2a: the writer count at consumption (`E_INVENTORY_WRITERS` in observe) | not live as a refusal: the live inventory had no writer, and the receipt verified |
| live-pr-app-1: the named `E_NO_TRANSLATOR` hint | not live: the error did not recur with `83bbabc` |
| live-pr-app-1: the approver's exit lines (70, 129, 1) | not live; only the Ctrl+C stop with exit 0 |
| live-7c: the probe at Permit issuance | not measured: this run issued a Permit with the tunnel up, so the code probed at the issuance, but a passing probe logs nothing |
| live-7/7b: a group-head poll with no delivery | not live: the deliveries arrived |

## 2026-11-23: the agent's /v1/executor/prepare timeout, an abandoned Permit (live-8)

The self-test's (a) step ran `riftseal-agent request`; the agent gave up on `/v1/executor/prepare` after its 5 s client timeout
while the issuer was still preparing. Recorded from the serve log and the agent's stderr as reported by the operator.

| Item | Value |
|---|---|
| The self-test stamp (the branch name) | `riftseal-selftest-1795418911-df76eb` (1795418911 = 2026-11-23T07:28:31Z) |
| `executor.pr_token_issued` (serve step) | 1795418918 (07:28:38Z), measured |
| `permit.issued` (serve step) | 1795418934 (07:28:54Z), measured |
| `executor.prepared` (serve step) | 1795418954 (07:29:14Z), measured: 20 s after `permit.issued` |
| `push.done` (serve step) | 1795418955 (07:29:15Z), measured |
| The agent | exit 1: "the issuer endpoint 127.0.0.1:8443 does not answer /v1/executor/prepare (timeout: POST /v1/executor/prepare got no response within 5000 ms); is riftseal-github serve running?" |
| Permit | jti `2bce4aad84eea2795fc8c6afdde7c719`, issued and published on the chain (commit `f0bf1e11e01ce51d65d86fc0a79afd140be080c5`); no PR: abandoned (the operator counts it as the eighth abandoned Permit of this deployment; this file names two of the earlier ones) |
| The self-test cleanup | "branch riftseal-selftest-1795418911-df76eb deleted HTTP 422" for a branch that was never created |

What it shows, live: the preparation took about 20 s from the Permit's issuance to `executor.prepared` (the 36 s from the PR token
to `executor.prepared` also hold the agent's own GitHub pushes, the approval wait and the Permit request); a 5 s client timeout
gives up while the issuer goes on and publishes the Permit, so the Permit is on the chain without a PR. Read from the code (not
measured live), the preparation's GitHub calls are the tree read (unless the issuance read is cached), the chain search
(`findPermit`) and the chain publication. On an indexed head (MIP 1.2as U-199) a new Permit is searched in six GitHub reads (the
ref, the head's commit, its tree, two blobs and the index path) and published in twelve calls (the ref, the commit, the tree and two
blobs read; four blobs, a tree and a commit written; the ref updated), counted on the P3 mock. The four reads per element along
`previous` are the walk of a head without an index, as the live chain's head still is: its first publication since U-199 is the
migration, which indexes every earlier element. The preparation makes no call to the approver and issues no Permit.

What it does not show: how the 20 s split between the tree read, the chain search and the publication (the serve now writes
`executor.prepare_started`, `executor.prepare_tree`, `executor.prepare_chain_searched` and `executor.prepare_published`, so the next
live run shows it); the chain's length at the time.

The fix (live-8, live-8c, live-8d): the agent waits for `/v1/executor/prepare` for the Permit it got as long as that Permit's
remaining window (its not_after plus the issuer's leeway, 30 s), at most the issuer's Permit TTL that the deployment names plus the
leeway (330 s, the default TTL of 300 s and the leeway, when the deployment names none), with a progress line every 10 s; a Permit whose
window has already passed is not sent. A timeout or another failure of the call says, by the Permit's jti, that the issuer may have
published it meanwhile; a SIGINT / SIGTERM during the call says that the issuer may finish the preparation after the client exits and
publish it. The cleanup names a branch that did not exist. With live-8b and live-8d the self-test runs one cleanup on every failed
step and on SIGINT / SIGTERM: on a signal the agent's child process is stopped and its exit awaited, the lines it printed are read (the
PR number and the jti), and only then the cleanup closes an open PR, deletes its branch and names an abandoned Permit.

## 2026-11-24: the PR token wait, the merge queue's lag, the chain index migration (live-9)

Two self-test runs on one serve (about 07:3x local, 06:3x UTC), recorded from the serve log and the self-test output as reported by
the operator. "Measured" marks the serve's log lines and steps, the self-test's lines and the check-run API's output; anything else is
the operator's account or read from the code.

### The first run: the agent gave up on /v1/executor/pr-token before the issuer answered

| Item | Value |
|---|---|
| The agent (the self-test's (a) step) | gave up after 5000 ms: "the issuer endpoint … does not answer /v1/executor/pr-token (timeout: …); is riftseal-github serve running?", measured (self-test output) |
| The serve, about 15 s later | "the executor PR App gave no installation token: POST /app/installations/184620505/access_tokens answered HTTP 0", step `executor.refused` at 1795501878 (2026-11-24T06:31:18Z), measured |
| Permit, token | none issued (the refusal came before either) |
| The second run on the same serve | passed (a) and (b) (below) |

What it shows, live: the agent's 5 s wait was not longer than the issuer's own GitHub call, so the agent blamed a missing serve
while serve was working; "HTTP 0" hid why the GitHub call failed. Read from the code: each issuer GitHub call had a 5 s socket
inactivity timeout (`restClient`) and no deadline for the whole call; on a reused keep-alive socket the inactivity timeout counts
from the socket's last use (measured on the P3 mock: 4 s after a 1.5 s pause). The 15 s are not explained by the code; the cause of
the failed call is not in the log.

The fix (live-9): the issuer's installation-token calls of `/v1/executor/pr-token` (the token, and the revocation of a token that is
not narrowed) have a whole deadline (`GITHUB_CALL_TIMEOUT_MS`, 5000 ms); the agent waits `PR_TOKEN_TIMEOUT_MS` = 2 × 5000 ms + 1000 ms
(`ISSUER_MARGIN_MS`) for it. A call that got no answer names its cause ("got no answer (timeout)", or the Node error code such as
ECONNRESET, ENOTFOUND), not "HTTP 0", and the refusal's step stays `executor.refused`. An agent call that times out says that the issuer
did not answer within the client's deadline; any other failure of the call still asks whether serve is running.

### The second run: the enqueue refused although the check-run API showed the required checks closed

| Item | Value |
|---|---|
| PR | #55, head `611c8c0f…` |
| (c) PR head line | the three required checks closed: issuer neutral, contract-gate success, riftseal success, measured (self-test output) |
| The enqueue | refused: 'enqueue: Pull request Required status check "CodeRifts / contract-gate" is queued.', measured (self-test output) |
| The check-run API on the head | one contract-gate run: 138266849316, completed, success, started 06:36:59Z, completed 06:37:02Z, measured |
| The Permit | jti `51593f741f1836d8d7e82c11242ec93b`, abandoned (the operator counts it as the ninth abandoned Permit of this deployment); about four minutes of its window were left (the operator's account) |
| The self-test cleanup | PR closed, branch deleted, the Permit named, measured (self-test output) |

What it shows, live: GitHub's merge queue judged a required check as queued that the check-run API showed completed with success;
there was no second run of that check. Read from the code: the (c) wait reads the check-run API (`GET
/repos/{owner}/{repo}/commits/{sha}/check-runs`, every page) and the commit statuses (`GET …/commits/{sha}/status`); it does not read the
pull request's `mergeStateStatus`. The enqueue is judged by the merge queue's own view of the required checks, which the self-test
cannot read; the run shows that view lagging the check-run API. Whether `mergeStateStatus` would have shown the lag is not measured.

GitHub's documentation (as quoted in the operator's survey of 2026-11-24, not fetched again here) says two things about it. The
mutation answers with an error when the pull request cannot enter the queue at once: "To add a pull request to the queue only if it
can be added immediately, without enabling auto-merge, use the enqueuePullRequest GraphQL mutation. If the pull request can't be
added, the mutation returns an error that explains why."
(https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/merging-a-pull-request-with-a-merge-queue). The
entry looks at the required checks of the pull request's own head: "Once a pull request has passed all required branch protection
checks, a user with write access to the repository can add the pull request to the queue."
(https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue).
The "queued" of the refusal is a status of the Checks API ("The check run has been queued.",
https://docs.github.com/en/pull-requests/reference/status-checks), not the `QUEUED` state of a merge queue entry, which an entry has
only after it entered the queue.

The fix (live-9): an enqueue refusal that names a required check as not closed yet (queued, pending, expected, in progress, or GitHub's
"N of M required status checks have not succeeded: K expected" form with K > 0) is transient: the self-test waits for the required
checks again (the same wait), repeats the enqueue at its poll interval within the Permit's activation window (not_after plus the
leeway), and writes one line per attempt with GitHub's text; when the window passes, the step FAILs with GitHub's last text, the window
and what the check-run API showed (each required check's run and its completion).

The fix (live-9b): before each attempt the self-test reads the pull request; a `mergeable` of null is GitHub's background job
computing it ("After giving the job time to complete, resubmit the request", https://docs.github.com/en/rest/pulls/pulls), so it
reads again at its poll interval, and the attempt's line says `mergeable` and `mergeable_state`. The mutation carries
`expectedHeadOid`, the head the (c) PR-head step measured; a refusal for another head is not transient. A commit status of a required
check's name counts beside the check run ("If a check and a commit status have the same name, both must pass when that name is
required",
https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks): a pending one
keeps the wait, failure or error is a FAIL, also when the ruleset binds the check to an App (a commit status is not bound to an App,
and the line says so).

### The second run: the chain index migration

| Item | Value |
|---|---|
| `executor.prepare_tree` | 0 s, measured (serve step) |
| `executor.prepare_chain_searched` | 19 s (the walk of a head without an index), measured (serve step) |
| `executor.prepare_published` | 28 s: 14 earlier elements indexed, chain commit `cc648ff2…`, the commit message's second paragraph names the migration, measured (serve step and the chain commit) |
| `/v1/executor/prepare` | 47 s; the agent waited it out, measured (self-test output) |
| The preflight afterwards | "the Permit chain index holds the 14 earlier element(s), checked", measured |

What it shows, live: the first publication since MIP 1.2as U-199 is the migration, and it indexed the 14 earlier elements of the live
chain; the next search on this head reads the index (six reads for a new Permit on the P3 mock), not a walk. The number of GitHub
calls of these 47 s is not measured live.
