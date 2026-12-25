# Project: editions, OpenSSF standing and CI
Moved from README.md of 47dc614 unchanged; the README links here.

Implements MIP 1.2aw (`spec/mip/riftseal-mip-v1.2aw.md`, which supersedes 1.2av; 1.2as was the first release on
the English base; 1.2ar is the English edition of the Hungarian 1.2aq). The wire identifier in receipts and endpoint messages is `riftseal-mip/1.0`.
The earlier editions (1.2ai–1.2aq) and the review copies (`spec/mip/review/`) are frozen history in Hungarian; from 1.2ar on, the
text is in English.

The OpenSSF Baseline (version 2026-08-28) and OpenSSF Scorecard judge a project's own repository. OSPS-AC-03.01 says that on a direct commit to the primary branch "an enforcement mechanism MUST prevent the change from being applied." and OSPS-BR-06.01 says: "When an official release is created, that release MUST be signed or accounted for in a signed manifest including each asset's cryptographic hashes." Of Scorecard's checks, Branch-Protection says: "This check determines whether a project's default and release branches are protected with GitHub's branch protection or repository rules settings." and Signed-Releases says: "This check tries to determine if the project cryptographically signs release artifacts." This repository's first release is 0.1.0, and this README states no Baseline or Scorecard result for it. For the work repository of a deployment, the `rulesets` step writes and measures the ruleset ([Install a GitHub path solo deployment](install.md#install-a-github-path-solo-deployment)).

CI (`.github/workflows/ci.yml`): a push to `main` and a pull request run Node 24 and Python 3.12; a tag push and a weekly
schedule run the full matrix (Node 22 and 24, Python 3.10 and 3.12). Node 20 is end of life on nodejs.org (its last release 20.20.2, 2026-03-24); the suite no longer runs on it since release-021-1, and since 0.2.1 engines is >=22. Every action is pinned to a commit SHA, with its tag (`v4`,
`v5`) in the line's comment. The swtpm install step has no `continue-on-error`, so a failed install fails the test job instead of
skipping the TPM tests. On Node 24 the test job ends with `npm run fixtures`, `git diff --exit-code` and an empty
`git status --porcelain`, so a generated file that is not its generator's output, or a generated file that is not tracked, fails
the job. `npm test` runs `node --test` with `--test-timeout=600000`
(10 minutes per test: since audit-6 every file a decision rests on is written durably, and on macOS an fsync is an F_FULLFSYNC, about
45 ms a write (audit-7 measured 42.8 ms, the median of 40 writes of `src/durable-file.js`); the longest green test of the Node 24
`npm test` of audit-7, on a Mac, is `test/selftest.test.js` "selftest: provisioned with the software authenticator and a generated
webhook pair" at 88.9 s; a test that holds fails by name after 10 minutes instead of running into the job's limit); every job has a timeout (test 14 minutes, twice its longest green run; e2e and python 5 minutes, room for
the runner-side setup). The test script does not use `--test-force-exit`, because on Node 20 the switch cuts the reported result
short: `test/verifier.test.js` reports between 193 and 208 of its 208 tests with `fail 0` and exit 0 (fewer than 208 in nine of
ten measured runs), and the exit does not need the switch, since the run exits without it. The `test:e2e` script does not use the
switch either. On the push run of `9b821c2` (run 45891968258) the Linux runner once did not exit after the e2e test had printed its
two `measured` lines, and `chrome-headless-shell` was still alive at the runner's cleanup, while six runs on a Mac and a dispatch run
on the runner exited; so the test closes the browser and its servers with a bounded stop (`src/bounded-stop.js`: the browser's own
close, then SIGKILL to its process group after 5 s; each server's connections, then the server, bounded) and fails by name when a
handle is left (e2e-exit-1). The swtpm children have a bounded stop and every file that starts one stops them in an after hook, so a test file whose process
does not exit ends the job at its timeout, not silently. Every test file that starts a server or a child process ends with a bounded
after hook (`test/bounded-after.js`, ci-flake-1): what it opened is closed with a bound, a handle left beyond the baseline fails
the file by name, and as the last resort the file's process exits with 1 after that named failure.
