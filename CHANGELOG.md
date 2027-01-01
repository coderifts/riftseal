# Changelog

This file begins with 0.7.0. The upgrade steps of the earlier releases are in
[docs/operations.md](docs/operations.md).

## 0.8.5

RiftSeal 0.8.5 makes the hook gate and the tool gate something an operator can set up with the repository's own commands and without GitHub, from `init` to a `serve` that starts. Measured in the tests, with child processes and the software authenticator; not with a real Claude Code and not with a hardware key. An anchored receipt is now seen in the log and in the verifier's output, and the items found after review-084 are closed. The output of `riftseal-verify` has two new fields on every receipt, `anchor` and `countersign_time`; the verdicts do not change. `riftseal-provision sign` without an option signs for the gates in a base without GitHub values. The hosted deployment signs, starts and decides as in 0.8.4. MIP 1.2bj records the wording; 1.2bi is that of 0.8.4.

### Added

- gate-store-reattestation-command: `init` of both gates provisions the store and writes its ids into `store-ids.json`; `riftseal-provision store-attest --dir <gate directory>` signs them with the owner key (MIP-CONF-1130 to MIP-CONF-1132). A file that is missing or cannot be read is `E_STORE_IDS`.
- github-free-sign-for-gates: `riftseal-provision sign --gates` signs the policy, the mandate and the history in a base without a GitHub App; `--dir` copies them into a gate's directory; `--hosted` names the hosted signature (MIP-CONF-1133, MIP-CONF-1134). A wrong scope is `E_SIGN_SCOPE`. The mandate is valid for 30 days, and `sign` renews it in the last 7.
- gate-pin-file: `pin.json` in the gate's directory, for `riftseal-verify --pin` (MIP-CONF-1135, MIP-CONF-1136). After an owner-key rotation the pin of the old key is kept beside it.
- hook-serve-alert-output: `riftseal-hook serve` prints its alerts on the error output, as `riftseal-tool serve` does (MIP-CONF-1137).
- anchor-observability: the step `receipt.anchored` and one log line for an anchored receipt (MIP-CONF-1138); `anchor` and `countersign_time` in the output of both verifiers (MIP-CONF-1139).
- gate-approver-env-enroll: `approver.env` of a gate names the two files that `riftseal-approver enroll` reads and writes.

### Fixed

- tool-gate-add-command-without-scope: `riftseal-tool init` and docs/tool-gate.md give `claude mcp add --scope project`.
- python-not-run-without-the-variable: the self-test's `Python not run` names `RIFTSEAL_PYTHON`, and docs/install.md says what it is.
- key-class-sentence-of-the-same-machine-mode: docs/hook-gate.md says that a hardware key on the same machine is `key_class` `A` with `same_machine` true, and what the ceiling of that mode is.
- gate-setup-documentation: docs/hook-gate.md and docs/tool-gate.md name the owner's commands, the authenticator the page asks for, the trust of the page's certificate and its way back, `--same-machine`, the ports beside a hosted deployment, and the two questions for one call with both gates.
- anchored-reading-after-the-permit-end: docs/operations.md says that a reading after the Permit's end is an anchored one and that `anchor_mode` is not read; the README's sentence on the time stamp names the GitHub path.
- two-approvals-are-not-two-persons: docs/approver.md says that `m_of_n` counts credentials, and that the mapping of a credential to a person is evidence of the deployment.
- binding-covers-the-input-and-not-the-file: docs/hook-gate.md and docs/tool-gate.md say that the approval of `./deploy.sh` binds the command line and not the content of the file.
- test-file-limit-on-node-22: Node 22 counts the 600 s of the test script for a whole file, and in one pass of `npm test` three files reached it: `test/github-runtime.test.js`, `test/agent-request.test.js` and `test/git-hook.test.js`. They are now three, two and three files, with the same tests and titles.

### Measured while this release was prepared, without a change

- permit-replay-after-gate-store-loss: a Permit is consumed, the gate's store is deleted, moved away or loses its two files, and the serve is started again inside the Permit's TTL. At the hook, tool, Gitea and deployment gates the serve stops with `E_REATTESTATION_REQUIRED`, and after the owner signed the new store the same Permit is not consumed again (MIP-CONF-1140, MIP-CONF-1141).
- unpinned-tsa-token: a token signed by a key that the policy does not pin is `E_ANCHOR_SOURCE` (MIP-CONF-918). The receipt is read as one without a token: `anchor` is null, `proves` is the same, and the exit is 0 when the rest of the receipt is valid.

### Spec

- MIP 1.2bi is frozen: `spec/mip/riftseal-mip-v1.2bi.md`, sha256 `1f3bc29f02f1db6c06065d115744f86e89173f12db5316ce02c203054802046d`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bi.json`, sha256 `655fa0d4e6d99fd8f7b9fcdf3b7f0635b6234d08e1e10d87787bf9d8b42bedb5`.
- MIP 1.2bj is the edition this release implements: `spec/mip/riftseal-mip-v1.2bj.md`, sha256 `752a9b90247d97dcda3e95e482f95de59d44f1a8970b033dd5c03234223c6cc9`, 357 rules (357 in 1.2bi) and 1035 conformance tests (1023 in 1.2bi). Changed: the wording of MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7, MIP-TOOL-1, MIP-TOOL-7, MIP-DIV-21, MIP-PROTO-43, MIP-PROTO-50 and MIP-VER-29, and the 5.1 table. New: the decisions U-245 and U-246, the tests MIP-CONF-1130 to MIP-CONF-1141 and the error codes `E_STORE_IDS` and `E_SIGN_SCOPE`. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- `enforcement` is `observe` at the hook, tool, Gitea and deployment gates, and their receipts prove at most `decision`.
- A receipt whose approver's key is on the machine of the hook does not meet MIP-SOLO-2. The mode shows in the unsigned `hook.json` and `tool.json`, which the verifier does not read.
- `riftseal-approver enroll` registers hardware security keys with an attestation. There is no command that enrolls a platform authenticator.
- Two approvals are two credentials. Whether they are two persons is not in the mandate, the Permit or the receipt.
- The binding of a tool call covers the tool's input. The content of a file that the input names is not in it.
- After a signature no further agent is approved in the same base, so the workloads of both gates are approved before `sign`. After a new signature the gate's serve is started again.
- After an owner-key rotation the earlier receipts of a gate verify under the kept pin and not under the new one.
- A store directory put back to an earlier copy is not among the losses measured.
- What stays from 0.8.4: no command closes an issuer key, and a Permit of a gate that is not used can be consumed until its TTL ends.
- On the 224 conformance bundles, the JS verifier of 0.8.4 (the v0.8.4 tag) and of 0.8.5 give the same exit code on every bundle, and the output differs in the two new fields alone: 223 outputs, one bundle has no output. The JS and the Python verifier agree on each of them.
- The translators are those of 0.8.4: the policy and the mandate of a hosted deployment are not signed again for them.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A run of the hook gate or the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and real child processes.
- A hardware key, a browser and the approver page together at a gate.
- A hosted deployment, the hook gate and the tool gate running together on one machine.
- Other PreToolUse hooks and plugins of Claude Code beside the gates.
- Another MCP client, and the HTTP transport.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- A run of the Gitea gate against a real Gitea.
- A full disk itself. The tests make the rename of the durable write fail.

### Upgrading from 0.8.4

No signed object has to be made again, and there is no new App permission, no new event and no new setting. `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's `serve` are stopped and started again on the 0.8.5 code, and the MCP client starts its shim again. The JSON of `riftseal-verify` has two new fields, `anchor` and `countersign_time`; a tool that compares it byte for byte or checks it against `schemas/verifier-output.v1.schema.json` takes the new form. In a gate directory made by 0.8.4 the next serve writes `store-ids.json` and `pin.json`. The steps are in the section "Upgrading a deployment to 0.8.5" of `docs/operations.md`.

### Numbers

- JS tests: 2150 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2027-01-01), 2124 in 0.8.4.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2027-01-01), 993 in 0.8.4.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`). The bundles are unchanged, the expected outputs have the two new fields.
- MIP rules: 357 (357 in 0.8.4). MIP conformance tests: 1035, 1031 of them measured by this repository (1023 and 1019 in 0.8.4).
- npm package: 405 files (`npm pack --dry-run`); 400 files in 0.8.4. The new files are `spec/mip/generator/frozen/error-codes-1.2bi.json`, `spec/mip/riftseal-mip-v1.2bj.md`, `src/gate-dir.js`, `src/provision/gate-sign.js` and `src/provision/store-attest.js`.

## 0.8.4

RiftSeal 0.8.4 fixes the findings of the review of 0.8.3 (review-083) and of the review of those fixes (review-084): which key status snapshots the verifier uses, whose signature it takes them with, and what they say against a key. The verifier changes, in JavaScript and in Python alike: MIP-CONF-1106, MIP-CONF-1117 to MIP-CONF-1125, MIP-CONF-1127 and MIP-CONF-1129. A pin that holds a snapshot with an identifier of the old form, `kss-<n>`, gives `E_SNAPSHOT_BEHIND` beside a bundle that has another snapshot under the same name. A snapshot signed by a revoked key is not used. There is no command that closes an issuer key in this release. There is no new command, no new setting and no new rule. MIP 1.2bi records the wording; 1.2bh is that of 0.8.3.

### Fixed

The findings of review-083, by name:

- merge-receipt-alert-depends-on-the-observations-file: the alert follows the store's COMMITTED record and has a mark of its own, `receipt-alerts.json`, so it goes out while `observations.json` cannot be written (MIP-CONF-1104).
- refused-tool-call-can-leave-the-store-attempted: the write of a refusal names the store's record as open, so a stop after it leaves the next start what it needs to write the REJECTED (MIP-CONF-1105).
- pinned-snapshot-chain-outranks-the-bundle-chain: both verifiers order chains of key status snapshots with no common element by their signed time, one identifier with other bytes is `E_SNAPSHOT_BEHIND`, and a revocation in a signed snapshot outside the chain used counts (MIP-CONF-1106).
- api-client-can-miss-the-countersigned-snapshot: `POST /v1/countersign` answers with `key_status_snapshots`, the chain up to the one the countersignature names (MIP-CONF-1107).
- forge-4-keeps-the-merged-after-the-window-sentence: MIP-FORGE-4 speaks of the last reading and of the Permit's end.
- gitea-window-doc-omits-the-permit-end: docs/gitea-gate.md names the Permit's end beside `RIFTSEAL_GITEA_OBSERVE_WINDOW_S`.
- upgrade-note-says-stale-deployment-receipts-are-unpublished: the note of 0.8.3 names `receipt_invalid` at the deployment gate since 0.8.2 and the publication until 0.8.1.
- gitea-last-reading-is-judged-at-its-answer: a reading sent inside the window does not end it, however late its answer comes (MIP-CONF-1114, MIP-CONF-1116).
- key-status-chain-grows-without-bound: the growth of the chain is measured and documented, the behavior is unchanged (MIP-CONF-1113).
- hosted-snapshot-age-measured-on-process-time: the age of a snapshot on the hosted path is counted from its signed time to the trusted time (MIP-CONF-1111).
- countersignature-and-endpoint-ignore-the-permit-ttl: the countersignature follows the TTL of the receipt's Permit, the endpoint the shortest one of the valid Permits (MIP-CONF-1112).
- snapshot-ids-repeat-per-start: the identifier of a key status snapshot has 16 random bytes of the issuer's start (MIP-CONF-1110).
- conf-1100-does-not-measure-the-publication: MIP-CONF-1108 measures the verdict and the publication of a receipt written after a failure.
- conf-1096-does-not-check-the-restarted-gates-alerts: MIP-CONF-1109 counts the alerts of the restarted hook gate.
- concurrent-evaluate-can-overwrite-a-head-record: the later of two evaluations of one head leaves the record it finds as it is (MIP-CONF-1115).

The findings of review-084, by name:

- snapshot-signed-by-a-revoked-key-is-accepted: a key status snapshot whose signer another snapshot gives as revoked or compromised is not used, so a revoked issuer key does not make itself active again; if a revocation or an earlier retirement would be lost with it, no key status is known (MIP-CONF-1117, MIP-CONF-1118).
- pinned-duplicate-snapshot-id-drops-a-revocation: two pinned snapshots with one identifier and other bytes are `E_SNAPSHOT_BEHIND`, in both orders (MIP-CONF-1119).
- presented-duplicate-snapshot-id-depends-on-the-file-order: two presented snapshots with one identifier and other bytes are `E_SNAPSHOT_BEHIND`, in both orders of the files (MIP-CONF-1120).
- retirement-outside-the-used-chain-is-not-counted: the earliest `retired_at` of all the snapshots that are used counts (MIP-CONF-1121).
- pinned-revocation-is-not-read-without-an-evaluated-as-of: a revocation is `REVOKED_KEY` with a `self_asserted` `as_of` and beside `E_ASOF_ANCHOR` too, and a later snapshot does not lift it (MIP-CONF-1122).
- issuer-restart-ends-the-evaluation-of-earlier-anchored-receipts: an anchored receipt is evaluated on the chain that has the snapshot its countersignature names, so a pinned snapshot of a later start does not lower its `proves` (MIP-CONF-1123).
- key-register-state-is-lost-at-a-restart: the documentation says that this release has no command that closes an issuer key; the behavior is unchanged.
- countersignature-for-a-permit-not-held-uses-the-issuer-ttl: the TTL comes from the receipt's `permit_ref` when the issuer does not hold the Permit, at most the issuer's own (MIP-CONF-1126).
- countersign-route-is-opened-by-no-runner: docs/operations.md says that no `serve` command opens `POST /v1/countersign` and where the route is.
- operations-doc-renews-one-second-early: docs/operations.md says "older than half of the TTL".
- cycle-decision-depends-on-the-file-order: a chain that is a cycle is `E_SNAPSHOT_BEHIND`, and branches of one length are ordered by the signed time (MIP-CONF-1124).
- future-dated-snapshot-counts-as-fresh: with an `nts` `as_of` a snapshot dated more than 30 s after it is `E_SNAPSHOT_STALE` (MIP-CONF-1125).

Found while this release was prepared:

- pinned-retirement-not-read-without-an-evaluated-as-of: with an anchored `as_of` a retirement counts also when the bundle has not the snapshot that the countersignature names, so a receipt signed after it is `KEY_RETIRED_AFTER_SIGNING` and exit 1; with a `self_asserted` `as_of` it stays not evaluated, since there is no trusted time to measure it against (MIP-CONF-1127).
- two-heads-of-one-pr-evaluated-at-once: the Gitea gate reads the pull request again after the tree of its head, and a head that a new one has replaced meanwhile ends `superseded`, without a status and without a Permit, whichever of the two trees is read sooner; the gate goes on with the new one (MIP-CONF-1128).
- register-and-revocation-snapshot-signed-by-revoked-key: a key register or a revocation snapshot whose signer a key status snapshot in use gives as revoked or compromised is not used, and the exit is 1 (MIP-CONF-1129).

### Spec

- MIP 1.2bh is frozen: `spec/mip/riftseal-mip-v1.2bh.md`, sha256 `5dfd12ff389703be4e48fa1d42acef007fc286d60fc655e30fc49bf91ec2ecc5`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bh.json`, sha256 `655fa0d4e6d99fd8f7b9fcdf3b7f0635b6234d08e1e10d87787bf9d8b42bedb5`.
- MIP 1.2bi is the edition this release implements: `spec/mip/riftseal-mip-v1.2bi.md`, sha256 `1f3bc29f02f1db6c06065d115744f86e89173f12db5316ce02c203054802046d`, 357 rules (357 in 1.2bh) and 1023 conformance tests (997 in 1.2bh). Changed: the wording of MIP-VER-19, MIP-PROTO-21, MIP-GIT-3, MIP-FORGE-3, MIP-FORGE-4 and MIP-TOOL-5, and the 2.3 row of `POST /v1/countersign`. New: the decisions U-242, U-243 and U-244 and the tests MIP-CONF-1104 to MIP-CONF-1129. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- No command closes an issuer key. The issuer's key register is in the memory of its process, every key in it is active at each start, and no snapshot a `serve` signs gives a key as revoked, compromised or retired. A verifier stops accepting a key of the issuer when the key is taken out of its pin's `issuer_keys`.
- A snapshot, a key register or a revocation snapshot that is left out for its signer is not named by a code of its own; the output names what is missing without it.
- With a `self_asserted` `as_of` a retirement is not evaluated, and the receipt proves at most `request`.
- A `retired_at` or a `compromised_at` that only the key register gives, and no key status snapshot, is read only where the key status is evaluated: not with a `self_asserted` `as_of`, and not when the bundle has not the snapshot that the countersignature names.
- What stays: the gates' bundles carry no consume leaf, so the verifier measures the Permit's window on the receipt's `iat` (U-205). A Permit of the hook, tool, Gitea or deployment gate that is not used can therefore be consumed until its longer TTL ends, and a revocation snapshot may be as old as that TTL. A signed `attempted_at`, which would let the Permit be short again, is left to a later release (U-240).
- A receipt that cannot be written until its Permit has ended, for example on a disk that stays full, still reads as expired: at the hook and tool gates the record stays `receipt_pending` with one alert.
- What is owed after a failed record write is in the serve's memory. A stop while the disk is still full loses it: the record then goes on by what is on the disk.
- The chain of key status snapshots begins again with each start of the issuer's process and has no upper bound; each bundle carries the snapshots from the one its receipt names on.
- On the 224 conformance bundles, the JS verifier of 0.8.3 (the v0.8.3 tag) and of 0.8.4 give the same exit code and the same output on every bundle: 0 differences of 224. The JS and the Python verifier agree on each of them.
- The policy and the mandate are not signed again: the translators are those of 0.8.3.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.
- The test file `test/github-runtime.test.js` runs close to the limit of 600 s that the test script gives a file: two runs on Node 22.23.2 reached it while this release was prepared, and a later one was green in one pass. Run alone it is green.

### Not measured in this release

- A full disk itself. The tests make the rename of the durable write fail.
- A run of the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and a real child process.
- Another MCP client.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- The HTTP transport.
- How the approver page looks in a browser.
- A run of the Gitea gate against a real Gitea.

### Upgrading from 0.8.3

Upgrade every gate and every verifier. No signed object has to be made again, and there is no new App permission, no new event and no new setting. `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's `serve` are stopped and started again on the 0.8.4 code, and the MCP client starts its shim again. A pin that holds a snapshot with an identifier of the old form, `kss-<n>`, is written again with the answer of a fresh `GET /v1/snapshots/key-status`, or the snapshot is taken out of it. Receipts already written whose key a snapshot gives as revoked are read with exit 1. The steps are in the section "Upgrading a deployment to 0.8.4" of `docs/operations.md`.

### Numbers

- JS tests: 2124 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2027-01-01), 2087 in 0.8.3.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2027-01-01), 993 in 0.8.3.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 357 (357 in 0.8.3). MIP conformance tests: 1023, 1019 of them measured by this repository (997 and 993 in 0.8.3).
- npm package: 400 files (`npm pack --dry-run`); 398 files in 0.8.3. The new files are `spec/mip/generator/frozen/error-codes-1.2bh.json` and `spec/mip/riftseal-mip-v1.2bi.md`.

## 0.8.3

RiftSeal 0.8.3 fixes a defect of every release so far: a gate that ran longer than its Permit's TTL wrote receipts that do not verify. It also fixes the findings of the review of 0.8.2 (review-082). There is no new command, no new setting and no new rule. The verifier does not change. MIP 1.2bh records the wording; 1.2bg is frozen.

### Fixed

The defect and the findings of review-082, by name:

- key-status-snapshot-never-refreshed: The issuer made one key status snapshot, at the first receipt or the first `GET /v1/snapshots/key-status` of its process, and named it in every later receipt until the process was stopped. The verifier takes a snapshot at most as old as the Permit's TTL. So a receipt made later than that after the first use was read with exit 1, `E_SNAPSHOT_STALE` and `E_COUNTERSIGN_SIGNER`. Measured on the 0.8.2 code at all five gates, with two receipts of one process whose times are the TTL and 1 s apart: the first is read with exit 0, the second with exit 1. Since when: the snapshot and the verifier's bound are those of 0.1.0, so the defect stands at each gate since it exists: the merge queue since 0.1.0, the deployment gate since 0.5.0, the hook gate since 0.6.0, the Gitea gate since 0.7.0 and the tool gate since 0.8.0. The time after which it shows is the TTL: 300 s at every gate until 0.8.1; in 0.8.2 360 s at the hook gate and 1860 s at the tool gate with the default windows, 3600 s at the Gitea and the deployment gate, 300 s at the merge queue. Effect: the decision, the consumption and the call or merge itself were not affected, and no bad receipt was read as good. The proof is what is missing: at the hook, tool and Gitea gates the record stays `receipt_pending`; at the merge queue and, since 0.8.2, at the deployment gate the receipt is not published (`receipt_invalid`). A receipt already written that way stays as it is. Fix: the issuer appends a new, signed snapshot to its chain when the latest one is older than half of the Permit's TTL, before the receipt and before the countersignature; the hosted endpoint does the same, and the earlier snapshots stay in the chain (U-241). (MIP-CONF-1086 to MIP-CONF-1091, MIP-CONF-1103).
- full-disk-receipt-alert-waits-for-the-disk: the documentation says that the alert of a receipt that is not written goes out once the disk takes writes again; until then the log names the failure (MIP-CONF-1097).
- gitea-merge-inside-the-window-gets-no-receipt: the Gitea gate reads the pull request once more at the window's end, so a merge from inside the window that no event told gets its receipt. The documentation speaks of the observation, not of the merge (MIP-CONF-1092).
- gitea-context-foreign-alert-lost-after-truncated-write: the two marks of a combined status that is not whole are one write (MIP-CONF-1093).
- unsent-call-told-dispatched-when-the-forwarding-mark-fails: the client reads that the call was refused and not sent, the record is refused and the store's record is REJECTED, not RECONCILING (MIP-CONF-1094).
- short-window-refuses-a-policy-with-a-longer-lease-queue: the lower bound of a gate's Permit TTL comes from the loaded policy, not from the defaults (MIP-CONF-1095).
- upgrade-note-overstates-the-first-tick-rejection: the note of 0.8.2 names its condition, a first tick more than 240 s after the issuance.
- deploy-and-merge-queue-unwritten-receipt-without-alert: one `deploy_receipt_failed` and one `merge_receipt_failed` alert per record (MIP-CONF-1100, MIP-CONF-1102).
- gitea-window-alert-speaks-of-a-merge-to-come: the alert says how the pull request ended when the gate knows it (MIP-CONF-1098).
- hook-store-reconciling-may-stay-in-memory: a store RECONCILING whose write failed is written again at the tick (MIP-CONF-1096).
- deploy-pending-file-unreadable-starts-empty: the issuer's `serve` stops with `E_STORE_FILE` naming the file (MIP-CONF-1099).
- boundary-tests-miss-the-permit-end: the two sides of the Permit's end are measured at the five gates (MIP-CONF-1098, MIP-CONF-1101, MIP-CONF-1103).

### Spec

- MIP 1.2bg is frozen: `spec/mip/riftseal-mip-v1.2bg.md`, sha256 `7ddc23b05d462e58a1046baa71583f615696ae05085029b2a8ab80624ea19ae4`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bg.json`, sha256 `734c95703c452f41115d9795068880fcf5e256e570b0a26ad7492c62bdf340f0`.
- MIP 1.2bh is the edition this release implements: `spec/mip/riftseal-mip-v1.2bh.md`, sha256 `5dfd12ff389703be4e48fa1d42acef007fc286d60fc655e30fc49bf91ec2ecc5`, 357 rules (357 in 1.2bg) and 997 conformance tests (979 in 1.2bg). Changed: the wording of MIP-PROTO-21, MIP-GIT-3, MIP-GIT-35, MIP-HOOK-4, MIP-FORGE-4, MIP-TOOL-5 and U-240. New: the decision U-241 and the tests MIP-CONF-1086 to MIP-CONF-1103. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- What stays: the gates' bundles carry no consume leaf, so the verifier measures the Permit's window on the receipt's `iat` (U-205). A Permit of the hook, tool, Gitea or deployment gate that is not used can therefore be consumed until its longer TTL ends, and a revocation snapshot may be as old as that TTL. A signed `attempted_at`, which would let the Permit be short again, is left to a later release (U-240).
- A receipt that cannot be written until its Permit has ended, for example on a disk that stays full, still reads as expired: at the hook and tool gates the record stays `receipt_pending` with one alert.
- What is owed after a failed record write is in the serve's memory. A stop while the disk is still full loses it: the record then goes on by what is on the disk.
- Finding of review-082 that stays: concurrent-evaluate-can-overwrite-a-head-record.
- The chain of key status snapshots begins again with each start of the issuer's process, as before; each bundle carries the snapshots it names.
- A client of the issuer's API that builds its own bundle reads the key status snapshot after its countersignature, since the countersignature may name a newer one.
- On the 224 conformance bundles, the JS verifier of 0.8.2 (the v0.8.2 tag) and of 0.8.3 give the same exit code and the same output on every bundle: 0 differences of 224. The files of the JS and of the Python verifier are byte for byte those of 0.8.2.
- The policy and the mandate are not signed again: the translators are those of 0.8.2.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A full disk itself. The tests make the rename of the durable write fail.
- A run of the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and a real child process.
- Another MCP client.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- The HTTP transport.
- How the approver page looks in a browser.
- A run of the Gitea gate against a real Gitea.

### Upgrading from 0.8.2

Upgrade every gate. No signed object has to be made again, and there is no new App permission, no new event and no new setting. `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's `serve` are stopped and started again on the 0.8.3 code, and the MCP client starts its shim again. A receipt that was already written with a stale snapshot stays as it is. The steps are in the section "Upgrading a deployment to 0.8.3" of `docs/operations.md`.

### Numbers

- JS tests: 2087 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2026-12-31), 2068 in 0.8.2.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2026-12-31), 993 in 0.8.2.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 357 (357 in 0.8.2). MIP conformance tests: 997, 993 of them measured by this repository (979 and 975 in 0.8.2).
- npm package: 398 files (`npm pack --dry-run`); 396 files in 0.8.2. The new files are `spec/mip/generator/frozen/error-codes-1.2bg.json` and `spec/mip/riftseal-mip-v1.2bh.md`.

## 0.8.2

RiftSeal 0.8.2 fixes the findings of the review of 0.8.1 (review-081): what a failed record write leaves at each gate, and the 330 s limit on the receipt of four of the five gates. There is no new command and no new rule. The verifier does not change. MIP 1.2bg records the wording; 1.2bf is frozen.

### Fixed

The findings of review-081, by name, and the window:

- receipt-window: At the hook, tool, Gitea and deployment gates a receipt made more than 330 s after its Permit was issued no longer reads as expired as long as it is made inside the gate's own window: the Permit now lives for that window and 60 s, at most 3600 s, where 0.8.1 gave it 300 s. The hook gate takes `RIFTSEAL_HOOK_WAIT_S`, the tool gate `RIFTSEAL_TOOL_RESPONSE_WAIT_S`, each at most 3540; the Permit of the Gitea gate and of the deployment gate lives 3600 s. At the Gitea gate a pull request that ends later than `RIFTSEAL_GITEA_OBSERVE_WINDOW_S` after the issuance has no receipt and one `gitea_receipt_window` alert; at the deployment gate an approved callback that GitHub has not taken 60 s before the Permit's end is `rejected` with one alert. The merge queue is the exception: its Permit stays 300 s and `RIFTSEAL_GITHUB_OBSERVE_WINDOW_S` does not change, because the hosted path is reached over the network, where an unused Permit is to be short, and a late merge is handled there: one seen more than 330 s after the issuance is COMMITTED, and its receipt is `receipt_invalid` and not published, as in 0.8.1. (U-240, MIP-CONF-1078 to MIP-CONF-1082).
- gitea-success-status-reposted-after-failed-write: a status `success` that has its 201 is not sent again when the write after it fails; the tick writes the record (MIP-CONF-1068).
- gitea-approved-permit-lost-after-failed-write: the Permit, the refusal and the consuming mark stay in the memory and the tick goes on with them. A Permit is not consumed before its record is on the disk (MIP-CONF-1069).
- gitea-head-lost-after-failed-first-write: a head whose first write failed is pending in the memory and decided after the tick's write (MIP-CONF-1070).
- gitea-foreign-creator-lost-after-failed-write: the alert goes out and the receipt names the foreign creator, also after a stop before that write (MIP-CONF-1071).
- gitea-tick-stops-at-first-failed-write: a record whose step fails does not end the tick for the others (MIP-CONF-1072).
- gitea-push-observation-becomes-poll: a merge seen by a push stays `push` in the receipt (MIP-CONF-1073).
- hook-and-deploy-records-change-before-the-write: the hook gate and the deployment gate use the same owed records as the other two (MIP-CONF-1067, MIP-CONF-1074, MIP-CONF-1075).
- second-alert-after-stop-with-owed-end: an alert goes out after the write that marks it, so after a stop in between the restart's alert is the only one (MIP-CONF-1076).
- deploy-gate-publishes-an-expired-receipt: a receipt the verifier does not read with exit 0 is not published; the record is `receipt_invalid` with one `deploy_receipt_invalid` alert (MIP-CONF-1077).
- client-lines-ignored-while-stopping: a `tools/call` that comes while the tool gate stops gets a result that names the stop, and a cancel is heard (MIP-CONF-1083).
- held-client-told-commit-failed-when-record-write-failed: the text names which of the two writes failed.
- server-line-with-id-only-passes: a server line with an id and neither a result nor an error is dropped and named in the log (MIP-CONF-1084).
- env-file-stat-error-not-e-env: any error of reading the environment file's mode is `E_ENV` (MIP-CONF-1085).
- session-id-value-in-log-and-record: MIP-TOOL-7 and U-239 name every place where the seconds of the two windows stand.
- docs-check-start-list-inexact: `docs/tool-gate.md` names the environment file of mode 0400.
- conf-1058-no-pending-decision, conf-1061-store-files-not-measured: the two tests have a pending decision and the store's files.
- Found while this release was reviewed: a store record whose own write failed is written again before a status or a callback goes out for it; a head superseded while the Gitea gate read the inventory is not consumed; a stop tries the owed writes once more.

### Spec

- MIP 1.2bf is frozen: `spec/mip/riftseal-mip-v1.2bf.md`, sha256 `b8c2651c44e4bbea3ba410b9c5b67ed973155dec63aced1ad5f98af5cc2f3615`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bf.json`, sha256 `734c95703c452f41115d9795068880fcf5e256e570b0a26ad7492c62bdf340f0`.
- MIP 1.2bg is the edition this release implements: `spec/mip/riftseal-mip-v1.2bg.md`, sha256 `7ddc23b05d462e58a1046baa71583f615696ae05085029b2a8ab80624ea19ae4`, 357 rules (357 in 1.2bf) and 979 conformance tests (960 in 1.2bf). Changed: the wording of MIP-GIT-34, MIP-GIT-35, MIP-HOOK-4, MIP-HOOK-5, MIP-FORGE-4, MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7 and U-239. New: the decision U-240 and the tests MIP-CONF-1067 to MIP-CONF-1085. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- What stays: the gates' bundles carry no consume leaf, so the verifier measures the Permit's window on the receipt's `iat` (U-205). A Permit of the hook, tool, Gitea or deployment gate that is not used can therefore be consumed until its longer TTL ends, and a revocation snapshot may be as old as that TTL. A signed `attempted_at`, which would let the Permit be short again, is left to a later release (U-240).
- A receipt that cannot be written until its Permit has ended, for example on a disk that stays full, still reads as expired: at the hook and tool gates the record stays `receipt_pending` with one alert.
- What is owed after a failed record write is in the serve's memory. A stop while the disk is still full loses it: the record then goes on by what is on the disk.
- Findings of review-081 that stay: permit-consumed-after-short-hold, stop-during-consumption-leaves-call-unanswered, server-request-with-null-member-dropped, check-false-fail-beside-running-serve and directory-fsync-failure-leaves-disk-ahead.
- On the 224 conformance bundles, the JS verifier of 0.8.1 (the v0.8.1 tag) and of 0.8.2 give the same exit code and the same output on every bundle: 0 differences of 224. The files of the Python verifier are byte for byte those of 0.8.1.
- The policy and the mandate are not signed again: the translators are those of 0.8.1.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A full disk itself. The tests make the rename of the durable write fail.
- A run of the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and a real child process.
- Another MCP client.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- The HTTP transport.
- How the approver page looks in a browser.
- A run of the Gitea gate against a real Gitea.

### Upgrading from 0.8.1

No signed object has to be made again, and there is no new App permission and no new event. `RIFTSEAL_HOOK_WAIT_S` and `RIFTSEAL_TOOL_RESPONSE_WAIT_S` are at most 3540: a serve with a larger value does not start. `RIFTSEAL_GITEA_OBSERVE_WINDOW_S` is new and optional. `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's `serve` are stopped and started again on the 0.8.2 code, and the MCP client starts its shim again. A deployment whose approved callback was not taken before the upgrade is `rejected` at the first tick that comes more than 240 s after its Permit was issued, since that Permit is one of 300 s. The steps are in the section "Upgrading a deployment to 0.8.2" of `docs/operations.md`.

### Numbers

- JS tests: 2068 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2026-12-30), 2048 in 0.8.1.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2026-12-30), 993 in 0.8.1.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 357 (357 in 0.8.1). MIP conformance tests: 979, 975 of them measured by this repository (960 and 956 in 0.8.1).
- npm package: 396 files (`npm pack --dry-run`); 393 files in 0.8.1. The new files are `spec/mip/generator/frozen/error-codes-1.2bf.json`, `spec/mip/riftseal-mip-v1.2bg.md` and `src/owed-records.js`.

## 0.8.1

RiftSeal 0.8.1 fixes the findings of the review of 0.8.0 (review-080), nearly all of them in the MCP tool gate. There is no new command and no new rule. The verifiers' outputs on the conformance bundles are unchanged. MIP 1.2bf records the wording; 1.2be is frozen.

### Fixed

The findings of review-080, by name:

- failed-write-loses-answer-and-alert: a record changes only with its durable write. When that write fails, the client gets its answer and the one alert goes out all the same, the connection and the server end after the client's end of input, no later Permit is consumed for a refused call, and the next tick writes what is missing (MIP-TOOL-5, MIP-CONF-1055).
- cancelled-line-skips-the-checks: a notification with an id is refused with `E_MCP_FRAME` and does not reach the server, so the server cannot answer under the id of an open call; the client's statement of tasks is taken out of every line that goes on, a cancel included (MIP-TOOL-8, MIP-CONF-1056).
- second-alert-on-late-write-error: an error of the write that is known only after the record is RECONCILING raises no second alert and does not change the outcome (MIP-CONF-1057).
- connection-accepted-while-stopping: a serve that is stopping takes no new connection and no new call; a connection that is there and has not said hello is ended with the reason `stopping` (MIP-CONF-1058).
- error-null-recorded-as-error: a response with an `error` of null and a `result` has the outcome `ok` and the digest of the result (MIP-CONF-1059).
- response-digest-silently-null: a response without a JCS form has `response_digest_reason` beside the null digest, in `tool.json` and on the record, and the log names it (MIP-CONF-1060).
- client-answered-before-committed: when the store's COMMITTED cannot be written, the client waits until the tick wrote it. At the end of the response window or of the connection it reads that the result is unknown (MIP-TOOL-4, MIP-CONF-1061).
- gate-results-not-held: the gate's own results count for the 8 MiB limit, so a client that calls and does not read them is not read either (MIP-CONF-1062).
- control-character-line-ends-connection: a long line of control characters is answered with `E_MCP_JSON` and the connection goes on (MIP-CONF-1063).
- overlong-id-truncated-into-domain: a session id or a tool use id above 256 characters is not cut; the call gets a domain of the gate (MIP-TOOL-2, MIP-CONF-1064).
- nonstring-method-server-line-passes: a line of the server that is neither a request, a notification nor a response is dropped and named in the log (MIP-CONF-1065).
- session-id-value-in-log-and-record: MIP-TOOL-7 and the docs state that the value of `CLAUDE_CODE_SESSION_ID` stands in the record, in `tool.json` and in the log (U-239, MIP-CONF-1066). The behavior was already that.
- check-pass-is-not-start: step (i) of `riftseal-tool check` reads the store's `counter.json` too, and `docs/tool-gate.md` lists the states in which a serve stops although every step is PASS.
- env-file-mode-only-checked-by-check: `riftseal-tool serve` does not start with an environment file of a mode wider than 0600 (`E_ENV`).
- details-close-at-every-poll: the approver page keeps the details an approver opened, for every gate.
- busy-client-defers-the-permit: after a hold a Permit waits one second for the lines that waited, however many new ones come.
- mip-pin-default-layer-comments: the outdated comments on the pins of the earlier editions are corrected.

### Spec

- MIP 1.2be is frozen: `spec/mip/riftseal-mip-v1.2be.md`, sha256 `81f289f5dbc9006d66537a032bde11d9e80bd461f0afad2ee98700b537eec96d`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2be.json`, sha256 `1dba6cc9d3fb7de36c09fbe31490bbccfb01c245e4b7812cf0fd1c1eeb4807b7`.
- MIP 1.2bf is the edition this release implements: `spec/mip/riftseal-mip-v1.2bf.md`, sha256 `b8c2651c44e4bbea3ba410b9c5b67ed973155dec63aced1ad5f98af5cc2f3615`, 357 rules (357 in 1.2be) and 960 conformance tests (948 in 1.2be). Changed: the wording of MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7 and MIP-TOOL-8. New: the decision U-239 and the tests MIP-CONF-1055 to MIP-CONF-1066. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- A receipt is made when its outcome is there. When that is more than 330 s after the Permit was issued, the verifier does not accept the receipt and the record stays `receipt_pending`: at the tool gate a server that answers later, at the Gitea gate a pull request that ends later. 0.8.0 does the same; this release does not change it.
- What is owed after a failed record write is in the serve's memory. A stop before the next tick loses it: the record then ends by the rules for a stop, with an alert of its own.
- Findings of review-080 that stay: pending-file-only-grows, grandchild-output-unheld, spawn-emfile-may-end-the-service, unsafe-integers-rounded and changelog-not-packed.
- On the 224 conformance bundles, the JS verifier of 0.8.0 (the v0.8.0 tag) and of 0.8.1 give the same exit code, the same output bytes and the same reasons on every bundle, so do the Python verifiers of the two releases, and so do the JS and the Python verifier of 0.8.1: 0 differences of 224 in each of the three pairs.
- No signed object changes: the digests of the twelve translators of 0.8.0 are the same in 0.8.1.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A run of the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and a real child process.
- Another MCP client.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- The HTTP transport.
- How the approver page looks in a browser: its style sheet, its text nodes and its open details are tested, not a picture.
- A run of the Gitea gate against a real Gitea.

### Upgrading from 0.8.0

No signed object changes, and there is no new App permission and no new event. `riftseal-tool serve` and `riftseal-approver serve` are stopped and started again on the 0.8.1 code, the MCP client starts its shim again, and an open approver page is loaded again. The environment file of the tool gate is 0600 before the start (`chmod 600 <file>`). The Gitea gate shares the changed record store, so `riftseal-gitea serve` is started again too. The steps are in the section "Upgrading a deployment to 0.8.1" of `docs/operations.md`.

### Numbers

- JS tests: 2048 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2026-12-30), 2033 in 0.8.0.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2026-12-30), 993 in 0.8.0.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 357 (357 in 0.8.0). MIP conformance tests: 960, 956 of them measured by this repository (948 and 944 in 0.8.0).
- npm package: 393 files, 3384184 bytes packed, 12257874 bytes unpacked (`npm pack --dry-run` with the version 0.8.1); 391 files in 0.8.0. The new files are `spec/mip/riftseal-mip-v1.2bf.md` and `spec/mip/generator/frozen/error-codes-1.2be.json`.

## 0.8.0

RiftSeal 0.8.0 adds the MCP tool gate: a RiftSeal decision in front of a `tools/call` of an MCP client to a stdio MCP server. It also closes the notes of review-070 on the Gitea gate. The verifiers' outputs on the conformance bundles are unchanged. MIP 1.2be records the changes; 1.2bd is frozen.

### Added

- The MCP tool gate, with its own issuer, store and consumption point `cp-tool-1`. The client starts the gate's shim in the place of the server, the gate starts the real server, and a `tools/call` reaches it only after the approvers decided on the call and the gate consumed the Permit (MIP-TOOL-1 to MIP-TOOL-8 in section 6.3 of MIP 1.2be). It speaks the modern protocol era (2026-07-28) and the legacy one (2025-11-25). The setup is in `docs/tool-gate.md`.
- The command `riftseal-tool`: `init` makes the gate's directory, `serve` runs the gate, `check` states PASS or FAIL for each of nine steps, and `shim` is the process the client starts in the place of the server.
- The translator mcp/1, which renders the server's command, arguments and working directory, the era, the tool's name and every argument for the approvers; the decision and response windows, the cancel, the restart, and `tool.json` beside each receipt (MIP-CONF-1027 to MIP-CONF-1045).
- The MCP tasks extension does not pass: a `tasks/` request is refused with -32601, and the tasks capability is taken out of the server's answers and out of the client's own statement (U-238, MIP-CONF-1050, MIP-CONF-1054).
- When one side has more than 8 MiB it has not read, the gate stops reading the other side until that is drained. A Permit waits while lines of the client are unread, since a cancel may be among them, and a client held for 300 s is disconnected (MIP-TOOL-4, MIP-CONF-1051).
- The approver page keeps the white space of what it shows and wraps long values, for every gate (MIP-XLT-16, MIP-CONF-1049).
- The hook gate and the tool gate on the same call: neither sees the other's record, so one tool call has two decisions, two Permits and two receipts (MIP-CONF-1053).
- What the tool gate's receipt proves: `enforcement` is `observe` and the receipt proves at most `decision`. It is verifiable without contacting the vendor or the operator, with the operator's published keys (MIP-TOOL-6). The server's response is the server's own statement. The gate writes its digest into the unsigned `tool.json`; the tool's effect is not observed.

### Fixed

The notes of review-070, by name:

- pending-status-not-resent: a `pending` commit status that Gitea did not take is sent again at every tick until its 201, the decision or the window's end (MIP-FORGE-4, MIP-CONF-1046).
- combined-status-single-page: the combined status is read over its pages, and a read that ends below `total_count` is named on the record and in the log (MIP-FORGE-7, MIP-CONF-1047).
- forgejo-only-signature: a delivery signed with `X-Forgejo-Signature` alone is refused (MIP-FORGE-3, MIP-CONF-1024).
- push-whitelist-deploy-keys-comment: the code comment states that the field `push_whitelist_deploy_keys` is not read; a deploy key that may write is counted as a writer whatever the field says.
- forge-4-committed-branch: MIP-FORGE-4 states that a COMMITTED store record after a stop is a finished one, without a second status and without a `failure`; the behavior was already that (MIP-CONF-1048).
- mip-pin-stays-1.2bc: the outdated comment on the MIP pin is corrected.
- hook-gate-md-1.2bc: `docs/hook-gate.md` names the current edition.
- generator-readme: `spec/mip/generator/README.md` is named in the package's file list.

### Spec

- MIP 1.2bd is frozen: `spec/mip/riftseal-mip-v1.2bd.md`, sha256 `0e054701bb9937876739bbeae6938dcbdba860771fe193c349a68641b9c7ff6a`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bd.json`, sha256 `235c4c89aecabc9e43c7b99d64f9cf04063e78f3e3ab34f5a1008a98ef02de34`.
- MIP 1.2be is the edition this release implements: `spec/mip/riftseal-mip-v1.2be.md`, sha256 `81f289f5dbc9006d66537a032bde11d9e80bd461f0afad2ee98700b537eec96d`, 357 rules (349 in 1.2bd) and 948 conformance tests (920 in 1.2bd). New: the area TOOL, the decisions U-233 to U-238 and the tests MIP-CONF-1027 to MIP-CONF-1054. The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- Only `tools/call` is gated. Every other message passes on in its order, except `tasks/` requests, which are refused, and the gate states nothing of an input that reaches the server that way.
- The server is named by its command line, not by its code (U-234).
- The gate does not stand in the way of a server started without it. In this release the shim runs under the uid of the serve, so the client can read the server's configuration, and the serve warns of it at each connection (MIP-TOOL-7).
- Stdio servers only: Streamable HTTP is not covered.
- On the 224 conformance bundles, the JS verifier of 0.7.0 (the v0.7.0 tag) and of 0.8.0 give the same exit code, the same output bytes and the same reasons on every bundle, so do the Python verifiers of the two releases, and so do the JS and the Python verifier of 0.8.0: 0 differences of 224 in each of the three pairs.
- The policy and the mandate of the git, deploy and hook targets are not signed again: the digests of the eleven translators of 0.7.0 are the same in 0.8.0; mcp/1 is new.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A run of the tool gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and a real child process.
- Another MCP client.
- A shim under another uid than the serve's.
- The MCP tasks extension: what gating it would take is not known here.
- The HTTP transport.
- How the approver page looks in a browser: its style sheet and its text nodes are tested, not a picture.
- A run of the Gitea gate against a real Gitea.

### Upgrading from 0.7.0

No signed object changes for the git, deploy and hook targets, and there is no new App permission and no new event. The issuer's Permit and activation modules, the approver page and the Gitea gate changed, so `serve`, `riftseal-approver serve` and `riftseal-gitea serve` are stopped and started again on the 0.8.0 code.

The tool gate is optional. It needs its own mandate (`scope.workloads` with `spiffe://riftseal.com/workload/tool-gate`, and mcp/1 on the translator list) and its own approver instance. The steps are in the section "Upgrading a deployment to 0.8.0" of `docs/operations.md` and in `docs/tool-gate.md`.

### Numbers

- JS tests: 2033 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2026-12-30), 2002 in 0.7.0.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2026-12-30), 993 in 0.7.0.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 357 (349 in 0.7.0). MIP conformance tests: 948, 944 of them measured by this repository (920 and 916 in 0.7.0).
- npm package: 391 files, 3158826 bytes packed, 11404024 bytes unpacked (`npm pack --dry-run` with the version 0.8.0); 376 files in 0.7.0. The new files are `bin/riftseal-tool.js`, the ten under `src/tool/`, `src/xlt/mcp.js`, `docs/tool-gate.md`, `spec/mip/riftseal-mip-v1.2be.md` and `spec/mip/generator/frozen/error-codes-1.2bd.json`.

## 0.7.0

RiftSeal 0.7.0 adds the Gitea gate: a RiftSeal decision behind a required commit status of a Gitea repository's protected branch. It also fixes the four notes of the 0.6.1 review on the hook gate. The verifiers' outputs on the conformance bundles are unchanged. MIP 1.2bd records the changes; 1.2bc is frozen.

### Added

- The Gitea gate, `riftseal-gitea init|serve|check`, with its own issuer, store and consumption point `cp-gitea-1`: the protected branch requires the status context `riftseal`, and the gate writes it `success` only after the approvers decided on the pull request's head and the gate consumed the Permit (MIP-FORGE-1 to MIP-FORGE-8 in section 6.2 of MIP 1.2bd, the decisions U-230, U-231 and U-232, the tests MIP-CONF-1007 to MIP-CONF-1026, of which 1007 to 1010 are the hook gate's fixes below). The setup and the Gitea side are in `docs/gitea-gate.md`.
- What the Gitea gate's receipt proves: `enforcement` is `observe` and it proves at most `decision`; the merge is observed, not consumed. The receipt is verifiable without contacting the vendor or the operator, with the operator's published keys (MIP-FORGE-6).
- What goes around the Gitea gate: the repository admins merge without the status unless `block_admin_merge_override` is true, and with `enable_bypass_allowlist` the users and teams of the bypass allowlist merge without it; the receipt counts them as writers. The status context is not bound to an identity: whoever may write commit statuses on the repository writes `riftseal` too, so the gate reads its status back and names its creator (MIP-FORGE-5 to MIP-FORGE-7, U-230).
- The Gitea gate is measured against a mock of the Gitea API; a run against a real Gitea is not measured in this release.
- The bin entries `riftseal-hook` and `riftseal-gitea`, beside `riftseal-verify`.
- The script `npm run test:gitea-live`: the test of the Gitea side against a server of yours, which is SKIP without `RIFTSEAL_GITEA_URL`, `RIFTSEAL_GITEA_TOKEN` and `RIFTSEAL_GITEA_TLS_KEY`. It runs in a clone of the repository; the npm package does not carry the tests.

### Fixed

The four notes of review-061, all in the hook gate:

- One `riftseal-hook serve` runs per hook directory: a second one on the same directory stops, naming the process that holds `hook-serve.pid`, and starts nothing (MIP-HOOK-4, MIP-CONF-1007).
- After a stop, the service's `#resume` refuses a consuming record whose store record is not ATTEMPTED, with one `hook_rejected` alert, instead of leaving it with a log line (MIP-HOOK-4, MIP-CONF-1008).
- `riftseal-hook check` (b) binds the command's first word to node's absolute path, or a path to the same file; a relative word or another program is a FAIL (MIP-HOOK-5, MIP-CONF-1009).
- The service closes a connection whose request line has not ended within the window + 60 s (MIP-HOOK-4, MIP-CONF-1010).

### Spec

- MIP 1.2bc is frozen: `spec/mip/riftseal-mip-v1.2bc.md`, sha256 `4aefee6708f58625ca473235c63bebddfcf6d8d3b20e95ec4b5d3a1b0a95b32b`; its error code annex is `spec/mip/generator/frozen/error-codes-1.2bc.json`, sha256 `e788bf3a4754cc2f02a62f08b75994ddb268aeedd37e241def5edbaf0eb15c2b`.
- MIP 1.2bd is the edition this release implements: `spec/mip/riftseal-mip-v1.2bd.md`, sha256 `0e054701bb9937876739bbeae6938dcbdba860771fe193c349a68641b9c7ff6a`, 349 rules (341 in 1.2bc). The 2.1 field table stays 1.2av and the wire identifier stays `riftseal-mip/1.0`.

### Boundaries

- On the 224 conformance bundles, the JS verifier of 0.6.1 (the v0.6.1 tag) and of 0.7.0 give the same exit code, the same output bytes and the same reasons on every bundle, so do the Python verifiers of the two releases, and so do the JS and the Python verifier of 0.7.0: 0 differences of 224 in each of the three pairs. The verifiers did not change.
- The policy and the mandate of the git, deploy and hook targets are not signed again: the ten translator modules and hook/1 are byte for byte those of 0.6.1, so the digests the mandate pins are the same.
- The interop profile src/anchor/interop-tsa.js is still not shipped in the npm package.

### Not measured in this release

- A run against a real Gitea.
- The Forgejo API, and the GitLab path.
- Whether `Repository.id` stays the same after a rename or a transfer (U-232).
- Whether a second status POST on the same sha and context writes over the first.
- The token scopes that the reads of branch_protections, hooks and teams need.

### Upgrading from 0.6.1

No signed object changes for the git, deploy and hook targets, there is no new App permission and no new event, and the hosted runtime did not change. The hook gate's runner changed, so the 0.6.1 `riftseal-hook serve` is stopped and started again on the 0.7.0 code, and `riftseal-hook check` is run with the node that the settings entry names.

The Gitea gate is optional. It needs its own mandate (`scope.repo` the Gitea repository URL, `scope.branch` the protected branch, `scope.workloads` with the gitea-gate workload `spiffe://riftseal.com/workload/gitea-gate`, and git/3 on the translator list) and its own approver instance. The steps are in the section "Upgrading a deployment to 0.7.0" of `docs/operations.md` and in `docs/gitea-gate.md`.

### Numbers

- JS tests: 2002 (`npm test`, Node 24.12.0 and Node 22.23.2, the run of 2026-12-30), 1979 in 0.6.1.
- Python tests: 993 (`pytest python/tests`, Python 3.12, the run of 2026-12-30), 993 in 0.6.1.
- Verifier bundles: 224 (`conformance/bundles/`), bundle files: 4 (`conformance/bundle-files/`), sidecar vectors: 8 files (`conformance/sidecar/`), all unchanged.
- MIP rules: 349 (341 in 0.6.1). MIP conformance tests: 920, 916 of them measured by this repository (900 and 896 in 0.6.1).
- npm package: 376 files, 2902805 bytes packed, 10438105 bytes unpacked (`npm pack --dry-run` with the version 0.7.0); 363 files in 0.6.1. The new files are the nine of the Gitea gate (`bin/riftseal-gitea.js` and eight under `src/forge/`), `docs/gitea-gate.md`, `spec/mip/riftseal-mip-v1.2bd.md`, `spec/mip/generator/frozen/error-codes-1.2bc.json` and `spec/mip/generator/README.md`.
