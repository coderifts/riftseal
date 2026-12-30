# Changelog

This file begins with 0.7.0. The upgrade steps of the earlier releases are in
[docs/operations.md](docs/operations.md).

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
