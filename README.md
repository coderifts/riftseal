# RiftSeal

**Status:** 0.8.4. Implements MIP 1.2bi (`spec/mip/riftseal-mip-v1.2bi.md`, 2.1 field table 1.2av); the wire identifier is `riftseal-mip/1.0`. Website: https://riftseal.com. Edition history: [docs/project.md](docs/project.md).

RiftSeal gives each approved change from a coding agent a signed receipt: evidence of the approval and the permission behind it,
an audit trail that anyone can verify offline with the operator's published keys, without asking the agent's vendor or the
operator, whichever agent made the change.
RiftSeal is the reference implementation of the MIP, a profile for authorizing one side effect of an automated agent and
proving afterwards what was authorized. An executor seals the intended effect into an EffectPackage; the issuer signs a Permit
for one binding of that package only after the approvals, mandate and policy the MIP requires (MIP-PROTO-5, MIP-OBJ-18); a
consumption point consumes the Permit at most once (MIP-PROTO-9, MIP-PROTO-11); the executor writes a signed receipt of what it
observed (MIP-OBJ-39); and two independent verifiers, JavaScript and Python, judge that receipt offline with byte-identical
output (MIP-VER-25). How much a receipt proves is capped by what was measured (MIP-VER-16); see
[What it does NOT prove](#what-it-does-not-prove).

On GitHub the receipt writer stands behind two gates, named: the merge queue, where the hosted check on the merge group consumes the Permit of a merge, and an environment's deployment protection rule, where a waiting workflow job goes on only after the Permit of its deployment is consumed ([The deployment gate](docs/operations.md#the-deployment-gate)). A merge on GitHub is one effect among several. The git hook run by you, the MCP and HTTP broker and the DB adapter are
consumption points of the same chain of mandate, Permit and consumption.
On the developer's machine the Claude Code hook gate can refuse a tool call before it runs. The hook
exits 0 with no output, which the hooks page describes as no decision to report: the call goes on through
Claude Code's own permission flow, and the gate never prints permissionDecision allow. Its receipt proves
the decision and not the effect; the developer can turn the hook off ([The Claude Code hook
gate](docs/hook-gate.md)). In this release live receipt writers stand behind the GitHub path and the hook
gate (`riftseal-hook serve`); the receipts of the git hook, the broker and the DB adapter are written by
the test worlds; the table in
[Run the issuer and an executor locally](docs/local.md#run-the-issuer-and-an-executor-locally) names each one and the test that runs it. The
entry mode is the software authenticator, `key_class` B, the labelled weaker mode: its approvals are not a second hardware key,
and the receipt says so, since the `substitutes` of its `solo` descriptor then omit `second_hardware_key`. The strict mode is the
solo profile with two enrolled hardware keys, `key_class` A ([The solo approver](docs/approver.md#the-solo-approver)).

On a Gitea server the Gitea gate stands behind a required commit status: the protected branch requires
the status context `riftseal`, and the gate writes it `success` only after the approvers decided on the
pull request's head and the gate consumed the Permit. Its receipt is `enforcement: observe` and proves at
most the decision; the merge is observed, not consumed. The receipt is verifiable without contacting the
vendor or the operator, with the operator's published keys. The status context is not bound to an
identity, so the gate reads its status back and names its creator. The repository admins merge without
the status unless `block_admin_merge_override` is set, and the users and teams of the bypass allowlist
merge without it; the receipt counts them as writers ([The Gitea gate](docs/gitea-gate.md)). The gate was
measured against a mock of the Gitea API; a run against a real Gitea is not measured in this release.

In front of a stdio MCP server the MCP tool gate stands as the server the client starts: it carries every
message but a `tools/call`, which goes to the real server only after the approvers decided on the call as
the gate renders it and the gate consumed the Permit. Its receipt is `enforcement: observe` and proves at
most the decision; the server's response is the server's own statement, and the tool's effect is not
observed. The receipt is verifiable without contacting the vendor or the operator, with the operator's
published keys. The server is named by its command line, not by its code. Requests of the MCP tasks
extension are refused, and Streamable HTTP is not covered ([The MCP tool gate](docs/tool-gate.md)). The
gate was measured against a mock and a child process of the tests; a run with a real Claude Code is not
measured.

The package's commands: `riftseal-verify` (the verifier), `riftseal-hook` (the Claude Code hook gate),
`riftseal-gitea` (the Gitea gate) and `riftseal-tool` (the MCP tool gate).

## What is open

Everything in this repository: the MIP and its generator (`spec/mip/`), the issuer, the executor-side consumption points and
adapters, both verifiers, the conformance bundles and vectors, the schemas and the test suite, under the Apache License 2.0
(`LICENSE`). The keys under `conformance/keys/` are published test material, not secrets.

The project's own OpenSSF Baseline and Scorecard standing: [docs/project.md](docs/project.md).

## Verify a receipt (3 commands)

The repository `github.com/coderifts/riftseal` is public from the 0.1.0 release.

```
npm install -g riftseal
riftseal-verify --bundle "$(npm root -g)/riftseal/conformance/bundles/valid.v1" --trust-bundle-pin   # JS, Node 22+
```

From a clone of the repository: the `python/` directory is in the clone, not in the npm package.

```
git clone https://github.com/coderifts/riftseal && cd riftseal
node bin/riftseal-verify.js --bundle conformance/bundles/valid.v1 --trust-bundle-pin                # JS, Node 22+
python -m pip install -e python/ && riftseal-verify --bundle conformance/bundles/valid.v1 --trust-bundle-pin   # Python 3.10+
node bin/riftseal-verify.js --bundle conformance/bundles/valid-request.v1 --trust-bundle-pin --sidecar conformance/sidecar/valid.sidecar.cose   # with an evidence sidecar
```

The conformance bundles are published test material, so these commands judge them with their own `pin.json`; for a real
receipt the `--pin` is your pin.

Both print the section 5.1 output as JCS (RFC 8785) to standard output (or to `--out <file>`) and exit with 0 (VALID),
1 (INVALID), 2 (MALFORMED or UNKNOWN_PROFILE_VERSION, also a usage error) or 3 (`as_of` missing). The JS verifier has no
runtime dependency; the Python verifier depends only on `cryptography`. Neither makes a network call or fetches a key: the
inputs and the pin material (`pin.json`) are the whole world it judges. `--help` lists the options for loose input files.
`--sidecar <sidecar.cose>` adds a receipt's evidence sidecar beside the bundle (MIP-VER-34): the output then carries the
non-verdict `sidecar` field, and the verdict and the exit code stay the bundle's.
Every failure that is not a verdict is exit 2, never 1: a usage error, an input or an `--out` file that cannot be read or written
(the output file is written whole or not at all), and an internal error, each named in one stderr line with nothing on standard
output; exit 1 is the INVALID verdict alone.

A bundle verdict names its pin, one per run (MIP-DEF-21, MIP 1.2at U-203). With `--pin <pin.json>` every field of that file
decides (`spec_version`, `owner_keys`, `issuer_keys`, `recovery_keys`, `mandate_history`, `key_status_snapshots`,
`log_checkpoints`) and the bundle's own `pin.json` is not read for the verdict. Only `--trust-bundle-pin` judges with the
bundle's `pin.json`; with neither switch the run is a usage error (exit 2). The 5.1 output does not carry the pin source; one
line on standard error does:

```
riftseal-verify: pin: configured, sha256 <the --pin file>; bundle pin sha256 <the bundle's pin.json>; compared: same trust-root keys
riftseal-verify: pin: bundle, trusted by --trust-bundle-pin, bundle pin sha256 <…>; log_completeness and freshness rest on the bundle's own pin
```

The comparison covers the trust root, `spec_version`, `owner_keys`, `issuer_keys` and `recovery_keys`, by kid and key material,
not by the JSON text. It says `other trust-root keys` when a key field differs, `other spec_version only` when the keys are the
same and only `spec_version` differs or is absent on one side, and `bundle pin: none` when the bundle has no `pin.json`. When a
`--pin` verdict is INVALID and a key field differs, every reason ends with a sentence naming both sides' kids. No signed object
binds the pin, so the comparison is between the two pin files. A VALID under the bundle's own pin means the bundle is
self-consistent, not that it is genuine: whoever made the bundle also made that pin. And a run configured with an old pin sees
old receipts as valid, genuine ones and, after a leak of a key that pin trusts, forged ones alike.

## Public receipts

The pin is
`https://raw.githubusercontent.com/coderifts/demo-permits/refs/heads/main/riftseal-base-2-pin.json`, and a receipt is
`https://raw.githubusercontent.com/coderifts/demo-permits/refs/heads/coderifts/receipts/receipts/<jti>/bundle.cbor`.
The second public
receipt, beside `4d2d5fd9` (the self-test receipt of the [live deployment section](docs/live-deployment.md#measured-on-a-live-deployment-2026-12-07)), is jti `0c939fc9b7b24b11ce36f0516c3f0e35` of
2026-12-11: `receipt_seq` 1, its `previous_receipt_core_digest` beginning `4747e6b0`, and the verifier judged ten signed inputs,
the nine signed elements of its bundle and the pin's mandate history: exit 0 under this pin, `receipt_verdict` `SIGNATURE_VALID`,
`proves` `decision` (the two receipt fields from the published bundle's receipt payload; the verifier output
`docs/reports/receipt-0c939fc9-verify-2026-12-12.json` and the self-test run, `docs/reports/selftest-2026-12-11.txt`).
The receipt ref and the index: [docs/operations.md](docs/operations.md).

## Numbers

| | |
|---|---|
| MIP rules | 357 (`spec/mip/riftseal-mip-v1.2bj.md`, the rule rows, identifier and keyword, of sections 1–12.0, 13, 14; not the tests and the trace of 12.1–12.9) |
| MIP conformance tests (CONF) | 1033 (`docs/reports/conf-coverage.md`) |
| CONF tests measured by this repository | 1029 (`docs/reports/conf-coverage.md`) |
| Verifier bundles | 224 (`conformance/bundles/`) |
| Bundle files | 4 (`conformance/bundle-files/`) |
| JS tests | 2138 (`npm test`, the run of 2027-01-01, gate-provision-1, Node 24; a run count, not generated) |
| Python tests | 993 (`pytest python/tests`, the run of 2027-01-01, gate-provision-1; a run count, not generated) |

## What it does NOT prove

A verified receipt is evidence about one sealed effect, judged offline against the MIP. Its strength is capped by what was measured. The list holds two kinds: caps that follow from a normative MIP rule, each naming its rule, and the profile's own stated limits, which name no rule. The `proves` value in the verifier output (section
5.1) is the receipt's claim after the ceiling has been applied; nothing in this list is ever raised by a receipt field.

- **No more than the row allows.** The `proves` ceiling comes from a fixed nine-row table (MIP-VER-16). An `observe` receipt
  proves at most `decision` (row 1). A request dispatched to a non-atomic target, or a successful atomic write without a signed
  statement from a trusted resource server, proves at most `request` (rows 3 and 7). A receipt whose own `proves` is above its row's ceiling is judged `MALFORMED` (MIP-OBJ-38),
  and so is one that claims a stronger `assurance_level` or `enforcement` than the registered store measured (MIP-OBJ-43).
- **No resource transition without a trusted server.** `proves: resource_transition` needs a signed statement from a resource
  server the owner's policy names as trusted (MIP-DEF-18) and a valid anchor (MIP-VER-16 row 6). The verifier checks that
  signature offline and fetches nothing. On a PostgreSQL target no such statement source exists today, so a DB write proves at
  most `request`, even over the pinned TLS connection (MIP-DB-12, MIP-DB-15).
- **No complete effect without every condition.** `proves: complete_effect` needs the resource-transition conditions plus an
  `atomic_on_write` target, modelled propagation, closed egress and an anchor, all at once (MIP-VER-17).
- **The outcome is the executor's observation.** `outcome` records what the executor observed (MIP-OBJ-39). It is not a
  provider's account of what happened.
- **No claim outside the closed list.** A receipt asserts assurance only through the eleven codes of the closed `claims` enum,
  each tied to a field or piece of evidence (MIP-OBJ-41). The enum has no code for the residual risks the MIP names, so no
  receipt can claim protection against them. For example:
  - a compromised or lying issuer (MIP-DIV-20, MIP-DIV-22);
  - compromise of the owner's root keys (MIP-DIV-21);
  - a compromised owner recovery key: with one owner its holder introduces any owner key with a `compromise` key change, and the
    verifier accepts it, since the pinned recovery key is the root of that step (MIP-DEF-22, MIP-OBJ-46, MIP-DIV-21). Replacing
    the recovery key is not a key change but a new pin, and a pin without `recovery_keys` has the same path. A new pin stops the
    holder only at the verifiers configured with it; every verifier whose configured pin still holds the leaked key accepts the
    holder's owner key, and verification under that old pin attests genuine old receipts and forged ones with the same fidelity.
    Whether the holder also gets a Permit depends on the issuer, which the verifier does not see. Offline, from one bundle, an
    in-band replacement would need a successor written into the pin before the leak (pre-rotation) or the issuer's
    countersignature as a witness, which would make the issuer the arbiter of owner authority (against MIP-OBJ-44); neither is
    in this release (MIP 1.2at U-203);
  - both NTS time sources lying in the same direction (MIP-DIV-13);
  - an executor that controls both its store and the send, backdating `attempted_at` (MIP-DIV-12). With a consume leaf in the
    bundle the Permit window verdict depends on `attempted_at`, which the executor writes (MIP 1.2at U-205);
  - the canary timing side channel (MIP-DIV-16);
  - a double effect on a provider that signs nothing, after a REJECTED binding's Permit has expired (MIP-DIV-18).
- **Deployment properties are asserted, not measured.** Five obligations sit outside the code and have no conformance test:
  - no personal data in the receipt core (MIP-SEAL-27);
  - personal-data detection for the harness log (MIP-PROTO-47);
  - no session-mode pooler in front of a DB target (MIP-DB-16);
  - the solo substitute key off the agent's machine (MIP-SOLO-2);
  - the approver app outside the agent's session (MIP-SOLO-11).

  A receipt does not show that a deployment kept them.
- **The approver page against the same OS user.** The integrity of the approver page's display against an agent running as the
  same OS user is not proven; what the hardware key still gives is the physical touch, so there is no silent self-approval. What
  a signer sees is the attack surface of an approval; NCC Group's analysis of the Bybit hack says: "The attack compromised the transaction approval process by altering what Bybit's signers saw when approving a cold wallet transaction, causing them to unknowingly authorize an transaction that resulted in a loss of funds."
- **The approver sees the paths, not the code.** On a merge the approval page shows the git translator's render: the binding's
  two lines and every changed path with its kind (render-hardening-1, U-212), not the contents of the files. The Source track is in
  SLSA v1.2 (slsa.dev/spec/v1.2/source-requirements); the SLSA v1.0 specification page does not name it. The v1.2 source requirements say: "The primary purpose of the SLSA Source track is to provide producers and consumers with increasing levels of trust in the source code they produce and consume."
  The v1.2 example controls say under Informed Review: "The reviewer MUST be presented with a full, meaningful content diff between the proposed revision and the previously reviewed revision."
  The git render is a list of paths, not that diff. OWASP's ASI02 (Top 10 for Agentic Applications 2026) says: "Display a pre-execution plan or dry-run diff before final approval"
  and the issue slsa-framework/source-tool#450, open with no reply when read on 2026-11-29, is titled "REVIEW_ENFORCED shows the gate was configured, not that the final revision was approved".
- **The path scope is the issuer's, not the receipt's.** The receipt does not carry the path check and the verifier does not
  repeat it (see the path scope in [docs/install.md](docs/install.md#install-a-github-path-solo-deployment)), so a verified receipt does not show that the changed paths were inside the mandate's scope.
- **The published test keys make VALID bundles.** The keys under `conformance/keys/` are published, and the conformance bundles
  signed with them are VALID under `--trust-bundle-pin` (`test/cli.test.js`); anyone holding those keys can make such a bundle.
  A VALID under the bundle's own pin is not evidence of origin ([Verify a receipt](#verify-a-receipt-3-commands)).
- **`--as-of` is the caller's.** The verifier judges the time windows at `as_of`; `--as-of <unix>:<source>` overrides the bundle's
  `as-of.json`, and the output's `as_of` is the one given, not the bundle's (`test/cli.test.js`).
- **A render shown is not a render read.** The Technology Radar of Thoughtworks put human-in-the-loop theater in its Caution ring
  on 2026-11-04 (thoughtworks.com/radar/techniques/human-in-the-loop-theater): "Human-in-the-loop theater is keeping a human in an agent's loop as an empty approval step rather than a real check."
  "The human approves actions, prompts or diffs they can't realistically evaluate." "The approval step functions as an accountability sink" and "no one truly owns the decision."
  Cecilia Geraldo writes in The harness is a product (Thoughtworks, 2026-11-04): "An agent acting on someone's behalf needs a clear answer to whose permissions it's using, what it may do without asking and what evidence is left behind."
  Chris Ford's Macro trends in the tech industry, November 2026 (Thoughtworks) names as the failure mode to watch for "unread code that everyone believes was reviewed."
  The phrase approval fatigue occurs 12 times on Anthropic's How we built Claude Code auto mode and 4 times on its How we contain
  Claude across products; the first says: "Over time that leads to approval fatigue, where people stop paying close attention to what they're approving."
  Section 13.9 (Approver Fatigue) of draft-schrock-ep-authorization-receipts-13 says that "rubber-stamping is the empirical failure mode of every human-in-the-loop control under volume".
  The OWASP Top 10 for LLM Applications 2025 names LLM06:2025 Excessive Agency: "Excessive Agency is the vulnerability that enables damaging actions to be performed in response to unexpected, ambiguous or manipulated outputs from an LLM, regardless of what is causing the LLM to malfunction."
  The OWASP Agentic Security Research Initiative (V1, December 2024) lists the task "Analyse the feasibility of human-in-the-loop interventions in critical systems and how to scale in multi-agent settings."
  and its Agentic AI Threats and Mitigations (version 1.1, December 2025) names T10: "Overwhelming Human-in-the-Loop (HITL) occurs when attackers exploit human oversight dependencies in multi-agent AI systems, overwhelming users with excessive intervention requests, decision fatigue, or cognitive overload."
  The render shows what the approver decides on; whether the approver reads it is not something this product can measure.
- **The operator is not a witness against itself.** The operator who runs the issuer, the executor and the store holds every
  key in play except the approvers' keys and the owner's, so a receipt is the operator's own attestation until an outside party
  witnesses it, and this release has no such witness (an RFC 3161 time stamp, on the GitHub path when the owner's policy names a TSA,
  dates the signature of a receipt; it does not witness the effect). The time stamp is a token of the RFC 3161 Time-Stamp Protocol; the TSA is an `anchor_sources`
  entry (`kind: tsa`) of the owner's policy with a pinned key, and the verifier checks the token's signature against that key. The
  TSA certificate chain, the ESSCertIDv2 of RFC 5816 ("ESSCertIDv2 Update for RFC 3161") and `id-kp-timeStamping` are not checked
  in this release (`src/anchor-tsa.js`). ETSI EN 319 421 V1.3.1 (2025-07) defines a time-stamp as "data in electronic form which binds other electronic data to a particular time establishing evidence that these data existed at that time" and sets conditional requirements for the case "If a time-stamp is declared by the TSA to be a qualified electronic time-stamp as per Regulation (EU) No 910/2014".
  Which TSA a deployment uses is configuration; whether it is a qualified trust service provider's (QTSP) is the owner's choice,
  and since the certificate chain is not checked, this release does not tell a qualified time stamp from another.
- **An active key is the issuer's statement.** This release has no command that closes an issuer key, so a
  key status snapshot that gives a key as active does not show that the key has not leaked (`SECURITY.md`).
- **Policy and mandate are not a wall against the operator.** The policy and the mandate decide what the issuer issues; they do
  not stop the operator who runs the issuer.
- **Two verifiers prove parity, not correctness.** The byte-identical output of the JavaScript and the Python verifier proves
  that the two agree; it does not prove that the profile itself is right, and a gap that both share is not caught.
- **Not the build platform.** A receipt does not prove the integrity of the platform that built the code or ran the executor. In
  OpenSSF's words on the Mini Shai-Hulud attack: "A signed artifact is not necessarily a trustworthy one."
  In the requirements table of SLSA v1.0 the requirement "Provenance is Unforgeable" belongs to Build L3: "Provenance MUST be strongly resistant to forgery by tenants."
  A receipt is not SLSA build provenance and names no SLSA level. The OWASP GenAI exploit roundup for Q3 2026 says: "Valid build provenance or attestation alone is not proof that an artifact is safe."
  NIST SP 800-218 (SSDF version 1.1) keeps the release and the build as practices of their own: PS.2 "Provide a Mechanism for Verifying Software Release Integrity", PS.3 "Archive and Protect Each Software Release" and PW.6 "Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security".
  A receipt is evidence about one effect, not about a release or a build.
- **The `solo` descriptor is information, not a verdict.** In the solo profile the receipt may name the substitutes used. That
  field comes from the issuer's deployment configuration, and the verifier only checks its enum and passes it through
  (MIP-SOLO-8, MIP-VER-29).

## Documentation

- [docs/install.md](docs/install.md): the three facts up front, the steps that install a GitHub path solo deployment, in order, and its self-test.
- [docs/approver.md](docs/approver.md): the solo approver, its enrollment and approval pages, and the install list of the self-test and the GitHub path service.
- [docs/local.md](docs/local.md): the conformance suite and the issuer and executors run locally in the test worlds.
- [docs/hook-gate.md](docs/hook-gate.md): the Claude Code hook gate: its setup with `riftseal-hook init`,
  the path, the window and the settings entry, what its receipt proves and what it does not, Code Mode,
  its boundaries and `riftseal-hook check`.
- [docs/gitea-gate.md](docs/gitea-gate.md): the Gitea gate: what its receipt proves and what it does not,
  its setup with `riftseal-gitea init`, the Gitea side (the branch protection, the bot's token, the
  webhook), a local Gitea for a trial, after a stop, and what is not measured.
- [docs/tool-gate.md](docs/tool-gate.md): the MCP tool gate: what it gates and what it does not, its
  ceiling, the binding, the windows, the operator's steps with `riftseal-tool init` and `riftseal-tool
  check`, the hook gate beside it, and what is not measured.
- [docs/operations.md](docs/operations.md): the deployment obligations, the Permit chain index, the receipt ref, the objects a refused publication leaves and the deployment gate.
- [docs/live-deployment.md](docs/live-deployment.md): the measurements of the live solo deployment of 2026-12-07.
- [docs/comparisons.md](docs/comparisons.md): RiftSeal next to a platform approval, gittuf, ASU, and the EMILIA Protocol and Permission Protocol.
- [docs/project.md](docs/project.md): the MIP edition history, the OpenSSF Baseline and Scorecard paragraph, and the CI paragraph.
- [docs/reports/](https://github.com/coderifts/riftseal/tree/main/docs/reports): the generated coverage reports and the recorded runs the documentation cites.
- [docs/roadmap/mip-12au-backlog.md](https://github.com/coderifts/riftseal/blob/main/docs/roadmap/mip-12au-backlog.md): the MIP 1.2au backlog.
- [SECURITY.md](SECURITY.md): how to report a vulnerability, the scope, and the stated limits of the profile.
- [spec/mip/riftseal-mip-v1.2bj.md](spec/mip/riftseal-mip-v1.2bj.md): MIP 1.2bj, the edition of the unreleased changes.
- [spec/mip/riftseal-mip-v1.2bi.md](spec/mip/riftseal-mip-v1.2bi.md): MIP 1.2bi, the edition of 0.8.4.
- [spec/mip/riftseal-mip-v1.2bh.md](spec/mip/riftseal-mip-v1.2bh.md): MIP 1.2bh, the edition of 0.8.3.
- [spec/mip/riftseal-mip-v1.2bg.md](spec/mip/riftseal-mip-v1.2bg.md): MIP 1.2bg, the edition of 0.8.2.
- [spec/mip/riftseal-mip-v1.2bf.md](spec/mip/riftseal-mip-v1.2bf.md): MIP 1.2bf, the edition of 0.8.1.
- [spec/mip/riftseal-mip-v1.2be.md](spec/mip/riftseal-mip-v1.2be.md): MIP 1.2be, the edition of 0.8.0.
- [spec/mip/riftseal-mip-v1.2bd.md](spec/mip/riftseal-mip-v1.2bd.md): MIP 1.2bd, the edition of 0.7.0.
- [spec/mip/riftseal-mip-v1.2bc.md](spec/mip/riftseal-mip-v1.2bc.md): MIP 1.2bc, the edition of 0.6.1.
- [spec/mip/riftseal-mip-v1.2bb.md](spec/mip/riftseal-mip-v1.2bb.md): MIP 1.2bb, the edition of 0.6.0.
- [spec/mip/riftseal-mip-v1.2ba.md](spec/mip/riftseal-mip-v1.2ba.md): MIP 1.2ba, the edition of 0.5.1.
- [spec/mip/riftseal-mip-v1.2az.md](spec/mip/riftseal-mip-v1.2az.md): MIP 1.2az, the edition of 0.5.0.
- [spec/mip/riftseal-mip-v1.2ay.md](spec/mip/riftseal-mip-v1.2ay.md): MIP 1.2ay, the edition of 0.4.1.
- [spec/mip/riftseal-mip-v1.2ax.md](spec/mip/riftseal-mip-v1.2ax.md): MIP 1.2ax, the edition of 0.4.0.
- [spec/mip/riftseal-mip-v1.2aw.md](spec/mip/riftseal-mip-v1.2aw.md): MIP 1.2aw, the edition of 0.3.0 and 0.3.1.
- [spec/mip/riftseal-mip-v1.2av.md](spec/mip/riftseal-mip-v1.2av.md): MIP 1.2av, the edition of 0.2.0 and 0.2.1.
- [spec/mip/riftseal-mip-v1.2au.md](spec/mip/riftseal-mip-v1.2au.md): MIP 1.2au, the edition of 0.1.2.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, the scope, and what is a stated limit of the profile rather than a defect.

## License

Apache License 2.0; see [LICENSE](LICENSE).
