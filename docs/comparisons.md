# RiftSeal next to other approaches
Moved from README.md of 47dc614 unchanged; the README links here.

## Next to a platform approval

Claude Approvals, part of Anthropic's Claude Ship launch of November 2026, is a required check with a policy that asks people for
approval. Its documentation (read 2026-12-11) says:
"If you use GitHub auto-merge or a merge queue with a policy that doesn't require a person's approval, a change can merge without anyone acting."
(approvals-github-rules) With seats 0, "a pull request can merge without any human review, whether a person or a bot wrote it."
(approvals). If you allow any source, "GitHub accepts a check named" (approvals-setup) Claude Approvals from elsewhere. The same
documentation says: "Approvals is in public beta for Claude organizations on" Team and Enterprise plans (the plan names are the
link text of that sentence), "It works on github.com, including GitHub Enterprise Cloud." (approvals) and
"GitHub can count Claude's approving review as one approval." (approvals-github-rules)
The policy reference (https://code.claude.com/docs/en/approvals-policy.md, read 2026-12-11) says:
"An approval can count when an account with write access gives it in a GitHub review or an" @claude approve comment (the page
links the command), "the author can fill one seat without approving", and when a set's from list includes Claude and every
applicable verdict says approves, "Approvals can count Claude toward that set" and the "check can then pass without human review."
In RiftSeal an approval is an enrolled key's signature over the digest of the rendered content, the approving credential is not the
writing process's, and the receipt can be verified outside the platform.

Anthropic's Review and monitor agent sessions (https://platform.claude.com/docs/en/managed-agents/secure-deployment-monitoring,
read 2026-12-11, beta) says:
"An offline reviewer is a job you run, separate from the sessions it reviews, that reads each session's events after they are written.",
"Long sessions have too many events for a person to read, so the job has Claude read them.", Session history:
"Kept until you delete the session." and "Verify the signature on each delivery." There the review
runs after the events are written, the operator deletes the record, and the signature binds the webhook delivery. Here the
approval stands before the effect, and the evidence, the receipt, is written at the effect and stands on an append-only branch,
its content signed by the executor's key and its link the digest of that content; a deletion by the operator shows as a missing
link of the chain, but this release does not prove completeness (`log_completeness` unproven).

Two vendors have published measurements of approval prompts and limits of automatic review. Anthropic's How we built Claude Code auto mode (2026-03-25) says of manual prompts: "in practice users accept 93% of them anyway." (anthropic.com/research/claude-code-auto-mode), and its How we contain Claude across products (2026-05-25) says: "Our telemetry showed users approved roughly 93% of permission prompts." and "any probabilistic defense has a non-zero miss rate." (anthropic.com/research/how-we-contain-claude). OpenAI's Auto-review of agent actions without synchronous human oversight (2026-04-30) says that it does not expect this class of system to become a deterministic source of assurance, "it should not be understood as a mechanism for protecting against model scheming.", and that auto-review is not to be treated as an assurance of security (openai.com/safety-alignment/auto-review)

RiftSeal is not a policy over who approves. It is an issuer that signs a Permit for one sealed tree only after the approvals the
owner's signed mandate names, a check the merge queue consumes once, and a receipt two verifiers judge offline. The required
`riftseal` check is bound to the deployment's check App by its App ID: the ruleset names the App, the rulesets step writes it that
way and the preflight measures it, so a check with that name from another source does not satisfy the ruleset. The approvals are
assertions of enrolled keys over the rendered change, not a comment or a review; the pull request's author is the executor PR App,
which holds no approver key, measured live on 2026-11-22. OWASP's State of Agentic AI Security and Governance (version 2.01,
June 2026) says: "Branch protection rules and required-reviewer policies must be enforced at the repository layer, not at the agent's configuration"
and the `riftseal` check's ruleset is written by the deployment's inventory App, not by the agent. A Permit names the parent it
was requested on: when the merge group's base has moved, the required check, run by your deployment, refuses it (`diff_mismatch`, MIP-CONF-676), and the new
base needs a new package and a new Permit. OWASP's Securing Agentic Applications V2 (6.4.3) says: "An approval is only as fresh as the input it was computed against."
What a receipt does not prove is the list in [What it does NOT prove](../README.md#what-it-does-not-prove), and this section adds nothing to it.

## Next to an in-repo signed policy: gittuf

gittuf keeps the security policy of a repository in the repository itself and has changes signed against it with thresholds. Its
documentation says: "gittuf policy metadata is stored in the repository." (design) and "Each rule can also be configured to specify the minimum number of approvals required to satisfy the rule." (gittuf.dev) Verification is open to every reader of the
repository: "any developer who can read from the repository can use the gittuf tool to verify the policies were followed for the repository's changes." (design) It is licensed Apache-2.0 (the GitHub API's license field), and "gittuf is an incubating project at the" OpenSSF (gittuf.dev). On the four documentation pages read on 2026-11-28 (gittuf.dev, policy, global-rules, design) the
words agent, single-use, one-time, nonce and replay do not occur; that is a count over those pages, not a statement about gittuf.
Read on 2026-12-01, its latest release in the GitHub API is v0.18.0, published 2026-11-12, and gittuf.dev says: "gittuf is currently in beta."
Its design document (`docs/design-document.md` in the repository; the term reference state log is not on the four gittuf.dev pages read) says: "when verifying changes in the repository, a workflow may only verify specific references rather than all state updates in the reference state log"
and "For a change to a branch, `ToTargetID` pre-computes the Git merge tree resulting from the change being approved."
Its list of gaps names Code Review Tool Attestations as gap 6, whose page says: "Using code review tools or apps reintroduces single points of trust to gittuf verification."

What RiftSeal adds is measured in its tests. The consuming check activates a Permit once in the merge queue, and the same Permit
on another pull request is refused as consumed. The mandate is the agent's: a Permit request from a workload outside its
`scope.workloads` is refused (`E_MANDATE_SCOPE`). The receipt states the transition the executor observed, not only the signed
intent. The required `riftseal` check counts only from the deployment's check App, bound by its App ID.

## Next to an approval-binding prototype: ASU

The arXiv paper 2610.21063 (submitted 15 Oct 2026) presents ASU. Its abstract says: "An audit of ten agent runtimes finds no third-party verifiable approval record, no flood limits where measurable, and post-approval argument changes in four of eight runtimes with measurable binding." and "Tamarin proves its binding, single-use and key-level non-repudiation properties under three stated hypotheses (53 lemmas)." and that "the trusted card cuts forged-narration attack success from 0.54 to 0.03" (arXiv 2610.21063, abstract). The abstract page's Comments line gives the code and data at github.com/Sports-Vision-Inc/agent-step-up and names no journal or conference. Read on 2026-11-28, the GitHub API's repository object has a null license field, 0 stars and 0 forks, and was last pushed on 2026-10-15T00:49:45Z. In the main branch README of that repository the words merge, pull request and GitHub (capitalised) do not occur; that is a count over that README, not a statement about the project.

What RiftSeal adds is measured in its tests. The approval record can be checked by a third party: the receipt bundle stands on the `coderifts/receipts` ref of the Permit repository, and two offline verifiers judge it with byte-identical output. The approval is bound to one merge: the Permit names the tree and the parent it covers, a merge result with another tree or a moved parent is refused, the merge queue consumes the Permit once, and the same Permit on another pull request is refused as consumed. The approval is a WebAuthn assertion of an enrolled key over the rendered change, in the solo profile a hardware key's ([The solo approver](approver.md#the-solo-approver)), and the rendering is the owner-pinned translator's, not a model's narration. RiftSeal is licensed under the Apache License 2.0 (`LICENSE`).

## Next to a merge receipt: EMILIA Protocol and Permission Protocol

Two other projects sign a receipt around a merge. The EMILIA Protocol's merge gate says: "The Action does not claim one-time receipt consumption." (its merge gate README) and its receipts draft says: "A receipt is evidence, not authorization."
(draft-schrock-ep-authorization-receipts-13) Permission Protocol's deploy gate says: "mode=deploy always redeems the receipt so one approval ships once." (its action.yml) and its receipt specification says: "It proves authorization. It does not prove that the action ran, that it succeeded, or that the decision was wise." (receipt-spec SPEC.md)

By the same measure: RiftSeal consumes the Permit's jti once, at the consumption point's store, before the effect (MIP-PROTO-9,
MIP-PROTO-11); a second use of the same Permit is refused. It observes the effect and writes what it observed into the receipt
(MIP-OBJ-39). What the receipt does not prove is the list in [What it does NOT prove](../README.md#what-it-does-not-prove).

## Measured comparisons, December 2026

Each entry below was read from the named repository or page on the stated date, with file and line
references in the measurement reports. A claim about RiftSeal refers to the 0.1.1 release (tag v0.1.1).
Where another project is ahead of RiftSeal today, the entry says so.

### Verfy (github.com/verfy-dev/verfy, commit 643309de, read 2026-12-20)

Verfy signs one tool-call receipt per call, format verfy.receipt/1 (verfy-cli/src/verfy/receipts.py:24).
Ed25519 covers the canonical JSON without the sig field: a salted SHA-256 of the arguments, the verdict,
a policy hash and the previous receipt hash (receipts.py:182-186, :206-212). The salt stays in the key
file on the machine, so a third party cannot recompute the argument hash. A passkey proof binds a
WebAuthn challenge to the approval id, that argument hash and approve or reject (passkeys.py:47-49);
the proof carries its own public key and the module states that this does not tie the key to a person
(passkeys.py:13-14). The required count is 1 or 2, and check_ledger scores proofs without comparing
their number to required (passkeys.py:29, :248-275). The pre-tool hook runs under the same account as
the tool and can deny the call before it runs (hook.py:1-14). SCITT export writes a COSE_Sign1 with the
same key and does not register it; an RFC 3161 timestamp covers the ledger head (scitt.py, tsa.py).
Verifiers in Python, Go, Rust and JavaScript live in one repository under one author, with shared
vectors of 4 receipts, 2 canonical cases and 4 proofs.

What RiftSeal does differently: the approver's WebAuthn assertion is bound to the display digest and
the tree digest, both recomputable by a third party from the bundle; the verifier enforces m-of-n from
the mandate; the approver runs in a separate process from the writer; the trust root is the operator's
published pin with its mandate history; the receipt is reproduced by two independent verifiers against
203 golden bundles.

Where Verfy is ahead today: its hook denies a call before it runs. RiftSeal does not stop the agent's
command; its hosted check can refuse the merge afterwards, and its receipts state enforcement: observe in
0.1.1. Verfy also timestamps its ledger head with an RFC 3161 authority; RiftSeal's hosted path carries
no timestamp token yet.

### Pipelock (github.com/pipelab-org/pipelock, commit 31e2135f, read 2026-12-20)

Pipelock signs a mediated proxy decision. In the v1 record Ed25519 covers SHA-256 of the canonical
JSON: action type, target text, verdict, policy hash and chain fields (internal/receipt/receipt.go:46-62,
canonical.go:27-89). The signed fields carry no body, argument, diff or tree digest
(internal/receipt/action.go:117-219; v3 registry_generated.go:432-470). A source-span match_hash is an
HMAC of a redacted match and the verifiers do not recompute it (registry.go:435-464). The proxy loads
the private key from a file and forwards the request itself (internal/proxy/proxy.go:2255-2274,
:2365-2371). There is no passkey and no approval threshold in the action receipt. VerifyWithKey rejects
a signer key other than the expected one (receipt.go:102-105); the independent command checks an anchor
bundle against a pinned Rekor log key (cmd/pipelock-verifier/independent.go:45-83). With enforcement on,
a block verdict stops the body (intercept.go:1802-1807). Verifiers exist in Go, Rust, TypeScript and
Python with shared test data (5 genesis vectors, 23 lifecycle vectors, 18 recorder hashes). The
project's own appraisal lists what it never asserts: efficacy, absence of bypass, complete mediation,
policy correctness, key non-compromise
(sdk/verifiers/python/src/pipelock_aarp_verify/appraise.py:97-110). Published prices on 2026-12-20:
Community free, Founding Pro 49 USD a month, Assess 999 USD a year with static mappings to seven
frameworks, Enterprise from 5,000 USD for 60 days.

What RiftSeal does differently: a human approves content, not a mediator's own decision; the approval
is bound to what the approver saw and to the tree; the approver is not the process that performs the
effect; the verifier needs no key carried in the record.

Where Pipelock is ahead today: enforcement on the request path, an anchor bundle checked against a pinned
log key, and four verifier languages. RiftSeal does not stop the request or the command; its hosted check
can refuse the merge, its receipts state enforcement: observe, the hosted path emits no timestamp token,
and the chain head in the verifier's pin is planned, not shipped.

### mcp-guard (github.com/permission-protocol/mcp-guard, commit 6639c6b9, read 2026-12-21)

mcp-guard records every final decision on an MCP tool call as an Ed25519-signed receipt in the
Permission Protocol jcs_v2 format, appended to pp-receipts.jsonl; arguments are bound only by an
inputHash and never stored (README.md:262-264). The guard refuses to start without a signing key
(src/cli.ts:165-172). A held call is released by a receipt that a named person signed, verified offline
against keys pinned in the package, and redeemed once (README.md:35, :243). Without a cloud section the
approver is the local operator named by the --operator flag, by default the OS user name, through a
local approval UI on 127.0.0.1 (README.md:228, src/approval-server.ts:49-54).

What RiftSeal does differently: the approver proves presence with a WebAuthn assertion rather than a
name on the command line; the signed object binds the rendered content and the tree, not an input hash
alone; the subject is a change to a repository rather than a tool call.

Where mcp-guard is ahead today: it holds the tool call itself until the signed release arrives.
RiftSeal's hosted check refuses a second use of a Permit, but its software store does not attest, so its
receipts state enforcement: observe.

### Delimit (delimit.ai, pages read 2026-12-21)

Delimit's pricing page sells "Signed merge receipts" in a 10 USD a month tier. The documented object is
a merge_attestation signed locally with HMAC-SHA256 under a per-install key at
~/.delimit/wrap-hmac.key (docs/attestations). The same page states that the key is not public and that
the receipts "do not establish correctness, security, audit completion, or human approval". Public
verification is offered for two other objects: a Sigstore keyless attestation of an OpenAPI report from
the GitHub Action, and an Ed25519 release receipt for Delimit's own releases.

The difference is in kind: a receipt that only the key holder can check is a local log entry;
RiftSeal's receipt is checked by anyone with the operator's published keys and binds a human approval
to content.

### termaxa (github.com/termaxa/termaxa, commit c0e07d26, read 2026-12-21)

termaxa is a shell-level gate for coding agents. A policy takes effect only after a person records its
SHA-256 fingerprint with termaxa accept, and the floor refuses accept and init to an agent
(README.md:247, src/init.rs:2963-3041, src/policy.rs:1311-1336). Release 0.29.0 fixed four
high-severity advisories of one class, each a way for a shell line to reach a guarded file past the
gate: archive extraction (GHSA-q6jp-r94r-69vg), git environment variables (GHSA-69rp-2q9c-249m), cd
inside an always-run group (GHSA-p5mw-j5r2-65pm) and paths spelled through parameter expansion
(GHSA-8c4x-xfmq-hxcw).

The relation to RiftSeal: the person-accepted fingerprint is the same idea as the operator's pin. The
advisory class shows what a gate that interprets the agent's command line has to defend. RiftSeal does
not interpret commands; it signs the digest of the resulting tree in a process the agent does not
control, so a bypass of a local gate leaves no RiftSeal receipt rather than a false one.

Where termaxa is ahead today: it refuses the command before it runs, on the agent's machine. RiftSeal
does not stop the agent's command; its hosted check can refuse the merge afterwards.
