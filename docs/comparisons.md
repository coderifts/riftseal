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
"An offline reviewer is a job you run, separate from the sessions it reviews, that reads each session’s events after they are written.",
"Long sessions have too many events for a person to read, so the job has Claude read them.", Session history:
"Kept until you delete the session." and "Verify the signature on each delivery." There the review
runs after the events are written, the operator deletes the record, and the signature binds the webhook delivery. Here the
approval stands before the effect, and the evidence, the receipt, is written at the effect and stands on an append-only branch,
its content signed by the executor's key and its link the digest of that content; a deletion by the operator shows as a missing
link of the chain, but this release does not prove completeness (`log_completeness` unproven).

Two vendors have published measurements of approval prompts and limits of automatic review. Anthropic's How we built Claude Code auto mode (2026-03-25) says of manual prompts: "in practice users accept 93% of them anyway." (anthropic.com/research/claude-code-auto-mode), and its How we contain Claude across products (2026-05-25) says: "Our telemetry showed users approved roughly 93% of permission prompts." and "any probabilistic defense has a non-zero miss rate." (anthropic.com/research/how-we-contain-claude). OpenAI's Auto-review of agent actions without synchronous human oversight (2026-04-30) says: "we do not expect this class of system to become a source of deterministic guarantees.", "it should not be understood as a mechanism for protecting against model scheming." and "Auto-review should not be treated as a guarantee of security." (openai.com/safety-alignment/auto-review)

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
repository: "any developer who can read from the repository can use the gittuf tool to verify the policies were followed for the repository’s changes." (design) It is licensed Apache-2.0 (the GitHub API's license field), and "gittuf is an incubating project at the" OpenSSF (gittuf.dev). On the four documentation pages read on 2026-11-28 (gittuf.dev, policy, global-rules, design) the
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
