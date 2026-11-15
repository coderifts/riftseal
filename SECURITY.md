# Security

RiftSeal is the reference implementation of the MIP (the effect-authorization profile in `spec/mip/`): an issuer that signs a
Permit for one sealed effect, an executor-side consumption point that consumes it once, and two offline verifiers (JavaScript
and Python) that judge the resulting receipt. This file states what is in scope for a security report, what is a stated limit
of the profile rather than a defect, and how to report.

## Reporting a vulnerability

Email **security@coderifts.com** (the contact in `https://coderifts.com/.well-known/security.txt`). Include what you did, what
happened, what you expected, and the commit you tested. Do not open a public issue or pull request for a suspected
vulnerability.

We follow coordinated disclosure with a **90-day** window: we aim to acknowledge within three working days, to agree on the
facts and a fix plan with you, and to publish the fix and an advisory no later than 90 days after your report. If a fix ships
earlier, we publish then; if we need longer, we ask you before the deadline and say why. We credit reporters who want to be
credited. We are a small team; there is no bug bounty.

## Scope

| Component | Paths | In scope |
|---|---|---|
| Verifier | `src/verifier/`, `bin/riftseal-verify.js`, `python/riftseal_verifier/` | A verdict, `proves` value or exit code that differs from the MIP section 5 rules; a receipt accepted that the MIP rejects; any network access or key fetch during verification; a divergence between the JS and the Python verifier on the same bundle (MIP-VER-25). |
| Conformance | `conformance/`, `schemas/`, `src/fixtures/` | A bundle, vector or schema whose expected result contradicts the MIP rule it cites; a schema that accepts a value outside a closed 2.1 enum (MIP-SEAL-24). |
| Issuer | `src/issuer/` | A Permit issued without the approvals, mandate, policy or time bounds the MIP requires; a second Permit for one binding where the MIP forbids it; an approval assertion accepted for the wrong origin or RP ID (MIP-SOLO-9) or without the user-verification bit (MIP-OBJ-18). |
| Executor | `src/executor/`, `src/broker/`, `src/db/`, `src/git-hook/`, `src/store/`, `src/adapter/` | A Permit consumed twice; an effect dispatched before activation evidence is checked (MIP-PROTO-11); outbound bytes that differ from the sealed binding without rejection (MIP-WIRE-8); a DB write over a connection whose TLS pin is not the policy's `db_servers` entry (MIP-DB-15); a receipt that claims more than was measured (MIP-OBJ-43). |

The keys under `conformance/keys/` are **test-only** fixtures, published on purpose so that anyone can regenerate and check
the vectors. A report that they are public is not a vulnerability; a report that production code accepts them outside the test
fixtures is.

## What is not a security defect

These are limits the MIP states as normative text. Code that behaves as the rule says is working as specified; a report that
the code does *more* than the rule allows (for example, claims protection the rule disclaims) is in scope.

- **Stated residual risks (MIP-DIV).** The `MUST NOT` rules MIP-DIV-4 and MIP-DIV-6 to MIP-DIV-22 each name a risk the profile
  does not close (for example: a lying issuer on the hosted path, MIP-DIV-22; compromise of both NTS sources, MIP-DIV-13; the
  canary timing side channel, MIP-DIV-16; compromise of the owner's root keys, MIP-DIV-21). The receipt's `claims` enum has no
  code for any of them (MIP-OBJ-41). That the risk exists is not a defect; a receipt or output that claims protection against
  it would be.
- **The proof ceiling without a trusted server.** Without a signed statement from a trusted resource server (MIP-DEF-18), a
  successful atomic write proves at most `proves: request`, not `resource_transition` (MIP-VER-16 rows 6 and 7). On a
  PostgreSQL target there is no such source today, so the DB ceiling is `request` (MIP-DB-12). An `observe` receipt proves at
  most `decision` (MIP-VER-16 row 1).
- **Deployment obligations.** Five `MUST` / `MUST NOT` rules are deployment obligations with no conformance test, because the
  property sits outside the code: no personal data in the receipt core (MIP-SEAL-27), personal-data detection for the harness
  log (MIP-PROTO-47), no session-mode pooler in front of a DB target (MIP-DB-16), the solo substitute key not on the agent's or
  executor's machine (MIP-SOLO-2), and the approver app outside the agent's session (MIP-SOLO-11). A deployment that breaks
  one of these is misconfigured; the code cannot detect it.
- **The executor's own observation.** The receipt's `outcome` is what the executor observed (MIP-OBJ-39). An executor that
  controls both its store and the send can mislead about timing in the way MIP-DIV-12 describes; the receipt does not claim
  otherwise.

## Supported versions

RiftSeal has no published release yet. Security fixes land on `main`; the MIP version the code implements is the one
`src/fixtures/mip-pin.js` pins (currently MIP 1.2aq).

## Checking what we claim

Every statement above cites a MIP rule. The rules, their conformance tests (section 12.9) and the generator that produces the
MIP are in `spec/mip/`; `npm test` runs the suite and `npm run fixtures` regenerates every bundle and vector byte for byte.
You do not need to take this file's word for any claim in it.
