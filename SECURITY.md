# Security

RiftSeal is the reference implementation of the MIP (the effect-authorization profile in `spec/mip/`): an issuer that signs a
Permit for one sealed effect, an executor-side consumption point that consumes it once, and two offline verifiers (JavaScript
and Python) that judge the resulting receipt. This file states what is in scope for a security report, what is a stated limit
of the profile rather than a defect, and how to report.

## Reporting a vulnerability

Email **security@coderifts.com** (the contact in `https://coderifts.com/.well-known/security.txt`). Include what you did, what
happened, what you expected, and the commit you tested. Do not open a public issue or pull request for a suspected
vulnerability.

Put no secret in a report: no private key, no recovery seed, no token, no `.env` content and no part of a provisioning journal.
Reproduce the defect with the mock GitHub world the tests use (`test/p3/github-world.js`) or with the conformance bundles
(`conformance/bundles/`, verified with `bin/riftseal-verify.js --bundle <dir> --trust-bundle-pin`: published test material judged with its own pin), whose keys are the published test keys under
`conformance/keys/`.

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

These are the limits the MIP states as normative text and the profile's stated limits in the README section "What it does NOT prove". Code that behaves as the rule says is working as specified; a report that
the code does *more* than the rule allows (for example, claims protection the rule disclaims) is in scope. The list in the
README section "What it does NOT prove" (`README.md`) is the profile's stated limit: what it lists is not the subject of a
vulnerability report.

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
- **Fail-closed stops are intended.** These codes stop a step on purpose, so that nothing weaker goes on in its place:
  - `E_ISSUER_LISTEN`: serve listens on the recorded issuer address only; without it, with a malformed value or with an IPv6
    address it stops instead of falling back to a loopback address.
  - `E_MANDATE_SCOPE`: the issuer refuses a Permit request that changes a path outside the mandate's `scope.visible_paths`
    (MIP-PROTO-48), without a Permit.
  - `E_NO_TRANSLATOR`: the issuer gives no Permit when the binding cannot be rendered with an owner-signed translator, for
    example while the signed mandate pins other translator digests than the running code's (MIP-XLT-10).
  - `E_RECEIPT_DIR_DAMAGED`: a receipt directory that cannot be read, or whose files disagree, stays where it is and no second
    receipt is written for the jti; the decision is the operator's.
  - `E_MANDATE_NOT_CURRENT`: the verifier does not accept a receipt whose Permit mandate is not current per the mandate history
    (MIP-DEF-21, MIP-VER-7), and the preflight's `mandate-history` line names it before serve writes one.
- **The operator's own attestation.** The operator who runs the issuer, the executor and the store holds every key except the
  approvers' and the owner's, so a receipt is the operator's own attestation until an outside party witnesses it, and this
  release has none (README, "What it does NOT prove").
- **Policy and mandate against the operator.** The policy and the mandate decide what the issuer issues and are no wall against
  the operator who runs it (README, "What it does NOT prove").
- **Verifier parity.** The byte-identical output of the two verifiers proves that they agree, not that the profile is right; a
  gap that both share is not caught (README, "What it does NOT prove").
- **No closing of an issuer key.** This release has no command that closes an issuer key or an executor
  key: the issuer signs every key of its register as active, so `REVOKED_KEY` and the retired verdicts
  stand ready in the verifiers and are not connected in the issuer
  ([docs/operations.md](docs/operations.md), "The key status snapshots"). Against a leaked issuer key there
  is the verifier's own pin, without that key in `issuer_keys`.
- **A compromised recovery key.** With one owner, the holder of a leaked recovery key can introduce any owner key with a
  `compromise` key change, and the verifier accepts it, since the pinned recovery key is the root of that step (MIP-DEF-22,
  MIP-OBJ-46, MIP-DIV-21). Replacing the recovery key is not a key change object but a new pin, and it stops the holder only at
  the verifiers configured with the new pin; a verifier whose configured pin still holds the leaked key accepts the holder's owner
  key, and verification under that old pin attests genuine old receipts and forged ones with the same fidelity (MIP 1.2at U-203).
  Whether the holder also gets a Permit depends on the issuer: the issuer reads its owner objects (the mandate, the policy, the
  key changes) from its runtime directory, so that directory is the path to protect. None of this needs a report.

## Supported versions

A report applies to the `main` HEAD and to the latest released package. The packages are `riftseal` (npm, `package.json`) and
`riftseal-verifier` (Python, `python/pyproject.toml`); releases are tagged `vX.Y.Z`; the first release is v0.1.0. Security fixes
land on `main`; the MIP version the code implements is the one the current layer of `src/fixtures/mip-pin.js` pins
(`MIP_AT_FILE`, MIP 1.2at); the file also pins 1.2ao, 1.2ap, 1.2aq, 1.2ar and 1.2as as reproduction targets.

## Checking what we claim

Every statement above cites a MIP rule. The rules, their conformance tests (section 12.9) and the generator that produces the
MIP are in `spec/mip/`; `npm test` runs the suite and `npm run fixtures` regenerates every bundle and vector byte for byte.
You do not need to take this file's word for any claim in it.
