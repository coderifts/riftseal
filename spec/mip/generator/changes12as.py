# MIP 1.2as: the first release on the English base (1.2ar, changes12ar.py, base12ar.md).
#
# apply() takes the 1.2ar text that gen.py composes in memory and applies the 1.2as items (U-167…U-183, U-186, U-187, U-188, U-189, U-190, U-193, U-194, U-195, U-196, U-197, U-198 and U-199, section 17.3) as exact,
# single-occurrence edits: every old text must occur exactly once, so a 1.2ar change that moves it stops the generation instead of
# silently skipping the edit. The MIP-OBJ-45 table is regenerated from src/issuer/state-table.js (English condition texts since
# 1.2as) and must equal the 1.2ar table; annex 18 is regenerated from the live grep of src/ (the 1.2aq and 1.2ar annex use the
# frozen snapshot, changes12aq.frozen_error_codes). Rules, fields, codes, golden vectors and bundles are unchanged except for the
# new MIP-XLT-15 (MAY), the new tests MIP-CONF-857, MIP-CONF-858, MIP-CONF-859, MIP-CONF-860 (U-186), MIP-CONF-861 (U-188), MIP-CONF-862 (U-190), MIP-CONF-863 (U-193), MIP-CONF-864 (U-189), MIP-CONF-865 (U-194), MIP-CONF-866 (U-195), MIP-CONF-867 (U-196), MIP-CONF-868 (U-197), MIP-CONF-869 (U-198) and MIP-CONF-870 (U-199), the new code
# E_TRANSLATOR_UNMEASURED and the retired test MIP-CONF-212 (U-181). MIP_LAYER=12ar keeps
# reproducing 1.2ar byte for byte.
import json
import os
import re

import changes12aq as AQ
import changes12ar as AR
import statetable

VERSION = "1.2as"
OUT_NAME = "riftseal-mip-v1.2as.md"
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "src", "issuer", "state-table.js")

HEADER_OLD = ("RiftSeal Minimal Integration Profile (MIP) — version 1.2ar — wire identifier riftseal-mip/1.0 — English edition of MIP "
              "1.2aq; rules, tests, fields and codes are unchanged")
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2as — wire identifier riftseal-mip/1.0 — supersedes 1.2ar"

XLT_13 = "| MIP-XLT-13 | MUST NOT | Third-party translator code (WASM) cannot run. | internal rationale |"
XLT_15 = ("| MIP-XLT-15 | MAY | A translator MAY be closed-source and natively installed; conformance of a translator is given by the owner "
          "signature and hash pin (MIP-XLT-9), determinism (MIP-XLT-1) and the digest in the package translators list (MIP-XLT-10); "
          "MIP-XLT-13 forbids third-party translator code executed as WASM, not a natively installed, owner-signed translator. "
          "The hash pin is measured by the consumption point over the bytes of the installed translator module at load (the same "
          "measurement as for the built-in translators); a hash declared by the translator itself is not accepted. The consumption "
          "point loads the translator from the measured module and uses the render function that module exports; a render function "
          "supplied apart from the measured module is not accepted. | 1.2as U-172, U-174, U-176 |")
CONF_854 = ("| MIP-CONF-854 | positive | Adapter passport every field of which refers to an existing CONF test and which is free of "
            "contradictions; accepted. | T47 | TL; 1.2aq U-162 |")
CONF_857 = ("| MIP-CONF-857 | positive | A closed-source, natively installed translator, signed by the owner, with the hash measured "
            "over its installed module pinned (MIP-XLT-9) and its digest on the package translators list (MIP-XLT-10), renders "
            "deterministically (MIP-XLT-1); accepted (MIP-XLT-15). The negative pair is MIP-CONF-369. | T12 | TL; 1.2as U-173, U-175 |")
CONF_858 = ("| MIP-CONF-858 | negative | A natively installed translator declares the pinned hash, but the hash measured over its "
            "installed module differs; it is not admitted (the built-in translator of the kind stays, and with the package translators "
            "list E_NO_TRANSLATOR); a translator with a declared hash and no module is E_TRANSLATOR_UNMEASURED (MIP-XLT-15). "
            "| T12 | TL; 1.2as U-175 |")
CONF_860 = ("| MIP-CONF-860 | negative | A mandate entry whose attestation does not match its `key_class`: in the solo profile a "
            "`key_class: B` (software key) entry with an attestation other than `attestation_format: none` and `attestation_type: none` (for "
            "example `packed` / `basic_full`), or a `key_class: A` entry with `none`; the mandate is not opened (E_CREDENTIAL_ATTESTATION). "
            "| T13 | TL; 1.2as U-186 |")
CONF_861 = ("| MIP-CONF-861 | negative | An App installation with `contents: write` outside the deployment's own Apps and the owner-signed "
            "writer baseline: without a baseline it is a writer; with the baseline recording it as not reaching the work repo and an "
            "unchanged `updated_at` (compared as an instant, since GitHub returns the field in the user's time zone to a user token and "
            "in UTC to an App token (measured 2026-11-19)) it is not; with a changed `updated_at` it is; with `reaches_work_repo` true it is; with "
            "`repository_selection: all` it is; a baseline not signed by the owner key is rejected (E_WRITER_BASELINE_SIGNATURE). | T45, T58 | "
            "TL; 1.2as U-188 |")
CONF_862 = ("| MIP-CONF-862 | negative | On the hosted path the merge queue merges asynchronously, after the activating check run and "
            "after every required check is satisfied: a merge group destroyed without a merge (for example reason `dequeued`) is REJECTED, "
            "never COMMITTED (the consume record reason is `other`, GitHub's reason is in the log of the consumption point); with no event and "
            "no ref move the result at the end of the observation window is RECONCILING (`outcome: UNCERTAIN`), never REJECTED; with the "
            "events lost, the bounded poll of the ref alone observes the transition to the group head (COMMITTED); a ref moved elsewhere "
            "without the group head among its ancestors is REJECTED `cas_conflict`. | T4 | TL; 1.2as U-190 |")
CONF_863 = ("| MIP-CONF-863 | negative | An approver assertion without the UP bit, with `crossOrigin` other than false or with a `topOrigin` in "
            "its `clientDataJSON`, or with a sign count not greater than the last one the issuer accepted for the credential (other than 0 "
            "after 0); rejected (E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT). | T13 | TL; 1.2as U-193 |")
CONF_864 = ("| MIP-CONF-864 | negative | No webhook delivery reaches the runtime of the hosted consumption point (its public webhook URL "
            "answers another status than the runtime's 401; measured 2026-11-21: 530 while the tunnel was down): the poll runs at its minimum "
            "interval (60 s) while the probe fails, and the consumption point runs the reading check on the open PR head and the consuming "
            "check on the merge group head, each once per head (a head with a check run of the hosted check, or with a check in flight, is "
            "left alone), so that a Permit of the default lifetime (300 s) is consumed before it expires; a poll request that fails creates "
            "no check run. | T22 | TL; 1.2as U-189 |")
CONF_865 = ("| MIP-CONF-865 | negative | The executor's PR App installed on the Permit repository too, or listed as a bypass actor of a "
            "ruleset of the work repository or of the Permit repository: the preflight fails by name; a writer outside the executor that "
            "appears between the issuance and the consumption: in `observe` the consumption is rejected, naming the writers "
            "(E_INVENTORY_WRITERS), and nothing is consumed; with an attesting store the consumption goes on and the receipt carries "
            "`ENFORCE_ACTIVE` without `INVENTORY_CLEAN`. | T23 | TL; 1.2as U-194 |")
CONF_866 = ("| MIP-CONF-866 | negative | A workload that is not in the mandate's `scope.workloads` asks the executor for the PR App's "
            "installation token (or for the deployment, or for the activation evidence of a Permit); and an enrolled workload asks for the "
            "token while no executor PR App is configured: each request is refused by name (E_EXECUTOR_REFUSED, naming the workload), "
            "logged and audited, and no token is issued; a token that is issued is narrowed to the work repository, and it appears in no "
            "log, no output and no file of the agent; the activation evidence is refused (E_EXECUTOR_REFUSED, naming parent_oid and "
            "tree_oid) for a parent or a tree that is not the Permit's own binding (its action_digest, the tree read through the check "
            "App), and nothing is published; a token whose GitHub answer does not name exactly the work repository with "
            "`repository_selection` `selected` (an empty or missing list, a second repository, an entry without `full_name`, `all`) is "
            "revoked by the executor and not handed out (E_EXECUTOR_REFUSED); and a Permit chain that cannot be read, or whose walk "
            "reaches its limit, refuses the activation evidence (E_EXECUTOR_REFUSED) and nothing is published. | T23 | TL; 1.2as U-195 |")
CONF_867 = ("| MIP-CONF-867 | negative | The spec version of the protected header (2.1, MIP-WIRE-16): any 2.1 object of the bundle, the "
            "server statement included, or the bundle itself (pin.json `spec_version`) with a spec version the verifier does not know yields E_SPEC_VERSION_UNSUPPORTED and "
            "UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error, with the same output in both verifiers; a spec version that `crit` "
            "does not name, a `crit` without it, a `crit` naming another label, or a spec version on an object outside the 2.1 table is "
            "not accepted; an object without the spec version is checked with the 1.2ar table, so the earlier golden bundles keep their "
            "verdict and their JCS output byte for byte while the verifier output version does not change. | T49 | TL; 1.2as U-196 |")
CONF_868 = ("| MIP-CONF-868 | negative | The `record` of the bundle consume leaf (MIP-VER-30) is not the 2.1 consume record: a key outside "
            "the row, a field of the row missing, or a `reason` outside the closed MIP-OBJ-26 enum with REJECTED (or not null otherwise), "
            "while the store and log inclusion proofs hold over the changed bytes; both verifiers apply the store writer's rule and give "
            "E_CONSUME_LEAF_SCHEMA and MALFORMED, with the same output. | — | TL; 1.2as U-197 |")
CONF_869 = ("| MIP-CONF-869 | negative | A receipt of table version 1.2as (2.1, 1.2as U-198): without one of the four fields "
            "`writers_outside_executor_at_consumption`, `observed_tip_oid`, `observed_via`, `writer_baseline_digest` it is a schema error; "
            "`INVENTORY_CLEAN` with a writer count other than 0 (or null) is E_CLAIM_BASIS; `TRANSITION_OBSERVED` on a git target with a null "
            "`observed_tip_oid` is E_CLAIM_BASIS; an observed pair on a target that is not git (an MCP `target_scope`) and an "
            "enforce receipt whose `new_tip_oid` and `observed_tip_oid` name different tips are E_RECEIPT_FIELD; a `writer-baseline` bundle element whose payload digest is not the receipt's "
            "`writer_baseline_digest` is E_WRITER_BASELINE_DIGEST; each MALFORMED, with the same output in both verifiers, while the valid "
            "1.2as observe and enforce receipts pass and a receipt of table version 1.2ar keeps its verdict and its JCS output byte for "
            "byte. | T23, T58 | TL; 1.2as U-198 |")
CONF_870 = ("| MIP-CONF-870 | negative | The jti index of the Permit chain (MIP-GIT-7, 1.2as U-199): an index entry that names another "
            "element (whose Permit has another jti), a permit_digest that the named element does not carry, or an element that is not an "
            "ancestor of the head, is a chain error (the search rejects and nothing is published); a jti that the index of an indexed "
            "head does not hold, and that the head element does not carry, is not on the chain without a walk along `previous`; a chain "
            "whose head has no index is walked, and its next publication indexes every earlier element, up to at most 1000 elements (on a "
            "longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index); the inventory taints a chain whose "
            "indexed head lacks or changes the entry of a walked element or of an entry checked on an earlier read, and a head element "
            "that carries the searched jti with another Permit is a chain error, not “not on the chain”. | T41, T43 | TL; 1.2as U-199 |")
CONF_859 = ("| MIP-CONF-859 | negative | A translator names the path of the pinned module but brings a render function that the measured "
            "module does not export (a translator object assembled apart from the module, or a copy of the loaded translator with its "
            "render function replaced); it is not admitted (E_TRANSLATOR_UNMEASURED, MIP-XLT-15). | T12 | TL; 1.2as U-177 |")

# (old, new): each old text occurs exactly once in the 1.2ar text
EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2ar is the English edition of MIP 1.2aq; rules, tests, fields and codes are unchanged. ",
     "MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release on the English base: the twenty-nine items "
     "of section 17.3 (U-167…U-183, U-186, U-187, U-188, U-189, U-190, U-193, U-194, U-195, U-196, U-197, U-198, U-199), with the new rule MIP-XLT-15 (MAY), the new tests MIP-CONF-857, MIP-CONF-858, "
     "MIP-CONF-859, MIP-CONF-860, MIP-CONF-861, MIP-CONF-862, MIP-CONF-863, MIP-CONF-864, MIP-CONF-865, MIP-CONF-866, MIP-CONF-867, MIP-CONF-868, MIP-CONF-869 and MIP-CONF-870, and the retired test MIP-CONF-212; the other rules, tests, fields and codes are those of 1.2ar. "),
    ("- **Version.** This file is MIP 1.2ar, the English edition of 1.2aq; ",
     "- **Version.** This file is MIP 1.2as, which supersedes 1.2ar (the English edition of 1.2aq); "),
    # U-167: MIP-WIRE-8 and MIP-CONF-138, narrow reading (the store's REJECTED leaf records the step-back, not the receipt core)
    ("PREPARED to SEALED (the receipt records the step-back and its reason), and the binding single-use record is released",
     "PREPARED to SEALED (the REJECTED leaf of the store records the step-back and its reason, see below), and the binding "
     "single-use record is released"),
    ("the package steps back from PREPARED to SEALED, and the receipt records the step-back and its reason. | T34, T38 |",
     "the package steps back from PREPARED to SEALED, and the REJECTED leaf of the store records the step-back and its reason "
     "(`reason: wire_mismatch`, `wire_evidence_hash`); the receipt core carries no step-back field. | T34, T38 |"),
    # U-167: MIP-OBJ-33 says the same as MIP-WIRE-8
    ("only in the case of MIP-WIRE-8, and the receipt records the step back and its reason;",
     "only in the case of MIP-WIRE-8, and the REJECTED leaf of the store records the step back and its reason (MIP-WIRE-8);"),
    # U-180: 2.3, the Permit request's pointer to the candidate tree on the hosted git path (MIP-XLT-10, the issuer's own material)
    ("`assertions` array}} | 200: {`permit` bstr",
     "`assertions` array}, [`git_tree_oid` bstr 20: only on the hosted git path, the OID of the candidate tree in the work repo; a pointer "
     "for the issuer's own fetch of the binding material (MIP-XLT-10), not material, 1.2as U-180]} | 200: {`permit` bstr"),
    # U-179: 2.3, the network form of the approval nonce (MIP-DEF-20: the nonce is issued by the issuer)
    ("| `POST /v1/activate` | {`mip_version`, `permit` bstr",
     "| `POST /v1/approval` | {`mip_version`, `kind` ∈ {`nonce`}} | {`nonce` bstr 16, `mip_version`} (the single-use nonce of the "
     "approver assertion record, MIP-DEF-20; the issuer consumes it when it verifies the approvals of a Permit request) | MIP-OBJ-17, "
     "MIP-DEF-20 (1.2as U-179) |\n| `POST /v1/activate` | {`mip_version`, `permit` bstr"),
    # U-178: MIP-GIT-19, the inventory App key in the solo profile
    ("its private key lives in an HSM or an OS keystore, and with any permission missing the result of the inventory is `unknown`. | TL; docs.github.com",
     "its private key lives in an HSM or an OS keystore, or, in the solo profile (MIP-SOLO-8), in a file whose placement and permissions "
     "the deployment check measures (outside the working directories of the agent and the executor, mode 0600, owned by the user of the "
     "issuer process), and with any permission missing the result of the inventory is `unknown`. | 1.2as U-178; TL; docs.github.com"),
    # U-172…U-175: MIP-XLT-15, MIP-CONF-857 and MIP-CONF-858
    (XLT_13, XLT_13 + "\n" + XLT_15),
    (CONF_854, CONF_854 + "\n" + CONF_857 + "\n" + CONF_858 + "\n" + CONF_859 + "\n" + CONF_860 + "\n" + CONF_861 + "\n" + CONF_862 + "\n" + CONF_863 + "\n" + CONF_864 + "\n" + CONF_865 + "\n" + CONF_866 + "\n" + CONF_867 + "\n" + CONF_868 + "\n" + CONF_869 + "\n" + CONF_870),
    ("| T12 | translator manipulation, rendering ≠ signed hash | ", None),  # the T12 row: MIP-CONF-857, -858, -859 appended (see t12_row)
    ("| MIP-XLT-9 | MUST | MIP-CONF-276 | ", "| MIP-XLT-9 | MUST | MIP-CONF-276, MIP-CONF-858, MIP-CONF-859 | "),
    ("| MIP-XLT-13 | MUST NOT | MIP-CONF-276, MIP-CONF-369 | ", "| MIP-XLT-13 | MUST NOT | MIP-CONF-276, MIP-CONF-369, MIP-CONF-857, MIP-CONF-858, MIP-CONF-859 | "),
    # U-181: MIP-VER-24 is a deployment obligation (on the model of MIP-SOLO-2, 1.2aq U-165); MIP-CONF-212 retired
    ("| MIP-VER-24 | MUST | The verifier rejects if the profile hash of the quote does not match that of the receipt, or the binary is "
     "not in the register. | internal rationale |",
     "| MIP-VER-24 | MUST | The profile hash of the runtime's quote matches that of the receipt, and the binary is in the register; "
     "this is a deployment obligation, its measurement is not a CONF row: 2.1 has no quote object, so the verifier has no input for "
     "it; the quote object comes into 2.1 when there is an attesting runner. | internal rationale; deployment obligation (1.2as U-181) |"),
    ("| MIP-CONF-212 | negative | The profile hash of the quote differs from that of the receipt, or the binary is not in the register; "
     "rejected. | T9 | internal rationale |\n", ""),
    ("| T9 | sandbox escape (per level) | MIP-CONF-212, MIP-CONF-245 |", "| T9 | sandbox escape (per level) | MIP-CONF-245 |"),
    ("| MIP-VER-24 | MUST | MIP-CONF-212 | — | — | T9 | verifier |",
     "| MIP-VER-24 | MUST | — (deployment obligation, 1.2as U-181) | — | — | — | other |"),
    ("MIP-CONF-195 (retired 1.2ap, U-97), ", "MIP-CONF-195 (retired 1.2ap, U-97), MIP-CONF-212 (retired 1.2as, U-181), "),
    # U-182: MIP-CONF-407 is measured at the consumption point, the `pending` marking is removed
    ("| MIP-CONF-407 | negative | Wrong pair: an approved, not dispatched request with `outcome: REQUEST_DISPATCHED`; pending — the "
     "verifier does not measure the fact of the dispatch from the bundle; the row gets the `pending` marking in 12.9. | — | TL |",
     "| MIP-CONF-407 | negative | Wrong pair: an approved, not dispatched request with `outcome: REQUEST_DISPATCHED`; the executor "
     "writes `REQUEST_DISPATCHED` only after the send began, and the receipt of an approved request that was not sent has "
     "`outcome: APPROVED_REQUEST` (or `UNCERTAIN`, MIP-WIRE-8); measured at the consumption point, not from the bundle. | — | TL; "
     "1.2as U-182 |"),
    ("| MIP-VER-12 | MUST | MIP-CONF-114, MIP-CONF-407 (pending) |", "| MIP-VER-12 | MUST | MIP-CONF-114, MIP-CONF-407 |"),
    ("Test-component exception (1.2ap U-47): MIP-CONF-406 → `verifier`;",
     "Test-component exception (1.2ap U-47, 1.2as U-182): MIP-CONF-406 → `verifier`, MIP-CONF-407 → `consumption point`;"),
    # U-183: MIP-CONF-108 stays `pending`, with the subject of the decision
    ("| MIP-CONF-108 | positive | (b′): the row diff within the transaction matches the approved one; commit, "
     "`proves: resource_transition`. | — | internal rationale |",
     "| MIP-CONF-108 | positive | (b′): the row diff within the transaction matches the approved one; commit, "
     "`proves: resource_transition`; pending — the source of the MIP-DEF-18 statement on a DB target is a DB-side signer listed in "
     "the policy's `trusted_servers`, not the executor (MIP-DB-12); while the deployment has no such signer the row gets the "
     "`pending` marking in 12.9. | — | internal rationale; 1.2as U-183 |"),
    # U-186: the attestation of a mandate entry follows its key_class (A: the MIP-SOLO-1 allow list; B: none / none)
    ("attestation format and type (per the MIP-SOLO-1 allow list), role",
     "attestation format and type (for a `key_class` A entry from the MIP-SOLO-1 allow list; a `key_class` B entry carries "
     "`attestation_format` none and `attestation_type` none, and no other value, 1.2as U-186), role"),
    ("in the solo profile that of every entry (E_CREDENTIAL_ATTESTATION).",
     "in the solo profile that of every entry (E_CREDENTIAL_ATTESTATION); for a `key_class` B entry the attestation is `none` / `none`, a "
     "solo deployment with any approver entry of `key_class` B is not MIP-SOLO-1 conformant, and the receipt `solo` descriptor shows it "
     "(its `substitutes` does not name `second_hardware_key`, 1.2as U-186)."),
    # (the 2.1 table stays byte-identical to 1.2ar, test/schema-mirror.test.js: the schemas/ provenance does not move; MIP-OBJ-19 carries U-186)
    ("| MIP-OBJ-19 | MUST | MIP-CONF-133, MIP-CONF-433, MIP-CONF-474, MIP-CONF-757, MIP-CONF-758 |",
     "| MIP-OBJ-19 | MUST | MIP-CONF-133, MIP-CONF-433, MIP-CONF-474, MIP-CONF-757, MIP-CONF-758, MIP-CONF-860 |"),
    ("| T13 | control of the approver app by the agent | ", "append:MIP-CONF-860"),  # the T13 row: MIP-CONF-860 appended
    # U-187: the chain ref is the branch refs/heads/coderifts/permits (GitHub rulesets protect only refs/heads/ and refs/tags/ patterns)
    ("| MIP-GIT-7 | MUST | On this path the append-only `refs/coderifts/permits` chain ref is mandatory",
     "| MIP-GIT-7 | MUST | On this path the append-only `refs/heads/coderifts/permits` chain ref (a branch of the Permit repo, 1.2as U-187) is mandatory"),
    ("| MIP-CONF-821 | positive | The Permit and the package on the `refs/coderifts/permits` chain of the Permit repo",
     "| MIP-CONF-821 | positive | The Permit and the package on the `refs/heads/coderifts/permits` chain of the Permit repo"),
    ("| MIP-CONF-393 | negative | An explicit `git fetch origin refs/coderifts/permits:refs/x` from the sandbox",
     "| MIP-CONF-393 | negative | An explicit `git fetch origin refs/heads/coderifts/permits:refs/x` from the sandbox"),
    ("the ruleset of `refs/coderifts/permits`; measured only on the mock GitHub",
     "the ruleset of `refs/heads/coderifts/permits` (1.2as U-187); measured only on the mock GitHub"),
    # U-188: the owner-signed writer baseline of the inventory (MIP-GIT-18)
    ("the `writers_outside_executor` counts these too, and with the absence of the force-push or deletion prohibition",
     "the `writers_outside_executor` counts these too (an App installation with `repository_selection: all` is a writer; one with "
     "`selected` is not a writer only when the owner-signed writer baseline records it as not reaching the work repository and its "
     "`updated_at` is unchanged (compared as an instant, since GitHub returns the field in the user's time zone to a user token and in UTC to an App token (measured 2026-11-19)); everything else, including a missing baseline, counts as a writer; "
     "the writer baseline is the owner's "
     "COSE_Sign1 over {`iat`, `work_repository_id`, `chain_repository_id`, `installations`: [{`installation_id`, `app_id`, `app_slug`, "
     "`repository_selection`, `updated_at`, `reaches_work_repo`, `reaches_chain_repo`}]}, measured with the owner's own token, 1.2as "
     "U-188), and with the absence of the force-push or deletion prohibition"),
    ("| MIP-GIT-18 | MUST | MIP-CONF-225, MIP-CONF-226, MIP-CONF-323, MIP-CONF-324, MIP-CONF-416, MIP-CONF-417, MIP-CONF-418, MIP-CONF-436, "
     "MIP-CONF-476, MIP-CONF-477, MIP-CONF-545, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611 |",
     "| MIP-GIT-18 | MUST | MIP-CONF-225, MIP-CONF-226, MIP-CONF-323, MIP-CONF-324, MIP-CONF-416, MIP-CONF-417, MIP-CONF-418, MIP-CONF-436, "
     "MIP-CONF-476, MIP-CONF-477, MIP-CONF-545, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611, MIP-CONF-861 |"),
    ("| T45 | rulesets `bypass_actors` and integration auto-merge | ", "append:MIP-CONF-861"),
    ("| T58 | writer after the inventory | ", "append:MIP-CONF-861"),
    # U-190: on the hosted path one readback is not a CAS verdict; the transition is observed (MIP-GIT-3)
    ("If the post-receive, on reading back the ref, does not see the new tip, the result is RECONCILING (the post-receive does not write "
     "REJECTED). | TL; githooks",
     "If the post-receive, on reading back the ref, does not see the new tip, the result is RECONCILING (the post-receive does not write "
     "REJECTED). On the hosted path (MIP-GIT-17) a single readback of the protected ref after the activating check run is not a CAS "
     "verdict: the merge queue merges asynchronously, after every required check is satisfied (measured 2026-11-19), so the consumption "
     "point writes COMMITTED (`outcome: TRANSITION_OBSERVED`) only for an observed transition to the merge group head, from the `push` "
     "event on the protected ref, from the `merge_group` `destroyed` event with reason `merged` (the ref read at the group head, or with "
     "the group head among its ancestors), or from a bounded poll of the ref within an observation window counted from `attempted_at` "
     "(the initial readback is the first poll); a group destroyed for any other reason is REJECTED (the activated Permit is single-use "
     "and the effect did not happen; the consume record reason is `other`, GitHub's reason is in the log of the consumption point), a ref "
     "moved elsewhere without the group head among its ancestors is REJECTED with `reason: cas_conflict`, and an expired observation "
     "window is RECONCILING (`outcome: UNCERTAIN`, MIP-GIT-4), never REJECTED (1.2as U-190). | TL; 1.2as U-190; githooks"),
    ("| MIP-GIT-3 | MUST | MIP-CONF-106, MIP-CONF-218, MIP-CONF-783, MIP-CONF-790, MIP-CONF-791 | ",
     "| MIP-GIT-3 | MUST | MIP-CONF-106, MIP-CONF-218, MIP-CONF-783, MIP-CONF-790, MIP-CONF-791, MIP-CONF-862 | "),
    ("| T4 | CAS bypass on a changed target | ", "append:MIP-CONF-862"),
    # U-189: the webhook is the primary event source of the hosted consumption point, a poll its fallback, and the public URL is probed
    ("for a jti that was not activated, the next accepted anchoring of any store. | internal rationale |",
     "for a jti that was not activated, the next accepted anchoring of any store. The webhook is the primary event source of the hosted "
     "consumption point and a poll is its fallback, with no setting that turns it off: at an interval of 300 s by default (no shorter "
     "than 60 s) the consumption point lists the open pull requests of the protected branch and the group branches of the merge queue, "
     "and on a PR head or a group head that carries no check run of the hosted check it runs the same check as on a delivery (the "
     "reading check, the consuming check), at most once per head; a request that fails creates no check run, and the transition of a "
     "group stays with the observation of MIP-GIT-3. The consumption point also probes its public webhook URL with an unsigned request "
     "(the pass is the runtime's own 401 with a probe echo keyed from the webhook secret) and polls at once after a failed probe; the "
     "probe also runs at every Permit issuance. While the probe of the public URL fails, the poll and the probe run at their minimum "
     "interval (60 s), so that a Permit issued at the default lifetime (300 s) is consumed before it expires even without any delivery "
     "(the PR head and the group head within 120 s of the issuance, plus the checks and the group build); "
     "at the first passing probe both return to their configured intervals (1.2as U-189). | internal rationale; 1.2as U-189 |"),
    ("MIP-CONF-825, MIP-CONF-826 | app | atomic_on_write", "MIP-CONF-825, MIP-CONF-826, MIP-CONF-864 | app | atomic_on_write"),
    ("| T22 | propagating effect (CI, webhook) unmodeled | ", "append:MIP-CONF-864"),
    # U-194: the executor's PR App (MIP-GIT-8, MIP-GIT-15), the deployment's own Apps not counted (MIP-GIT-18), and the writer count
    # at the moment of consumption (MIP-GIT-23)
    ("the publishing App of the executor (Contents write) writes only the Permit repo and does not reach the working repo, ",
     "the publishing App of the executor (Contents write) writes only the Permit repo and does not reach the working repo, the "
     "executor's PR App (Contents write, Pull requests write) writes only the work repository, is never a bypass actor, and does not "
     "reach the Permit repository (1.2as U-194), "),
    ("On hosted git the executor opens a PR", "On hosted git the executor opens the PR with its own App (the executor's PR App, MIP-GIT-8)"),
    ("the `writers_outside_executor` counts these too (an App installation with `repository_selection: all` is a writer;",
     "the `writers_outside_executor` counts these too, except the deployment's own Apps (the App of the hosted check, the issuer App, "
     "the inventory App, the publishing App of the executor and the executor's PR App, 1.2as U-194) (an App installation with "
     "`repository_selection: all` is a writer;"),
    ("this one identity too only without `bypass_actors`. | internal rationale (step (b) of the observation phase) |",
     "this one identity too only without `bypass_actors`. The count is taken again at the moment of consumption: in `observe` a "
     "consumption with `writers_outside_executor` > 0 is rejected, naming the writers (E_INVENTORY_WRITERS), and nothing is consumed; "
     "with an attesting store the consumption goes on and the receipt keeps `ENFORCE_ACTIVE`; either way the receipt carries "
     "`INVENTORY_CLEAN` only with a clean inventory at "
     "issuance and at consumption and `writers_outside_executor` = 0 at consumption (1.2as U-194). | internal rationale (step (b) of the "
     "observation phase); 1.2as U-194 |"),
    ("| MIP-GIT-23 | MUST | MIP-CONF-227, MIP-CONF-324 | ", "| MIP-GIT-23 | MUST | MIP-CONF-227, MIP-CONF-324, MIP-CONF-865 | "),
    ("MIP-CONF-822, MIP-CONF-823 | — | — | T23, T41, T45 | consumption point |", "MIP-CONF-822, MIP-CONF-823, MIP-CONF-865 | — | — | T23, T41, T45 | consumption point |"),
    ("| T23 | violation of writer-exclusivity (external writer) | ", "append:MIP-CONF-865"),
    # U-195 (agent-auth-3, D6 b): the sandbox holds no standing GitHub credential; the executor issues the PR App's one-hour token
    # to the enrolled workload over mTLS (MIP-GIT-15, MIP-GIT-8); applied on the U-194 text above
    ("On hosted git the executor opens the PR with its own App (the executor's PR App, MIP-GIT-8)",
     "On hosted git the sandbox pushes the tree and opens the PR with the executor's PR App token, issued to the enrolled workload by "
     "the executor for one hour over mTLS; the sandbox holds no standing GitHub credential (the executor's PR App, MIP-GIT-8; "
     "1.2as U-195)"),
    ("the identity matrix: the identity of the sandbox does not read the Permit repo, ",
     "the identity matrix: the identity of the sandbox does not read the Permit repo and holds no standing GitHub credential: it "
     "pushes to the work repository only with an installation token of the executor's PR App that the executor issues for one hour "
     "over mTLS to an enrolled workload (one of the mandate's `scope.workloads`), narrowed to the work repository; the executor "
     "refuses any other workload by name (E_EXECUTOR_REFUSED; 1.2as U-195); "),
    ("MIP-CONF-822, MIP-CONF-823, MIP-CONF-865 | — | — | T23, T41, T45 | consumption point |",
     "MIP-CONF-822, MIP-CONF-823, MIP-CONF-865, MIP-CONF-866 | — | — | T23, T41, T45 | consumption point |"),
    ("MIP-CONF-476, MIP-CONF-477 | app | atomic_on_write | T27, T45 | consumption point |",
     "MIP-CONF-476, MIP-CONF-477, MIP-CONF-866 | app | atomic_on_write | T27, T45 | consumption point |"),
    ("| T23 | violation of writer-exclusivity (external writer) | ", "append:MIP-CONF-866"),
    # U-196 (schema-1, Peter's decision D8): the spec version in the protected header (must-understand by crit) and one closed 2.1
    # table per spec version (MIP-WIRE-16, MIP-SEAL-24, MIP-VER-21), the bundle format version in pin.json
    ("The protected header: `alg` (1), `kid` (4; the RFC 9679 COSE Key Thumbprint, MIP-WIRE-16), `typ` (16, RFC 9596, the media type "
     "given in the table); the unprotected header contains only the anchor fields of MIP-OBJ-28;",
     "The protected header: `alg` (1), `kid` (4; the RFC 9679 COSE Key Thumbprint, MIP-WIRE-16), `typ` (16, RFC 9596, the media type "
     "given in the table), and since 1.2as U-196 the spec version: the text label `spec_version` with the MIP release whose 2.1 field "
     "table the payload follows (a tstr, today `1.2ar`), and `crit` (2) = [`spec_version`], so that a recipient that does not know the "
     "label rejects the object (RFC 9052 §3.1, must-understand); both or neither, and only on an object of this table. The table is "
     "versioned: a verifier holds one closed table per spec version, reads the spec version first and checks the payload with that "
     "version's table; an object without the spec version (every object before U-196) is checked with the 1.2ar table; a version the "
     "verifier does not know is E_SPEC_VERSION_UNSUPPORTED and UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error. The rows below "
     "are the table of version 1.2ar (unchanged since 1.2ar). The same `spec_version` field in a bundle's pin.json versions the bundle "
     "format, with the same rule. The unprotected header contains only the anchor fields of MIP-OBJ-28;"),
    ("the unprotected header contains only the anchor fields of MIP-OBJ-28, and every other unprotected element is a schema error. | "
     "TL; RFC 9596 §2; RFC 9052 §3; MIP-OBJ-1; MIP-OBJ-28 |",
     "besides `alg`, `kid` and `typ` the protected header carries only the spec version of 2.1 (`crit` (2) = [`spec_version`] and "
     "`spec_version`, both or neither, only on a 2.1 table object; 1.2as U-196), and every other protected element is a schema error; "
     "the unprotected header contains only the anchor fields of MIP-OBJ-28, and every other unprotected element is a schema error. | "
     "TL; RFC 9596 §2; RFC 9052 §3, §3.1; MIP-OBJ-1; MIP-OBJ-28; 1.2as U-196 |"),
    ("stands in the CDDL with the `?` marker and in the JSON Schema outside the `required` list. | internal rationale; 1.2aq U-163 |",
     "stands in the CDDL with the `?` marker and in the JSON Schema outside the `required` list. The 2.1 table is versioned (1.2as "
     "U-196): every verifier holds one closed table per spec version and checks an object with the table of the spec version in its "
     "protected header (none: 1.2ar), the generators write each version's table from the MIP release of that version, and the schema "
     "files of 4.1 are the current version's; a change of the table is a new spec version with its own table, the earlier tables are "
     "kept, and an unknown version is E_SPEC_VERSION_UNSUPPORTED, not a schema error. | internal rationale; 1.2aq U-163; 1.2as U-196 |"),
    ("| MIP-VER-21 | MUST | For an unknown MIP or projection version the verifier returns UNKNOWN_PROFILE_VERSION, not MALFORMED. | "
     "internal rationale (T49) |",
     "| MIP-VER-21 | MUST | For an unknown MIP or projection version, and for an unknown spec version of a 2.1 object or of the bundle "
     "(2.1, 1.2as U-196: E_SPEC_VERSION_UNSUPPORTED), the verifier returns UNKNOWN_PROFILE_VERSION, not MALFORMED. | internal "
     "rationale (T49); 1.2as U-196 |"),
    ("| MIP-WIRE-16 | MUST | MIP-CONF-100, MIP-CONF-794 | — | — | T49 | verifier |", "| MIP-WIRE-16 | MUST | MIP-CONF-100, MIP-CONF-794, MIP-CONF-867 | — | — | T49 | verifier |"),
    ("| MIP-SEAL-24 | MUST | MIP-CONF-192, MIP-CONF-795, MIP-CONF-185 | — | — | — | integration |", "| MIP-SEAL-24 | MUST | MIP-CONF-192, MIP-CONF-795, MIP-CONF-185, MIP-CONF-867 | — | — | — | integration |"),
    ("| MIP-VER-21 | MUST | MIP-CONF-209 |", "| MIP-VER-21 | MUST | MIP-CONF-209, MIP-CONF-867 |"),
    ("| T49 | projection or MIP version mismatch, false `issuer_verified` | ", "append:MIP-CONF-867"),
    # U-197 (schema-2, Peter's decision D9): the consume leaf record by the 2.1 consume record row (MIP-VER-30), the six 4.1 objects
    # without a schema file, the head assertion row without a CDDL file, MIP-CONF-795 naming an absent file
    ("and a mismatch or a leaf without an anchor is a schema error (E_CONSUME_LEAF_ANCHOR), the leaf is not evidence; with a REJECTED leaf",
     "and a mismatch or a leaf without an anchor is a schema error (E_CONSUME_LEAF_ANCHOR), the leaf is not evidence; the `record` of the "
     "leaf is the 2.1 consume record, checked by the store writer's rule before the proofs: exactly the fields of the row (a jti record "
     "without `list_hash`; the CANARY_IMPORT leaf `id`, `state`, `list_hash`), their types, `reason` from the closed MIP-OBJ-26 enum with "
     "REJECTED and null otherwise, `wire_evidence_hash` only with `wire_mismatch` and `cas_conflict`, `outcome` from the MIP-OBJ-34 enum "
     "or null, otherwise a schema error (E_CONSUME_LEAF_SCHEMA; 1.2as U-197); with a REJECTED leaf"),
    ("| TL; 1.2ap U-116; MIP-PROTO-14, MIP-VER-16; MIP-PROTO-44, MIP-OBJ-28 (1.2ap fix) |",
     "| TL; 1.2ap U-116; MIP-PROTO-14, MIP-VER-16; MIP-PROTO-44, MIP-OBJ-28 (1.2ap fix); MIP-OBJ-26, 1.2as U-197 |"),
    ("| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849 | ",
     "| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849, MIP-CONF-868 | "),
    ("and an unknown version is E_SPEC_VERSION_UNSUPPORTED, not a schema error. | internal rationale; 1.2aq U-163; 1.2as U-196 |",
     "and an unknown version is E_SPEC_VERSION_UNSUPPORTED, not a schema error. Every 2.1 object of the 4.1 table has its generated "
     "schema pair, also an object that only the profile defines (1.2as U-197); the head assertion is not a 2.1 CBOR object and has no "
     "CDDL file: it is the two TCG TPMS_ATTEST structures with the AK signature (MIP-PROTO-19), and its qualifying data the fixed byte "
     "string under the 2.2 `head-assertion` prefix. | internal rationale; 1.2aq U-163; 1.2as U-196; 1.2as U-197 |"),
    ("| Head assertion (MIP-PROTO-19) | `schemas/head-assertion.v1.cddl`, `schemas/head-assertion.v1.schema.json` | "
     "`conformance/vectors/head-assertion.v1.json` |",
     "| Head assertion (MIP-PROTO-19) | — (no CDDL file: not a 2.1 CBOR object; the two TCG TPMS_ATTEST structures with the AK "
     "signature, MIP-PROTO-19, over the 2.2 `head-assertion` prefix and its fixed byte string; 1.2as U-197) | — (the prefix case "
     "`digest-prefix-head-assertion` of `conformance/vectors/digest-prefix.v1.json`) |"),
    ("| Configuration change | `schemas/owner-config-change.v1.cddl`, `schemas/owner-config-change.v1.schema.json` | "
     "`conformance/vectors/owner-config-change.v1.json` | the valid case of the fixture generator |",
     "| Configuration change | `schemas/owner-config-change.v1.cddl`, `schemas/owner-config-change.v1.schema.json` | "
     "`conformance/vectors/owner-config-change.v1.json` | the valid case of the fixture generator, built from the 2.1 row (defined by "
     "the profile; not emitted by this implementation, 1.2as U-197) |"),
    ("or the schema file or the golden file is not under the name and at the location per table 4.1; the CI rejects it. | — | TL |",
     "or the schema file or the golden file is not under the name and at the location per table 4.1, or is absent; the CI rejects it. "
     "| — | TL; 1.2as U-197 |"),
    # U-198 (schema-3, Peter's decision D8): table version 1.2as: the three receipt fields (four rows), the failure report's five
    # non-mandatory fields optional, the writer-baseline bundle element, the new bases of MIP-OBJ-41
    ("(a tstr, today `1.2ar`)", "(a tstr, today `1.2as`)"),
    ("The rows below are the table of version 1.2ar (unchanged since 1.2ar).",
     "The rows below are the table of version 1.2as (1.2as U-198), which producers write: the table of version 1.2ar (the 2.1 rows of "
     "the 1.2ar release, kept for the objects without a spec version and those of version 1.2ar) with the four receipt rows "
     "`writers_outside_executor_at_consumption`, `observed_tip_oid`, `observed_via` and `writer_baseline_digest` added (required, "
     "nullable: a missing key is a schema error) and the five non-mandatory failure report fields marked optional."),
    ("| `merge_group_size` | `merge_group_size` (tstr) | uint / null | the number of PRs in the hosted merge group; 1 with "
     "`required_check_post`; null on a non-hosted path (MIP-OBJ-23, MIP-DIV-8) |",
     "| `merge_group_size` | `merge_group_size` (tstr) | uint / null | the number of PRs in the hosted merge group; 1 with "
     "`required_check_post`; null on a non-hosted path (MIP-OBJ-23, MIP-DIV-8) |\n"
     "| `writers_outside_executor_at_consumption` | `writers_outside_executor_at_consumption` (tstr) | uint / null | the writer count "
     "outside the executor measured at consumption (MIP-GIT-23); null when the count was not readable, and null on a path that does "
     "not count writers (then no `INVENTORY_CLEAN`, MIP-OBJ-41; 1.2as U-198) |\n"
     "| `observed_tip_oid` | `observed_tip_oid` (tstr) | bstr, 20 / null | the git OID the observed transition reached (MIP-GIT-3); "
     "non-null exactly with `TRANSITION_OBSERVED` on a git target, null elsewhere; `new_tip_oid` keeps its meaning (1.2as U-198) |\n"
     "| `observed_via` | `observed_via` (tstr) | tstr ∈ {`push`, `merge_group_destroyed`, `poll`} / null | the signal that observed the "
     "transition: the push on the protected ref, the merge group destroyed with reason `merged` and the ref moved, or a poll of the ref "
     "(the first readback is the first poll); null with a null `observed_tip_oid` (1.2as U-198) |\n"
     "| `writer_baseline_digest` | `writer_baseline_digest` (tstr) | bstr, 32 / null | the 2.2 `input` digest of the payload bytes of the "
     "owner-signed writer baseline the issuer used (MIP-GIT-18); null without a baseline; checked against the `writer-baseline` bundle "
     "element when present (1.2as U-198) |"),
    ("| `package_digest` | `package_digest` (tstr) | bstr, 32 | the package hash of the Permit; not mandatory (the five fields above are mandatory, MIP-GIT-17) |",
     "| `package_digest` | `package_digest` (tstr) | bstr, 32, optional | the package hash of the Permit; not mandatory (the five fields above are mandatory, MIP-GIT-17) |"),
    ("| `parents` | `parents` (tstr) | array (bstr) | the parent list of the commit of the measured merge result; not mandatory |",
     "| `parents` | `parents` (tstr) | array (bstr), optional | the parent list of the commit of the measured merge result; not mandatory |"),
    ("| `expected_tree_sha256` | `expected_tree_sha256` (tstr) | bstr, 32 / null | the `tree_sha256` of the tree bound in the Permit (MIP-GIT-9); not mandatory |",
     "| `expected_tree_sha256` | `expected_tree_sha256` (tstr) | bstr, 32 / null, optional | the `tree_sha256` of the tree bound in the Permit (MIP-GIT-9); not mandatory |"),
    ("| `observed_tree_sha256` | `observed_tree_sha256` (tstr) | bstr, 32 / null | the `tree_sha256` of the tree of the measured merge result; not mandatory |",
     "| `observed_tree_sha256` | `observed_tree_sha256` (tstr) | bstr, 32 / null, optional | the `tree_sha256` of the tree of the measured merge result; not mandatory |"),
    ("| `check_run_id` | `check_run_id` (tstr) | uint | the identifier of the failed check run; not mandatory |",
     "| `check_run_id` | `check_run_id` (tstr) | uint, optional | the identifier of the failed check run; not mandatory |"),
    ("**Bundle `log-consistency` element (CBOR)**",
     "**Bundle `writer-baseline` element (COSE)** — MIP-GIT-18, MIP-OBJ-23 (optional, 1.2as U-198; the file `writer-baseline.cose`, the "
     "5.1 `inputs` identifier `application/vnd.riftseal.writer-baseline.v1+cwt`): the owner-signed writer baseline of MIP-GIT-18 (a "
     "COSE_Sign1 with the owner signing key). When present, the verifier checks it with the pinned owner key (otherwise "
     "E_WRITER_BASELINE_SIGNATURE) and compares the 2.2 `input` digest of its payload bytes with the receipt's "
     "`writer_baseline_digest`; a mismatch, a null digest or a receipt without the field is a schema error (E_WRITER_BASELINE_DIGEST). "
     "Without the element the receipt is judged as before: the digest is then the executor's signed statement alone. A bundle of "
     "table version 1.2as carries `spec_version: 1.2as` in pin.json.\n\n"
     "**Bundle `log-consistency` element (CBOR)**"),
    ("`TRANSITION_OBSERVED` and `REQUEST_DISPATCHED` ↔ the `outcome` of the same value;",
     "`TRANSITION_OBSERVED` and `REQUEST_DISPATCHED` ↔ the `outcome` of the same value, and since table version 1.2as (U-198) "
     "`TRANSITION_OBSERVED` on a git target (a Permit `target_scope` with `ref`, MIP-OBJ-40) ↔ also a non-null `observed_tip_oid`, the "
     "observed transition (`observed_tip_oid` and `observed_via` are both null or both non-null, and non-null only with "
     "`TRANSITION_OBSERVED` and non-null only on a git target, else E_RECEIPT_FIELD; on an enforce receipt `new_tip_oid` and "
     "`observed_tip_oid`, when both non-null, name the same tip (E_RECEIPT_FIELD); on an MCP/HTTP or DB target the basis stays the `outcome`, and row (6) of MIP-VER-16 "
     "the MIP-DEF-18 statement);"),
    ("`INVENTORY_CLEAN` ↔ `inventory_state_at_issuance: clean` and `inventory_state_at_consumption: clean` (only if both are clean);",
     "`INVENTORY_CLEAN` ↔ `inventory_state_at_issuance: clean` and `inventory_state_at_consumption: clean` (only if both are clean), "
     "and since table version 1.2as (U-198) `writers_outside_executor_at_consumption: 0` (a null, unread count is not zero);"),
    ("protected header (none: 1.2ar), the generators write each version's table from the MIP release of that version, and the schema "
     "files of 4.1 are the current version's;",
     "protected header (none: 1.2ar), the generators write each version's table from the MIP release of that version, and the schema "
     "files of 4.1 are the current version's (the versions are 1.2ar and 1.2as, 1.2as U-198: 1.2as adds the four receipt fields and "
     "marks the five non-mandatory failure report fields optional, and producers write it);"),
    ("MIP-CONF-606, MIP-CONF-639, MIP-CONF-678 | — | — | T23, T24, T27, T49, T58 | verifier |", "MIP-CONF-606, MIP-CONF-639, MIP-CONF-678, MIP-CONF-869 | — | — | T23, T24, T27, T49, T58 | verifier |"),
    ("| T23 | violation of writer-exclusivity (external writer) | ", "append:MIP-CONF-869"),
    ("| T58 | writer after the inventory | ", "append:MIP-CONF-869"),
    # U-199 (receipt-ref-1): the jti index of the Permit chain (MIP-GIT-7)
    ("every element is a commit whose flat tree carries the COSE bytes of the Permit (`permit.cose`), the deterministic CBOR of the "
     "package (`package.cbor`) and the 40-hex OID of the previous element (`previous`, empty for the first element),",
     "every element is a commit whose tree carries the COSE bytes of the Permit (`permit.cose`), the deterministic CBOR of the "
     "package (`package.cbor`) and the 40-hex OID of the previous element (`previous`, empty for the first element), and since 1.2as "
     "U-199 the jti index of the earlier elements: one entry `index/<jti, 32 lowercase hex>` per earlier element, the deterministic CBOR "
     "map {`element` (tstr, the 40-hex OID of the element's commit), `permit_digest` (bstr, 32, the 2.2 `permit-digest` of its Permit)}, "
     "written by the next publication on the tree of the head (an element commit cannot name its own OID in its own tree), so the "
     "head element is the one element the index does not hold, and the first publication on a chain whose head has no index indexes "
     "every earlier element, said in its commit message, up to at most 1000 elements: on a longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index;"),
    ("the check searches, by the Permit digest of the PR trailer (MIP-GIT-12), from the head of the chain backwards along `previous`, "
     "up to at most 1000 elements,",
     "the check searches, by the Permit digest of the PR trailer (MIP-GIT-12), from the head of the chain: the head element, then, "
     "since 1.2as U-199, the index entry of the trailer's jti at the head (an entry is believed only with its element: the element "
     "carries a Permit with that jti and the entry's `permit_digest`, and it is an ancestor of the head, otherwise a chain error; no "
     "entry is not on the chain), and on a chain whose head has no index backwards along `previous`, up to at most 1000 elements,"),
    ("(`previous` is the single parent of the commit, the three files are present)",
     "(`previous` is the single parent of the commit, the three files are present, besides them only the index of 1.2as U-199; on an "
     "indexed head every walked element but the head has its index entry at the head, naming its OID and its `permit_digest`, and every "
     "entry checked on an earlier read stays, otherwise an integrity error; a head without an index is not checked, and the inventory "
     "says the chain is not indexed yet)"),
    ("| MIP-GIT-7 | MUST | MIP-CONF-220, MIP-CONF-821, MIP-CONF-824 |", "| MIP-GIT-7 | MUST | MIP-CONF-220, MIP-CONF-821, MIP-CONF-824, MIP-CONF-870 |"),
    ("| T41 | Permit-ref fetch from the sandbox | ", "append:MIP-CONF-870"),
    ("| T43 | `aud` is not the consumer on hosted git | ", "append:MIP-CONF-870"),
    # U-193: the assertion checks beyond the UV bit (MIP-OBJ-18): UP, crossOrigin / topOrigin, the sign count per credential
    ("the UV bit is always 0, WebAuthn L3 §6.1.2). | TL; internal rationale |",
     "the UV bit is always 0, WebAuthn L3 §6.1.2). The issuer also requires the UP bit (bit 0) of the assertion; a `clientDataJSON` "
     "whose `crossOrigin` is present and not false, or which carries a `topOrigin` (a ceremony in a cross-origin frame), is rejected; "
     "and the issuer keeps the last sign count it accepted per credential (its own table, not a consume record): when the stored and "
     "the received value are both 0 there is no check (an authenticator without a counter), otherwise the received value is strictly "
     "greater, else the assertion is rejected (E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT; 1.2as U-193). | TL; internal rationale; "
     "1.2as U-193 |"),
    ("| MIP-OBJ-18 | MUST | MIP-CONF-132 | ", "| MIP-OBJ-18 | MUST | MIP-CONF-132, MIP-CONF-863 | "),
    ("| T13 | control of the approver app by the agent | ", "append:MIP-CONF-863"),
]

CHANGELOG_OLD_HEADING = "## 17. Change log 1.2ap → 1.2aq"
ITEMS_12AR = [
    ("—", "wording", "English edition; rules, tests, fields and codes unchanged; the Hungarian solo row names of T21 and T50 renamed "
     "T21-solo/T50-solo; exit code 2 named not assessable."),
]
ITEMS_12AS = [
    ("U-167", "wording", "MIP-WIRE-8, MIP-CONF-138: narrow reading of the PREPARED → SEALED step-back: the step-back and its reason "
     "are recorded by the REJECTED leaf of the store (`reason: wire_mismatch`, `wire_evidence_hash`); the receipt core carries no "
     "step-back field; MIP-OBJ-33 says the same."),
    ("U-168", "test", "MIP-CONF-138: the test also measures the `state` and the `reason` of the REJECTED leaf of the store "
     "(test/broker.test.js); no bundle changes."),
    ("U-169", "wording", "MIP-OBJ-45: the condition texts of the issuer state table (src/issuer/state-table.js) are the English "
     "texts of the table; the table is generated from it again; the Hungarian table of 1.2ap and 1.2aq is generated from a frozen "
     "copy (spec/mip/generator/frozen/state-table-1.2aq.js)."),
    ("U-170", "wording", "Section 17: one change log with a table per release (17.1 1.2ap → 1.2aq, 17.2 1.2aq → 1.2ar, "
     "17.3 1.2ar → 1.2as)."),
    ("U-171", "wording", "Header: version 1.2as, supersedes 1.2ar."),
    ("U-172", "decision", "New MIP-XLT-15 (MAY): a closed-source, natively installed translator is conformant through the owner "
     "signature and hash pin (MIP-XLT-9), determinism (MIP-XLT-1) and the digest in the package translators list (MIP-XLT-10); "
     "MIP-XLT-13 forbids only third-party translator code executed as WASM; code: src/xlt/registry.js (the execution form, not "
     "the origin of the code, decides)."),
    ("U-173", "test", "New positive test MIP-CONF-857 (T12); its negative pair MIP-CONF-369 also rejects a WASM translator that "
     "comes with a native render function (test/xlt.test.js)."),
    ("U-174", "decision", "MIP-XLT-15: the hash pin is measured by the consumption point over the bytes of the installed translator "
     "module at load, as for the built-in translators; a hash declared by the translator is not accepted; new code "
     "E_TRANSLATOR_UNMEASURED; code: src/xlt/registry.js (a translator outside the built-ins names its `modulePath`, the registry "
     "hashes the module bytes at load, and the translator hash is computed from that measurement)."),
    ("U-175", "test", "MIP-CONF-857: the native translator is a test fixture module (test/fixtures/xlt-vendor-sql.js) pinned with "
     "its measured hash; new negative test MIP-CONF-858 (T12): a declared hash that differs from the measured one is not admitted, "
     "a declared hash without a module is E_TRANSLATOR_UNMEASURED (test/xlt.test.js)."),
    ("U-176", "decision", "MIP-XLT-15: the consumption point loads the translator from the measured module and uses the render function "
     "that module exports; a render function supplied apart from the measured module is not accepted; code: src/xlt/registry.js "
     "(`TranslatorRegistry.load(modulePath)` hashes the module bytes, imports the same module and takes the translator from its "
     "default export, frozen; the constructor admits a translator outside the built-ins only if the loader returned it, otherwise "
     "E_TRANSLATOR_UNMEASURED)."),
    ("U-177", "test", "New negative test MIP-CONF-859 (T12): the pinned module path with a render function of its own, and a copy "
     "of the loaded translator with its render replaced, are not admitted; MIP-CONF-857, -276, -369, -431, -432 load their "
     "translators from fixture modules under test/fixtures/ (test/xlt.test.js)."),
    ("U-178", "decision", "MIP-GIT-19: in the solo profile the private key of the inventory App may be a file instead of an HSM or an OS "
     "keystore; the deployment check measures its placement and permissions (outside the working directories of the agent and the "
     "executor, mode 0600, owned by the user of the issuer process); code: src/issuer/github/live.js (the same measurement for every "
     "secret file of the hosted path), src/issuer/github/preflight.js (check 1, run by bin/riftseal-github.js preflight)."),
    ("U-179", "decision", "2.3: new endpoint POST /v1/approval (`kind` = `nonce`) for the issuer's single-use nonce of the approver "
     "assertion record; MIP-DEF-20 has the issuer issue the nonce, and 2.3 had no network form for it, so an approver outside the "
     "issuer process could not obtain one; code: src/issuer/server.js and src/issuer/wire.js (APPROVAL_REQUEST), opened by the hosted "
     "runtime (src/issuer/github/runtime.js); the approver tool src/approver/ and bin/riftseal-approve.js."),
    ("U-180", "decision", "MIP-XLT-10 on the hosted git path: the issuer's configured material source is its own fetch through the check "
     "App: `repository_id` and `ref` of its scope, the current head of the protected ref as `parent_oid`, and the `tree_sha256` it "
     "computes from the tree the Permit request names in the new optional `git_tree_oid` field (2.3), which the agent pushes to the "
     "work repo before the request. The OID is a pointer, not material: a pointer to another tree fails the material check against the "
     "sealed `action_digest` (E_DIGEST_MISMATCH), no pointer or a failed fetch leaves no material (E_NO_TRANSLATOR); the issuer never "
     "takes material from the request; code: src/issuer/github/runtime.js (hostedMaterialSource), src/issuer/server.js (the material is "
     "fetched before issuance), src/xlt/pinned.js (the owner-pinned registry, shared with the approver), src/issuer/wire.js, "
     "src/executor/stub.js."),
    ("U-181", "decision", "MIP-VER-24 is a deployment obligation, on the model of MIP-SOLO-2 (1.2aq U-165): its measurement is not "
     "a CONF row; MIP-CONF-212 is retired (its number is not reassigned), and the 12.9 trace table (MIP-VER-24, T9) and the generated "
     "list src/sealer/known-conf-ids.js follow it: 754 → 753 test rows. The quote object (the profile hash of the quote and the "
     "binary register) comes into 2.1 when there is an attesting runner; until then the verifier has no input for it."),
    ("U-182", "decision", "MIP-CONF-407 (MIP-VER-12): the component of the test is consumption point (12.9 test-component exception) "
     "and its `pending` marking is removed: the executor writes `REQUEST_DISPATCHED` only after the send began; the receipt of an "
     "approved request that was not sent has `APPROVED_REQUEST` (or `UNCERTAIN`, MIP-WIRE-8). Measured before the change: every effect "
     "in src/ returns its observed outcome, but an effect result without one fell through to the store default (src/store/soft/store.js "
     "`commit`, `outcome = 'REQUEST_DISPATCHED'`) and was committed as dispatched; code: src/executor/consumption-point.js (a result "
     "without `REQUEST_DISPATCHED` or `TRANSITION_OBSERVED` is RECONCILING, `outcome: UNCERTAIN`); test: test/executor-outcome.test.js."),
    ("U-183", "decision", "MIP-CONF-108 (MIP-DB-12, 1.2aq U-137) stays `pending`, and the row names the subject of the decision: the "
     "source of the MIP-DEF-18 statement on a DB target is a DB-side signer listed in the policy's `trusted_servers`, not the "
     "executor; the reference implementation has no such signer, so the row stays unmeasured; no code."),
    ("U-186", "decision (wording, test)", "A solo profile mandate entry with `key_class` B carries `attestation_format` none and "
     "`attestation_type` none, and no other value; an entry with `key_class` A carries verified attestation as before (the MIP-SOLO-1 "
     "allow list); a solo deployment with any approver entry of `key_class` B is not MIP-SOLO-1 conformant, and the receipt's `solo` "
     "descriptor shows it, because `substitutes` does not name `second_hardware_key`. MIP-SOLO-1 and the 2.1 table are unchanged (the 2.1 "
     "table and schemas/ keep the 1.2ar text); MIP-OBJ-19 says it; new negative test MIP-CONF-860 (T13); code: src/issuer/mandate.js (openMandate checks the attestation by the "
     "entry's key_class, E_CREDENTIAL_ATTESTATION), src/issuer/solo.js (the descriptor names `second_hardware_key` only for a key_class A "
     "second credential), src/provision/ (the software authenticator writes key_class B with none / none)."),
    ("U-187", "decision (wording)", "The chain ref is the branch `refs/heads/coderifts/permits` of the Permit repository, because GitHub "
     "rulesets protect only `refs/heads/` and `refs/tags/` patterns (measured 2026-11-19: a ruleset with the include pattern "
     "`refs/coderifts/permits` is refused, HTTP 422, \"Invalid target patterns\"); the chain stays append-only in a separate repository "
     "with the executor as its only writer and a ruleset with `non_fast_forward` and `deletion` on the branch; the work repository holds "
     "no branch named `coderifts/permits` and no ref under `refs/coderifts/`. MIP-GIT-7, MIP-GIT-8 (its reference), MIP-CONF-821 and "
     "MIP-CONF-393 name the branch; code: src/executor/github-hook/permit-chain.js (CHAIN_REF, the single definition, and "
     "workRepoReservedRefs), src/issuer/github/inventory.js and src/issuer/github/preflight.js (check 6), src/git-hook/service.js (the "
     "self-hosted hook refuses a push of that branch to the work repo)."),
    ("U-188", "decision (wording, test)", "MIP-GIT-18: an owner-signed writer baseline for the work repo inventory. Measured 2026-11-19: the "
     "inventory counts every `contents: write` installation of GET /orgs/{org}/installations as a writer, whatever its repository selection; "
     "the GitHub REST API has no endpoint that lists the installations of one repository, and the repository list of another App's "
     "installation is readable only with the user's own token on GET /user/installations/{installation_id}/repositories (with an App token "
     "HTTP 403); in the response of GET /orgs/{org}/installations the `updated_at` field moves when the installation's repository selection "
     "changes. The rule: an App installation with `repository_selection` all is a writer; one with selected is not a writer only when the "
     "owner-signed writer baseline records it as not reaching the work repository and its `updated_at` is unchanged (compared as an instant, since GitHub returns the field in the user's time zone to a user token and in UTC to an App token (measured 2026-11-19)); "
     "everything else, "
     "including a missing baseline, counts as a writer. New negative test MIP-CONF-861 (T45, T58); new codes E_WRITER_BASELINE, "
     "E_WRITER_BASELINE_EXISTS, E_WRITER_BASELINE_SIGNATURE, E_WRITER_BASELINE_SCHEMA, E_WRITER_BASELINE_SCOPE; code: "
     "src/issuer/github/writer-baseline.js, src/issuer/github/inventory.js (writerKeys, appWriters), src/issuer/github/preflight.js and "
     "src/issuer/github/runtime.js (the baseline from the runtime directory; the slug and the owner's fix in the inventory line and the "
     "start log), src/provision/steps.js (`writers`: measured with the owner's token, signed)."),
    ("U-189", "decision (wording, test)", "MIP-GIT-17 on the hosted path: the webhook is the primary event source of the consumption point "
     "and a poll the fallback: every RIFTSEAL_GITHUB_POLL_S seconds (default 300, at least 60, no setting that turns it off) the open PR heads "
     "of the protected branch and the merge queue's group heads without a check run of the hosted check get the same check as on a "
     "delivery, at most once per head; a request that fails creates no check run (E_POLL). The public webhook URL "
     "(RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL, which the provisioning reads from the check App's webhook configuration) is probed every "
     "RIFTSEAL_GITHUB_PROBE_S seconds (default 300) and by the preflight's eighth line: an unsigned POST, passed only by the runtime's 401 "
     "with a probe echo keyed from the webhook secret (E_WEBHOOK_UNREACHABLE, E_WEBHOOK_FOREIGN); a failed probe polls at once. Measured "
     "2026-11-21 live: the tunnel process had stopped, every delivery got 530 for hours, the runtime did not see it and the self-test only "
     "waited; the redelivered event came after the Permit had expired. Decision (Peter): webhook primary, a 300 s poll fallback for the PR "
     "head and the group head, the probe of the public URL; a runtime without a reachable webhook URL still consumes within the poll "
     "interval. Decision (Peter, live-7b, closing the open point of live-7): the Permit lifetime stays 300 s (MIP-OBJ-4, a security "
     "property); while the probe fails the poll and the probe run every 60 s (the minimum) and return to the configured intervals at the "
     "first passing probe, and the probe also runs at every Permit issuance (live-7c: a webhook path that died after the last scheduled "
     "probe is found at the issuance), so a Permit of the default lifetime is consumed without any delivery (measured on the mock with a fake "
     "clock: the PR head at +60 s, the group head at +120 s; at the 300 s interval the group head poll came at +600 s and the activation "
     "was denied, expired Permit). The transition of a group stays with MIP-GIT-3 (U-190). New negative test MIP-CONF-864 (T22); new codes E_POLL, "
     "E_WEBHOOK_UNREACHABLE, E_WEBHOOK_FOREIGN; code: src/executor/github-hook/fallback.js, probe.js, webhook.js (the probe echo), "
     "hosted-check.js (one run per head), service.js, src/issuer/github/config.js, webhook-check.js, preflight.js, src/provision/steps.js "
     "(the env step), src/selftest/selftest.js (the activation window, the cause of a FAIL on the PR head)."),
    ("U-190", "decision (wording, test)", "MIP-GIT-3 on the hosted path: a single readback of the protected ref after the activating check run "
     "is not a CAS verdict; the transition is observed from the push event on the protected ref, from the merge_group destroyed event, or "
     "from a bounded poll of the ref; a transition to the group head is COMMITTED, a destroyed group without a merge is REJECTED with "
     "GitHub's reason, a ref moving elsewhere without the group head among its ancestors is REJECTED cas_conflict, and an expired "
     "observation window is RECONCILING, never REJECTED; measured 2026-11-19 live: the merge queue merges asynchronously after every "
     "required check is satisfied. The consume record's reason enum is closed (2.1), so a destroyed group's REJECTED record carries "
     "`other` and GitHub's reason is in the log of the consumption point; the check run is written once at the activation and not "
     "patched. New negative test MIP-CONF-862 (T4); code: src/executor/github-hook/observer.js (the push event, the destroyed event, the "
     "ETag poll, RIFTSEAL_GITHUB_OBSERVE_POLL_S default 15 and RIFTSEAL_GITHUB_OBSERVE_WINDOW_S default 1800; the pending observations "
     "in the store directory, resumed after a restart with the rest of the window), src/executor/github-hook/hosted-check.js, "
     "src/executor/github-hook/service.js, src/issuer/github/config.js. A required check of another App that concludes neutral "
     "satisfies the ruleset the way GitHub counts it (measured 2026-11-20, PR #39 mergeStateStatus CLEAN); MIP-GIT-16 binds the hosted "
     "check's own conclusion only."),
    ("U-193", "decision (wording, test)", "MIP-OBJ-18: beyond the UV bit, the issuer requires the UP bit of every assertion, rejects a "
     "`clientDataJSON` with `crossOrigin` other than false or with a `topOrigin`, and keeps the last accepted sign count per credential: "
     "0 after 0 is not checked (an authenticator without a counter), otherwise only a strictly greater value is accepted; the table is "
     "the issuer's own (sign-counts.json next to the store), not a consume record and not the mandate. The approver tool and the approver "
     "service run the same checks from one function. New negative test MIP-CONF-863 (T13); new codes E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, "
     "E_SIGN_COUNT; code: src/webauthn/checks.js, src/issuer/webauthn.js, src/issuer/sign-counts.js, src/approver/approval.js. Peter's "
     "decisions D1 (the solo approver is an attested hardware key, key_class A, packed, MIP-SOLO-1; MIP-SOLO-3 stays) and D2 (the "
     "approver origin https://approve.riftseal.invalid:PORT with the RP ID approve.riftseal.invalid) leave MIP-SOLO-9 and the 2.1 "
     "`approval_origin` row unchanged."),
    ("U-194", "decision (wording, test)", "MIP-GIT-8, MIP-GIT-15, MIP-GIT-18, MIP-GIT-23 (agent-auth-2a): the executor opens the PR with its own "
     "App, the executor's PR App: Contents write, Pull requests write, Checks read, Commit statuses read and Metadata read on the work "
     "repository only (the two reads for the check runs and commit statuses of its PR, on a private repository too), no events, never a "
     "bypass actor, not on the Permit repository; the preflight measures it on its permissions, its repositories and a ninth line (no "
     "bypass actor of a ruleset of the work repository or of the Permit repository, read from the inventory's bypass_actors lists); it "
     "is optional, without it the "
     "self-test agent uses the token of an account (superseded by U-195: no account token). The deployment's own Apps (the hosted check's, the issuer's, the inventory's, the "
     "executor's publishing App and its PR App) are not writers outside the executor. Measured on the mock 2026-11-22: a contents: write "
     "App outside the deployment that appeared between the issuance and the consumption was counted as a writer, yet the consumption "
     "in observe went through and the receipt claimed INVENTORY_CLEAN, the inventory state being the two reads' agreement and the count "
     "apart; now the count is taken at consumption: in observe a writer rejects the consumption by name (E_INVENTORY_WRITERS), with an "
     "attesting store the consumption goes on and the receipt keeps ENFORCE_ACTIVE (it follows from the enforcement alone, not from "
     "INVENTORY_CLEAN: measured on the mock, an enforced receipt with a writer had neither ENFORCE_ACTIVE nor OBSERVE_ONLY and the "
     "verifier answered E_CLAIM_ENFORCE_PAIR, exit 2), and INVENTORY_CLEAN needs a count of 0. The receipt gets no new field (the 2.1 table and "
     "schemas/ are unchanged); the count is in the runtime log and in the check run summary. New negative test MIP-CONF-865 (T23); new "
     "code E_INVENTORY_WRITERS; code: src/issuer/github/config.js, preflight.js, src/executor/github-hook/hosted-check.js, observer.js, "
     "service.js, src/executor/receipt.js, src/provision/steps.js, src/selftest/selftest.js."),
    ("U-195", "decision (wording, test)", "MIP-GIT-15, MIP-GIT-8 (agent-auth-3, Peter's decision D6 b): the sandbox runs on a second "
     "machine without any GitHub credential of its own; it pushes the tree and opens the PR with an installation token of the "
     "executor's PR App that the executor issues to the enrolled workload for one hour over mTLS (the issuer endpoint with the agent's "
     "client certificate, POST /v1/executor/pr-token), narrowed to the work repository (the repository_ids parameter of the token "
     "request; documented: the token cannot be granted repositories the installation was not granted); the App's private key stays on "
     "the deployment's machine; on one machine the path is the same, there is no second mode. The executor also publishes the Permit "
     "with its publishing App and signs the activation evidence (Permit-Proof) for the sandbox's commit (POST /v1/executor/prepare), "
     "since the sandbox holds no executor key, and only for the parent and the tree of the Permit's own binding (the binding carries "
     "their action_digest; the tree is read through the check App). The sandbox revokes its tokens at the end of its run, on "
     "every failure and on SIGINT / SIGTERM (DELETE /installation/token; exit 130 / 143), and the preflight fails without a PR App. "
     "The executor hands out a token only when GitHub's answer names exactly the work repository with repository_selection "
     "selected (else it revokes it), and refuses the activation evidence when the Permit chain cannot be read or its walk reaches "
     "its limit (nothing is published then). A workload outside the mandate's scope.workloads, and a token request without a PR App, "
     "are refused by name (E_EXECUTOR_REFUSED); each token issued is a log line (workload, installation, repository, expiry) and an "
     "audit record, the token itself in no log. The agent's own command is riftseal-agent request (the tree of a directory, the "
     "approvals through the approver service, the Permit, the PR; no enqueue, no merge); the self-test runs it as a child process with "
     "the agent directory only, and the account token of U-194 (RIFTSEAL_SELFTEST_GITHUB_TOKEN) is removed. New negative test "
     "MIP-CONF-866 (T23); new code E_EXECUTOR_REFUSED; code: src/issuer/github/executor-api.js, runtime.js, app.js, "
     "src/issuer/server.js, src/agent/request.js, src/provision/agent-cli.js, steps.js, src/selftest/selftest.js."),
    ("U-196", "decision (wording, test)", "2.1, MIP-WIRE-16, MIP-SEAL-24, MIP-VER-21 (schema-1, Peter's decision D8): the closed 2.1 table "
     "stays closed (an unknown key is a schema error), and the way to extend it is a versioned table. The protected header of a 2.1 object "
     "carries the spec version (the text label `spec_version`, the MIP release of the table its payload follows, today 1.2ar), listed in "
     "`crit` (RFC 9052 §3.1) so that a verifier that does not know the label rejects the object; a verifier holds one closed table per "
     "spec version and checks the payload with the table of the object's version; an object without the field is checked with the 1.2ar "
     "table, unchanged; a version it does not know is E_SPEC_VERSION_UNSUPPORTED and UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema "
     "error; the same field in pin.json versions the bundle format with the same rule. Both verifiers (src/verifier, "
     "python/riftseal_verifier) hold the 1.2ar table under that name, generated per version from the MIP release of the version "
     "(src/fixtures/schemas.js, python/tools/gen_schema21.py read spec/mip/riftseal-mip-v1.2ar.md), so the provenance label of the "
     "generated schemas is the actual source and schemas/ is unchanged; the 1.2as 2.1 rows are the 1.2ar rows. The producers (the "
     "issuer, the executor, the provisioning) write spec version 1.2ar on the ten 2.1 objects; the golden corpus keeps the earlier form "
     "(no field): its 158 bundles keep their verdict and their JCS output byte for byte, and the verifier output version "
     "(riftseal-verify/0.1.0) and the 5.1 table do not change. No new field. New negative test MIP-CONF-867 (T49), five new bundles "
     "(spec-version-*); new code E_SPEC_VERSION_UNSUPPORTED; code: src/spec-version.js, src/cose.js, src/verifier/envelope.js, "
     "inputs.js, index.js, schema21.js, src/fixtures/schemas.js, bundle-build.js, build.js, consume-vector.js, scenarios.js, "
     "python/riftseal_verifier/spec_version.py, cose.py, verifier/objects.py, core.py, schema21.py, python/tools/gen_schema21.py."),
    ("U-197", "decision (wording, test)", "2.1, 4.1, MIP-SEAL-24, MIP-VER-30, MIP-CONF-795 (schema-2, Peter's decision D9): the `record` of "
     "the bundle consume leaf is checked in both verifiers by the 2.1 consume record row with the store writer's rule, before the "
     "proofs: exactly the eleven fields of a jti record (the CANARY_IMPORT leaf: `id`, `state`, `list_hash`), their types, `reason` from "
     "the closed MIP-OBJ-26 enum with REJECTED and null otherwise, `wire_evidence_hash` only with `wire_mismatch` and `cas_conflict`, "
     "`outcome` from the MIP-OBJ-34 enum or null; a record outside the row is E_CONSUME_LEAF_SCHEMA (the code family of the consume leaf; "
     "the schema error code of the 2.1 payload table of the ten COSE objects is not used for it), MALFORMED. One JS source serves the store writer and "
     "the verifier (src/consume-record.js); the Python verifier generates the sets and enums from the 2.1 row and the MIP-OBJ-26 / "
     "MIP-OBJ-34 texts (python/riftseal_verifier/verifier/consume_record21.py). New negative test MIP-CONF-868 with three "
     "proof-consistent bundles (consume-leaf-record-extra-key, consume-leaf-record-missing-outcome, consume-leaf-record-reason-not-in-enum). "
     "The six 2.1 objects of 4.1 without a schema file since 1.2ai (activation-evidence, failure-report, canary-blocklist, "
     "owner-reattestation, owner-config-change, sampling-record) get the generated schema pair and a golden file: the valid signed case "
     "built from the 2.1 row, signed with the key of the code path, and the usual COSE and CBOR invalid cases (MIP-CONF-328, MIP-CONF-792, "
     "MIP-CONF-794, MIP-CONF-798); the configuration change is defined by the profile and not emitted by this implementation. The head "
     "assertion row names no CDDL file (not a 2.1 CBOR object: the two TPMS_ATTEST with the AK signature, MIP-PROTO-19, and the 2.2 "
     "`head-assertion` prefix). MIP-CONF-795 also covers an absent file; measured remainder: the golden files of the server statement, "
     "of the mandate history chain element and of the anchor named by 4.1 are still absent (the next step of the schema round). The "
     "offline verifier checks of the six objects do not change: the verifier checks the failure report (MIP-GIT-17); the activation "
     "evidence is checked by the issuer and the DB adapter, the re-attestation and the sampling records by the issuer, the canary block "
     "list and the configuration change by no verifier (the next step of the schema round). The verifier 2.1 payload tables (1.2ar), the "
     "5.1 output and the verifier output version do not change; the earlier bundles keep their verdict and their JCS output byte for "
     "byte. The JS and Python vector tests run the same file list (twenty files) and the same 196 cases, and the Python runs the five "
     "records of conformance/vectors/consume-record.v1.leaves.json. No new 2.1 field. New code E_CONSUME_LEAF_SCHEMA; code: "
     "src/consume-record.js, src/store/soft/record.js, src/verifier/consume-leaf.js, src/fixtures/schemas.js, table41-objects.js, "
     "build.js, consume-leaf-build.js, scenarios.js, python/riftseal_verifier/verifier/consume_record.py, consume_record21.py, "
     "consume_leaf.py, python/tools/gen_schema21.py."),
    ("U-198", "decision (wording, test)", "2.1, MIP-OBJ-41, MIP-SEAL-24, 4.1 (schema-3, Peter's decision D8 after seven AI votes): a new 2.1 table "
     "version 1.2as; the 1.2ar table stays for the objects without a spec version and those of version 1.2ar, producers write 1.2as, and "
     "both verifiers hold both tables (U-196). Four receipt fields, each required and nullable (a missing key is a schema error, null "
     "has one meaning): `writers_outside_executor_at_consumption` (uint / null; null for an unread count, and null on a path that does "
     "not count writers), `observed_tip_oid` (bstr, 20 / null) and `observed_via` (`push`, "
     "`merge_group_destroyed`, `poll` / null), the observed transition (`new_tip_oid` keeps its meaning, null in observe), and "
     "`writer_baseline_digest` (bstr, 32 / null, the 2.2 `input` digest of the payload of the owner-signed writer baseline the issuer "
     "used). MIP-OBJ-41: `INVENTORY_CLEAN` only with a writer count of 0; `TRANSITION_OBSERVED` on a git target (a Permit `target_scope` "
     "with `ref`) only with a non-null `observed_tip_oid`, the two observed fields both null or both set and set only with "
     "`TRANSITION_OBSERVED` (E_RECEIPT_FIELD); on an enforce receipt new_tip_oid and observed_tip_oid, when both non-null, name the "
     "same tip (E_RECEIPT_FIELD); on an MCP/HTTP or DB target the basis stays the `outcome` and row (6) the MIP-DEF-18 "
     "statement (a scope reading: the observed fields are git OIDs and git signals). The optional `writer-baseline` bundle element "
     "(writer-baseline.cose) is checked with the pinned owner key (E_WRITER_BASELINE_SIGNATURE) and against the digest "
     "(E_WRITER_BASELINE_DIGEST); without it the receipt is judged as before. The bundle format version of a 1.2as bundle is 1.2as in "
     "pin.json. The hosted runtime writes the measured count (U-194), the group head the ref reached and the signal of the observer "
     "(the first readback is a poll; `merge_group.destroyed` only with reason `merged` and a moved ref), and its baseline digest; the "
     "self-hosted hook writes its observed push and null for the writer count; the broker, MCP and DB paths write null for the four "
     "fields, so they carry no `INVENTORY_CLEAN`. In the same table version the five non-mandatory failure report fields are optional "
     "(`?` in the CDDL, outside `required` in the JSON Schema; the producer writes all ten). The schema files of 4.1 follow 1.2as; the "
     "three golden files absent since 1.2ai (server-statement, mandate-history, anchor) are written, so MIP-CONF-795 has no remainder. "
     "The texts of the consume leaf record check name a bstr, an array or a map by its type, a scalar as itself, in both verifiers. The "
     "5.1 table and the verifier output version (riftseal-verify/0.1.0) do not change; the earlier bundles keep their verdict and their "
     "JCS output byte for byte. New negative test MIP-CONF-869 with eleven bundles (receipt-1.2as-*); new code E_WRITER_BASELINE_DIGEST; "
     "code: src/spec-version.js, src/verifier/receipt.js, writer-baseline.js, bundle.js, index.js, constants.js, schema21.js, "
     "src/executor/receipt.js, github-hook/receipt.js, github-hook/observer.js, src/issuer/github/runtime.js, src/git-hook/service.js, "
     "src/consume-record.js, src/fixtures/schemas.js, build.js, generate.js, scenarios.js, python/riftseal_verifier/spec_version.py, "
     "verifier/rules.py, writer_baseline.py, bundle.py, core.py, constants.py, schema21.py, consume_record.py, python/tools/gen_schema21.py."),
    ("U-199", "decision (wording, test)", "MIP-GIT-7 (receipt-ref-1): the jti index of the Permit chain. Measured live (#53, the serve "
     "steps): the chain search of /v1/executor/prepare took 18 s of its 22 s, four reads per element along `previous` on a chain of about a "
     "dozen elements, and every abandoned Permit lengthens it. The chain stays the append-only list bound by `previous` (its integrity is "
     "that binding); its elements' trees now also carry the jti index of the earlier elements, `index/<jti>`: the deterministic CBOR map "
     "{`element` (the 40-hex OID of the element's commit), `permit_digest` (bstr 32)}. An element commit cannot name its own OID in its "
     "own tree, so each publication indexes the element before it, built on the head's tree (the index carries over); the CAS update of "
     "the ref is unchanged (`force: false`, 422 rebuilt at most 5 times, the index entry with it). A search with the jti reads the head "
     "element, then one index path at the head (the contents of `index/<jti>` at the head's OID): no entry is not on the chain, without "
     "a walk; an entry is believed only with its element (the jti, the `permit_digest`, an ancestor of the head), otherwise a chain "
     "error and nothing is published. A chain whose head has no index (published before U-199, the live chain) is walked along "
     "`previous` as before, and its next publication indexes every earlier element once, said in its commit message; the migration "
     "indexes at most 1000 elements: on a longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index. Measured on the "
     "P3 mock, a chain of 51 elements: a new Permit 201 reads without the index, 6 with it; an old element through the index 12. The "
     "GitHub limits (the tree listing: 100,000 entries and 7 MB with the recursive parameter; a blob up to 100 MB) bound only a "
     "recursive listing of the head tree, which the search does not make: the index holds up to 99,996 entries within the 100,000 of "
     "such a listing (the three files and the index tree besides), and the raw git tree of the index (60 bytes an entry) stays under "
     "7 MB up to 116,666 entries; an entry is a blob of 99 bytes. The inventory measures the index "
     "on every read (one more read per walked element, the head's index once): an indexed head that lacks or changes the entry of a "
     "walked element, or of one checked on an earlier read, is an integrity error (tainted, MIP-GIT-28), since a missing entry would "
     "answer “not on the chain” and let a published Permit be published again; a head carrying the searched jti with another "
     "Permit is a chain error. The self-hosted hook keeps its walk by jti (its chain has no index). New negative test MIP-CONF-870; no new code; code: "
     "src/executor/github-hook/permit-chain.js, hosted-check.js, src/issuer/github/executor-api.js, src/selftest/selftest.js."),
]


def items_table(items):
    return ["| Item | Class | Change |", "|---|---|---|"] + [f"| {i} | {c} | {t} |" for i, c, t in items]


def changelog(old17):
    """Section 17 of 1.2as: the 1.2ap → 1.2aq table of 1.2ar unchanged (17.1), then 17.2 and 17.3."""
    assert old17[0] == CHANGELOG_OLD_HEADING, old17[0]
    body = old17[1:]
    while body and body[-1] == "":
        body = body[:-1]
    return (["## 17. Change log", "", "### 17.1 1.2ap → 1.2aq"] + body
            + ["", "### 17.2 1.2aq → 1.2ar", "", "The English edition (2026-11-15)."]
            + [""] + items_table(ITEMS_12AR)
            + ["", "### 17.3 1.2ar → 1.2as", "", "The items of this release; the class is wording, decision or test."]
            + [""] + items_table(ITEMS_12AS) + [""])


def t12_row(line):
    assert line.endswith(" |") and "MIP-CONF-857" not in line
    return line[:-2] + ", MIP-CONF-857, MIP-CONF-858, MIP-CONF-859 |"


def obj45_lines(path=SRC):
    """The English MIP-OBJ-45 table rows from TRANSITIONS of src/ (the same cells as the 1.2ar table)."""
    machine = {"package": "package (MIP-OBJ-33)", "binding": "binding (MIP-PROTO-13)", "record": "consume record (MIP-OBJ-26, MIP-OBJ-34)"}
    e = statetable.esc
    return [f"| {r['id']} | {machine[r['machine']]} | {e(r['from'])} | {e(r['event'])} | {e(r['to']) if r['to'] else '—'} | "
            f"{'yes' if r['allowed'] else 'no'} | {('`' + r['code'] + '`') if r['code'] else '—'} | {', '.join(r['rules'])} |"
            for r in statetable.transitions(path)]


def apply(ar_text):
    """The 1.2as text from the 1.2ar text."""
    lines = ar_text.split("\n")
    rows = [i for i, l in enumerate(lines) if re.match(r"^\| [PBR]\d+ \| ", l)]
    assert len(rows) == statetable.EXPECTED_ROWS and rows == list(range(rows[0], rows[0] + len(rows)))
    generated = obj45_lines()
    assert generated == [lines[i] for i in rows], "the MIP-OBJ-45 table of 1.2ar differs from src/issuer/state-table.js"
    lines[rows[0]:rows[-1] + 1] = generated
    start = lines.index(CHANGELOG_OLD_HEADING)
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("## "))
    lines[start:end] = changelog(lines[start:end])
    text = "\n".join(lines)
    text = live_annex(text)
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12as: {n} occurrences of {old[:70]!r}"
        if new is None or new.startswith("append:"):
            i = text.index(old)
            j = text.index("\n", i)
            line = text[i:j]
            if new is None:
                line = t12_row(line)
            else:
                assert line.endswith(" |") and new[7:] not in line
                line = line[:-2] + ", " + new[7:] + " |"
            text = text[:i] + line + text[j:]
        else:
            text = text.replace(old, new)
    return text


# schema-4 (1.2at): the published 1.2as annex comes from a frozen snapshot of the grep (the src/ error codes as of commit b784c6d,
# frozen/error-codes-1.2as.json), so a new or moved code in src/ changes only the 1.2at annex and the 1.2as reproduction stays
# byte-identical; the live grep feeds the 1.2at annex (changes12at.py) and test/p11-mip-meta.test.js.
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2as.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2as snapshot, in the same form as error_codes()."""
    return {c: (first, n) for c, (first, n) in json.load(open(path, encoding="utf-8")).items()}


def live_annex(text, codes=None):
    """Annex 18 from the grep of src/ (the 1.2ar text carries the frozen 1.2ar annex); 1.2as: its frozen snapshot, 1.2at passes the live grep."""
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("## 18. "))
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    tail = lines[end:]
    main = "\n".join(lines[:start] + tail)
    annex = AR.annex_lines(main, codes=frozen_error_codes() if codes is None else codes)
    return "\n".join(lines[:start] + annex + tail)


def adjust_stats(stats):
    """The rule count and keyword counts of gen.py come from the 1.2aq rule data; 1.2as adds MIP-XLT-15 (MAY) and MIP-CONF-857."""
    kw = dict(stats["keywords"])
    kw["MAY"] = kw.get("MAY", 0) + 1
    area = dict(stats["per_area"])
    area["XLT"] = area.get("XLT", 0) + 1
    return dict(stats, rules=stats["rules"] + 1, keywords=kw, per_area=area, tests=stats["tests"] + 3)
