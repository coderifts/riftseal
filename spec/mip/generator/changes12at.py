# MIP 1.2at: the owner key rotation (schema-4, Peter's decision D12 of 2026-11-23), on top of 1.2as (changes12as.py).
#
# apply() takes the 1.2as text that gen.py composes in memory (changes12as.apply, with the frozen 1.2as annex) and applies the 1.2at
# item U-200 as exact, single-occurrence edits: MIP-DEF-22 leaves the deferral with its fixed fields (the key change object, a new
# 2.1 row, table version 1.2at), the new rule MIP-OBJ-46 (the chain rule, the mandate history bound to the chain by position), the
# MIP-VER-19 and MIP-DIV-21 additions, the 4.1 row, the new tests MIP-CONF-871…MIP-CONF-881 and section 17.4; annex 18 is
# regenerated from the live grep of src/ (the 1.2as annex stays the frozen snapshot, changes12as.frozen_error_codes).
# MIP_LAYER=12as keeps reproducing 1.2as byte for byte.
# hotfix-011-b2 (1.2au): the published 1.2at annex now comes from a frozen snapshot of the grep (the src/ error codes as of commit
# 37ff545, frozen/error-codes-1.2at.json, 465 codes), so a new or moved code in src/ changes only the 1.2au annex (changes12au.py)
# and MIP_LAYER=12at keeps reproducing 1.2at byte for byte.
import os
import changes12aq as AQ
import changes12as as AS

VERSION = "1.2at"
OUT_NAME = "riftseal-mip-v1.2at.md"

HEADER_OLD = AS.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2at — wire identifier riftseal-mip/1.0 — supersedes 1.2as"

NEW_CONF = [f"MIP-CONF-{n}" for n in range(871, 882)]
NEW_CONF_TEXT = ", ".join(NEW_CONF[:-1]) + " and " + NEW_CONF[-1]

LIMIT = ("The binding by position has a limit: the `mandate_history_head` of a `compromise` key change is the claim of the recovery "
         "signer, and an element written with a stolen owner key after the theft but before that head is not told apart by the verifier "
         "(its time is signed by the same key); the recovery key is the root of every `compromise` step, so a second `compromise` key "
         "change with the same recovery key is valid.")

KEY_CHANGE_ROWS = """**Owner key change** — `typ` `application/vnd.riftseal.key-change.v1+cwt` — MIP-DEF-22, MIP-OBJ-46, MIP-VER-19 (table version 1.2at)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `generation` | `generation` (tstr) | uint | 0 for the first key change of the chain; each following one is exactly one more (MIP-OBJ-46) |
| `previous_change_digest` | `previous_change_digest` (tstr) | bstr, 32 / null | null if and only if `generation` is 0; otherwise the 2.2 `input` digest of the COSE bytes of the previous key change (MIP-OBJ-46) |
| `successor_public_key` | `successor_public_key` (tstr) | map | the COSE_Key of the new owner signing key (MIP-OBJ-1, MIP-WIRE-16) |
| `reason` | `reason` (tstr) | tstr ∈ {`planned`, `compromise`} | `planned`: signed with the outgoing owner key; `compromise`: signed with the pinned recovery key alone (MIP-DEF-22) |
| `mandate_history_head` | `mandate_history_head` (tstr) | bstr, 32 | the `mandate_digest` of the last mandate history chain element signed with the outgoing owner key; every later element is signed with the successor key (MIP-OBJ-46) |

"""

OBJ_46 = ("| MIP-OBJ-46 | MUST | The owner key change chain (MIP-DEF-22, 1.2at U-200): its root is the owner signing key of the verifier's "
          "pin (`owner_keys`, MIP-DEF-21), and its elements are the key change objects of the bundle (2.1, table version 1.2at), taken by "
          "`generation` from 0, each exactly one more; a skipped or repeated generation is E_KEY_CHANGE_GENERATION. "
          "`previous_change_digest` is null on generation 0 and otherwise the 2.2 `input` digest of the previous key change's COSE "
          "bytes, else E_KEY_CHANGE_DIGEST. A `planned` key change is signed with the chain's current owner key (on generation 0 the "
          "pinned one), a `compromise` key change with the pinned recovery key alone (`recovery_keys` of the pin): a signer that is "
          "neither is E_KEY_CHANGE_SIGNER, the other of the two for the reason is E_KEY_CHANGE_REASON_SIGNER, and a `compromise` key "
          "change without a pinned recovery key is E_KEY_CHANGE_RECOVERY_MISSING; a `successor_public_key` that is not a supported "
          "COSE_Key, that is an issuer-operator key (MIP-OBJ-44), that is the pinned recovery key or that is the owner key the key change "
          "replaces (1.2at U-204) is E_KEY_CHANGE_SUCCESSOR. The chain ends at its first error. The "
          "end of the valid chain is the current owner key: the policy and the writer baseline open with it. The mandate history is "
          "bound to the chain by position, not by time (the times of a chain element and of a mandate are signed by the same key whose "
          "era they would place it in): the chain elements up to the one that a key change's `mandate_history_head` names are signed "
          "with the outgoing key of that key change, every later one with its successor key, else E_KEY_CHANGE_ERA, and a head that "
          "names no element of the chain, in chain order, is E_KEY_CHANGE_HEAD (the bundle or the pin carries the mandate history up to "
          "the first key change's head); a mandate opens with the key of its own chain element "
          "(the element whose `mandate_digest` is its digest) or, without one, with the current owner key, else E_MANDATE_SIGNER. "
          "Without a key change everything is as before (the pinned owner key). | 1.2at U-200; MIP-DEF-22; TL |")

CONF_ROWS = [
    ("871", "positive", "A `planned` key change (generation 0) signed with the pinned owner key introduces the successor key; the policy "
     "with the same payload (the same `policy_digest`) and the new mandate version with its mandate history chain element are signed "
     "with the successor key, the earlier chain element named by `mandate_history_head` stays signed with the pinned key; a receipt "
     "of the new mandate and a receipt of the earlier one (its as_of before the new element) are both accepted (MIP-OBJ-46)."),
    ("872", "positive", "Two `planned` key changes (generation 0 and 1, the second's `previous_change_digest` the 2.2 `input` digest of "
     "the first): the mandate history has one element per key, each bound by the `mandate_history_head` of its key change; the "
     "mandate of the third key is accepted (MIP-OBJ-46)."),
    ("873", "positive", "A `compromise` key change signed with the pinned recovery key alone (`recovery_keys` of a bundle of format "
     "1.2at) introduces the successor key; the new mandate signed with it is accepted (MIP-DEF-22, MIP-OBJ-46)."),
    ("874", "negative", "A key change chain with a skipped generation (0, then 2): E_KEY_CHANGE_GENERATION; the chain ends at "
     "generation 0, and a mandate signed with a later key is E_MANDATE_SIGNER (MIP-OBJ-46)."),
    ("875", "negative", "A `planned` key change signed with a key that is neither the chain's current owner key nor the pinned "
     "recovery key: E_KEY_CHANGE_SIGNER (MIP-OBJ-46)."),
    ("876", "negative", "The reason and the signer do not pair: a `compromise` key change signed with the outgoing owner key, and a "
     "`planned` key change signed with the recovery key: E_KEY_CHANGE_REASON_SIGNER (a stolen owner key cannot sign its own "
     "replacement, MIP-DEF-22, MIP-OBJ-46)."),
    ("877", "negative", "A broken chain digest: generation 1 whose `previous_change_digest` is not the 2.2 `input` digest of "
     "generation 0, and generation 0 with a non-null `previous_change_digest`: E_KEY_CHANGE_DIGEST (MIP-OBJ-46)."),
    ("878", "negative", "A `compromise` key change in a bundle whose pin names no recovery key: E_KEY_CHANGE_RECOVERY_MISSING; a pin "
     "whose recovery key is its owner key: E_PIN (MIP-OBJ-46)."),
    ("879", "negative", "The mandate history bound by position: a chain element after the `mandate_history_head` of a key change, "
     "signed with the outgoing key (what a stolen key could add, dated before the key change), is E_KEY_CHANGE_ERA; a "
     "`mandate_history_head` that names no element of the chain, also a history that does not reach it (the pin holds only the newest "
     "element), is E_KEY_CHANGE_HEAD (MIP-OBJ-46)."),
    ("880", "negative", "A mandate, a policy and a mandate history chain element signed with another owner key, without a key change "
     "that introduces it: E_MANDATE_SIGNER, as before 1.2at; a pin of the bundle format 1.2at with two owner keys: E_PIN (`owner_keys` "
     "is the chain's root with one key) (MIP-DEF-21, MIP-OBJ-46)."),
    ("881", "negative", "A key change object outside its 2.1 row: without the spec version (the 1.2ar and 1.2as tables have no key "
     "change row), without a field of the row, or with a `reason` outside its enum: E_SCHEMA; the chain ends there (2.1, "
     "MIP-OBJ-46)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T20 | 1.2at U-200 |" for n, kind, text in CONF_ROWS)

DEF_22_OLD = ("| MIP-DEF-22 | Rotation of the owner signing key: the new key is introduced by a key change object signed with the old "
              "key (the internal rationale does not contain it). | TL; MIP-DEF-21; MIP-VER-19 |\n")
DEF_22 = ("| MIP-DEF-22 | Rotation of the owner signing key: the new key is introduced by a key change object (2.1, table version 1.2at); "
          "a `planned` key change is signed with the outgoing owner key, a `compromise` key change with the owner's pinned recovery "
          "key alone, because the outgoing key would otherwise sign its own replacement (1.2at U-200); the chain rule is MIP-OBJ-46. "
          "| TL; MIP-DEF-21; MIP-VER-19; 1.2at U-200 |")

ITEMS_12AT = [
    ("U-200", "decision (wording, field, test)",
     "MIP-DEF-22, 2.1, MIP-OBJ-46, MIP-VER-19, MIP-DIV-21, 4.1 (schema-4, Peter's decision D12 of 2026-11-23): the owner key rotation. "
     "MIP-DEF-22 leaves the deferral with fixed fields: the key change object, a new 2.1 row and therefore table version 1.2at (the "
     "other rows are those of 1.2as; an object carries its own table version, so a producer writes the key change as 1.2at and every "
     "other object as 1.2as), with `iat`, `generation`, `previous_change_digest`, `successor_public_key`, `reason` and "
     "`mandate_history_head`, all required. The DEF-22 text said the new key is signed with the old key; with `reason: compromise` "
     "the pinned recovery key signs alone, so the text names both signers (Peter's decision). `mandate_history_head` is a field "
     "beyond the five of the decision (Peter's decision after the measurement): the time of a mandate history element and of a mandate "
     "is signed by the key whose era it would select, so a stolen key could sign elements dated before the key change; the head binds "
     "the history to the chain by position. The key register (issuer-signed, `keys[]`) is unchanged; `owner_keys` of the pin stays the "
     "root with one element, and the new pin field `recovery_keys` ({`kid`, `cose_key`}, one element, bundle format 1.2at) names the "
     "recovery key; the policy payload is unchanged at a key change (the `policy_digest` stays), the mandate gets a new version and a "
     "new history element; the receipt fields and the receipt signature are unchanged. With one owner there is no protection against "
     "a compromised recovery key (MIP-DIV-21). " + LIMIT + " New rule MIP-OBJ-46; new tests " + NEW_CONF_TEXT + "; new codes E_KEY_CHANGE_GENERATION, "
     "E_KEY_CHANGE_DIGEST, E_KEY_CHANGE_SIGNER, E_KEY_CHANGE_REASON_SIGNER, E_KEY_CHANGE_RECOVERY_MISSING, E_KEY_CHANGE_SUCCESSOR, "
     "E_KEY_CHANGE_ERA, E_KEY_CHANGE_HEAD, and for the producer (riftseal-provision owner-key rotate) E_KEY_CHANGE_CHAIN, E_RECOVERY_KEY "
     "and E_RECOVERY_NOT_PINNED; code: src/verifier/key-change.js, python/riftseal_verifier/verifier/key_change.py, "
     "src/provision/rotate.js (riftseal-provision owner-key rotate)."),
]

# receipt-ref-2 (D10, Peter's decision of 2026-11-22): the receipt bundle on the receipt ref (U-201)
REF_CONF = [f"MIP-CONF-{n}" for n in range(882, 890)]
GIT_30 = ("| MIP-GIT-30 | MUST | The receipt bundle on the Permit repository (1.2at U-201): after the hosted runtime wrote a receipt, it publishes "
          "the receipt's bundle in its one-file form (`bundle.cbor`, 5.1) on the branch `refs/heads/coderifts/receipts` of the Permit "
          "repository (MIP-GIT-7), at `receipts/<jti, 32 lowercase hex>/bundle.cbor`; each commit's tree is the previous one with this "
          "entry added and its single parent is the previous head; the update is `force: false`, after a concurrent update (HTTP 422) the "
          "commit is rebuilt on the new head, at most 5 times; a jti has one bundle: the same bytes again add no commit (the same blob OID "
          "at its path), other bytes for a published jti are refused. The writer is the executor's publishing App (its `contents: write` "
          "on the Permit repository, the same as for the chain); until the publication succeeds the receipt stands and the publication is "
          "retried with the same bytes, never with a second receipt. The ruleset of the Permit repository protects both branches by their "
          "exact names (`non_fast_forward`, `deletion`, no bypass actor), and the work repository carries neither branch name (MIP-GIT-8). "
          "The merge group check run summary names the bundle's URL after the receipt line, or a fixed sentence while it is not "
          "published, and is patched again until it does; the conclusion is the decision and is not patched. | 1.2at U-201; MIP-GIT-7; "
          "docs.github.com (git refs, blobs, trees) |")
VER_31 = ("| MIP-VER-31 | MUST | The bundle has two forms with the same verification (1.2at U-201): the directory of 5.1's bundle files, and "
          "one file `bundle.cbor`, the deterministic CBOR map from those file names (tstr) to their bytes (bstr), `pin.json` and "
          "`as-of.json` included as their bytes; both forms give the same bundle and byte-identical output in both verifiers. The "
          "one-file form is closed: a name outside the bundle's file names, a value that is not a bstr, or a JSON element that is not JSON "
          "is refused. The format is not a 2.1 object (no new table version). | 1.2at U-201 |")
REF_ROWS = [
    ("882", "positive", "The receipt bundle on the receipt ref: the first publication creates `refs/heads/coderifts/receipts` with "
     "`receipts/<jti>/bundle.cbor`, the next jti appends (the tree keeps the earlier bundle, the single parent is the previous head), "
     "written with the executor's publishing App (MIP-GIT-30).", "T24"),
    ("883", "negative", "The same bundle bytes again for a published jti add no commit (the same blob OID at its path) and name the "
     "commit that carries them; other bytes for that jti are refused (MIP-GIT-30).", "T24"),
    ("884", "fault injection", "A concurrent update of the receipt ref between the read and the ref update (HTTP 422): the commit is "
     "rebuilt on the new head; five refused updates stop with the ref where it was (MIP-GIT-30).", "T24"),
    ("885", "positive", "The merge group check run summary names the published bundle's URL after the receipt line; the conclusion "
     "stays the decision (`success`), the summary PATCH carries no conclusion (MIP-GIT-30).", "T24"),
    ("886", "negative", "A failed first publication: the summary carries the fixed sentence that the bundle is not published, the "
     "receipt stands; a further failed attempt leaves the summary as it is (its text does not change: no PATCH); the attempt that "
     "publishes the same bytes (no second receipt) patches the summary again with the URL and closes the entry, after which nothing "
     "patches it (MIP-GIT-30).", "T24"),
    ("887", "negative", "The ruleset of the Permit repository without the exact receipt ref (only the chain ref): the deployment "
     "check fails; a branch with the receipt ref's name in the work repository fails as well (MIP-GIT-30, MIP-GIT-8).", "T24"),
    ("888", "positive", "Every bundle in its one-file form `bundle.cbor` gives the same bundle and the byte-identical output of its "
     "directory form, in both verifiers and through the command line; the golden copies give their directory bundle's expected "
     "output (MIP-VER-31).", "T34"),
    ("889", "negative", "A one-file bundle with a name outside the bundle's file names, a value that is not a bstr, a `pin.json` "
     "that is not JSON, or a CBOR value that is not a map is refused (MIP-VER-31).", "T34"),
]
REF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2at U-201 |" for n, kind, text, t in REF_ROWS)
BUNDLE_FILE_PARAGRAPH = ("The bundle in one file (1.2at U-201, MIP-VER-31): `bundle.cbor` is the deterministic CBOR map from the file "
                         "names of the bundle directory (`receipt.cbor`, `permit.cbor`, …, the `<prefix>.<n>.<ext>` list elements, "
                         "`pin.json`, `as-of.json`) to their bytes; the verifier reads it with the same result as the directory "
                         "(`riftseal-verify --bundle-file`). It is a bundle format, not a 2.1 object: the 2.1 table and its version "
                         "(1.2at) are unchanged. The hosted runtime publishes it on the receipt ref (MIP-GIT-30).")
U_201 = ("MIP-GIT-30, MIP-VER-31, 4.1, 5.1, U-190 (receipt-ref-2, Peter's decision D10 of 2026-11-22): the receipt bundle leaves the "
         "deployment's machine. The bundle gets a one-file form, `bundle.cbor` (the deterministic CBOR map of the bundle file names to "
         "their bytes; both verifiers read it with the directory's result; a bundle format, no 2.1 row and no new table version). The "
         "hosted runtime publishes it on the second branch of the Permit repository, `refs/heads/coderifts/receipts`, at "
         "`receipts/<jti>/bundle.cbor`, append-only with the CAS pattern of the chain (`force: false`, rebuilt after HTTP 422, at most 5 "
         "times), one bundle per jti (the same bytes again: no commit); the writer is the executor's publishing App with the "
         "`contents: write` it has on that repository (measured in the code: no new permission; the check App reads it with its "
         "`contents: read`). The merge group check run summary names the bundle's URL after the receipt line, or a fixed sentence while it "
         "is not published, patched again until it does; there is no separate check run. U-190 is narrowed to the conclusion: the check "
         "run's conclusion is written once at the activation and not patched, it is the decision; the receipt is the evidence. The "
         "self-test reads the bundle from the receipt ref and checks it with both verifiers; the runtime's receipt directory is a second "
         "measurement. The Permit repository's ruleset includes both branches by their exact names (the deployment check reads the "
         "exact names, a pattern is not evaluated), the work repository carries neither name. New rules MIP-GIT-30, MIP-VER-31; new "
         "tests MIP-CONF-882…MIP-CONF-889; no new code; code: src/executor/github-hook/receipt-ref.js, src/verifier/bundle-file.js, "
         "python/riftseal_verifier/verifier/bundle.py, src/executor/github-hook/observer.js, src/selftest/selftest.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-201", "decision (wording, test)", U_201)]

# path-scope-1 (U-202): the path scope of the mandate, scope.visible_paths given a normative meaning
PROTO_48 = ("| MIP-PROTO-48 | MUST | The path scope of the mandate (1.2at U-202): the elements of `scope.visible_paths` (MIP-DEF-21) name "
            "the paths of the tree that a Permit may change. An element that ends in `/` is a directory prefix and covers every path that "
            "begins with it; any other element is an exact path; the comparison is byte for byte on the paths of the MIP-GIT-9 tree "
            "encoding, without a glob; the single element `/` is the whole tree and stands alone. On a git target (MIP-OBJ-40) the issuer "
            "reads the parent tree itself, the tree of the current head of the protected ref (`refs/heads/<scope.branch>`), which the "
            "binding's `parent_oid` names: a binding whose `parent_oid` is another commit gets no Permit (its material does not match the "
            "sealed `action_digest`, E_DIGEST_MISMATCH, MIP-XLT-10); it reads the requested tree as well, and takes their symmetric "
            "difference: a path that is in only one of the two trees (added, removed), or in both with another content, "
            "mode, symlink target or submodule pointer, is changed; a rename changes both of its paths. Every changed path falls under an "
            "element of `scope.visible_paths`, else the issuer rejects the Permit request with E_MANDATE_SCOPE (`field_path: "
            "package.bindings[<binding_index>]`), without a Permit and without a lease. A tree that the issuer cannot list completely (a "
            "truncated listing), and a git target for which the issuer reads no tree, give no Permit unless the scope is the whole tree `/` "
            "(fail closed). The receipt does not carry the path check, and the verifier does not repeat it: the guarantee is the issuer's "
            "issuance rule together with the tree binding of the hosted check (MIP-GIT-9, MIP-GIT-11). | 1.2at U-202; MIP-DEF-21; "
            "MIP-PROTO-46 |")
PATH_CONF = ("| MIP-CONF-890 | negative | On a git target the requested tree changes a path outside the mandate's `scope.visible_paths` "
             "(an added path, a removed path, a mode change, one side of a rename, a changed symlink target); E_MANDATE_SCOPE (`field_path: "
             "package.bindings[0]`), without a Permit and a lease. A change inside the scope gets the Permit; the single element `/` admits "
             "every path; the directory prefix `src/` covers `src/a.js` and not `src`, the exact path `README.md` only itself; a truncated "
             "tree listing, and a git target for which the issuer reads no tree, give no Permit under a scope other than `/`. | T1 | 1.2at "
             "U-202 |")
U_202 = ("MIP-PROTO-48, MIP-DEF-21, MIP-XLT-12 (path-scope-1): the path scope of the mandate. `scope.visible_paths` was a field "
         "without a stated meaning (\"visible paths\", per the internal rationale, which is not part of the MIP); it gets one: the paths of "
         "the tree a Permit may change, with the syntax and the issuance rule of the new MIP-PROTO-48, which takes the place of the "
         "internal rationale reference for this field in MIP-DEF-21. The field, its type and the 2.1 table, its description included, are "
         "unchanged (no new table version, no new object). The receipt does not carry the path check, no claim expresses it, and the verifier does not repeat it "
         "(the bundle holds no tree); the guarantee is the issuer's issuance rule together with the tree binding of the hosted check "
         "(MIP-GIT-9, MIP-GIT-11): a tree checked at issuance cannot widen at the merge. On the hosted path the issuer reads both trees "
         "through the check App (the parent commit's tree listed without blob contents); the issuer of the self-hosted path reads no "
         "tree, so only the whole-tree scope `/` is issued there. The git translator becomes version 2: after its two lines it lists the "
         "changed paths with their kind (added, removed, modified, mode), sorted by path, at most 50, then the count of the rest; its "
         "translator digest changes, so a mandate and a policy that pin version 1 are signed again (the owner's `translator_digests`). "
         "New rule MIP-PROTO-48; new test MIP-CONF-890; no new code (E_MANDATE_SCOPE); code: src/issuer/path-scope.js, "
         "src/issuer/permit.js, src/issuer/github/runtime.js, src/executor/github-hook/tree.js, src/xlt/git.js, src/agent/request.js, "
         "src/provision/steps.js (RIFTSEAL_VISIBLE_PATHS).")

ITEMS_12AT = [*ITEMS_12AT, ("U-202", "decision (wording, test)", U_202)]

# recovery-pin-1b (U-203): the verifier pin of a bundle verdict is configured, not the bundle's; the replacement of the recovery key
PIN_CONF = ("| MIP-CONF-891 | negative | A bundle whose `pin.json` carries another owner root and another recovery key than the verifier's "
            "configured pin: judged with the configured pin (`--pin`) INVALID (exit 1), the reasons are the configured pin's codes, each "
            "ending with the sentence that the bundle carries a pin whose trust-root keys differ from the configured pin and both sides' "
            "kids, and the standard error line says `other`; with `--trust-bundle-pin` VALID; a configured pin with the same content as "
            "the bundle's VALID, the line says `same` (also with another member order and whitespace); neither switch is a usage error "
            "(exit 2, no output); the 5.1 output is unchanged; the same bytes from both reference verifiers. | T20 | 1.2at U-203 |")
VER_19_TRACE = ("| MIP-VER-19 | MUST | MIP-CONF-115, MIP-CONF-213, MIP-CONF-616, MIP-CONF-617, MIP-CONF-626, MIP-CONF-638, MIP-CONF-643, "
                "MIP-CONF-764, MIP-CONF-765, MIP-CONF-769, MIP-CONF-770, MIP-CONF-778, MIP-CONF-780, MIP-CONF-784, MIP-CONF-785, "
                "MIP-CONF-786, MIP-CONF-808, MIP-CONF-809")
DIV_21_U203 = (" Replacing the recovery key is a new pin, and against a leaked one only a verifier configured with the new pin stops the "
               "holder (1.2at U-203).")
U_203 = ("MIP-DEF-21, MIP-VER-19, MIP-DIV-21, MIP-OBJ-46 (recovery-pin-1b): the verifier pin of a bundle verdict and the replacement of "
         "the recovery key. Replacing the recovery key is not a key change object: the recovery key is constant for the owner key change "
         "chain (MIP-OBJ-46), and its replacement is a new pin. A pin without `recovery_keys` cannot make a `compromise` key change "
         "(E_KEY_CHANGE_RECOVERY_MISSING); its path is likewise a new pin. The verifier pin of MIP-DEF-21 is a value configured "
         "independently of the bundle: in bundle mode the reference verifiers judge with the given pin (`--pin`, every field of which "
         "decides: `spec_version`, `owner_keys`, `issuer_keys`, `recovery_keys`, `mandate_history`, `key_status_snapshots`, "
         "`log_checkpoints`) and do not read the bundle's `pin.json` for the verdict; they trust the bundle's own pin only on an explicit "
         "switch (`--trust-bundle-pin`), and with neither the run is a usage error (exit 2). A bundle valid under its own pin is "
         "self-consistent, not genuine. The 5.1 output does not carry the pin source and is unchanged; the CLI names it in one line on "
         "standard error: the sha256 of the configured pin file and of the bundle's `pin.json`, and whether their trust roots "
         "(`spec_version`, `owner_keys`, `issuer_keys`, `recovery_keys`, compared by kid and key material, not by the JSON text) are the "
         "same, other (a key field differs) or other in `spec_version` only, or, under the switch, that `log_completeness` and freshness rest on the bundle's own pin; an INVALID verdict "
         "against a bundle pin with other trust-root keys ends each reason with a sentence that names both sides' kids. No signed object "
         "binds the pin: the receipt, the Permit and the other 2.1 objects carry no fingerprint or content of it, so the comparison is "
         "between the two pin files. The holder of a leaked recovery key can introduce an owner key at every verifier whose "
         "configured pin holds that key; a new pin stops it only at the verifiers configured with the new pin; verification under the old "
         "pin cuts both ways: it attests genuine old receipts and forged ones with the same fidelity. Whether the holder also obtains a "
         "Permit depends on the issuer, which the verifier does not see; the issuer reads its owner objects from its runtime directory. "
         "Offline, from one bundle, an in-band replacement is possible only two ways: a successor written into the pin before the leak "
         "(pre-rotation), or the issuer's countersignature as a witness, which would make the issuer the arbiter of owner authority, "
         "against MIP-OBJ-44; neither is part of this release. New test MIP-CONF-891; no new rule, field or code; code: "
         "src/verifier/pin-source.js, bin/riftseal-verify.js, python/riftseal_verifier/verifier/pin_source.py, "
         "python/riftseal_verifier/cli.py, src/selftest/selftest.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-203", "decision (wording, test)", U_203)]

# verifier-sweep-1 (U-204): the successor of an owner key change is neither the pinned recovery key nor the key it replaces
SUCC_CONF = ("| MIP-CONF-892 | negative | An owner key change whose `successor_public_key` is the pinned recovery key, and one whose "
             "successor is the owner key the change replaces (on the model of the `compromise` key change of MIP-CONF-873): "
             "E_KEY_CHANGE_SUCCESSOR, the chain ends at that key change, and a mandate or a policy signed with that successor does not "
             "open; the same bytes from both reference verifiers. | T20 | 1.2at U-204 |")
U_204 = ("MIP-OBJ-46, MIP-DEF-22 (verifier-sweep-1): the successor of an owner key change. The `successor_public_key` of a key change "
         "is neither the pinned recovery key nor the owner key the key change replaces (the chain's current owner key), else "
         "E_KEY_CHANGE_SUCCESSOR, as for an issuer-operator key. Without the rule the two roles would no longer be separate: a recovery "
         "key that becomes the owner signing key signs the `planned` and the `compromise` key changes alike, which the pin itself "
         "forbids (the recovery key is not the owner key of `owner_keys`, E_PIN); and a key change to the key it replaces changes "
         "nothing but the chain's generation, so that a `compromise` key change would leave the stolen key the owner key. The "
         "provisioning's key change writes a freshly generated successor (src/provision/rotate.js), so it cannot write either. New "
         "test MIP-CONF-892; no new code or field; code: src/verifier/key-change.js, python/riftseal_verifier/verifier/key_change.py.")

ITEMS_12AT = [*ITEMS_12AT, ("U-204", "decision (wording, test)", U_204)]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release",
     "MIP 1.2at supersedes 1.2as: the items of section 17.4, U-200, the owner key rotation, with the key change object of MIP-DEF-22 in "
     "the 2.1 table (table version 1.2at), the new rule MIP-OBJ-46 and the new tests " + NEW_CONF_TEXT + ", and U-201, the receipt "
     "bundle on the receipt ref of the Permit repository and the one-file bundle, with the new rules MIP-GIT-30 and MIP-VER-31 and the "
     "new tests MIP-CONF-882…MIP-CONF-889; the other rules, tests, fields and codes are those of 1.2as. MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release"),
    ("- **Version.** This file is MIP 1.2as, which supersedes 1.2ar (the English edition of 1.2aq); ",
     "- **Version.** This file is MIP 1.2at, which supersedes 1.2as (1.2as supersedes 1.2ar, the English edition of 1.2aq); "),
    # 2.1: the table version 1.2at, an object's own table version
    ("(a tstr, today `1.2as`)", "(a tstr, today `1.2as`, and `1.2at` on the key change object)"),
    ("marked optional. The same",
     "marked optional. Since 1.2at U-200 the rows below are the table of version 1.2at: the 1.2as rows unchanged and the key change "
     "row of MIP-DEF-22 added. An object carries its own table version, the version in which its row last changed: a producer writes "
     "the key change object as 1.2at and every other object of this table as 1.2as, and the 1.2ar and 1.2as tables have no key change "
     "row (a key change object without the spec version, or of version 1.2ar or 1.2as, is a schema error). The same"),
    ("**Sampling post-verification record** — ", KEY_CHANGE_ROWS + "**Sampling post-verification record** — "),
    (" The key rotation object (MIP-DEF-22) is not in the table because of the deferral.", ""),
    # MIP-OBJ-46
    ("in the decision table); MIP-PROTO-8 |", "in the decision table); MIP-PROTO-8 |\n" + OBJ_46),
    # MIP-VER-19: the chain root and the recovery key of the pin
    ("the ceiling of the receipt is `proves: request`. | internal rationale |",
     "the ceiling of the receipt is `proves: request`; since 1.2at U-200 the pinned owner signing key is the root of the owner key "
     "change chain (MIP-OBJ-46): the owner objects open with the key that the bundle's key change objects (`key-change.<generation>.cose`) "
     "give, the bundle format 1.2at adds the pin field `recovery_keys` (one {`kid`, `cose_key`} entry, the recovery key of a "
     "`compromise` key change; in the bundle format 1.2at `owner_keys` holds exactly one key, the chain's root, and the recovery key is "
     "not that key, else E_PIN), and without a key change the pinned owner key opens them as before. | internal rationale; 1.2at U-200 |"),
    # MIP-DIV-21: the recovery key
    ("(on the model of MIP-SOLO-2, in every profile).",
     "(on the model of MIP-SOLO-2, in every profile). Since 1.2at U-200 the owner signing key can be replaced (MIP-DEF-22, "
     "MIP-OBJ-46); with one owner there is no protection against a compromised recovery key: its holder introduces any owner key with "
     "a `compromise` key change, and the verifier accepts it, since the pinned recovery key is the root of that step; the receipt "
     "cannot claim the contrary. " + LIMIT + DIV_21_U203),
    # MIP-DEF-21 / MIP-DEF-22: out of the deferral
    ("the rotation of the key is deferred (MIP-DEF-22)", "the rotation of the key is the key change chain (MIP-DEF-22, MIP-OBJ-46, 1.2at U-200)"),
    (DEF_22_OLD, ""),
    ("internal rationale (Mandate); RFC 8949 §4.2.1 |", "internal rationale (Mandate); RFC 8949 §4.2.1 |\n" + DEF_22),
    # 4.1: the schema pair and the golden file of the key change
    ("| Mandate history chain element | `schemas/mandate-history",
     "| Owner key change (MIP-DEF-22) | `schemas/key-change.v1.cddl`, `schemas/key-change.v1.schema.json` | "
     "`conformance/vectors/key-change.v1.json` | MIP-CONF-871, MIP-CONF-872, MIP-CONF-873 | " + ", ".join(NEW_CONF[3:]) + " |\n"
     "| Mandate history chain element | `schemas/mandate-history"),
    # the tests, the trace table and the T-matrix
    (AS.CONF_870, AS.CONF_870 + "\n" + CONF_LINES),
    ("| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |",
     "| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |\n| MIP-OBJ-46 | MUST | " + ", ".join(NEW_CONF)
     + " | — | — | T20 | verifier |"),
    ("| T20 | mandate widening without a signature | ", "append:" + ", ".join(NEW_CONF)),
    # receipt-ref-2 (U-201): the receipt ref, the one-file bundle, U-190 narrowed to the conclusion
    ("shorter than `total_commits` (MIP-CONF-628); measured only on the mock GitHub (2026-11-13), the live measurement after deployment |",
     "shorter than `total_commits` (MIP-CONF-628); measured only on the mock GitHub (2026-11-13), the live measurement after deployment |\n" + GIT_30),
    ("MIP-PROTO-44, MIP-OBJ-28 (1.2ap fix); MIP-OBJ-26, 1.2as U-197 |", "MIP-PROTO-44, MIP-OBJ-28 (1.2ap fix); MIP-OBJ-26, 1.2as U-197 |\n" + VER_31),
    ("\n## 6. GIT", "\n" + BUNDLE_FILE_PARAGRAPH + "\n\n## 6. GIT"),
    ("| Verifier output (MIP-VER-29) |", "| Bundle file (MIP-VER-31) | — (no CDDL file: a bundle format, the CBOR map of the 5.1 bundle file names to their bytes; not a 2.1 object, 1.2at U-201) | `conformance/bundle-files/valid-request.v1.bundle.cbor` | MIP-CONF-888 | MIP-CONF-889 |\n| Verifier output (MIP-VER-29) |"),
    ("the check run is written once at the activation and not patched.", "the check run is written once at the activation and not patched (1.2at U-201: narrowed to the conclusion, which is the decision; the summary is a display, MIP-GIT-30)."),
    (CONF_LINES, CONF_LINES + "\n" + REF_LINES),
    ("| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849, MIP-CONF-868 | — | — | T4, T27 | verifier |",
     "| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849, MIP-CONF-868 | — | — | T4, T27 | verifier |\n| MIP-VER-31 | MUST | MIP-CONF-888, MIP-CONF-889 | — | — | T34 | verifier |"),
    ("| MIP-GIT-29 | MUST | MIP-CONF-520, MIP-CONF-543, MIP-CONF-544, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-589, MIP-CONF-607, MIP-CONF-609, MIP-CONF-610, MIP-CONF-628, MIP-CONF-813 | app | atomic_on_write | T4, T23, T45 | issuer |",
     "| MIP-GIT-29 | MUST | MIP-CONF-520, MIP-CONF-543, MIP-CONF-544, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-589, MIP-CONF-607, MIP-CONF-609, MIP-CONF-610, MIP-CONF-628, MIP-CONF-813 | app | atomic_on_write | T4, T23, T45 | issuer |\n| MIP-GIT-30 | MUST | " + ", ".join(REF_CONF[:6]) + " | app | — | T24 | integration |"),
    ("| T24 | lying projection of a hosted issuer | ", "append:" + ", ".join(REF_CONF[:6])),
    ("| T34 | preimage mismatch in the dual digest, parser differential | ", "append:MIP-CONF-888, MIP-CONF-889"),
    # path-scope-1 (U-202): MIP-PROTO-48, MIP-DEF-21, the test, the trace and T-matrix rows, the summary (the 2.1 table is unchanged)
    ("\n\n## 4. SEAL — pre-seal rules", "\n" + PROTO_48 + "\n\n## 4. SEAL — pre-seal rules"),
    ("`ci_execution`, visible paths, the by-name allowlist",
     "`ci_execution`, the path scope `visible_paths` (its meaning: MIP-PROTO-48, in place of the internal rationale for this field), the by-name allowlist"),
    (REF_LINES, REF_LINES + "\n" + PATH_CONF),
    ("| MIP-PROTO-47 | MUST | — (deployment obligation, 1.2aq U-145) | — | — | — | consumption point |",
     "| MIP-PROTO-47 | MUST | — (deployment obligation, 1.2aq U-145) | — | — | — | consumption point |\n| MIP-PROTO-48 | MUST | MIP-CONF-890 | — | — | T1 | issuer |"),
    ("| T1 | compromised model, write outside the mandate | ", "append:MIP-CONF-890"),
    ("new tests MIP-CONF-882…MIP-CONF-889; the other rules",
     "new tests MIP-CONF-882…MIP-CONF-889, and U-202, the path scope of the mandate, with the new rule MIP-PROTO-48, the new test "
     "MIP-CONF-890 and the git translator version 2; the other rules"),
    # recovery-pin-1b (U-203): the test, the trace and T-matrix rows, the summary (no rule, field or code changes)
    (PATH_CONF, PATH_CONF + "\n" + PIN_CONF),
    (VER_19_TRACE + " | — | — | T1, T3, T16, T17, T19, T20, T24 | verifier |",
     VER_19_TRACE + ", MIP-CONF-891 | — | — | T1, T3, T16, T17, T19, T20, T24 | verifier |"),
    ("| T20 | mandate widening without a signature | ", "append:MIP-CONF-891"),
    ("MIP-CONF-890 and the git translator version 2; the other rules",
     "MIP-CONF-890 and the git translator version 2, and U-203, the verifier pin of a bundle verdict (configured, not the bundle's), "
     "with the new test MIP-CONF-891; the other rules"),
    # verifier-sweep-1 (U-204): the test, the trace and T-matrix rows, the summary (MIP-OBJ-46 names the two successors above)
    (PIN_CONF, PIN_CONF + "\n" + SUCC_CONF),
    ("| MIP-OBJ-46 | MUST | " + ", ".join(NEW_CONF) + " | — | — | T20 | verifier |",
     "| MIP-OBJ-46 | MUST | " + ", ".join(NEW_CONF) + ", MIP-CONF-892 | — | — | T20 | verifier |"),
    ("| T20 | mandate widening without a signature | ", "append:MIP-CONF-892"),
    ("with the new test MIP-CONF-891; the other rules",
     "with the new test MIP-CONF-891, and U-204, the successor of an owner key change (neither the recovery key nor the key it "
     "replaces), with the new test MIP-CONF-892; the other rules"),
]


# mip-window-1 (U-205..U-208): the Permit window on attempted_at, merge_group_size null, the interactive budget, the persisted epochs
WINDOW_CONF = ("| MIP-CONF-893 | negative | Bundles with the consume leaf (MIP-VER-30), Permit window [`not_before`, `not_after`] with the 30 s "
               "leeway: an `attempted_at` before the window (the receipt `iat` inside it) is E_PERMIT_NOT_YET, an `attempted_at` after it "
               "E_PERMIT_EXPIRED, an `attempted_at` later than the receipt `iat` (both inside the window) E_ATTEMPTED_AFTER_IAT, each "
               "SIGNATURE_OR_PERMIT_INVALID (exit 1); an `attempted_at` inside the window with an `iat` after the window is valid (exit 0); the "
               "same bytes from both reference verifiers. | T3 | 1.2at U-205 |")
SIZE_CONF = ("| MIP-CONF-894 | negative | An observe receipt of the hosted check (table version 1.2as) with `merge_group_size` null: valid, "
             "verdict and `proves` as with a measured size (exit 0); one whose `merge_group_size` is neither an integer nor null (the text "
             "`\"1\"`): schema error, MALFORMED (exit 2); one with `merge_group_size` 0, an integer below 1: E_MERGE_GROUP_SIZE, schema "
             "error, MALFORMED (exit 2); the same bytes from both reference verifiers. | T31 | 1.2at U-206 |")
U_205 = ("MIP-OBJ-4, MIP-VER-30, MIP-DIV-12 (mip-window-1): the Permit window on `attempted_at`. When the bundle carries the consume "
         "leaf (MIP-VER-30, verified against the anchored root), the verifier measures the Permit window on the `attempted_at` of its "
         "consume record, the time of the consumption, and requires `attempted_at` ≤ the receipt `iat` (else the new code "
         "E_ATTEMPTED_AFTER_IAT); a violation makes the Permit invalid (SIGNATURE_OR_PERMIT_INVALID), as before. Without a consume leaf "
         "the window is measured on the `iat`, as before. The `attempted_at` is written by the executor's store, so the verdict depends on it (MIP-DIV-12). The hosted runtime's "
         "bundle carries no consume leaf (the soft store has no log anchor) and its receipt no `attempted_at`: its receipts are measured "
         "on the `iat`. New test MIP-CONF-893, new code E_ATTEMPTED_AFTER_IAT; no new field; code: src/verifier/permit.js, "
         "src/verifier/consume-leaf.js, python/riftseal_verifier/verifier/rules.py, python/riftseal_verifier/verifier/consume_leaf.py.")
U_206 = ("MIP-DIV-8, MIP-OBJ-23 (mip-window-1): `merge_group_size` is informational: null, or an integer not below 1, null meaning not "
         "measured; with `required_check_post` only 1 (else E_MERGE_GROUP_SIZE). "
         "With an attesting store and a truncated compare the hosted check writes null and names the truncation in the check run "
         "summary and its log, not in the receipt; without an attesting store such a consumption is refused before the activation, as "
         "before (E_MERGE_GROUP_SIZE). The binding of the consumption is the tree and the parent (MIP-PROTO-42); the verifier accepts "
         "null and raises no claim from it. The 2.1 row's description and the MIP-OBJ-23 cell change; its type (uint / null) and the generated schemas do "
         "not. New test MIP-CONF-894; no new code or field; code: src/executor/github-hook/hosted-check.js, "
         "src/executor/github-hook/observer.js.")
U_207 = ("MIP-UI-2 (mip-window-1): the count budget of an interactive pattern counts the Permits the issuer issued; a request it refuses, "
         "or one still waiting for its approvals, does not use it. It is an issuance limit, not a measure of the approver's prompts; a "
         "limit on the prompts belongs to the approver service and is not implemented in this release. The count persists with the "
         "record of the issued Permits where there is one: the hosted runtime's issued-Permit book keeps the task and the pattern of "
         "an interactive Permit, and the start rebuilds the count from the Permits within their window; elsewhere the count is the "
         "process's and a restart starts it from 0. No new rule, conformance test, code or field; code: src/issuer/permit.js "
         "(recordInteractiveUse, restoreInteractiveUse), src/issuer/permit-book.js.")
U_208 = ("MIP-OBJ-5, MIP-PROTO-20 (mip-window-1): the source of the epochs. The issuer's policy and mandate epochs are persisted next "
         "to the store (`epochs.json`: per kind every epoch and the digest it stepped to), monotonic across restarts and written "
         "(temporary name, then rename) before the service listens; a missing file is a new deployment (both start at 0, the first "
         "load makes them 1, the file is written); a damaged, unreadable or backward-stepping file stops the start by name (new code "
         "E_EPOCH_FILE) and is never taken as 0. A new policy or mandate digest steps its epoch; the same one loaded again keeps it. "
         "The Permits issued before a restart are kept next to the store too (`issued-permits.json`, the signed bytes, verified "
         "against the issuer key on load; an epoch below that of a kept Permit is a backward step), so a Permit issued before a "
         "restart activates after it; one the store has a record of, or whose activated bit the book carries (written before the "
         "activation answers), comes back activated, either is enough, so a store put back to an earlier pair without the record "
         "does not reopen it; whoever writes both the book and the store can clear the bit. A dangling symlink or a directory in "
         "the place of either file is not a missing file (E_EPOCH_FILE). The book carries the revocations too (audit-1): a revoked "
         "Permit comes back revoked with the reason code of its revocation, a revoked jti stays in the book (and in the revocation "
         "snapshot, MIP-OBJ-27) after its Permit's window, and the revoked writer epochs are kept in `epochs.json`, the same snapshot's "
         "other part, so the snapshot after a restart names every earlier revocation. The book and `epochs.json` are written before the revocation is made in memory: a revocation that was not written is not a revocation (the write failure is passed on, and neither the process nor the next start sees it revoked). The activation compares the Permit's epochs with the current ones and does not measure the "
         "policy digest again: the epoch is the measure. No new rule, conformance test or field; new code E_EPOCH_FILE; code: src/issuer/epochs.js, "
         "src/issuer/permit-book.js, src/issuer/issuer.js, src/issuer/github/runtime.js.")

U_209 = ("MIP-PROTO-35, MIP-SOLO-5 (audit-1): the scope of a break-glass decision. Break-glass decides the one request that carries "
         "it: the Permit of that binding, valid at most min(the Permit TTL, `duration`, 900 s), in the solo profile within the time "
         "lock's window; it is not a decision of the package, so a later request for another binding of the same package without "
         "`break_glass` goes through the approvals of MIP-PROTO-5 and is refused without them (E_HUMAN_PENDING), and the time lock "
         "is not carried either. No new rule, conformance test, code or field; code: src/issuer/permit.js.")
U_210 = ("MIP-PROTO-9, MIP-PROTO-42 (audit-1): the store of an activation and the reading decision. The `store_id` and `writer_epoch` "
         "of POST /v1/activate are not signed: the issuer takes the store only as the one its configuration names for the "
         "`consumption_point_id` of the signed evidence, or a registered successor of it (MIP-PROTO-43), and the epoch only as a "
         "registered, non-revoked one of that store; any other store or epoch is refused (`activation_denied`) without revoking the "
         "jti, so a request that names another store cannot burn the Permit. The cached first decision of the reading check holds "
         "only while the Permit is in its window and not revoked, and the cache is bounded. No new rule, conformance test, code or "
         "field; code: src/issuer/activation.js.")

U_211 = ("MIP-GIT-3, MIP-GIT-17, U-190 (audit-2): what the hosted check observes and when a target check fails. A push event is a "
         "transition of the protected ref only when its repository is the work repository (its full name, and its id where the "
         "deployment names it): the check App is installed on the Permit chain repository too, and a push of that or any other "
         "repository with the same ref name is logged and not observed. The target check fails, with the REJECTED `diff_mismatch` "
         "leaf and the failure report, only on a merge result tree that was read and differs; a tree that could not be read "
         "because of a transient GitHub answer (no answer, a timeout, 404, 408, 429, 5xx) is no decision: the record stays ATTEMPTED, "
         "no check run is posted, and the next run for the group head (the poll, a redelivery) reads it again within the Permit's "
         "window; after the window it is the expiry, REJECTED `other` without a failure report and without revocation. A 404 inside "
         "the window is transient (an object GitHub has not served yet), after it the expiry. The unread tree is not the executor's "
         "memory: a record ATTEMPTED without a transition observer entry and without a riftseal check run on the group head is read "
         "again by any run for the head, a restarted executor's poll included, and the window's expiry runs there too. The work "
         "repository's id is read at the start of the hosted service (GET /repos/{owner}/{repo} with the check App) and must be the "
         "configured one, else the service does not start (E_ENV); a push is the work repository's only by its full name and that id, "
         "for the observer and for the reconciliation alike, never by the name alone. No new rule, conformance test, code or "
         "field; code: src/executor/github-hook/observer.js, src/executor/github-hook/hosted-check.js, "
         "src/executor/github-hook/tree.js, src/executor/github-hook/fallback.js, src/executor/github-hook/service.js, "
         "src/issuer/github/integration.js.")

U_212 = ("MIP-XLT-2, MIP-XLT-3, MIP-XLT-10, MIP-GIT-7, MIP-GIT-28 (audit-3): the whole body or no approval, the unread chain, the "
         "enrollment and the environment file. A binary or multipart http-api body is rendered from its rendered fields only (binary: "
         "`binary`, `rendered_sha256`; multipart: `multipart`, and in each part `name`, `data`, `rendered_sha256`); any other field of "
         "the body or of a part is unrendered, named by the consumption point's core and not by the translator, so the render is not "
         "approvable (the approver refuses with E_NOT_APPROVABLE, the issuer with E_NO_TRANSLATOR) and is never a partial render of a "
         "body the digest and the wire carry whole; the display_digest covers the unrendered list. A Permit chain read that GitHub "
         "answers transiently (no answer, 404, 408, 429, 5xx) is no taint: the inventory is unknown (the chain was not read), the head "
         "is not advanced, the next read walks the same span, and a clean read clears it without reattestation; only a chain read "
         "and found broken taints. The agent enrollment of the hosted provisioning starts from an owner-side invitation: its P-256 "
         "private key stays on the owner's machine, the request carries the six-digit pairing code sealed to the invitation key "
         "(ECDH, HKDF-SHA256, AES-256-GCM over the request's fields), so the request file is no offline oracle of the code; the code "
         "is checked online by the owner's approve, at most three failed pairings and one hour, then the invitation is refused for "
         "good (E_PAIRING_CODE); both sides print the invitation key fingerprint for comparison. The provisioning's environment file "
         "is read by a strict KEY=value grammar with `--env`, never sourced; a value holds only [A-Za-z0-9._:/@%+,=-] and a line "
         "that does not follow it is E_ENV with its line number, without the value. No new rule, conformance test, code or field; "
         "code: src/xlt/render.js, src/executor/github-hook/permit-chain.js, src/issuer/github/inventory.js, src/provision/agent.js, "
         "src/provision/steps.js, src/provision/env-file.js.")

U_213 = ("MIP-WIRE-4, MIP-WIRE-6, MIP-WIRE-11, MIP-MCP-8, MIP-MCP-11, MIP-MCP-15, MIP-UI-2 (audit-4): the broker's request line, its "
         "secrets and its forward. The path of a request binding is an absolute RFC 3986 path of pchar and `/` (no CR, LF, space or other "
         "control character, no `?`, no `#`), checked before the seal and before every request line the broker writes; otherwise "
         "E_PATH, nothing is sent and the Permit is not consumed. A query comes only from the binding's query list, each pair encoded; "
         "the transform's secret query fields are added beside it and never merge with the binding's data. An interactive pattern is "
         "no Permit exemption: a request on it without a Permit is held, in interactive and autonomous mode alike; the pattern decides "
         "only whether the issuer's Permit can be automatic (MIP-UI-2). The broker's secrets are in no return value, log or error "
         "message: the sent log keeps the wire digest, the method, the path, the header names and the first eight hex digits of the "
         "SHA-256 of each secret value as the vault returns it, bounded; the outgoing bytes stay inside the broker. A forward without a Permit applies its rules to what "
         "goes out: an `id` parameter is not `.` or `..`, the inference rules read the JSON of the bytes sent, not a JSON the caller "
         "gives beside them. No new rule, conformance test or field; one new code, E_NOT_PREPARED (a send that is not this broker's "
         "preparation, or one already sent); code: src/broker/canonical.js, src/broker/wire.js, "
         "src/broker/broker.js, src/broker/egress.js, src/adapter/mcp/adapter.js, src/executor/package.js.")

U_214 = ("MIP-VER-25, MIP-VER-19, MIP-OBJ-28, MIP-GIT-17, MIP-GIT-28 (audit-5): the parity of the two verifiers, the hosted check "
         "after a stop and the environment file. An RFC 3161 token in receipt header 270 whose SignedData lacks one of version, "
         "digestAlgorithms, encapContentInfo and signerInfos, or whose signed attribute is not exactly attrType and attrValues (RFC "
         "5652 §5.3), is E_ANCHOR_FORMAT on both verifiers (the receipt is unanchored), never an exception, and an `anchor_sources` "
         "value that is not a list is no source (E_ANCHOR_SOURCE). A key entry of the pin is an object whose `cose_key` is a hex "
         "string of whole bytes (either case; no prefix, whitespace or other digit, not empty) and whose `kid` is the RFC 9679 "
         "thumbprint in lower-case hex, else E_PIN with the same message on both sides; a JSON input of the verifier (pin.json, "
         "as-of.json, the --pin file, a JSON entry of bundle.cbor, the clientDataJSON) is UTF-8 without NaN or Infinity and nested at "
         "most 512 deep, else it is no JSON, and the issuer and the approver read the clientDataJSON the same way (else E_CLIENT_DATA). The depth of a MIP-VER-19 or MIP-DEF-21 chain has no limit: both verifiers walk the "
         "chain without recursion and each element once, so a chain of 100 000 elements gives its newest element (the JS recursion "
         "stopped near 9 000 with an exception). In the full RFC 8785 number form an integer is its IEEE 754 double (RFC 8785 "
         "§3.2.2.3: 2^53 + 1 is 9007199254740992); the strict form of the verifier output (safe integers only) is unchanged. A "
         "riftseal check run on the group head is no decision while the record is ATTEMPTED without a transition observer entry "
         "(a stop after the check run, before the observer): any run for the head, the poll included, runs the target check again "
         "and its measurement decides; a tree that reads and matches posts its own success run and goes to the observer, one that "
         "reads and differs is the REJECTED `diff_mismatch` leaf with the failure report, whose failure run is the head's latest, "
         "and an unread one stays ATTEMPTED and after the window is the expiry, REJECTED `other` without a failure report and "
         "without revocation. A value of the environment file does not begin with `=` (zsh expands such a word to a command path) "
         "and is at most 64 KiB, else E_ENV with its line number, without the value; `[`, `]`, `?` and `&` stay outside the "
         "grammar, so an IPv6 listen address and a public URL with a query cannot be written into the file and the env step "
         "refuses them by name. The code is in src/anchor-tsa.js, src/verifier/anchor.js, src/verifier/keys.js, "
         "src/verifier/json-bytes.js, src/verifier/status.js, src/webauthn/checks.js, python/riftseal_verifier/, "
         "src/executor/github-hook/hosted-check.js, src/executor/github-hook/fallback.js, src/provision/env-file.js. No new "
         "conformance test, code or field; one new input bound, the JSON nesting of the verifier's inputs at most 512 (a text "
         "deeper than that is no JSON).")

ITEMS_12AT = [*ITEMS_12AT, ("U-205", "decision (wording, test)", U_205), ("U-206", "decision (wording, test)", U_206),
              ("U-207", "decision (wording)", U_207), ("U-208", "decision (wording)", U_208),
              ("U-209", "decision (wording)", U_209), ("U-210", "decision (wording)", U_210),
              ("U-211", "decision (wording)", U_211), ("U-212", "decision (wording)", U_212),
              ("U-213", "decision (wording)", U_213), ("U-214", "decision (wording)", U_214)]

EDITS = [
    *EDITS,
    ("the verifier measures the leeway against the `iat` of the receipt (`not_before` − 30 s ≤ `iat` ≤ `not_after` + 30 s). |",
     "the verifier measures the leeway against the `iat` of the receipt (`not_before` − 30 s ≤ `iat` ≤ `not_after` + 30 s); since "
     "1.2at U-205, when the bundle carries the consume leaf (MIP-VER-30), against the `attempted_at` of its consume record "
     "(`not_before` − 30 s ≤ `attempted_at` ≤ `not_after` + 30 s), and `attempted_at` ≤ `iat` (else E_ATTEMPTED_AFTER_IAT, the Permit "
     "is invalid). |"),
    ("| MIP-OBJ-5 | MUST | The Permit carries the revocation epoch of the policy and that of the mandate in two separate fields. |",
     "| MIP-OBJ-5 | MUST | The Permit carries the revocation epoch of the policy and that of the mandate in two separate fields. The "
     "source of both is the issuer's persisted epoch record, monotonic across restarts; a new policy or mandate digest steps its "
     "epoch, and the activation compares the epochs, not the policy digest (1.2at U-208). |"),
    ("| uint / null | the number of PRs in the hosted merge group; 1 with `required_check_post`; null on a non-hosted path (MIP-OBJ-23, MIP-DIV-8) |",
     "| uint / null | the number of PRs in the hosted merge group, informational (the binding is the tree and the parent); 1 with "
     "`required_check_post`; null when not measured: on a non-hosted path, or after a truncated compare of the hosted check (MIP-OBJ-23, "
     "MIP-DIV-8, 1.2at U-206) |"),
    ("the hosted enforce is intentionally narrowed to the single-PR group (MIP-GIT-17). |",
     "the hosted enforce is intentionally narrowed to the single-PR group (MIP-GIT-17). The field is informational: null, or an "
     "integer not below 1; with `required_check_post` only 1; null means not measured (with an attesting store and a truncated compare the hosted check names the truncation in the "
     "check run summary and its log, not in the receipt); the verifier raises no claim from it, the binding is the tree and the parent "
     "(1.2at U-206). |"),
    ("with per-pattern and per-task count and time budgets, the idempotency key in the consume store. |",
     "with per-pattern and per-task count and time budgets, the idempotency key in the consume store. The count budget counts the "
     "issued Permits, a refused request does not use it; it is an issuance limit, not a measure of the approver's prompts, whose limit "
     "belongs to the approver service and is not implemented in this release. The count persists with the record of the issued "
     "Permits where there is one (the hosted runtime's issued-Permit book); elsewhere it is the process's and a restart starts it "
     "from 0 (1.2at U-207). |"),
    ("(`merge_group_size`, uint; 1 with `required_check_post`; null on a non-hosted path, MIP-DIV-8)",
     "(`merge_group_size`, uint; 1 with `required_check_post`; null on a non-hosted path or after a truncated compare of the hosted "
     "check, MIP-DIV-8, 1.2at U-206)"),
    (SUCC_CONF, SUCC_CONF + "\n" + WINDOW_CONF + "\n" + SIZE_CONF),
    ("| MIP-OBJ-4 | MUST | MIP-CONF-119, MIP-CONF-120, MIP-CONF-121 | — | — | T3 | verifier |",
     "| MIP-OBJ-4 | MUST | MIP-CONF-119, MIP-CONF-120, MIP-CONF-121, MIP-CONF-893 | — | — | T3 | verifier |"),
    ("| MIP-DIV-8 | MUST NOT | MIP-CONF-539, MIP-CONF-817 | — | — | T31 | verifier |",
     "| MIP-DIV-8 | MUST NOT | MIP-CONF-539, MIP-CONF-817, MIP-CONF-894 | — | — | T31 | verifier |"),
    ("| T3 | Permit replay | ", "append:MIP-CONF-893"),
    ("| T31 | merge queue: the check saw the tree of the PR | ", "append:MIP-CONF-894"),
    ("with the new test MIP-CONF-892; the other rules",
     "with the new test MIP-CONF-892, and U-205 to U-208, the Permit window on `attempted_at` (new code E_ATTEMPTED_AFTER_IAT, new "
     "test MIP-CONF-893), `merge_group_size` null as not measured (new test MIP-CONF-894), the interactive budget as an issuance "
     "limit, and the persisted epochs (new code E_EPOCH_FILE), and U-209 and U-210, the scope of a break-glass decision and the store "
     "of an activation, and U-211, the observed push and the unread tree of the hosted check, and U-212, the whole body or no "
     "approval, the unread chain, the enrollment invitation and the environment file, and U-213, the broker's request line, "
     "secrets and forward, and U-214, the parity of the two verifiers, the hosted check after a stop and the environment file's "
     "values; the other rules"),
    ("| MIP-CONF-251 | negative | Request of an interactive mode outside the patterns; held. |",
     "| MIP-CONF-251 | negative | Request of an interactive mode outside the patterns; held. A request on a pattern without a Permit, "
     "in interactive or autonomous mode, is held too: the pattern is no Permit exemption (MIP-UI-2, 1.2at U-213). |"),
]

# render-hardening-1 (U-215): the translator render hardening, the sealer's HTTP frame, one SQL action_digest, the recoverable sign
XLT_16 = ("| MIP-XLT-16 | MUST | A translator version that renders text from the material (the file diff version 2, the git version 3, the "
          "SQL version 2) shows every code point of General_Category Cc, Cf, Zl and Zp, Default_Ignorable_Code_Point and Bidi_Control of "
          "Unicode 16.0 (a fixed list in the translator, not the runtime's tables) as `<U+XXXX>` in its place, and a `<` that begins `U+` "
          "in the text as `<U+003C>`; the first line after the translator line counts the bidi and invisible ones (`bidi and invisible "
          "characters: N in M lines, files: <paths>`, the C0 and C1 controls escaped and not counted), and the display_digest covers it. "
          "These translators are F1, so a binding whose render carries such a character is approved only by a human and gets no "
          "automatic Permit (MIP-XLT-2, MIP-UI-1). Homoglyphs are not handled. | internal rationale; Trojan Source (CVE-2021-42574), "
          "N. Boucher, R. Anderson, https://trojansource.codes/trojan-source.pdf; 1.2at U-215 |")
RENDER_CONF = ("| MIP-CONF-895 | negative | Every code point of the render-hardening-1 corpus (the bidi controls U+202A to U+202E and "
               "U+2066 to U+2069, the zero-width and invisible U+200B, U+200C, U+200D, U+2060, U+FEFF, U+00AD, U+034F, U+180E, U+061C, the "
               "Hangul fillers U+115F, U+1160, U+3164, U+FFA0, the variation selectors and the tags U+E0000 to U+E007F) in a path, a hunk "
               "header, a line and a sentence of a file diff, and in a path of a git binding: `<U+XXXX>` in place, never raw, counted in "
               "the first line, the binding F1 without an automatic Permit. | T12 | 1.2at U-215 |")
U_215 = ("MIP-XLT-2, MIP-XLT-5, MIP-XLT-7, MIP-XLT-10, MIP-XLT-14, MIP-XLT-16, MIP-WIRE-2, MIP-WIRE-3, MIP-PROTO-36, MIP-DEF-21 "
         "(render-hardening-1): the render of the translators, the HTTP frame at the sealer, one SQL action_digest and the recoverable "
         "sign. (1) The file diff version 2 and the git version 3 show the bidi, invisible and control characters per the new "
         "MIP-XLT-16 and count them in their first line; the http-api translator (F2) version 1 is unchanged, so an F2 http-api render "
         "with such a character keeps its class and its automatic Permit (the render.v1 vector `http-api-control-chars`). (2) A Git "
         "LFS pointer (kind lfs, or a text file whose lines carry `version https://git-lfs.github.com/spec/v1`) is rendered as the "
         "pointer file's text, and a head line says that the object is not read: the approval covers the pointer change, not the "
         "object; an LFS pointer without its text is unrendered. (3) The hunk header is its range and its context, the context escaped "
         "like the lines and labelled `context:`, so a header never draws a line; a header outside the `@@ -a,b +c,d @@` form, or a "
         "line without its +, -, space or \\ marker, is unrendered. (4) The sealer matches a recorded HTTP/1.1 frame to the binding's "
         "`action_digest` (MIP-WIRE-3, as for an MCP frame): the host and port (the Host header or an absolute-form target), the "
         "method, the path, the query pairs percent-decoded and without the transform's secret and time fields, the content-type and "
         "the body; an origin-form target carries no scheme, which only the binding binds; the frame's other headers are no MIP-WIRE-2 "
         "field and never go out (MIP-WIRE-6, MIP-WIRE-7); a seal request without a frame is unchanged (the SealRequest vector). (5) The "
         "DB adapter computes the SQL `action_digest` with the translator's function, [kind, material] with the material as the "
         "array's item (the adapter wrapped its encoding in a byte string, so no DB binding matched its material: E_MATERIAL_MISMATCH), "
         "and the SQL translator version 2 renders the DB material whole: the statements and their parameters, the tables, the "
         "declared sequences, the intent, the row diff, the session, the base state, the isolation and the transaction. (6) The "
         "provisioning signs the policy, the mandate and its history as one recoverable change (an open journal entry, staged files, "
         "backups, renames, closed with the step); an interrupted sign is rolled back at the next sign, the mandate signed before stays "
         "the valid one, the serve's preflight names the open sign, and the next `mandate_version` is the signed mandate's plus one, "
         "chained to its history head (a re-sign cut short signed version 1 again, with a second history root). (7) The head lines "
         "mark each opaque file (a line over 1000 characters, a `.min.js`, `.min.css` or `.map` name, a lock file, a `vendor/`, "
         "`node_modules/` or `third_party/` path) and the diff size, large over 2000 lines or 262144 bytes; every line is still shown "
         "(U-212). (8) A test pairing block, not normative: `test/<name>.test.js` with `src/**/<name>.js`, "
         "`python/tests/test_<name>.py` with `python/**/<name>.py`, each file without a pair named. The git translator version 3 lists "
         "every changed path (version 2 listed 50 and the count of the rest, a partial render). The older translator versions stay byte "
         "for byte (the render.v1 vectors); the provisioning signs the new translator digests into the policy and the mandate with the "
         "next `mandate_version`. New rule MIP-XLT-16, new test MIP-CONF-895; no new code or field; code: "
         "src/xlt/file-diff-2.js, src/xlt/git-3.js, src/xlt/sql-2.js, src/xlt/registry.js, src/xlt/material.js, src/db/adapter.js, "
         "src/sealer/http-frame.js, src/sealer/index.js, src/provision/sign-staged.js, src/provision/steps.js, "
         "src/issuer/github/preflight.js, src/agent/request.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-215", "decision (wording, rule, test)", U_215)]

EDITS = [
    *EDITS,
    ("| MIP-XLT-14 | MUST | Hidden Unicode, binary, huge file, symlink, file mode, submodule and LFS appear visibly in the file diff. | internal rationale |",
     "| MIP-XLT-14 | MUST | Hidden Unicode, binary, huge file, symlink, file mode, submodule and LFS appear visibly in the file diff. | internal rationale |\n" + XLT_16),
    ("| MIP-XLT-14 | MUST | MIP-CONF-277 | — | — | T12, T52 | other |",
     "| MIP-XLT-14 | MUST | MIP-CONF-277 | — | — | T12, T52 | other |\n| MIP-XLT-16 | MUST | MIP-CONF-895 | — | — | T12 | other |"),
    (SIZE_CONF, SIZE_CONF + "\n" + RENDER_CONF),
    ("| T12 | translator manipulation, rendering ≠ signed hash | ", "append:MIP-CONF-895"),
    ("secrets and forward, and U-214, the parity of the two verifiers, the hosted check after a stop and the environment file's "
     "values; the other rules",
     "secrets and forward, and U-214, the parity of the two verifiers, the hosted check after a stop and the environment file's "
     "values, and U-215, the render hardening of the translators (new rule MIP-XLT-16, new test MIP-CONF-895), the HTTP frame at the "
     "sealer, one SQL action_digest and the recoverable sign; the other rules"),
]


# audit-6-durability (U-216): durable writes, the signed issued-Permit book, the store's two files, the Permit lifecycle's lease and
# retry count, a restarted provisioning step, the CI fixtures gate, the remaining list reads
U_216 = ("MIP-PROTO-9, MIP-PROTO-19, MIP-PROTO-32, MIP-PROTO-33, MIP-OBJ-27, MIP-UI-2, MIP-GIT-20, MIP-DEF-25 (audit-6): the "
         "durability of the files a decision rests on, the signed issued-Permit book, the store's two files, the lease and the retry "
         "count of the Permit lifecycle, a restarted provisioning step, the CI fixtures gate and the remaining list reads. (1) A write "
         "of the store's files, the issued-Permit book, the epochs file, the provisioning journal and every file the provisioning "
         "writes through it (the policy, the mandate and its history among them), the receipt chain record, the receipt directory and "
         "its index, the sign counts, the observations, the outbox and the enrolled credentials puts the new content in a temporary "
         "file, fsyncs it, renames it and fsyncs the directory; the sign and the owner key rotation fsync the directory after their "
         "links and renames. (2) The issued-Permit book, format `riftseal-issued-permits/2`, chains its entries in jti order, each "
         "carrying the digest of the entry before it, and the issuer key signs the last digest together with the counters; an entry "
         "changed, removed or added without the issuer key, or a book of the earlier unsigned form, stops the start (E_EPOCH_FILE). "
         "With the serve stopped, the owner signs a book of the earlier form once with `riftseal-provision book sign --runtime <dir>`: "
         "every entry is kept with its content unchanged, chained and signed with the issuer key, the unsigned file stays as "
         "`issued-permits.json.book.v1`, a book signed already is left as it is, and the step does not run while a serve runs on the "
         "store (E_LEASE_HELD, by the process id the serve keeps in `serve.pid` in the store directory; the serve writes it at its "
         "start, before it opens the store and loads the book, and the step reads it before it loads the book and again right before "
         "it writes). "
         "The whole book removed (an empty book) or put back to an earlier signed book is not detected, and whoever reads the issuer "
         "key file can sign a book. (3) The store writes its two files as one: both new contents as `.next` files, a commit record "
         "with their digests, the two renames, the record removed; the opening rolls an interrupted write forward from the record, so "
         "a stop between the two renames no longer leaves a store that cannot be opened (E_STORE_ROLLBACK, or E_STORE_FILES at its "
         "first write). (4) The lease of a package whose Permit is never activated ends at that Permit's not_after plus the leeway, "
         "the window of U-205, and the wording of MIP-PROTO-33 says so (until activation or the end of the Permit's window, whichever "
         "comes first; a change of the rule's wording, with no golden); a package of the atomicity domain decided after it is served. "
         "A lease waits in the queue at most `lease_queue_max` seconds after the veto window (the policy field of MIP-PROTO-1 and "
         "MIP-PROTO-2): one not served by then leaves the queue, the issuer's audit names it by that reason, and its package is refused "
         "(E_PRECONDITION_FAILED, next action reseal); as `lease_queue_max` is shorter than the Permit's window (MIP-PROTO-2), a "
         "package waiting behind a Permit that is never activated is refused before that window ends. (5) The retry count per task "
         "(retry_limit) and the MIP-UI-2 interactive use are counters of the signed book; a restart, within the Permit's window or "
         "beyond it, reads them back, and the retry count never goes down (a count below the book's is not written). (6) A restarted keys or credentials step does not overwrite an existing owner key or "
         "authenticator state file (E_OWNER_KEY_EXISTS, E_AUTHENTICATOR_EXISTS): the owner moves the file away for the step to write "
         "a new one, or names another path; a key already in use is changed with the owner key rotation of U-200, not with the keys "
         "step. (7) The CI fixtures gate already requires an empty `git status --porcelain`, so an untracked file fails it; unchanged. "
         "(8) The merge pairing of a cas_conflict release reads every compare page, and a compare it cannot read whole holds the "
         "binding; the fallback poller names a list still full at its page ceiling as a poll error, and the preflight's forecast "
         "over that list fails instead of counting part of it; the deploy keys, teams, "
         "installations and ruleset history lists page as before. (9) The SQL translator version 2 makes its count line after every "
         "field it renders, so a bidi or invisible character in the tables, sequences, intent, diff, session, base, isolation or "
         "transactional line is counted too (it counted the statements and their parameters only), and a known field the SQL "
         "material does not have is unrendered (U-212), not a null line; a field given as null is shown as null. (10) The escape of "
         "U-215 (MIP-XLT-16) is written out in each of the three new translator modules, the file diff version 2, the git version 3 and "
         "the SQL version 2, which import no other translator module, so each translator digest, which covers its own module's "
         "source, covers the escape; the three digests are new, the older versions and the render.v1 vectors are unchanged. A digest "
         "over a module and its local imports is a topic of the next MIP release. (11) The measurement of U-215 on the earlier tree: "
         "14 of the 33 corpus code points went raw into the file diff's content lines, all 33 into the hunk header. No new rule, "
         "conformance test, code or field; code: "
         "src/durable-file.js, src/store/soft/file-store.js, src/issuer/permit-book.js, src/issuer/permit.js, "
         "src/issuer/lease-queue.js, src/issuer/issuer.js, src/issuer/epochs.js, src/issuer/sign-counts.js, "
         "src/issuer/github/runtime.js, src/issuer/github/integration.js, src/executor/github-hook/fallback.js, "
         "src/executor/github-hook/observer-state.js, src/provision/journal.js, src/provision/steps.js, "
         "src/provision/sign-staged.js, src/provision/rotate-staged.js, src/provision/software-authenticator.js, "
         "src/approver/registration.js, src/broker/outbox.js, src/provision/sign-book.js, src/provision/cli.js, "
         "src/xlt/file-diff-2.js, src/xlt/git-3.js, src/xlt/sql-2.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-216", "decision (wording)", U_216)]

EDITS = [
    *EDITS,
    # audit-6 Folytatás 2 (U-216 (4)): the wording of MIP-PROTO-33, the lease's end; its trace row is unchanged
    ("| MIP-PROTO-33 | MUST | The resource lease lasts from APPROVAL_DECIDED until activation, in FIFO order,",
     "| MIP-PROTO-33 | MUST | The resource lease lasts from APPROVAL_DECIDED until activation or the end of the Permit's window "
     "(U-205 attempted_at and LEEWAY), whichever comes first, in FIFO order,"),
    ("sealer, one SQL action_digest and the recoverable sign; the other rules",
     "sealer, one SQL action_digest and the recoverable sign, and U-216, the durable writes, the signed issued-Permit book, the "
     "store's two files as one write, the lease and the retry count of a Permit, a restarted keys or credentials step and the "
     "remaining list reads; the other rules"),
]


# audit-7 (U-217): a second serve on one store, the 20-byte git OID of the 2.2 exceptions, the duplicate JSON key
U_217 = ("MIP-PROTO-9, MIP-GIT-2, MIP-GIT-27, MIP-OBJ-23, MIP-VER-25, MIP-DEF-20 (audit-7): a second serve on one store, the git "
         "OID length and the duplicate JSON key. (1) A serve whose store directory holds the process id of a living other process in "
         "`serve.pid` stops at its start (E_LEASE_HELD, the pid file and the process named, nothing was written), before it opens the "
         "store, writes the epochs file or saves the issued-Permit book, and the pid file stays as it is; before, such a start went "
         "on and wrote the epochs file and the book, and only a taken listen address stopped it. (2) The git OID is the 20-byte SHA-1 "
         "OID of the 2.2 exceptions (MIP-GIT-2, MIP-GIT-27): the verifier refuses a receipt on a git enforcement whose `new_tip_oid` "
         "is not 20 bytes (E_NEW_TIP_OID; it took 32 bytes too), on both verifiers; the hosted check turns an OID GitHub names into "
         "bytes only from its 40 lowercase hex characters and refuses another form (a pull request head, a merge group head or base, "
         "the tree and the parents of the commits it reads) before its reading or consuming check, and the self-hosted hook does the "
         "same at its byte conversion (its ref line parse already refused another form). The `new_tip_oid` row of the 2.1 table is "
         "unchanged. (3) The one JSON reading of both verifiers (pin.json, as-of.json, the --pin file, a JSON entry of bundle.cbor, "
         "the WebAuthn clientDataJSON of an approval or an enrollment) refuses an object that names a key twice, at any depth, the "
         "keys compared after their escapes are decoded and case-sensitive (`alg` and `Alg` are two keys): the message is `duplicate "
         "key` on both, after the UTF-8, the depth and the JSON checks, whose order is unchanged; a clientDataJSON with a duplicate "
         "key is E_CLIENT_DATA. No new rule, conformance test, error code or field; code: src/issuer/github/runtime.js, "
         "src/verifier/receipt.js, python/riftseal_verifier/verifier/rules.py, src/executor/github-hook/hosted-check.js, "
         "src/git-hook/service.js, src/verifier/json-bytes.js, python/riftseal_verifier/json_bytes.py.")

ITEMS_12AT = [*ITEMS_12AT, ("U-217", "decision (wording)", U_217)]

EDITS = [
    *EDITS,
    ("store's two files as one write, the lease and the retry count of a Permit, a restarted keys or credentials step and the "
     "remaining list reads; the other rules",
     "store's two files as one write, the lease and the retry count of a Permit, a restarted keys or credentials step and the "
     "remaining list reads, and U-217, a second serve on one store, the 20-byte git OID and the duplicate JSON key; the other "
     "rules"),
]

# semakor-1 (U-218): the http-api translator version 2 (MIP-XLT-17), and the SealRequest whose request binding has no recorded frame
XLT_17 = ("| MIP-XLT-17 | MUST | The http-api translator version 2 shows the code points and counts the bidi and invisible ones as "
          "MIP-XLT-16 says (the same fixed list, `<U+XXXX>` in place, the count line after the translator line); it is F2, and a render "
          "that counts at least one such character is F1, so that binding is approved only by a human and gets no automatic Permit "
          "(MIP-XLT-2, MIP-UI-1); a render that counts none stays F2, and a binary body without a rendered hash match stays F0. The "
          "version 1 stays byte for byte for the render.v1 vectors made with it, and the provisioning signs the newest version. | "
          "internal rationale; Trojan Source (CVE-2021-42574), N. Boucher, R. Anderson, https://trojansource.codes/trojan-source.pdf; "
          "1.2at U-218 |")
HTTP2_CONF = ("| MIP-CONF-896 | negative | An http-api body carrying U+202E rendered by the http-api translator version 2: `<U+202E>` in its "
              "place, counted in the line after the translator line, the render F1, human approval required and no automatic Permit "
              "(the render.v1 case `http-api-2-control-chars`; the version 1 case `http-api-control-chars` is unchanged). | T12 | 1.2at "
              "U-218 |\n"
              "| MIP-CONF-897 | positive | An http-api body without a bidi or invisible character (an ASCII body, and a body with a C0 "
              "control only, escaped and not counted) rendered by the http-api translator version 2: the count 0, the render F2 with "
              "its automatic Permit (the render.v1 cases `http-api-2-f2-full`, `http-api-2-c0-only`). | T12 | 1.2at U-218 |\n"
              "| MIP-CONF-898 | negative | A SealRequest whose binding of the request form has no recorded frame (`frames: []`, the "
              "seal-request.v1 case `seal-request-frames-empty`, also with `requested_decision: auto`; a frame for another binding "
              "only): not SEALED, E_SEAL_REJECTED with the rule MIP-WIRE-3, before any other check and before the seal; a SealRequest of "
              "diff bindings only carries no frame and is SEALED. | T34 | 1.2at U-218 |")
U_218 = ("MIP-XLT-2, MIP-XLT-16, MIP-XLT-17, MIP-UI-1, MIP-WIRE-3, MIP-SEAL-17 (semakor-1): the http-api translator version 2 and the "
         "SealRequest without a recorded frame. (1) The new rule MIP-XLT-17: the http-api translator version 2 escapes and counts the "
         "bidi and invisible characters as MIP-XLT-16 says, in its own module (the fourth copy of the escape text of the file diff "
         "version 2, the git version 3 and the SQL version 2); it is F2, and a render that counts at least one such character is F1, so "
         "an http-api binding with U+202E in its body gets no automatic Permit (U-215 had left the version 1 F2 with its automatic "
         "Permit); the version 1 and its render.v1 cases stay byte for byte; the render.v1 vector gains three cases of the version 2 "
         "(new tests MIP-CONF-896, MIP-CONF-897); the provisioning signs the new translator digest with the next `mandate_version`. "
         "(2) MIP-WIRE-3: a SealRequest carries, for every binding of the request form, at least one recorded frame with that "
         "binding's index; one with such a binding and no frame for it (`frames: []` among them) is not SEALED (E_SEAL_REJECTED, "
         "rule MIP-WIRE-3), before any other check and before the seal; a SealRequest of diff bindings only carries no frame. The "
         "seal-request.v1 vector's valid case carries the recorded frame of its binding and a new case `seal-request-frames-empty` "
         "names the refusal (new test MIP-CONF-898). The 2.1 `frames` row and the SealRequest schemas are unchanged: a SealRequest of "
         "diff bindings only has an empty `frames`, so the type stays `array (map)`. New rule MIP-XLT-17, new tests MIP-CONF-896, "
         "MIP-CONF-897 and MIP-CONF-898; no new code or field; code: src/xlt/http-api-2.js, src/xlt/registry.js, "
         "src/sealer/index.js, src/sealer/request.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-218", "decision (wording, rule, test)", U_218)]

EDITS = [
    *EDITS,
    (XLT_16, XLT_16 + "\n" + XLT_17),
    ("| MIP-XLT-16 | MUST | MIP-CONF-895 | — | — | T12 | other |",
     "| MIP-XLT-16 | MUST | MIP-CONF-895 | — | — | T12 | other |\n| MIP-XLT-17 | MUST | MIP-CONF-896, MIP-CONF-897 | — | — | T12 | other |"),
    (RENDER_CONF, RENDER_CONF + "\n" + HTTP2_CONF),
    ("| T12 | translator manipulation, rendering ≠ signed hash | ", "append:MIP-CONF-896, MIP-CONF-897"),
    ("| T34 | preimage mismatch in the dual digest, parser differential | ", "append:MIP-CONF-898"),
    ("| MIP-WIRE-3 | MUST | The intermediary records the request frame before parsing, and if the frame, after parsing and JCS "
     "recanonicalization, does not yield the preimage of `action_digest`, the package is not SEALED. | internal rationale |",
     "| MIP-WIRE-3 | MUST | The intermediary records the request frame before parsing, and if the frame, after parsing and JCS "
     "recanonicalization, does not yield the preimage of `action_digest`, the package is not SEALED; a SealRequest carries, for "
     "every binding of the request form, at least one recorded frame with that binding's index, and one without (`frames: []` "
     "among them) is not SEALED (1.2at U-218). | internal rationale |"),
    ("| MIP-WIRE-3 | MUST | MIP-CONF-103, MIP-CONF-141 | — | — | T34 | consumption point |",
     "| MIP-WIRE-3 | MUST | MIP-CONF-103, MIP-CONF-141, MIP-CONF-898 | — | — | T34 | consumption point |"),
    ("remaining list reads, and U-217, a second serve on one store, the 20-byte git OID and the duplicate JSON key; the other "
     "rules",
     "remaining list reads, U-217, a second serve on one store, the 20-byte git OID and the duplicate JSON key, and U-218, the "
     "http-api translator version 2 (new rule MIP-XLT-17, new tests MIP-CONF-896 and MIP-CONF-897) and the SealRequest without a "
     "recorded frame (new test MIP-CONF-898); the other rules"),
]

# audit-7-f2 (U-219): the serve and the owner's book sign hold serve.pid for their run; the reason of a --pin file the JSON reading refuses
U_219 = ("MIP-PROTO-9, MIP-VER-25 (audit-7-f2): the serve and the owner's book sign on one store, and the reason of a --pin file. "
         "(1) The owner's `riftseal-provision book sign` and the serve hold `serve.pid` in the store directory for their whole run: "
         "each creates it exclusively with its process id (the serve at its start, before it opens the store and loads the "
         "issued-Permit book) and removes it at its end, and a start that finds the process id of a living process there stops "
         "(E_LEASE_HELD, nothing was written); so a serve that starts while the step signs stops too. Before, the step read the file "
         "before it loaded the book and again right before it wrote (U-216 (2)), and a serve that started in between went on. A "
         "`serve.pid` left by a process that is gone (an interrupted step or start) is taken over by the next serve or step, by one "
         "taker only. (2) A --pin file that the JSON reading of both verifiers refuses is named with its reason after its path, as "
         "the bundle's own pin.json is (U-217 (3)): `not UTF-8`, `nested deeper than 512`, `not JSON` or `duplicate key`; before, "
         "each was `is not JSON`; the CLI exit stays 2, not assessable. No new rule, conformance test, error code or field; code: "
         "src/store-lock.js, src/issuer/github/runtime.js, src/provision/sign-book.js, src/verifier/pin-source.js, "
         "python/riftseal_verifier/verifier/pin_source.py.")

ITEMS_12AT = [*ITEMS_12AT, ("U-219", "decision (wording)", U_219)]

EDITS = [
    *EDITS,
    ("the 20-byte git OID and the duplicate JSON key, and U-218, the http-api translator version 2 (new rule MIP-XLT-17, new "
     "tests MIP-CONF-896 and MIP-CONF-897) and the SealRequest without a recorded frame (new test MIP-CONF-898); the other rules",
     "the 20-byte git OID and the duplicate JSON key, U-218, the http-api translator version 2 (new rule MIP-XLT-17, new tests "
     "MIP-CONF-896 and MIP-CONF-897) and the SealRequest without a recorded frame (new test MIP-CONF-898), and U-219, the serve "
     "and the owner's book sign on one store and the reason of a --pin file; the other rules"),
]


# audit-8 (U-220): the receipt identity on the receipt ref by SHA-256, and the port of a prepared broker frame
U_220 = ("MIP-GIT-30, MIP-MCP-9, MIP-WIRE-8 (audit-8): the receipt identity on the receipt ref and the port of a broker frame. "
         "(1) MIP-GIT-30: a bundle already at its path is the same bundle when the SHA-256 of the bytes the contents answer carries "
         "(its base64 `content`, the lines joined, its decoded length the stated `size`) is the SHA-256 of the bundle, the value the "
         "commit message names; before, the blob OID of the answer was compared with the SHA-1 git blob OID of the bundle, so an "
         "answer naming that OID with other bytes was taken as the same bundle. Another SHA-256, or an answer without such content "
         "(another encoding, a character outside the base64 alphabet, another length), is the refusal of other bytes for a published "
         "jti, final, before the carrier commit is looked up; the blob OID stays the key of the API calls and of the carrier walk (a "
         "repository holds one object per OID). (2) MIP-MCP-9: a frame prepared under a Permit goes only to the port of its request's "
         "authority (the port of `host:port`, the scheme default without one, MIP-WIRE-2): on another target port the broker's "
         "preparation stops with the mismatch `port`, no secret is substituted, and nothing is sent, not the effect frame, not the "
         "readback and not the statement request of the non-dispatch decision, which is then the MIP-WIRE-8 one without a statement "
         "(RECONCILING); the broker's sent field and sent log name the port the frame went to. Before, the frame and the statement "
         "request went to the target port whatever port the authority named. No new rule, conformance test, error code or field; "
         "code: src/executor/github-hook/receipt-ref.js, src/broker/broker.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-220", "decision (wording)", U_220)]

EDITS = [
    *EDITS,
    ("the same bytes again add no commit (the same blob OID at its path), other bytes for a published jti are refused.",
     "the same bytes again add no commit (the same SHA-256 of the content at its path, the value the commit message names; the "
     "blob OID is only the key of the API calls, 1.2at U-220), other bytes for a published jti are refused."),
    ("| MIP-CONF-883 | negative | The same bundle bytes again for a published jti add no commit (the same blob OID at its path) and "
     "name the commit that carries them; other bytes for that jti are refused (MIP-GIT-30). | T24 | 1.2at U-201 |",
     "| MIP-CONF-883 | negative | The same bundle bytes again for a published jti add no commit (the same SHA-256 of the content at "
     "its path) and name the commit that carries them; other bytes for that jti are refused, also under the same blob OID "
     "(MIP-GIT-30). | T24 | 1.2at U-201, U-220 |"),
    ("| MIP-MCP-9 | MUST | Every name resolution happens at the intermediary, only for an allowlisted host, a redirect is not "
     "followed, and the connection is bound to the validated IP. | internal rationale |",
     "| MIP-MCP-9 | MUST | Every name resolution happens at the intermediary, only for an allowlisted host, a redirect is not "
     "followed, and the connection is bound to the validated IP; a frame prepared under a Permit goes only to the port of its "
     "request's authority (the scheme default without a port, MIP-WIRE-2), and on another target port nothing is sent, not even "
     "the statement request of MIP-WIRE-8 (1.2at U-220). | internal rationale |"),
    ("and U-219, the serve and the owner's book sign on one store and the reason of a --pin file; the other rules",
     "U-219, the serve and the owner's book sign on one store and the reason of a --pin file, and U-220, the receipt identity on "
     "the receipt ref by SHA-256 and the port of a broker frame; the other rules"),
]


# audit-9 (U-221): the result of an effect that does not end with an outcome: a COMMIT the DB server refuses, an effect that throws
U_221 = ("MIP-PROTO-14, MIP-OBJ-26, MIP-PROTO-12 (audit-9): the result of an effect that does not end with an outcome. "
         "(1) MIP-PROTO-14, MIP-OBJ-26: on a DB target a COMMIT the server refuses after a matching diff (an ErrorResponse to the COMMIT) "
         "commits nothing, and the record is `state: REJECTED`; `reason: cas_conflict` also covers the refusal by the serialization of "
         "concurrent transactions at the COMMIT (SQLSTATE 40001, serialization_failure, and 40P01, deadlock_detected): the target "
         "precondition did not hold at the COMMIT, the response is the MIP-PROTO-14 one (E_CAS_CONFLICT, `fresh_base` null, "
         "`retry: human`), and as on every DB-target REJECTED there is no evidence-based release (MIP-OBJ-26). Any other SQLSTATE at "
         "the COMMIT is `reason: diff_mismatch` (MIP-DB-4: the effect is not the approved one). A transaction still open after the "
         "refusal is rolled back; a lost COMMIT response stays RECONCILING (MIP-CONF-367). Before, the refusal was thrown past the "
         "consumption point and the record stayed ATTEMPTED. (2) MIP-PROTO-12: an effect that throws after the ATTEMPTED record, on "
         "any adapter, leaves `state: RECONCILING` with `outcome: UNCERTAIN` (its result is not known), and the error goes on to the "
         "caller; before, the record stayed ATTEMPTED. The frozen state table (1.2aq) does not change: (1) is its row R2 (ATTEMPTED "
         "→ REJECTED, the target check failed), (2) its row R3 (ATTEMPTED → RECONCILING, the result is unknown). No new rule, "
         "conformance test, error code, field or reason (the closed reason enum is unchanged); code: src/db/adapter.js, "
         "src/executor/consumption-point.js.")

ITEMS_12AT = [*ITEMS_12AT, ("U-221", "decision (wording)", U_221)]

EDITS = [
    *EDITS,
    ("a CAS failure observed directly by the consumption point is an immediate REJECTED, a failure",
     "a CAS failure observed directly by the consumption point is an immediate REJECTED (on a DB target also a COMMIT the server "
     "refuses with SQLSTATE 40001 or 40P01 after a matching diff, 1.2at U-221), a failure"),
    ("and U-220, the receipt identity on the receipt ref by SHA-256 and the port of a broker frame; the other rules",
     "U-220, the receipt identity on the receipt ref by SHA-256 and the port of a broker frame, and U-221, the meaning of "
     "`cas_conflict` at a refused COMMIT and an effect that throws after ATTEMPTED; the other rules"),
]

# mip-close-2 (U-222): the break-glass Permit on the hosted path, a wording row of today's behaviour (receipt-evidence-1)
U_222 = ("MIP-PROTO-35, MIP-SOLO-8, MIP-VER-28: a break-glass Permit on the hosted path. The assertion content stays "
         "[break_glass, package_digest, reason_code] (MIP-PROTO-35). The hosted writer requires content[2] to be a 32-byte "
         "display_digest and otherwise writes no receipt (E_DISPLAY_DIGEST, src/issuer/github/runtime.js). The verifier requires "
         "content [approve, package_digest, display_digest] and the approver role (src/verifier/approvals.js). A break-glass Permit "
         "consumed on the hosted path stays state COMMITTED without a receipt. MIP-SOLO-8 copies the solo descriptor when a receipt "
         "is written; this path does not write one. No new field and no receipt-writing code.")

ITEMS_12AT = [*ITEMS_12AT, ("U-222", "decision (wording)", U_222)]

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2at.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2at snapshot (commit 37ff545), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(as_text):
    """The 1.2at text from the 1.2as text."""
    text = as_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12at: {n} occurrences of {old[:70]!r}"
        if new.startswith("append:"):
            i = text.index(old)
            j = text.index("\n", i)
            line = text[i:j]
            assert line.endswith(" |") and new[7:] not in line
            text = text[:i] + line[:-2] + ", " + new[7:] + " |" + text[j:]
        else:
            text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.4 1.2as → 1.2at", "", "The items of this release; the class is wording, decision, field or test.",
                    ""] + AS.items_table(ITEMS_12AT)
    return AS.live_annex("\n".join(lines), codes=frozen_error_codes())


def adjust_stats(stats):
    """1.2at adds MIP-OBJ-46 (U-200), MIP-GIT-30 and MIP-VER-31 (U-201), MIP-PROTO-48 (U-202), MIP-XLT-16 (U-215), MIP-XLT-17
    (U-218), all MUST, and twenty-eight tests (U-203 to U-206 and U-215: one each; U-218: three)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 6
    area = dict(stats["per_area"])
    for a in ("OBJ", "GIT", "VER", "PROTO", "XLT", "XLT"):
        area[a] = area.get(a, 0) + 1
    return dict(stats, rules=stats["rules"] + 6, keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF) + len(REF_CONF) + 9,
                must_total=stats["must_total"] + 6, version=VERSION)
