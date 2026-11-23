# RiftSeal Minimal Integration Profile (MIP)

RiftSeal Minimal Integration Profile (MIP) — version 1.2as — wire identifier riftseal-mip/1.0 — supersedes 1.2ar

MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release on the English base: the twenty-nine items of section 17.3 (U-167…U-183, U-186, U-187, U-188, U-189, U-190, U-193, U-194, U-195, U-196, U-197, U-198, U-199), with the new rule MIP-XLT-15 (MAY), the new tests MIP-CONF-857, MIP-CONF-858, MIP-CONF-859, MIP-CONF-860, MIP-CONF-861, MIP-CONF-862, MIP-CONF-863, MIP-CONF-864, MIP-CONF-865, MIP-CONF-866, MIP-CONF-867, MIP-CONF-868, MIP-CONF-869 and MIP-CONF-870, and the retired test MIP-CONF-212; the other rules, tests, fields and codes are those of 1.2ar. The 1.2aq release from 1.2ap: the 44 items of the decision table (U-123…U-166; decision: the proposal of the table, except U-123 (b), U-131 (a), U-135 (c), U-161 (a)): the wording of the DB adapter, the transport identity, the policy tables, the harness log, the measurement plan and the solo profile, three new optional fields (the policy `db_servers` and `model_provider_hosts`, the receipt `solo`), the adapter passport object, the enum projection of the closed enums, four new rules (MIP-DB-16, MIP-PROTO-47, MIP-SOLO-11, MIP-CONF-9), seven new conformance tests (MIP-CONF-850…856), three retired (MIP-CONF-338, MIP-CONF-267, MIP-CONF-252), and the non-normative Annex 18 (error codes by area); item by item: 17. Change log.

## 0. Scope, version, keywords, identifiers, references

- **Scope.** The MIP is the normative part of RiftSeal: objects, bytes, protocol, pre-seal rules, verifier, adapters (git, MCP/HTTP, database, interactive), solo profile, translators, conformance, measurement plan. The rationale lives in the internal rationale document; the MIP contains only rules and tests.
- **Version.** This file is MIP 1.2as, which supersedes 1.2ar (the English edition of 1.2aq); the document revision is not the wire version, therefore the `riftseal-mip/1.0` identifier string is unchanged. The receipt and every endpoint message carry the `mip_version` field; for an unknown version the verifier returns UNKNOWN_PROFILE_VERSION (MIP-VER-21).
- **Keywords.** MUST, MUST NOT, SHOULD, MAY as defined in RFC 2119. Every MUST and MUST NOT row has at least one conformance test (12.9).
- **Identifiers.** `MIP-<AREA>-<number>`, areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, MCP, DB, UI, SOLO, XLT, CONF, MEAS, DIV, DEF. Identifiers are stable: the number of a deleted rule is not reassigned, a new rule is appended at the end of its area. Conformance tests in the CONF area are numbered from the 100 band (MIP-CONF-100 …), CONF rules from 1.
- **Verdict names** come only from the status table of the internal rationale and the UNKNOWN_PROFILE_VERSION status of the same section, and from the two active-key names of the MIP 5.1 table (SIGNATURE_VALID, SIGNATURE_OR_PERMIT_INVALID); the per-signer status is a structure, not a new verdict.
- **References.** `internal rationale` = the unpublished rationale document; the MIP holds only rules and tests (this marker replaces the former references to that document); `TL` = the review item list of 2026-11-07 (where they conflict, the newer one applies); `receipts-13`, `caid-05`, `munoz-01` = the named Internet-Draft revision.
- **Abbreviations in the trace table.** Consumption point: `hook` (the store of the self-hosted git pre-receive), `app` (the store of the hosted git App), `exec` (the attested consume store of the executor), `adapter` (per the passport, one per adapter), `—` (not a consumption rule). Precondition: `atomic_on_write`, `read_only`, `none`, `any`, `—`.

## 1. OBJ — objects

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-OBJ-1 | MUST | Every signed MIP object (Permit, receipt, countersignature object, activation evidence, failure report, mandate and the chain element of the mandate history, MIP-DEF-21, the statement of the trusted resource server, MIP-DEF-18, the issuer policy (with the owner's signature, MIP-DEF-21), MIP-VER-27, revocation snapshot, MIP-OBJ-27, key register and key status snapshot, MIP-VER-19, canary block list, MIP-PROTO-15, owner re-attestation and configuration change, MIP-PROTO-9, MIP-PROTO-43, the record of the sampled post-verification, MIP-SOLO-6, key rotation object, MIP-DEF-22) is a COSE_Sign1 object (exceptions are the WebAuthn assertions, i.e. the approver and the owner assertion record, MIP-DEF-20, MIP-OBJ-27, and the head assertion, the TPM attestation of MIP-PROTO-19: TPMS_ATTEST and AK signature) with the fully specified Ed25519 (-19) or ESP256 (-9) algorithm, the polymorphic, Deprecated -7 (ES256) and -8 (EdDSA) are rejected, and external anchors are verified according to their own profile. | internal rationale (Permit); RFC 9864; IANA COSE Algorithms 2026-08-25 (-35/-36 Deprecated; -19, -9, -51, -52, -53 Recommended: Yes); implementation statement: none of the measured libraries (pycose 1.0.1, go-cose 1.3.0, cose-js 0.9.0, ldclabs/cose 1.3.5) advertises the -19/-9 identifier, the reference implementation provides its own thin COSE_Sign1 layer for the algorithm label, the crypto is Ed25519 / P-256 (measured 2026-11-08) |
| MIP-OBJ-2 | MUST NOT | A signed MIP object (MIP-OBJ-1) and an assertion under `alg: none` or any HMAC-based algorithm is not accepted. | internal rationale |
| MIP-OBJ-3 | MUST | The fields of the Permit: `iss`, `aud`, `jti`, `issued_at`, `not_before`, `not_after`, `package_digest`, `policy_digest`, `mandate_digest` (the digest of the MIP-DEF-21 mandate), `policy_epoch`, `mandate_epoch`, `secret_ref` (identifier and version), `broker_transform` (identifier and version), `attestation_profile`, `approvals` (the list of the complete assertion records per MIP-DEF-20 and the satisfaction of the M-of-N), `binding_index` (MIP-PROTO-13), `cnf`, `target_scope` (MIP-OBJ-40), `inventory_state` and the enforcement entitlement (`enforcement`, signed by the issuer from the inventory result), `mip_version`. | internal rationale (Permit) |
| MIP-OBJ-4 | MUST | `not_after − issued_at` is at most 3600 s, the leeway between clocks is 30 s; the verifier measures the leeway against the `iat` of the receipt (`not_before` − 30 s ≤ `iat` ≤ `not_after` + 30 s). | internal rationale (Permit) |
| MIP-OBJ-5 | MUST | The Permit carries the revocation epoch of the policy and that of the mandate in two separate fields. | internal rationale (Permit) |
| MIP-OBJ-6 | MUST | `cnf` is only a COSE_Key (1) or kid (3) per RFC 8747 in the `cnf` claim (claim key 8), the kid points to a registered key, and an identifier, workload name or session id as `cnf` is a schema error. | internal rationale (Permit); RFC 8747 (measured 2026-11-08) |
| MIP-OBJ-7 | MUST | The fields of the EffectPackage: list of ActionBindings, read resources in the `pinned` and `observed` classes, base versions and generations, runtime descriptor hash, ceiling profile hash, `translators: [{type, version, digest}]`, policy, mandate and tool schema digest, workload identifier, executor identifier, size, blast radius, optional test run result, expiry and the list of salted field commitments. The `tool_schema_digest` is the 2.2 `input` digest of the JCS (full RFC 8785 number form) computed over the name-sorted array of the tools/list descriptors. | internal rationale |
| MIP-OBJ-8 | MUST | The commitment of every projection field is made with a per-field unique salt of at least 128 bits (16 bytes), and on a salt collision the package is not SEALED; the commitment = SHA-256(the 2.2 `salted-commitment` prefix ‖ deterministic CBOR array [salt bstr, at least 16 bytes; field path tstr array; the value as a CBOR item]). | internal rationale |
| MIP-OBJ-9 | MUST NOT | A package does not contain bindings belonging to more than one atomicity domain. | internal rationale |
| MIP-OBJ-10 | MUST | An ActionBinding takes exactly one form: diff binding, request binding or chain binding. | internal rationale |
| MIP-OBJ-11 | MUST | The `effect_class` field of every binding is READ, MUTATE, EXPORT or UNKNOWN, and no Permit is issued for an UNKNOWN binding. The rejection is E_POLICY_DENIED, independent of and before the Cedar decision. | internal rationale; 1.2aq U-144 |
| MIP-OBJ-12 | MUST | The value of `reversibility` is `exact`, `compensating` or `none`, and every other value is a rejection. | internal rationale |
| MIP-OBJ-13 | MUST | The request binding carries the `action_digest` at sealing and the `wire_digest` at dispatch (MIP-WIRE). | internal rationale |
| MIP-OBJ-14 | MUST | The `precondition` field of the binding is `atomic_on_write`, `read_only` or `none`, according to the declaration of the adapter passport. | internal rationale |
| MIP-OBJ-15 | MUST | The `predicates` field of the binding is a list of named facts, each with the value recorded at sealing, and the executor re-evaluates them at the moment of execution, on a mismatch `state: REJECTED`. | TL |
| MIP-OBJ-16 | MUST NOT | The value of a predicate does not originate from the agent; the TCB computes it. | TL; internal rationale |
| MIP-OBJ-17 | MUST | The approver assertion is a WebAuthn passkey assertion, an assertion record per MIP-DEF-20, whose content is [decision (`approve` \| `veto`), `package_digest`, `display_digest`] (the package hash and, respectively, the hash of the rendering produced by the device from the canonical bytes (MIP-XLT-10), which the `display_digest` of the receipt core (MIP-OBJ-23) mirrors), and the issuer uses the nonce once. | internal rationale (Approval); https://www.w3.org/TR/webauthn-3/ §13.4.3 Cryptographic Challenges (measured 2026-11-09): “the values of both PublicKeyCredentialCreationOptions.challenge and PublicKeyCredentialRequestOptions.challenge MUST be randomly generated by Relying Parties in an environment they trust (e.g., on the server-side), and the returned challenge value in the client’s response MUST match what was generated.”, “In order to prevent replay attacks, the challenges MUST contain enough entropy to make guessing them infeasible. Challenges SHOULD therefore be at least 16 bytes long.” |
| MIP-OBJ-18 | MUST | The UV bit of every assertion (including the approver and owner assertion records per MIP-DEF-20) is set, otherwise the assertion is rejected (in the assertion of a U2F-format authenticator the UV bit is always 0, WebAuthn L3 §6.1.2). The issuer also requires the UP bit (bit 0) of the assertion; a `clientDataJSON` whose `crossOrigin` is present and not false, or which carries a `topOrigin` (a ceremony in a cross-origin frame), is rejected; and the issuer keeps the last sign count it accepted per credential (its own table, not a consume record): when the stored and the received value are both 0 there is no check (an authenticator without a counter), otherwise the received value is strictly greater, else the assertion is rejected (E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT; 1.2as U-193). | TL; internal rationale; 1.2as U-193 |
| MIP-OBJ-19 | MUST | The approver and the owner credential entry are part of the mandate signed by the owner (MIP-DEF-21), its fields: `credential_id`, public key (COSE_Key), `key_class` (`A`: device-bound key, `B`: software key), AAGUID, attestation format and type (for a `key_class` A entry from the MIP-SOLO-1 allow list; a `key_class` B entry carries `attestation_format` none and `attestation_type` none, and no other value, 1.2as U-186), role (`approver` \| `owner`) and the time of registration; issued by: the owner, with the signature of the mandate (with the owner signing key of MIP-DEF-21), based on the attestation verified at registration; stored in: the mandate (bound by the `mandate_digest` of the Permit; at the executor-side consumption point, the current mandate deployed in full by the owner, with the credential list, MIP-DEF-21) and the key register of the issuer as a projection of the mandate (not a source); verified by: the issuer at issuance, the consumption point and the verifier at the Permit and at the owner object, which match the `credential_id` of the `approvals` element and of the owner object against the credential list of the mandate, read the public key and the `key_class` from there (the assertion record carries no `key_class`), and reject when a credential stands in the key register of the issuer but not in the mandate, or does not match its role. The issuer also verifies, when the mandate is deployed, the attestation of the credential entries against the MIP-SOLO-1 allow list: that of the entry with role `owner` regardless of profile, in the solo profile that of every entry (E_CREDENTIAL_ATTESTATION); for a `key_class` B entry the attestation is `none` / `none`, a solo deployment with any approver entry of `key_class` B is not MIP-SOLO-1 conformant, and the receipt `solo` descriptor shows it (its `substitutes` does not name `second_hardware_key`, 1.2as U-186). | TL; internal rationale; 1.2aq U-148 |
| MIP-OBJ-20 | MUST | A veto is an assertion record per MIP-DEF-20 with `decision: veto` content, issued with its own nonce and therefore with a different challenge, not the inverse of the approving assertion. | internal rationale (Approval) |
| MIP-OBJ-21 | MUST | The executor signs the receipt, the issuer, if reachable, countersigns it within the deadline of MIP-OBJ-22 with a separate countersignature object, which carries the time of the issuer, binds the hash of the body signed by the executor, for an anchored receipt carries an anchor per OBJ-28, which a TSA or log on the list of the policy provides, and in that case the deadline is measured by the time of the anchor, not by the issuer time, a countersignature with an anchor time beyond the deadline is not a valid countersignature (MIP-VER-10: at most `proves: decision`), the countersignature of an unanchored receipt carries the value `countersign_time: self_asserted` (this counts only for an unanchored receipt), and the `countersign` state is not part of the body signed by the executor; the value of `countersign_time` is `anchored` or `self_asserted`, with `anchored` the MIP-OBJ-28 anchor is mandatory in the unprotected header of the countersignature, and its `vdp` (396) element is byte for byte the `vdp` of the anchor of the receipt (2.1 `anchor`), with `self_asserted` it is forbidden; the `issuer_verified` field of the countersignature is the array of the paths of the receipt fields proven by the own retrieval of the issuer (empty: no marking; MIP-GIT-25, MIP-VER-23). | internal rationale; TL |
| MIP-OBJ-22 | MUST | If the issuer is not reachable after activation, the receipt remains without a countersignature object, and the verifier computes the state `countersign: pending` until the deadline recorded in the policy (the `iat` of the receipt + the `countersign_deadline` of the policy, MIP-VER-27), and `countersign: lapsed` after it; the anchor countersignature of the issuer names the identifier of the key status snapshot valid at anchoring (MIP-VER-19); while the issuer is unreachable there is no new activation (MIP-PROTO-42), so no new receipt is produced either; the executor also submits the head of the receipts issued after activation at the next anchoring (MIP-PROTO-44), and there is no other submission path. | internal rationale |
| MIP-OBJ-23 | MUST | The fields of the receipt core: package hash, `binding_index` (MIP-PROTO-13), decision (`decision` ∈ {`approve`: Permit issued with an approver assertion; `auto`: automatic Permit, based on an allowlist, without an assertion; `deny`: in observe mode the rejecting decision of the issuer, without a Permit, `proves: decision`}), Permit (jti, aud, times), key status snapshot, `outcome`, new generation, `assurance_level`, isolation profile, ceiling profile hash, attestation result with evaluation profile, translator digests, `display_digest` (the hash of the rendering), workload identifier, egress rule version, inference egress summary, the commitment of the reverting package, `proves`, `enforcement` ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`}, `inventory_state_at_issuance` (the mirror of the `inventory_state` signed by the issuer in the Permit, a mismatch is a schema error) and `inventory_state_at_consumption` (the re-read at consumption of MIP-GIT-28), both ∈ {`clean`, `unknown`, `tainted`}, where the latter can only degrade (`clean` → `unknown` → `tainted`; a value better than the one at issuance is a schema error), and `enforcement` is at most the value signed in the Permit, and with every non-`clean` `inventory_state_at_consumption` `enforcement: observe`, in a git receipt mandatorily the `new_tip_oid`, on the hosted path the number of PRs in the merge group (`merge_group_size`, uint; 1 with `required_check_post`; null on a non-hosted path, MIP-DIV-8), `mip_version`, projection version, `clock_source` (`nts`), `time_error_bound` (signed), `claims` (from the closed enum of MIP-OBJ-41), the precondition of the binding (`precondition`, the value of MIP-OBJ-14), whether propagation is modeled per the passport (`propagation_modeled`, bool) and the egress closure (`egress_closed`, bool) as the conditions of MIP-VER-17, and the identifier and writer epoch of the store that writes the consume record (`store_id`, `writer_epoch`, those of the record of MIP-OBJ-26 and MIP-PROTO-9); the CWT claim of the receipt core is `iat` (6), the NTS time of the executor, to which `clock_source` and `time_error_bound` belong, and its two chain fields are `receipt_seq` (uint, from 0, in the receipt sequence of the registered key of the executor) and `previous_receipt_core_digest` (bstr, null for the first). | internal rationale |
| MIP-OBJ-24 | MUST | The value of `proves` is from the `proves` enum of MIP-OBJ-34. | internal rationale |
| MIP-OBJ-25 | MUST | The receipt carries a per-signer status structure for the executor and the issuer, for both with one row of the MIP-VER verdict table and with the `countersign` state, which the verifier computes only from the countersignature object, and it ignores the `countersign` field brought in the envelope. | TL; internal rationale |
| MIP-OBJ-26 | MUST | The content of the consume record: jti, package hash, `writer_epoch`, the `state` (MIP-OBJ-34), the `attempted_at` (the NTS time of the consumer at consumption, on every record, including a directly written REJECTED) and alongside it the `time_error_bound` of the consumer, where `attempted_at` is at least the anchor time of the last anchored head and the `issued_at` of the Permit, and at most the anchor time of the head containing the record, the store evaluates the upper bound at anchoring for the records added since the previous anchor (a receipt issued about a fresh record is unanchored, at most `proves: request`), and `state: RECONCILING` is set by the rules of MIP-PROTO-19, MIP-PROTO-43 and MIP-PROTO-44, and the store records per binding the `attempted_at` of the first use of the idempotency key, the store keeps per binding (`package_digest`, `binding_index`) a single-use record, which the first ATTEMPTED reserves with CAS, and an ATTEMPTED arriving for the same binding with another jti is `state: REJECTED`, `reason: store_conflict` (without writing to the target and without effect; `store_conflict` arises from this, and it is a final rejection: the issuer automatically revokes the losing jti, MIP-OBJ-27, and it is not a live Permit, MIP-PROTO-13), a REJECTED leaf of the holding jti releases the record only in two forms verified by the issuer, in the form of the MIP-WIRE-8 byte mismatch (`wire_mismatch`) and of the MIP-PROTO-14 CAS conflict (`cas_conflict`), and the evidence must prove the absence of the target value of the Permit in the history of the target, not the present state: on git the `new_tip_oid` is not reachable from the ref (the own retrieval of the issuer, with an ancestry check, and only if, per the ruleset history, the `non_fast_forward` and the `deletion` prohibition stood without interruption between the `attempted_at` and the check, MIP-GIT-29; an interrupted prohibition is not a proven interval, and the binding remains held until expiry), on a DB target (the DB target is PostgreSQL, MIP-DB-1) there is no evidence-based release: every DB-target REJECTED is without evidence, the binding remains held until the expiry of the Permit, and before expiry only the owner revocation object (MIP-OBJ-27) releases it (MIP-DIV-19), at a provider the signed response per MIP-DEF-18 that the idempotency key is unknown; the own retrieval of the issuer (on the model of the MIP-GIT-25 `issuer_verified`) releases only on a target that binds a precondition (atomic or CAS, not on a DB target), and only if the precondition of the original Permit (`parent_oid`, CAS version) can no longer be satisfied after the release, on a target without a precondition only a MIP-DEF-18 response releases, a state assembled by the executor or by the executor-side consumption point (MIP-DEF-19) is not evidence, and if the history cannot be queried, the binding remains held until expiry; the leaf carries the 2.2 `input` digest (`wire_evidence_hash`) of the unchanged COSE bytes of the stored evidence (server statement or issuer response), and the issuer verifies the preimage against the hash and against the conditions of MIP-WIRE-8 (a)–(c) or, respectively, of MIP-PROTO-14; with every other REJECTED (including `predicate_mismatch`, `diff_mismatch`, `other`, and a leaf with no evidence or with a hash without preimage) the binding remains held until the expiry of the holding Permit (`not_after` + the `anchor_grace` of the policy), and is released only after it (for the binding of an activated, unanchored jti not even expiry releases, MIP-PROTO-13), or the owner revocation object (MIP-OBJ-27) releases it (MIP-DIV-18), the automatic revocation by the issuer does not shorten this; with an ATTEMPTED or RECONCILING holder there is no release (unfinished or uncertain effect), COMMITTED never releases, after the release a new jti may reserve with CAS, and the meaning of `binding_index` is that of MIP-PROTO-13, and in the case of `state: REJECTED` (only for the rejections of the consumption point after activation, MIP-PROTO-11) the `reason` is from the closed {`wire_mismatch`, `predicate_mismatch`, `diff_mismatch`, `store_conflict`, `cas_conflict`, `other`} enum (`diff_mismatch` is the mismatch between the approved effect and the actual diff measured before or during execution: MIP-DB-4 row diff, MIP-DB-11 cascade, MIP-OBJ-40 table outside the list, on git the tree, digest or parent list mismatch of MIP-GIT-2; `predicate_mismatch` remains for the predicate values, MIP-OBJ-15; `cas_conflict` is the CAS conflict of MIP-PROTO-14: the precondition of the target is not satisfied, on git the current value of the ref is not the `parent_oid`, MIP-GIT-13; a mismatch of the parent list of the head commit is `diff_mismatch`, MIP-GIT-2) (the reason of the canary does not stand in the store, only in the audit record of the issuer, MIP-PROTO-17), where `other` stands only for a logged reason outside those listed (the consumption point gives the real reason to the store as the `cause` parameter of the REJECTED write, it does not stand in the record, and `other` with a listed `cause` is a schema error; an unknown value is a schema error; the rejections of the activation stage, including failed activation evidence and an expired Permit, do not consume, they are recorded by the MIP-OBJ-42 activation audit record, not by a consume record), in the single consume store of the adapter; the byte form of the record and of the store leaf is the 2.1 consume-record row (MIP-PROTO-19). | internal rationale |
| MIP-OBJ-27 | MUST | The revocation snapshot is a signed object of the issuer that contains the policy and mandate epochs, the revoked jtis (including those revoked automatically because of a final activation rejection, a failure of the hosted target check (failure report), an activation left without a head and `store_conflict`, MIP-PROTO-42, MIP-PROTO-11, MIP-OBJ-26; the entry carries no reason, MIP-PROTO-16), the revoked `writer_epoch` values (store identifier and epoch, MIP-PROTO-9; matched against the `store_id`–`writer_epoch` pair of the receipt, MIP-PROTO-20) and the time of issuance; the owner revocation object is an assertion record per MIP-DEF-20, a WebAuthn assertion with the registered authenticator of the owner, whose entry with role `owner` (MIP-OBJ-19) in the credential list of the mandate (MIP-DEF-21) is `key_class` A (device-bound) in every profile, and for whose registration the MIP-SOLO-1 allow list (`packed`, `basic_full` or `attca`) applies regardless of profile; the content is [op (`release_binding` \| `delete_committed_entry`), jti, `package_digest`, `binding_index`, reason] (without `iat`), the object is valid only for its own op, the issuer uses the nonce once, the `clientDataJSON` carries the challenge in base64url, and the issuer, for `release_binding`, matches the jti of the content against the jti currently locking the binding and the (`package_digest`, `binding_index`) pair against the binding to be released, and for `delete_committed_entry` matches the binding against the COMMITTED entry to be deleted (on a mismatch the object has no effect), and the record-level `iat` of MIP-DEF-20, the only `iat`, originates from an NTS source (an `iat` in the content is a schema error; a COSE_Sign1 “owner” object is not accepted); the issuer snapshot does not replace it, the issuer keeps the object (the assertion and its content) in full, the snapshot entry refers to it, and the reason lives in the stored object, and only this releases the REJECTED binding without evidence before expiry (MIP-OBJ-26, MIP-PROTO-13 (4)), and only this (`delete_committed_entry`) can delete an entry erroneously added to the COMMITTED register, with logging; the basis of `delete_committed_entry` is named by the `reason` of the content, from the closed {`compromised_store` (a), `not_anchored` (b)} list, `delete_committed_entry` corrects the register of the issuer, does not release the binding single-use record of the store (MIP-OBJ-26), and acts only on an entry whose source leaf (a) comes from a store later classified as compromised (the `writer_epoch` revoked, MIP-PROTO-44), or (b) appears in no anchored head (register error, MIP-DIV-20), and the issuer verifies both from its anchor register; for the entry of a valid, anchored leaf from a non-compromised store the deletion has no effect, and an alert goes to the owner; after the deleted entry the binding can be issued again per MIP-PROTO-13 (4) if the binding single-use record is free in the current (successor) store (MIP-OBJ-26; with a held record the owner releases with `release_binding`), otherwise the binding is `state: RECONCILING`. | internal rationale; WebAuthn L3 §13.4.3 (the reference of MIP-OBJ-17) |
| MIP-OBJ-28 | MUST | The anchor is either an RFC 3161 timestamp over the hash of the CBOR-encoded signature field of the receipt COSE_Sign1 in the unprotected `3161-ctt` (270) header (RFC 9921), or an RFC 9942 Receipt_For_Inclusion = #6.18(Signed_Inclusion_Proof) with the value `vds` (395) = 1 (RFC9162_SHA256), the evidence is an array of at least one element in the inclusion-proof (-1) element of the unprotected `vdp` (396) header, [+ bstr .cbor [`tree_size`, `leaf_index`, `inclusion_path`]], every element of which is a positional array on the wire (without field names; the MIP uses the names of RFC 9942 §4.3, the hyphenated form of §5.2 is the same array), and the payload is detached (MUST), its root is computed by the verifier; the protected header of the anchor is {`alg` (1), `kid` (4: the RFC 9679 thumbprint of the key of the log), CWT-claims (15) {`iat` (6): the time of the anchor}, `vds` (395) = 1}, the candidate entry (the leaf) is the SHA-256 computed over the CBOR encoding of the signature field of the receipt, in place of the detached payload the verifier checks with the signature the Merkle root computed from the leaf and the inclusion proof (RFC 9942 §5.2.1), the key of the log is the `public_key` of the `anchor_sources` `kind: log` entry of the policy, and the format of the anchor is the 2.1 `anchor` row; if a receipt carries two anchors (RFC 3161 and RFC 9942), the anchor of the evaluation is, with an `anchored` `as_of`, the one at the `as_of` time, otherwise the earlier one; the verification of the RFC 3161 TSA certificate chain is deferred (MIP-DEF-23), the key of the TSA is that of the `anchor_sources` `kind: tsa` entry of the policy. | internal rationale; RFC 9921 §3.1; RFC 9942 §2, §4.3 Figure 1 (`tree_size` form, in the Receipt COSE_Sign1), §5.2 (`tree-size` form) (measured 2026-11-08); RFC 9942 §4.3 (“RFC9162_SHA256_Inclusion_Proofs = [ + RFC9162_SHA256_Inclusion_Proof ]”), §5.2 (“inclusion-proofs = [ + inclusion-proof ]”) (measured 2026-11-08); RFC 9921 §3.1 (“the hash of the CBOR-encoded signature field of the COSE_Sign1 message”, measured 2026-11-08); RFC 9942 §5.2.1 (“In a signed proof, the payload is the Merkle Tree root that corresponds to the log at size tree-size.”, “If it succeeds, the resulting Merkle Tree root becomes the COSE_Sign1 payload.”, https://www.rfc-editor.org/rfc/rfc9942.txt, measured 2026-11-12) |
| MIP-OBJ-29 | MAY | The implementation may form a CAID projection of the request binding with type `tool.call.1`. | internal rationale |
| MIP-OBJ-30 | MUST | The CAID projection is made according to CAID-MAPPING-PROFILE-v1: with the copy rules `/name → tool` and `/arguments → args`, the `method` in `omitted_source_fields` with a reason, the `action_type` and the `target` added. | internal rationale; caid-05 §4.7, §8.2 |
| MIP-OBJ-31 | MUST NOT | The `target` field of the CAID projection is not derived from routing metadata; the governing profile provides it. | caid-05 §4.7 |
| MIP-OBJ-32 | MUST NOT | The CAID projection does not change its own `action_digest`. | internal rationale |
| MIP-OBJ-33 | MUST | The state machine of the package: SEALED → APPROVAL_DECIDED → WAITING → Permit issued → PREPARED → COMMITTED; terminal states COMMITTED, REJECTED, VETOED, EXPIRED, REVERTED, ABANDONED_UNKNOWN; REJECTED is the terminal state of the activation (jti), and the package_digest can be approved again with a new Permit after the expiry of the Permit (`not_after` + the `anchor_grace` of the policy, MIP-OBJ-26) (MIP-PROTO-13); pending states RECONCILING and REVERT_PENDING_HUMAN, RECONCILING locks even after the expiry of the Permit until human resolution (MIP-PROTO-13); the only backward transition is PREPARED → SEALED, only in the case of MIP-WIRE-8, and the REJECTED leaf of the store records the step back and its reason (MIP-WIRE-8); the COMMITTED state is recorded per binding by the COMMITTED register of the issuer, independent of the store, from the COMMITTED leaf of the head submitted at anchoring (MIP-PROTO-13, MIP-PROTO-44), a COMMITTED binding cannot be activated again, except after the deletion of an erroneous entry per MIP-OBJ-27 (source leaf from a compromised store, or not appearing in an anchored head), and the package is COMMITTED when every binding of it is; a COMMITTED package cannot be activated again. | internal rationale (Package) |
| MIP-OBJ-34 | MUST | Three closed enums: the store state `state` ∈ {`ATTEMPTED`, `COMMITTED`, `REJECTED`, `RECONCILING`}, the receipt `outcome` ∈ {`APPROVED_REQUEST`, `REQUEST_DISPATCHED`, `UNCERTAIN`, `TRANSITION_OBSERVED`}, the `proves` ∈ {`none`, `decision`, `request`, `resource_transition`, `complete_effect`}, where the meaning of `proves: none` is “the receipt is signed, it does not prove authorization”, “at most” refers to the order `none` < `decision` < `request` < `resource_transition` < `complete_effect`, the MIP writes all three in the form `state: X`, `outcome: X`, `proves: x`, and the meaning of `outcome` is given by MIP-OBJ-39; with `outcome: UNCERTAIN` there is no entry in the COMMITTED register (MIP-PROTO-13). | internal rationale |
| MIP-OBJ-35 | MUST | Every read source of the EffectPackage and the target carry a `classification` label from the classification table of the policy, which is a closed list in the policy, and with a missing label or a label outside the list the package is not SEALED. The `classification_labels` list of the policy is closed, and the order of the list is the classification: the first element is the lowest; a “higher classification” is a later element in the list. | TL; internal rationale |
| MIP-OBJ-36 | SHOULD | The default value of `not_after − issued_at` is 300 s. | internal rationale (Permit) |
| MIP-OBJ-37 | MUST | The salt is generated by a CSPRNG. | internal rationale; implementation statement + generator test: the P1 reference implementation names the platform CSPRNG (Node `crypto.randomBytes`, Python `secrets`), the generator-level test catches only gross errors |
| MIP-OBJ-38 | MUST | Multiple `proves` ceilings combine by minimum for every ceiling pair, with an invalid or revoked executor signature the receipt is `proves: none` (the issuer counterpart of MIP-VER-26), MIP-VER-26 precedes every other `proves` rule, and the proves–outcome table (MIP-VER-16) presupposes a valid Permit. The receipt's own `proves` above the MIP-VER-16 row ceiling (or violating the two constraints of the table) is a schema error: the receipt is not assessable (MALFORMED, exit 2) if the executor verdict is accepting; with a rejecting executor verdict (forged signature, invalid Permit, rejecting key status) exit 1 applies (MIP-VER-29 precedence). The verifier-side ceilings (countersignature, policy, `as_of`, key status, mandate) reduce the effective `proves` (5.1 `proves`, `proves_ceiling`), and are not errors. | TL; internal rationale |
| MIP-OBJ-39 | MUST | In every receipt the `outcome` is the executor's observation: `APPROVED_REQUEST` (not sent; for non-sending after an attempt only when proven per MIP-WIRE-8), `REQUEST_DISPATCHED` (sent out, transition not proven), `UNCERTAIN` (the result is not known, including non-sending that cannot be proven), `TRANSITION_OBSERVED` (successful, observed resource transition), also `TRANSITION_OBSERVED` on an untrusted resource server if the executor saw a transition, the `proves` is the proof ceiling, trust is carried by the `proves`, and the two are independent, also under `proves: none`. | TL; internal rationale |
| MIP-OBJ-40 | MUST | The Permit's `target_scope` field is, for a git target on hosted git, {`repository_id` (the `id` field of the GitHub “Get a repository” response, an int64 integer), `installation_id` (the webhook's `installation.id`, which is not the `app_id`), `ref`}, on a self-hosted server {`repo_url_hash` (SHA-256 over the UTF-8 bytes of the canonical form of the repo URL: scheme, lowercase host, literal path, without the `.git` suffix and the trailing `/`), `server_identity_hash` (SHA-256 over the server's ed25519 SSH host key, if there is one, otherwise over the concatenation of the host keys sorted by algorithm name, or over the pinned TLS key; the DR replica is a different identity), `ref`}, the `repository_full_name` is informational in both cases, its match is not a condition, and it is not part of the `target_scope_hash` (the hash input for a git target is `repository_id`, `installation_id`, `ref` on hosted git, and `repo_url_hash`, `server_identity_hash`, `ref` on a self-hosted server); for an MCP/HTTP target {`provider`, `host`, `route_template`}; for a DB target {`dsn_hash` (the 2.2 `dsn` digest over the UTF-8 bytes of the form `postgresql://<lowercase host>:<port>/<database>`, without credentials), `tables`}, where `tables` is the approved `schema.table` list together with the cascade targets, sorted bytewise-lexicographically before hashing (an unsorted list is a schema error), and touching a table outside the list in the transaction is `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-26). For a CI target the `ci_oidc_digest` (bstr 32) field of the `target_scope` is the digest of the OIDC token bound into the Permit, and is part of the `target_scope_hash`. The canonical form of the repo URL is `<scheme>://<lowercase host[:port]><path>`: the serialized path of the WHATWG URL without percent-decoding, without the trailing `/` and the `.git` suffix; the userinfo is not part of it; a non-default port is part of it; the scp-like (`user@host:path`) form cannot be canonicalized. The `tables` list is sorted bytewise-lexicographically and has no duplicates; any other list is a schema error (HTTP 400 at the issuer, rejection at the consumption point without an issuer request). | TL; internal rationale; docs.github.com REST repos and webhook installation (measured 2026-11-08); 1.2aq U-123 |
| MIP-OBJ-41 | MUST | The receipt's assurance claims are only codes of the closed `claims` enum, and each may stand only with the corresponding field or evidence: `EFFECT_PERMITTED` ↔ a valid Permit reference; `TRANSITION_OBSERVED` and `REQUEST_DISPATCHED` ↔ the `outcome` of the same value, and since table version 1.2as (U-198) `TRANSITION_OBSERVED` on a git target (a Permit `target_scope` with `ref`, MIP-OBJ-40) ↔ also a non-null `observed_tip_oid`, the observed transition (`observed_tip_oid` and `observed_via` are both null or both non-null, and non-null only with `TRANSITION_OBSERVED` and non-null only on a git target, else E_RECEIPT_FIELD; on an enforce receipt `new_tip_oid` and `observed_tip_oid`, when both non-null, name the same tip (E_RECEIPT_FIELD); on an MCP/HTTP or DB target the basis stays the `outcome`, and row (6) of MIP-VER-16 the MIP-DEF-18 statement); `NO_DISPATCH_PROVEN` ↔ MIP-WIRE-8 (b) evidence; `ANCHORED` ↔ MIP-OBJ-28 anchor; `COUNTERSIGNED` ↔ countersignature object; `STORE_ROOT_ANCHORED` ↔ a head anchored per MIP-PROTO-44; `DELAY_BOUNDED` ↔ `time_error_bound` ≤ the policy's `max_time_error_bound` (in milliseconds; without an assessable policy MIP-VER-27); `INVENTORY_CLEAN` ↔ `inventory_state_at_issuance: clean` and `inventory_state_at_consumption: clean` (only if both are clean), and since table version 1.2as (U-198) `writers_outside_executor_at_consumption: 0` (a null, unread count is not zero); `ENFORCE_ACTIVE` ↔ `enforcement` ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`}, only with `inventory_state_at_issuance: clean` and `inventory_state_at_consumption: clean`, and only with a store attested by a hardware TPM (MIP-PROTO-19; the hosted path without a TPM is `observe`, MIP-GIT-17); `OBSERVE_ONLY` ↔ `enforcement: observe`; there is no free-text claim field, an unknown code and a code without basis are schema errors, the receipt carries exactly one of `ENFORCE_ACTIVE` and `OBSERVE_ONLY`, and the forbidden claims of MIP-DIV have no code; the capability fields of the adapter passport are typed fields, not claims, and the passport has no field that could carry the forbidden claims of MIP-DIV. | TL |
| MIP-OBJ-42 | MUST | The activation audit record is an entry in the consumption point's own log, separate from the consume store: jti, package hash, the NTS time of the request, the reason from the closed {`activation_denied`, `issuer_unreachable`, `check_rejected`, `request_rejected`} enum (`request_rejected` is the issuer's HTTP 400 response without a body, MIP-WIRE-18) (`activation_denied` is only the issuer's rejection; `check_rejected` is every own pre-activation rejection of the hosted check: missing or faulty trailer, foreign `aud`, a Permit not found on the chain, an error of the chain, the shape of the evidence and of the parent list of the PR head, MIP-GIT-7, MIP-GIT-27; the absence of the issuer's response, including the loss of the canary reconciliation, HTTP 503, is `issuer_unreachable`, `retry: allowed`), and the `retry` ∈ {`allowed`, `none`} (MIP-PROTO-42); it is not a store mutation (not a leaf, it does not affect the `store_root` or the counter, MIP-PROTO-19), it carries no detailed reason (including the canary) in the reason enum; the optional `detail` field may carry the detail code of the consumption point's own local check (for example E_SNAPSHOT_STALE, E_PERMIT_TIME_TRUSTED, E_TARGET_SCOPE_SCHEMA; Annex 18), never the canary, and every rejection of the activation stage (MIP-PROTO-42, MIP-PROTO-9, MIP-GIT-2) is recorded by it, not by the MIP-OBJ-26 consume record. The hook's own pre-activation rejections (trailer, chain, ref count, deletion, push certificate, `refs/coderifts/*`) are `check_rejected`, following the pattern of the hosted check. | TL; MIP-PROTO-42; 1.2aq U-150 |
| MIP-OBJ-43 | MUST NOT | The receipt and every outward statement of the executor (including the output of the hosted check run) cannot claim a stronger `assurance_level` or `enforcement` than the measured level of the registered store and of the inventory: a non-`observe` `assurance_level` may stand only with `attestation_result.status: pass` (a store registered as attester at the issuer and attested per MIP-PROTO-19), a non-`observe` `enforcement` only with this and the clean/clean inventory (MIP-OBJ-23); the verifier measures against the ceiling: the deviation is a schema error (MALFORMED), and the ceiling of the `observe` row is as per MIP-VER-16 (1). | TL; draft-schrock-ep-authorization-receipts-13 §11 (own wording); MIP-VER-16, MIP-OBJ-41 |
| MIP-OBJ-44 | MUST NOT | The owner's mandate, the chain element of the mandate history and the entry of the owner key pin cannot be signed by the issuer-operator's key (the pinned issuer key or the issuer entry of the key register): the verifier rejects a mandate signed with the issuer key (the Permit is invalid, SIGNATURE_OR_PERMIT_INVALID) even if the key also appears in the owner pin; the key register is the issuer's own signed object (2.1), the prohibition applies to the owner objects (MIP-DEF-21). Alongside an owner key entry of the pin material, an issuer key entry without a signed object is not accepted; the verifier rejects it with reason E_PIN_UNSIGNED_KEY. | TL; draft-schrock-ep-authorization-receipts-13 §5.2 (own wording); MIP-DEF-21, MIP-VER-19 |
| MIP-OBJ-45 | MUST | Normative transition–code table: on the first request, if the `expires_at` does not leave `veto_window + lease_queue_max + margin` time: E_PRECONDITION_FAILED; for the registered package after the deadline − leeway: E_EXPIRED, state EXPIRED; the full table (24 transitions: state → state, condition, code; the package state machine of MIP-OBJ-33, the binding rules of MIP-PROTO-13 and the record states of MIP-OBJ-26) is at the end of the OBJ section, in the transition–code table of MIP-OBJ-45. | TL; 1.2ap U-77 (supplement to MIP-OBJ-33, “OBJ-33a” in the decision table); MIP-PROTO-8 |

**MIP-OBJ-45 transition–code table** (normative; 24 transitions: state → state, condition, code; generated from the issuer's state table, the test of the code measures against this table)

| Id | Machine | State | Condition (event) | New state | Allowed | Code | Rules |
|---|---|---|---|---|---|---|---|
| P1 | package (MIP-OBJ-33) | SEALED | the approvals are complete, the veto window has expired, the lease is at the head of the queue | ISSUED | yes | — | MIP-OBJ-33, MIP-PROTO-5, MIP-PROTO-33 |
| P2 | package (MIP-OBJ-33) | ISSUED | activation of the Permit | PREPARED | yes | — | MIP-OBJ-33, MIP-PROTO-42 |
| P3 | package (MIP-OBJ-33) | PREPARED | the COMMITTED leaf is anchored | COMMITTED | yes | — | MIP-OBJ-33, MIP-PROTO-13, MIP-PROTO-44 |
| P4 | package (MIP-OBJ-33) | COMMITTED | new Permit for the committed binding | — | no | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| P5 | package (MIP-OBJ-33) | SEALED | veto assertion | VETOED | yes | — | MIP-OBJ-20, MIP-PROTO-5 |
| P6 | package (MIP-OBJ-33) | VETOED | Permit request | — | no | `E_PRECONDITION_FAILED` | MIP-OBJ-33, MIP-PROTO-5 |
| P7 | package (MIP-OBJ-33) | SEALED | the first Permit request, if the `expires_at` leaves less time than `veto_window + lease_queue_max + margin` | — | no | `E_PRECONDITION_FAILED` | MIP-PROTO-1, MIP-PROTO-8 |
| P10 | package (MIP-OBJ-33) | SEALED | Permit request after the package deadline − leeway | EXPIRED | no | `E_EXPIRED` | MIP-OBJ-33, MIP-PROTO-4 |
| P8 | package (MIP-OBJ-33) | PREPARED | proven `wire_mismatch` (MIP-WIRE-8 evidence), new Permit before `not_after + anchor_grace` | SEALED | yes | — | MIP-OBJ-33, MIP-PROTO-13, MIP-WIRE-8 |
| P9 | package (MIP-OBJ-33) | PREPARED | rollback for another reason (`cas_conflict`, manual), new Permit before `not_after + anchor_grace` | — | no | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| B1 | binding (MIP-PROTO-13) | REJECTED (other reason, without evidence) | new Permit before `not_after + anchor_grace` | — | no | `E_BINDING_HELD` | MIP-OBJ-26, MIP-PROTO-13 |
| B2 | binding (MIP-PROTO-13) | REJECTED (other reason, without evidence) | new Permit after `not_after + anchor_grace` | ISSUED | yes | — | MIP-OBJ-26, MIP-PROTO-13 |
| B3 | binding (MIP-PROTO-13) | RECONCILING | new Permit without human resolution, even after `not_after + anchor_grace` | — | no | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| B4 | binding (MIP-PROTO-13) | held by jti1 | the attempt of jti2 on the held binding | REJECTED store_conflict | no | `store_conflict` | MIP-OBJ-26, MIP-PROTO-13 |
| B5 | binding (MIP-PROTO-13) | REJECTED store_conflict (jti2) | anchoring | jti2 revoked | yes | — | MIP-PROTO-13, MIP-PROTO-44 |
| B6 | binding (MIP-PROTO-13) | COMMITTED (on record), the store is lost, the Permit has expired | new Permit from an empty successor store | — | no | `E_BINDING_HELD` | MIP-PROTO-13, MIP-PROTO-43 |
| R1 | consume record (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | the effect is observed | COMMITTED | yes | — | MIP-OBJ-34, MIP-PROTO-11 |
| R2 | consume record (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | the target check failed | REJECTED | yes | — | MIP-OBJ-34, MIP-OBJ-26 |
| R3 | consume record (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | the result is unknown | RECONCILING | yes | — | MIP-OBJ-34, MIP-PROTO-12 |
| R4 | consume record (MIP-OBJ-26, MIP-OBJ-34) | COMMITTED | rejection | — | no | `E_STATE` | MIP-OBJ-26 |
| R5 | consume record (MIP-OBJ-26, MIP-OBJ-34) | REJECTED | commit | — | no | `E_STATE` | MIP-OBJ-26 |
| R6 | consume record (MIP-OBJ-26, MIP-OBJ-34) | RECONCILING | resolution without a human | — | no | `E_HUMAN_REQUIRED` | MIP-PROTO-13, MIP-GIT-3 |
| R7 | consume record (MIP-OBJ-26, MIP-OBJ-34) | RECONCILING | human resolution | COMMITTED | yes | — | MIP-PROTO-13, MIP-GIT-3 |
| R8 | consume record (MIP-OBJ-26, MIP-OBJ-34) | any state of the jti | a second ATTEMPTED of the same jti | — | no | `E_REPLAY` | MIP-OBJ-26, MIP-PROTO-11 |

## 2. WIRE — bytes and digests

| ID | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-WIRE-1 | MUST | Every canonical byte sequence and every digest preimage is deterministic CBOR (RFC 8949 §4.2.1): preferred serialization with the shortest length, indefinite-length encoding is forbidden, map keys are in the bytewise lexicographic order of the encoded key bytes, duplicate map keys are forbidden, and the decoder rejects any bytes that deviate from this; JCS (RFC 8785) applies only where the input is itself JSON (the MCP `action_digest` of MIP-WIRE-2 and the recanonicalization of MIP-WIRE-3); structures that fix their own byte sequence are listed by the exceptions of the 2.2 table; the 2.1 EffectPackage carries no `extensions` field, and an `extensions` key is a rejection (MIP-SEAL-23). | internal rationale |
| MIP-WIRE-2 | MUST | The preimage of `action_digest` is the canonical request without the secret and time fields: for MCP `JCS({method, name, arguments})`, for any other request the deterministic CBOR array [the scheme as lowercase tstr, the host as lowercase tstr (with the port, in `host:port` form, if the port is not the default of the scheme), the method as uppercase tstr, the path tstr, the query as an array of [name, value] tstr pairs in the bytewise lexicographic order of the pairs, without the secret and time fields (`secret_query_fields`, `time_query_fields`, by query name) declared in the broker transformation (2.1) referenced by the Permit's `broker_transform`, the content-type tstr or null, the 2.2 `input` digest of the bytes of the canonical body before transformation (MIP-WIRE-11) as bstr], in which no other header appears, and it is computed at sealing (before SEALED); on a hosted git target the `action_digest` of the binding is the 2.2 `action-digest` of the deterministic CBOR array [`git`, `repository_id` uint, `ref` tstr, `parent_oid` bstr 20, `tree_sha256` bstr 32] (MIP-GIT-9, MIP-GIT-11), and the package travels on the Permit chain (MIP-GIT-7). The preimage of `action_digest` carries only integers (a non-integer number in the sealing input is MIP-SEAL-7 (E_SEAL_REJECTED, `rule: MIP-SEAL-7`)); the tools/list pin and the interop vectors use the full RFC 8785 number form. For diff, dependency and SQL bindings the preimage of `action_digest` is [kind tstr, CBOR(material)] with the 2.2 `action-digest` prefix. The preimage of the git binding is ['git', `repository_id`, `ref`, `parent_oid`, `tree_sha256`]; on a self-hosted target the 64-digit lowercase hex form of `repo_url_hash` stands in place of `repository_id`. | internal rationale |
| MIP-WIRE-3 | MUST | The intermediary records the request frame before parsing, and if the frame, after parsing and JCS recanonicalization, does not yield the preimage of `action_digest`, the package is not SEALED. | internal rationale |
| MIP-WIRE-4 | MUST | `wire_digest` is the SHA-256 of the bytes on the wire at sending, after SEALED, which are the preimage plus only the declared secret and time fields (`secret_query_fields`, `secret_header_fields`, `time_query_fields`, `time_header_fields`) of the named, versioned broker transformation (2.1; `transform_id`, `transform_version`). Apart from the preimage and the declared transformation fields, the wire bytes may carry only the deterministic headers of HTTP framing (`host`, `content-length`, `connection`), the `Idempotency-Key` (MIP-MCP-3), the streamable HTTP `accept` and `mcp-protocol-version` headers and the JSON-RPC `jsonrpc` and `id` fields, all computed from the preimage and the binding of the Permit. | internal rationale |
| MIP-WIRE-5 | MUST | The broker recomputes the outgoing bytes by applying the transformation to the canonical request, and sends only on a match. | internal rationale |
| MIP-WIRE-6 | MUST | The broker serializes the outgoing request from structured fields. | TL |
| MIP-WIRE-7 | MUST NOT | The broker does not forward the raw frame of the client (framing, header order, number and escape form). | TL |
| MIP-WIRE-8 | MUST | If the outgoing bytes do not match, the broker does not send, the jti is consumed, and if (a) none of the bindings of the package is COMMITTED, (b) the non-dispatch is proven with an atomic target (the evidence proves the absence of the Permit's target value in the history of the target, not the present state: a signed statement of a trusted server per MIP-DEF-18 or, only on a target that binds a precondition, the issuer's own fetch; a state assembled by the executor is not evidence, MIP-OBJ-26) or by a signed response of a trusted provider per MIP-DEF-18 that knows no request for the key, and (c) on the provider branch (for an atomic target (c) does not apply, and the evidence is the absence in the history per MIP-OBJ-26) this response was produced within the documented dedup window of the provider (MIP-MCP-3), where the window starts at the FIRST `attempted_at` of the binding (the store records the first use of the idempotency key per binding, MIP-OBJ-26), its length is the documented provider value named by the policy and identified by a version number or a date, not a runtime declaration, and the own time of the provider's signed response is at least the first `attempted_at` of the binding + the delivery bound of the policy (`delivery_bound`), and if no earlier Permit for the binding reached dispatch, then `state: REJECTED`, `reason: wire_mismatch`, `outcome: APPROVED_REQUEST`, and the REJECTED leaf carries the 2.2 `input` digest (`wire_evidence_hash`) of the unchanged COSE bytes of the above evidence, whose preimage the issuer checks against the hash and against conditions (a)–(c) (MIP-OBJ-26), and the package steps back from PREPARED to SEALED (the REJECTED leaf of the store records the step-back and its reason, see below), and the binding single-use record is released (MIP-OBJ-26); otherwise `state: RECONCILING`, `outcome: UNCERTAIN`, there is no step-back, and a new Permit is issued only after human resolution (MIP-PROTO-13). The step-back and its reason are recorded by the REJECTED leaf of the store (`reason: wire_mismatch`, `wire_evidence_hash`); the receipt core does not carry them. The broker requests the provider's statement from the documented statement endpoint of the target; the `iat` of the statement is at least the first `attempted_at` + `delivery_bound`, at most + `dedup_window`. | internal rationale; MIP-DEF-18; MIP-MCP-3 |
| MIP-WIRE-9 | MUST NOT | Normalization does not take place in the hash alone; the hashed bytes are the bytes that go on the wire. | internal rationale |
| MIP-WIRE-10 | MUST | In the receipt, `wire_digest` stands as a statement of the executor, not as the object of the authorization. | internal rationale |
| MIP-WIRE-11 | MUST | The broker fills in only the fields declared in the transformation (2.1 broker transformation). | internal rationale |
| MIP-WIRE-12 | MUST NOT | No secret value is placed in an open receipt. | internal rationale |
| MIP-WIRE-13 | MUST | The package hash, the Permit digest, the receipt chain, the salted commitments, the head assertion of the consume store and the idempotency key each get a separate domain prefix, and every other digest kind also gets the prefix given by the 2.2 table: the byte sequence of the prefix is the ASCII string `<wire-id>/<digest-kind>` followed by a single 0x00, the hash input is prefix ‖ preimage, and the preimage is deterministic CBOR per MIP-WIRE-1 (where the 2.2 table does not state otherwise); the exception rows of the 2.2 table are without a prefix, among them the provisioning constant of MIP-PROTO-19 unchanged; the chain element of the receipt chain is computed from the `previous_receipt_core_digest` and `receipt_seq` fields of the receipt core and from the receipt's own receipt-core digest, and the chain element is not a carried field. | internal rationale |
| MIP-WIRE-14 | MUST | Every hash is SHA-256, and the git OID is only an external locator. | internal rationale |
| MIP-WIRE-15 | MUST | The payload of every COSE_Sign1 object per MIP-OBJ-1 is a CWT claims map (RFC 8392) encoded in deterministic CBOR (MIP-WIRE-1): the standard claims with their IANA integer key (`iss` 1, `sub` 2, `aud` 3, `exp` 4, `nbf` 5, `iat` 6, `cti` 7, `cnf` 8), every MIP-specific field with a text key equal to the field name used in the MIP; per object, the field list and the key type are given by the 2.1 table; a standard claim with a text key or a MIP-specific field with an integer key is a schema error; every COSE object per MIP-OBJ-1 carries the `iat` (6) claim (integer seconds, the time of the signer: at the consumption points and at the issuer NTS, MIP-PROTO-41, on the owner's objects the owner's clock (NTS is not a requirement); the verifier measures the `valid_from` of the mandate as a point in time per MIP-DEF-21), and the record-level `iat` of MIP-DEF-20 is unchanged by this. | TL; RFC 8392 §3.1, §4; MIP-OBJ-1 |
| MIP-WIRE-16 | MUST | In the protected header of a COSE_Sign1 per MIP-OBJ-1, `alg` (1), `kid` (4) and `typ` (16, RFC 9596) are mandatory; `kid` is the COSE Key Thumbprint of the signing key per RFC 9679 (SHA-256 over the deterministic CBOR of the key's COSE_Key form that contains only the required parameters; OKP: `kty`, `crv`, `x`; EC2: `kty`, `crv`, `x`, `y`), and the key register (MIP-VER-19) and the owner pin (MIP-DEF-21) use the same identifier, the value of `typ` is the media type fixed per object type in the 2.1 table, and an object arriving without `typ` or with the `typ` of another object type is not accepted; besides `alg`, `kid` and `typ` the protected header carries only the spec version of 2.1 (`crit` (2) = [`spec_version`] and `spec_version`, both or neither, only on a 2.1 table object; 1.2as U-196), and every other protected element is a schema error; the unprotected header contains only the anchor fields of MIP-OBJ-28, and every other unprotected element is a schema error. | TL; RFC 9596 §2; RFC 9052 §3, §3.1; MIP-OBJ-1; MIP-OBJ-28; 1.2as U-196 |
| MIP-WIRE-17 | MUST | Every COSE_Sign1 per MIP-OBJ-1 is untagged (neither the COSE_Sign1 tag 18 nor the CWT tag 61 precedes it), the payload is embedded (not detached), external_aad is the empty bstr, and the signature input is the Sig_structure ["Signature1", body_protected, external_aad, payload] per RFC 9052 §4.4; a detached payload occurs only at the RFC 9942 anchor of MIP-OBJ-28, and this is also the only exception to the prohibition of tag 18: the anchor (2.1 `anchor`) is a #6.18-tagged COSE_Sign1 (RFC 9942 §5.2.1). | TL; RFC 9052 §4.2, §4.4; RFC 8392 §6 |
| MIP-WIRE-18 | MUST | The issuer endpoints are reachable over HTTPS with mTLS (MIP-PROTO-7); the request and response bodies are deterministic CBOR (MIP-WIRE-1), the `Content-Type` is `application/cbor`; the endpoints are given by the 2.3 table: `POST /v1/permit` (Permit request → {`permit` bstr: the Permit COSE_Sign1, `mip_version`, in the solo profile the optional, informative `solo` map (MIP-SOLO-8)}, or the structured rejection of MIP-PROTO-8 as a CBOR map, HTTP 422), `POST /v1/activate` (activation request → {`activated` bool, `retry` tstr, `mip_version`}, on rejection also `reason: activation_denied`), `POST /v1/countersign`, `POST /v1/anchor` (head submission), `GET /v1/snapshots/key-status`, `GET /v1/snapshots/revocation` and `GET /v1/snapshots/register` (the most recent signed object, {`object` bstr, `mip_version`}), `POST /v1/owner` (owner objects); a response carrying a COSE object is a {`permit` \| `object` \| `countersignature`: bstr, `mip_version`} map, every response (the rejection map included) carries `mip_version`, the shape of the bodies is given by the 2.3 table, a malformed or non-CBOR body, a wrong `Content-Type` and a missing or unknown field yield HTTP 400 without a body, and in that case no jti and no lease is created; `/v1` is the wire version, not the MIP revision. | TL; RFC 9110 (HTTP semantics); RFC 8949 §4.2.1; 1.2aq U-164 |

### 2.1 COSE objects: `typ`, headers and field table (MIP-WIRE-15, MIP-WIRE-16, MIP-WIRE-17)

The payload is a CWT claims map (RFC 8392) encoded in deterministic CBOR per MIP-WIRE-1. The protected header: `alg` (1), `kid` (4; the RFC 9679 COSE Key Thumbprint, MIP-WIRE-16), `typ` (16, RFC 9596, the media type given in the table), and since 1.2as U-196 the spec version: the text label `spec_version` with the MIP release whose 2.1 field table the payload follows (a tstr, today `1.2as`), and `crit` (2) = [`spec_version`], so that a recipient that does not know the label rejects the object (RFC 9052 §3.1, must-understand); both or neither, and only on an object of this table. The table is versioned: a verifier holds one closed table per spec version, reads the spec version first and checks the payload with that version's table; an object without the spec version (every object before U-196) is checked with the 1.2ar table; a version the verifier does not know is E_SPEC_VERSION_UNSUPPORTED and UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error. The rows below are the table of version 1.2as (1.2as U-198), which producers write: the table of version 1.2ar (the 2.1 rows of the 1.2ar release, kept for the objects without a spec version and those of version 1.2ar) with the four receipt rows `writers_outside_executor_at_consumption`, `observed_tip_oid`, `observed_via` and `writer_baseline_digest` added (required, nullable: a missing key is a schema error) and the five non-mandatory failure report fields marked optional. The same `spec_version` field in a bundle's pin.json versions the bundle format, with the same rule. The unprotected header contains only the anchor fields of MIP-OBJ-28; the envelope is as per MIP-WIRE-17. In the “Key” column an integer is the IANA claim key, and `tstr` is a text key identical to the name of the field. `jti` is 16 bytes of cryptographic randomness; times are integer seconds (NumericDate, without a fractional part). A dotted name (`a.b`) is a field of a nested map, and `[]` is a field of the elements of a list. In the CBOR type column a number is the fixed length of the bstr in bytes, `/ null` marks a field that may have the value null, and the time bounds (`time_error_bound`, `max_time_error_bound`) are in milliseconds. The absolute value of every `uint` and `int` field (including those of the anchor header) is at most 2^53 − 1 (9007199254740991); a larger value is a schema error.

**Permit** — `typ` `application/vnd.riftseal.permit.v1+cwt` — MIP-OBJ-3

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr | issuer (MIP-OBJ-3) |
| `aud` | 3 | tstr | the consumer; in hosted mode “<app_id>:<installation_id>” as decimal text (MIP-PROTO-24) |
| `jti` | 7 (`cti`) | bstr, 16 | 16 bytes of cryptographic randomness |
| `issued_at` | 6 (`iat`) | uint | integer seconds |
| `not_before` | 5 (`nbf`) | uint | integer seconds |
| `not_after` | 4 (`exp`) | uint | integer seconds |
| `cnf` | 8 | map | COSE_Key (1) or kid (3) (MIP-OBJ-6) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | package hash (2.2 `package-hash`) |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 | 2.2 `policy-digest` |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 | 2.2 `mandate-digest` |
| `policy_epoch` | `policy_epoch` (tstr) | uint | the revocation epoch of the policy (MIP-OBJ-5) |
| `mandate_epoch` | `mandate_epoch` (tstr) | uint | the revocation epoch of the mandate (MIP-OBJ-5) |
| `secret_ref` | `secret_ref` (tstr) | map | {`secret_id`, `secret_version`} |
| `secret_ref.secret_id` | `secret_id` (tstr) | tstr | the identifier of the secret |
| `secret_ref.secret_version` | `secret_version` (tstr) | tstr | the version of the secret |
| `broker_transform` | `broker_transform` (tstr) | map | {`transform_id`, `transform_version`}: points to the pair of the 2.1 broker transformation |
| `broker_transform.transform_id` | `transform_id` (tstr) | tstr | the identifier of the transformation |
| `broker_transform.transform_version` | `transform_version` (tstr) | tstr | the version of the transformation |
| `attestation_profile` | `attestation_profile` (tstr) | tstr | the evaluation profile of the attestation |
| `approvals` | `approvals` (tstr) | array (map) | MIP-DEF-20 assertion records |
| `approvals_satisfied` | `approvals_satisfied` (tstr) | bool | whether the M-of-N is satisfied |
| `binding_index` | `binding_index` (tstr) | uint | the 0-based index in the binding list of the package (MIP-PROTO-13) |
| `target_scope` | `target_scope` (tstr) | map | MIP-OBJ-40 |
| `inventory_state` | `inventory_state` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} (MIP-OBJ-23) |
| `enforcement` | `enforcement` (tstr) | tstr ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} | ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} (MIP-OBJ-23) |
| `mip_version` | `mip_version` (tstr) | tstr | section 0 |

**Receipt (receipt core)** — `typ` `application/vnd.riftseal.receipt.v1+cwt` — MIP-OBJ-23, MIP-OBJ-21

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the time of the signer, integer seconds (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | package hash |
| `binding_index` | `binding_index` (tstr) | uint | MIP-PROTO-13 |
| `decision` | `decision` (tstr) | tstr ∈ {`approve`, `auto`, `deny`} | ∈ {`approve`, `auto`, `deny`}: `approve` a Permit issued with an approver assertion, `auto` an automatic Permit (allowlist, without assertion), `deny` the rejecting decision of the issuer in observe mode, without a Permit (`proves: decision`); a veto yields no receipt (MIP-OBJ-23) |
| `permit_ref` | `permit_ref` (tstr) | map | the {`jti`, `aud`, `issued_at`, `not_before`, `not_after`} of the Permit, with the types of the Permit |
| `key_status_snapshot_id` | `key_status_snapshot_id` (tstr) | tstr | key status snapshot (2.1 `snapshot_id`) |
| `outcome` | `outcome` (tstr) | tstr ∈ {`APPROVED_REQUEST`, `REQUEST_DISPATCHED`, `UNCERTAIN`, `TRANSITION_OBSERVED`} | from the `outcome` enum of MIP-OBJ-34 |
| `new_generation` | `new_generation` (tstr) | uint | new generation |
| `assurance_level` | `assurance_level` (tstr) | tstr | MIP-OBJ-23 |
| `isolation_profile` | `isolation_profile` (tstr) | tstr | isolation profile |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | ceiling profile hash |
| `attestation_result` | `attestation_result` (tstr) | map | {`status` tstr ∈ {`pass`, `fail`, `not_evaluated`}, `evidence_digest` bstr 32 / null} |
| `attestation_profile` | `attestation_profile` (tstr) | tstr | evaluation profile |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | translator digests |
| `display_digest` | `display_digest` (tstr) | bstr, 32 | 2.2 `display-digest` |
| `workload_id` | `workload_id` (tstr) | tstr | workload identifier |
| `egress_rule_version` | `egress_rule_version` (tstr) | tstr | egress rule version |
| `inference_egress_summary` | `inference_egress_summary` (tstr) | map | {`allowed` uint, `blocked` uint, `allowlist_digest` bstr 32: the 2.2 `input` digest computed over the deterministic CBOR of the policy's `inference_allowlist`} |
| `revert_package_commitment` | `revert_package_commitment` (tstr) | bstr, 32 / null | the commitment of the revert package (null where there is none) |
| `proves` | `proves` (tstr) | tstr ∈ {`none`, `decision`, `request`, `resource_transition`, `complete_effect`} | from the `proves` enum of MIP-OBJ-34 |
| `enforcement` | `enforcement` (tstr) | tstr ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} | MIP-OBJ-23 enum |
| `inventory_state_at_issuance` | `inventory_state_at_issuance` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} |
| `inventory_state_at_consumption` | `inventory_state_at_consumption` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} |
| `new_tip_oid` | `new_tip_oid` (tstr) | bstr / null | mandatory in a git receipt, null elsewhere |
| `mip_version` | `mip_version` (tstr) | tstr | section 0 |
| `projection_version` | `projection_version` (tstr) | tstr | projection version |
| `clock_source` | `clock_source` (tstr) | tstr | `nts` (the source of `iat`) |
| `time_error_bound` | `time_error_bound` (tstr) | uint | the error bound of `iat` in milliseconds (MIP-PROTO-41) |
| `claims` | `claims` (tstr) | array (tstr ∈ {`EFFECT_PERMITTED`, `TRANSITION_OBSERVED`, `REQUEST_DISPATCHED`, `NO_DISPATCH_PROVEN`, `ANCHORED`, `COUNTERSIGNED`, `STORE_ROOT_ANCHORED`, `DELAY_BOUNDED`, `INVENTORY_CLEAN`, `ENFORCE_ACTIVE`, `OBSERVE_ONLY`}) | from the closed enum of MIP-OBJ-41 |
| `wire_digest` | `wire_digest` (tstr) | bstr, 32 / null | MIP-WIRE-10 (for a request binding), null elsewhere |
| `receipt_seq` | `receipt_seq` (tstr) | uint | position in the receipt sequence of the executor's registered key, from 0 |
| `previous_receipt_core_digest` | `previous_receipt_core_digest` (tstr) | bstr, 32 / null | the receipt-core digest of the previous receipt, null for the first |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | the precondition of the binding ∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14; MIP-VER-17) |
| `propagation_modeled` | `propagation_modeled` (tstr) | bool | the propagation is modeled according to the passport (MIP-VER-17) |
| `egress_closed` | `egress_closed` (tstr) | bool | egress closure (MIP-VER-17) |
| `merge_group_size` | `merge_group_size` (tstr) | uint / null | the number of PRs in the hosted merge group; 1 with `required_check_post`; null on a non-hosted path (MIP-OBJ-23, MIP-DIV-8) |
| `writers_outside_executor_at_consumption` | `writers_outside_executor_at_consumption` (tstr) | uint / null | the writer count outside the executor measured at consumption (MIP-GIT-23); null when the count was not readable, and null on a path that does not count writers (then no `INVENTORY_CLEAN`, MIP-OBJ-41; 1.2as U-198) |
| `observed_tip_oid` | `observed_tip_oid` (tstr) | bstr, 20 / null | the git OID the observed transition reached (MIP-GIT-3); non-null exactly with `TRANSITION_OBSERVED` on a git target, null elsewhere; `new_tip_oid` keeps its meaning (1.2as U-198) |
| `observed_via` | `observed_via` (tstr) | tstr ∈ {`push`, `merge_group_destroyed`, `poll`} / null | the signal that observed the transition: the push on the protected ref, the merge group destroyed with reason `merged` and the ref moved, or a poll of the ref (the first readback is the first poll); null with a null `observed_tip_oid` (1.2as U-198) |
| `writer_baseline_digest` | `writer_baseline_digest` (tstr) | bstr, 32 / null | the 2.2 `input` digest of the payload bytes of the owner-signed writer baseline the issuer used (MIP-GIT-18); null without a baseline; checked against the `writer-baseline` bundle element when present (1.2as U-198) |
| `store_id` | `store_id` (tstr) | tstr | the identifier of the store that writes the consume record (MIP-OBJ-26, MIP-PROTO-9; MIP-PROTO-20) |
| `writer_epoch` | `writer_epoch` (tstr) | uint | the writer epoch of the store (MIP-PROTO-9; reconciled with the `revoked_writer_epochs` of the snapshot, MIP-PROTO-20) |
| `solo` | `solo` (tstr) | map, optional | only in the solo profile: the solo profile and the substitute used (MIP-SOLO-8, 1.2aq U-164) |
| `solo.profile` | `profile` (tstr) | tstr ∈ {`solo`} | the profile |
| `solo.substitutes` | `substitutes` (tstr) | array (tstr ∈ {`second_hardware_key`, `timelock`, `sampling`}) | the substitutes used |
| `solo.credential_id` | `credential_id` (tstr) | bstr / null | the `credential_id` of the second hardware key, if that is the substitute; otherwise null |

**Countersignature object** — `typ` `application/vnd.riftseal.countersignature.v1+cwt` — MIP-OBJ-21, MIP-OBJ-22

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr | issuer |
| `iat` | 6 | uint | the time of the issuer |
| `countersign_time` | `countersign_time` (tstr) | tstr ∈ {`anchored`, `self_asserted`} | ∈ {`anchored`, `self_asserted`} (MIP-OBJ-21) |
| `receipt_core_digest` | `receipt_core_digest` (tstr) | bstr, 32 | the hash of the body signed by the executor (2.2 `receipt-core`) |
| `key_status_snapshot_id` | `key_status_snapshot_id` (tstr) | tstr | the identifier of the key status snapshot valid at anchoring |
| `issuer_verified` | `issuer_verified` (tstr) | array (tstr) | the paths of the receipt fields verified by the issuer's own fetch; only projection fields of the receipt's `projection_version`; empty list: no marking (MIP-GIT-25, MIP-VER-23) |

**Activation evidence** — `typ` `application/vnd.riftseal.activation-evidence.v1+cwt` — MIP-PROTO-42

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `jti` | 7 (`cti`) | bstr, 16 |  |
| `aud` | 3 | tstr |  |
| `iat` | 6 | uint | the time of the signer, integer seconds (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 |  |
| `consumption_point_id` | `consumption_point_id` (tstr) | tstr | the identifier of the consumption point |
| `target_scope_hash` | `target_scope_hash` (tstr) | bstr, 32 | 2.2 `target-scope` |
| `nonce` | `nonce` (tstr) | bstr, ≥ 16 | fresh, at least 128 bits, or derived per MIP-GIT-2 / MIP-GIT-27 |

**Hook configuration** — `typ` `application/vnd.riftseal.hook-config.v1+cwt` — MIP-GIT-14 (signer: the key of the mandate with the `owner` role, MIP-DEF-21)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the time of the signer, integer seconds (MIP-WIRE-15) |
| `mode` | `mode` (tstr) | tstr ∈ {`observe`, `enforce`} | ∈ {`observe`, `enforce`} |
| `ref` | `ref` (tstr) | tstr | the full form of the protected ref (`refs/heads/<name>`) |
| `config_version` | `config_version` (tstr) | uint | strictly increasing; a non-increasing version is a rejection |

**Failure report** — `typ` `application/vnd.riftseal.failure-report.v1+cwt` — MIP-GIT-17

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `jti` | 7 (`cti`) | bstr, 16 |  |
| `iat` | 6 | uint | from an NTS source (MIP-GIT-17) |
| `parent_oid` | `parent_oid` (tstr) | bstr | git OID |
| `measured_head_oid` | `measured_head_oid` (tstr) | bstr | the measured head OID |
| `reason` | `reason` (tstr) | tstr | reason |
| `package_digest` | `package_digest` (tstr) | bstr, 32, optional | the package hash of the Permit; not mandatory (the five fields above are mandatory, MIP-GIT-17) |
| `parents` | `parents` (tstr) | array (bstr), optional | the parent list of the commit of the measured merge result; not mandatory |
| `expected_tree_sha256` | `expected_tree_sha256` (tstr) | bstr, 32 / null, optional | the `tree_sha256` of the tree bound in the Permit (MIP-GIT-9); not mandatory |
| `observed_tree_sha256` | `observed_tree_sha256` (tstr) | bstr, 32 / null, optional | the `tree_sha256` of the tree of the measured merge result; not mandatory |
| `check_run_id` | `check_run_id` (tstr) | uint, optional | the identifier of the failed check run; not mandatory |

**Mandate** — `typ` `application/vnd.riftseal.mandate.v1+cwt` — MIP-DEF-21, MIP-OBJ-19

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the time of the signer, integer seconds (MIP-WIRE-15) |
| `valid_from` | 5 (`nbf`) | uint | the `valid_from` of the chain element of the mandate history equals this (MIP-DEF-21) |
| `exp` | 4 | uint | the mandatory expiry, at most `mandate_max_validity` |
| `mandate_id` | `mandate_id` (tstr) | tstr | mandate identifier |
| `mandate_version` | `mandate_version` (tstr) | uint | incremented by the owner on every modification |
| `template_id` | `template_id` (tstr) | tstr | template identifier |
| `scope` | `scope` (tstr) | map | scope |
| `scope.repo` | `repo` (tstr) | tstr | repository |
| `scope.branch` | `branch` (tstr) | tstr | branch |
| `scope.hosts` | `hosts` (tstr) | array (tstr) | hosts |
| `scope.budget` | `budget` (tstr) | map (tstr → uint) | budget: the named budgets |
| `scope.package_size_limit` | `package_size_limit` (tstr) | uint | package size ceiling |
| `scope.resource_budget` | `resource_budget` (tstr) | map (tstr → uint) | resource budget: the named budgets |
| `scope.task_ttl` | `task_ttl` (tstr) | uint | the TTL of the task, integer seconds |
| `scope.visible_paths` | `visible_paths` (tstr) | array (tstr) | visible paths |
| `scope.auto_permit_allowlist` | `auto_permit_allowlist` (tstr) | array (tstr) | the name-based allowlist of the automatic Permit |
| `scope.workloads` | `workloads` (tstr) | array (tstr) | the workload identities: SPIFFE IDs, at least one element (MIP-PROTO-7) |
| `ci_execution` | `ci_execution` (tstr) | bool | a parameter of the template |
| `credentials` | `credentials` (tstr) | array (map) | the credential list (MIP-OBJ-19) |
| `credentials[].credential_id` | `credential_id` (tstr) | bstr | WebAuthn credential ID |
| `credentials[].public_key` | `public_key` (tstr) | map | COSE_Key |
| `credentials[].key_class` | `key_class` (tstr) | tstr ∈ {`A`, `B`} | ∈ {`A`, `B`} |
| `credentials[].aaguid` | `aaguid` (tstr) | bstr, 16 | AAGUID |
| `credentials[].attestation_format` | `attestation_format` (tstr) | tstr | from the allowlist of MIP-SOLO-1 |
| `credentials[].attestation_type` | `attestation_type` (tstr) | tstr | from the allowlist of MIP-SOLO-1 |
| `credentials[].role` | `role` (tstr) | tstr ∈ {`approver`, `owner`} | ∈ {`approver`, `owner`} |
| `credentials[].registered_at` | `registered_at` (tstr) | uint | the time of registration, integer seconds |
| `m_of_n` | `m_of_n` (tstr) | map | {`m` uint, `n` uint} |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | translator hashes (MIP-XLT-9) |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 |  |

**Issuer policy (with the owner's signature)** — `typ` `application/vnd.riftseal.policy.v1+cwt` — MIP-VER-27, MIP-DEF-21

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the time of the signer, integer seconds (MIP-WIRE-15) |
| `anchor_grace` | `anchor_grace` (tstr) | uint | integer seconds |
| `anchor_batch_max` | `anchor_batch_max` (tstr) | uint | integer seconds |
| `max_time_error_bound` | `max_time_error_bound` (tstr) | uint | milliseconds; its upper limit is MAXDIST = 1 s = 1000 (MIP-PROTO-41) |
| `mandate_max_validity` | `mandate_max_validity` (tstr) | uint | integer seconds |
| `delivery_bound` | `delivery_bound` (tstr) | uint | integer seconds (MIP-WIRE-8) |
| `veto_window` | `veto_window` (tstr) | uint | the veto window, integer seconds (MIP-PROTO-1, MIP-PROTO-5) |
| `lease_queue_max` | `lease_queue_max` (tstr) | uint | the upper limit of the lease queue, integer seconds (MIP-PROTO-1, MIP-PROTO-2, MIP-PROTO-33) |
| `margin` | `margin` (tstr) | uint | the timing margin, integer seconds (MIP-PROTO-1, MIP-PROTO-2) |
| `read_operations` | `read_operations` (tstr) | array | (host, method, route template) rows (MIP-SEAL-18); element {`host` tstr, `method` tstr, `route_template` tstr, `params` map} |
| `inference_egress` | `inference_egress` (tstr) | map | {`mode` tstr ∈ {`off`, `allowlist`}}; the only list is `inference_allowlist` (MIP-SEAL-18, MIP-MCP-20) |
| `interactive_patterns` | `interactive_patterns` (tstr) | array | the table of interactive patterns (MIP-MCP-4); element {`name`, `count_limit` uint, `task_seconds` uint, `host` tstr, `method` tstr, `route_template` tstr}; the classification by the broker and the disjunction of MIP-SEAL-18 are based on the `host` / `route_template` pair (1.2aq U-142) |
| `anchor_sources` | `anchor_sources` (tstr) | array (map) | the list of TSAs and logs: {`kind` tstr ∈ {`log`, `tsa`}, `name` tstr, `public_key` COSE_Key / null} (MIP-OBJ-21, MIP-OBJ-28, MIP-VER-10) |
| `countersign_deadline` | `countersign_deadline` (tstr) | uint | integer seconds (MIP-OBJ-22) |
| `classification_table` | `classification_table` (tstr) | map | the classification table (MIP-OBJ-35) |
| `classification_labels` | `classification_labels` (tstr) | array (tstr) | the closed list of labels (MIP-OBJ-35) |
| `dedup_window` | `dedup_window` (tstr) | uint | integer seconds (MIP-WIRE-8, MIP-MCP-3) |
| `tpm_vendor_roots` | `tpm_vendor_roots` (tstr) | array (bstr) | TPM vendor root certificates (MIP-PROTO-19) |
| `tpm_ek_revoked_serials` | `tpm_ek_revoked_serials` (tstr) | array (bstr) | the serial numbers of the revoked TPM EK certificates (the content bytes of the DER INTEGER), with the owner's signature; the EK revocation source of the issuer (MIP-PROTO-19) |
| `retry_limit` | `retry_limit` (tstr) | uint | the maximum number of retries (MIP-PROTO-32) |
| `nts_sources` | `nts_sources` (tstr) | array (tstr) | NTS sources (MIP-PROTO-41) |
| `anchor_mode` | `anchor_mode` (tstr) | tstr | timestamp or log (MIP-PROTO-44) |
| `split_threshold_hunks` | `split_threshold_hunks` (tstr) | uint | MIP-SEAL-21 |
| `split_threshold_files` | `split_threshold_files` (tstr) | uint | MIP-SEAL-21 |
| `cedar_policy` | `cedar_policy` (tstr) | tstr | in a strict subset of Cedar (MIP-SEAL-30) |
| `inference_allowlist` | `inference_allowlist` (tstr) | array | the only inference list (MIP-MCP-20, MIP-SEAL-18); element {`host`, `provider`, `region`, `model`, `method`, `route_template`, `max_bytes` uint} |
| `trusted_servers` | `trusted_servers` (tstr) | array (map) | {`name` tstr, `endpoint` tstr, `public_key` map} (MIP-DEF-18) |
| `sampling_rate` | `sampling_rate` (tstr) | tstr | ratio in decimal form (MIP-SOLO-6) |
| `sampling_interval` | `sampling_interval` (tstr) | uint | integer seconds (MIP-SOLO-6) |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | MIP-XLT-9 |
| `db_servers` | `db_servers` (tstr) | array (map), optional | the pins of the DB servers (MIP-DB-15, 1.2aq U-135) |
| `db_servers[].dsn_hash` | `dsn_hash` (tstr) | bstr, 32 | the `dsn_hash` of the DB target (MIP-OBJ-40) |
| `db_servers[].spki_sha256` | `spki_sha256` (tstr) | bstr, 32 | the SHA-256 of the SubjectPublicKeyInfo of the server |
| `db_servers[].ca_digest` | `ca_digest` (tstr) | bstr, 32, optional | the 2.2 `input` digest of the DER of the deployment CA certificate |
| `model_provider_hosts` | `model_provider_hosts` (tstr) | array (tstr), optional | the hosts of the model providers (MIP-SEAL-18, 1.2aq U-159); lowercase host name |

**Revocation snapshot** — `typ` `application/vnd.riftseal.revocation-snapshot.v1+cwt` — MIP-OBJ-27

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | the time of issuance |
| `policy_epoch` | `policy_epoch` (tstr) | uint |  |
| `mandate_epoch` | `mandate_epoch` (tstr) | uint |  |
| `revoked_jtis` | `revoked_jtis` (tstr) | array (bstr, 16) | the revoked jtis |
| `revoked_writer_epochs` | `revoked_writer_epochs` (tstr) | array (map) | {`store_id` tstr, `writer_epoch` uint} |

**Key register** — `typ` `application/vnd.riftseal.key-register.v1+cwt` — MIP-VER-19, MIP-PROTO-25, MIP-PROTO-26

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `keys` | `keys` (tstr) | array (map) | the keys |
| `keys[].kid` | `kid` (tstr) | bstr, 32 | RFC 9679 thumbprint (MIP-WIRE-16) |
| `keys[].public_key` | `public_key` (tstr) | map | COSE_Key |
| `keys[].status` | `status` (tstr) | tstr ∈ {`active`, `retired`, `revoked`} | ∈ {`active`, `retired`, `revoked`} |
| `keys[].retired_at` | `retired_at` (tstr) | uint / null | MIP-PROTO-25, MIP-VER-4–6 |
| `keys[].compromised_at` | `compromised_at` (tstr) | uint / null | MIP-PROTO-26, MIP-VER-3 |

**Key status snapshot** — `typ` `application/vnd.riftseal.key-status-snapshot.v1+cwt` — MIP-VER-19

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `snapshot_id` | `snapshot_id` (tstr) | tstr | the identifier of the snapshot |
| `previous_snapshot_id` | `previous_snapshot_id` (tstr) | tstr / null | the identifier of the previous chain element, null for the first |
| `key_states` | `key_states` (tstr) | array (map) | {`kid` bstr 32, `status` tstr, `retired_at` uint / null, `compromised_at` uint / null} |

**Canary block list** — `typ` `application/vnd.riftseal.canary-blocklist.v1+cwt` — MIP-PROTO-15, MIP-PROTO-16

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `entries` | `entries` (tstr) | array (bstr) | the HMAC entries |

**Owner re-attestation** — `typ` `application/vnd.riftseal.owner-reattestation.v1+cwt` — MIP-PROTO-43, MIP-PROTO-9

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `counter_id` | `counter_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `chain_id` | `chain_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `predecessor_chain_id` | `predecessor_chain_id` (tstr) | bstr, 32 / null | the predecessor's `chain_id`, null if there is no predecessor |

**Configuration change** — `typ` `application/vnd.riftseal.owner-config-change.v1+cwt` — MIP-GIT-14, MIP-GIT-24

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `mode` | `mode` (tstr) | tstr ∈ {`observe`, `enforce`} | ∈ {`observe`, `enforce`} |
| `target` | `target` (tstr) | tstr | the target |

**Trusted resource server statement** — `typ` `application/vnd.riftseal.server-statement.v1+cwt` — MIP-DEF-18, MIP-VER-16

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iss` | 1 | tstr | the `name` of the policy's `trusted_servers` entry; the signer is the entry's `public_key` (MIP-DEF-18) |
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | the package hash of the receipt's binding |
| `binding_index` | `binding_index` (tstr) | uint | the index of the receipt's binding (MIP-PROTO-13) |
| `transition_observed` | `transition_observed` (tstr) | bool | the server observed the binding's transition (MIP-VER-16 (6)) |

**Mandate history chain element** — `typ` `application/vnd.riftseal.mandate-history.v1+cwt` — MIP-DEF-21, MIP-VER-19

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `mandate_version` | `mandate_version` (tstr) | uint | the mandate's `mandate_version` |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 | the mandate's 2.2 `mandate-digest`; the identifier of the chain element |
| `valid_from` | `valid_from` (tstr) | uint | equals the mandate's `nbf` (MIP-DEF-21) |
| `previous_mandate_digest` | `previous_mandate_digest` (tstr) | bstr, 32 / null | the `mandate_digest` of the previous chain element, null for the first; the signer is the owner's signing key (MIP-DEF-21) |

**Sampling post-verification record** — `typ` `application/vnd.riftseal.sampling-record.v1+cwt` — MIP-SOLO-6

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `period_start` | `period_start` (tstr) | uint | the start of the examined period, integer seconds |
| `period_end` | `period_end` (tstr) | uint | the end of the examined period, integer seconds |
| `sampling_rate` | `sampling_rate` (tstr) | tstr | the policy's `sampling_rate`, in decimal form |
| `samples` | `samples` (tstr) | array (map) | {`package_digest` bstr 32, `receipt_core_digest` bstr 32, `result` tstr ∈ {`consistent`, `inconsistent`}} |

**Anchor (RFC 9942 Receipt_For_Inclusion)** — `typ` `application/vnd.riftseal.anchor.v1+cbor` (the 5.1 `inputs` identifier; the payload is not CWT claims, hence `+cbor`; the protected header carries no `typ`) — MIP-OBJ-28, MIP-VER-20

A #6.18-tagged COSE_Sign1 (the single exception to the tag prohibition of MIP-WIRE-17), with a detached payload: the candidate entry (leaf) is the SHA-256 computed over the CBOR encoding of the receipt's signature field, and the signature is valid over the Merkle root computed from the leaf and the inclusion proof (RFC 9942 §5.2.1). The log's key is the `public_key` of the policy's `anchor_sources` `kind: log` entry. The `vdp` (396) element of the `anchored` countersignature is, byte for byte, this object's `vdp` (MIP-OBJ-21).

| Header parameter | Label | CBOR type | Description |
|---|---|---|---|
| `alg` | 1 (protected) | int | the log's signing algorithm: -19 or -9 (MIP-OBJ-1) |
| `kid` | 4 (protected) | bstr, 32 | the RFC 9679 thumbprint of the log's key (MIP-WIRE-16) |
| `CWT-claims` | 15 (protected) | map | {`iat` (6) uint: the time of the anchor, integer seconds} |
| `vds` | 395 (protected) | uint | 1 (RFC9162_SHA256) |
| `vdp` | 396 (unprotected) | map | {-1: [+ bstr .cbor [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]]} (MIP-OBJ-28) |
| `payload` | — | nil | detached (MIP-OBJ-28) |

The format of the two exceptions is unchanged: the approver's and the owner's assertion record (WebAuthn assertion) per MIP-DEF-20, the content being the CBOR array of MIP-OBJ-17 and of MIP-OBJ-27 respectively; the head assertion is the two TPMS_ATTEST and the AK signature per MIP-PROTO-19. The key rotation object (MIP-DEF-22) is not in the table because of the deferral.

The package, the binding and the broker transform (not COSE objects; the package and the binding are the preimage of `package-hash`; each is a deterministic CBOR map with text keys):

**EffectPackage** — MIP-OBJ-7

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `bindings` | `bindings` (tstr) | array (map) | list of ActionBindings |
| `reads` | `reads` (tstr) | map | {`pinned` array, `observed` array} |
| `base_versions` | `base_versions` (tstr) | map (tstr → tstr) | base versions |
| `base_generations` | `base_generations` (tstr) | map (tstr → uint) | base generations |
| `runtime_descriptor_digest` | `runtime_descriptor_digest` (tstr) | bstr, 32 | runtime descriptor hash |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | ceiling profile hash |
| `translators` | `translators` (tstr) | array (map) | {`type` tstr, `version` tstr, `digest` bstr 32}; `translators[].type` ∈ {`F0`, `F1`, `F2`} (F class); the `digest` identifies the kind, the version and the code |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 |  |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 |  |
| `tool_schema_digest` | `tool_schema_digest` (tstr) | bstr, 32 | tool schema digest |
| `workload_id` | `workload_id` (tstr) | tstr |  |
| `executor_id` | `executor_id` (tstr) | tstr |  |
| `size` | `size` (tstr) | uint | size |
| `blast_radius` | `blast_radius` (tstr) | map (tstr → uint) | blast radius; its keys are `files`, `hunks`, `tables`, `hosts` |
| `test_result` | `test_result` (tstr) | map / null | optional test-run result: {`status` tstr ∈ {`pass`, `fail`}, `digest` bstr 32} |
| `expires_at` | `expires_at` (tstr) | uint | expiry, integer seconds |
| `commitments` | `commitments` (tstr) | array (bstr, 32) | the salted field commitments (MIP-OBJ-8) |

**Broker transform (the broker configuration, not a signed MIP object)** — MIP-WIRE-2, MIP-WIRE-4, MIP-WIRE-11

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `transform_id` | `transform_id` (tstr) | tstr | the identifier of the transform (the Permit's `broker_transform.transform_id` points to it) |
| `transform_version` | `transform_version` (tstr) | tstr | the version of the transform (the Permit's `broker_transform.transform_version`) |
| `secret_query_fields` | `secret_query_fields` (tstr) | array (tstr) | the names of the secret query fields |
| `secret_header_fields` | `secret_header_fields` (tstr) | array (tstr) | the names of the secret headers |
| `time_query_fields` | `time_query_fields` (tstr) | array (tstr) | the names of the time query fields |
| `time_header_fields` | `time_header_fields` (tstr) | array (tstr) | the names of the time headers |
| `hosts` | `hosts` (tstr) | array (tstr) | the hosts to which the transform applies |

**ActionBinding** — MIP-OBJ-9–16

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `form` | `form` (tstr) | tstr ∈ {`diff`, `request`, `chain`} | ∈ {`diff`, `request`, `chain`} (MIP-OBJ-10) |
| `atomicity_domain` | `atomicity_domain` (tstr) | tstr | the atomicity domain (MIP-OBJ-9) |
| `effect_class` | `effect_class` (tstr) | tstr ∈ {`READ`, `MUTATE`, `EXPORT`, `UNKNOWN`} | ∈ {READ, MUTATE, EXPORT, UNKNOWN} (MIP-OBJ-11) |
| `reversibility` | `reversibility` (tstr) | tstr ∈ {`exact`, `compensating`, `none`} | ∈ {`exact`, `compensating`, `none`} (MIP-OBJ-12) |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | ∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14) |
| `predicates` | `predicates` (tstr) | map | named facts with their value at sealing time (MIP-OBJ-15) |
| `action_digest` | `action_digest` (tstr) | bstr, 32 | at sealing (MIP-OBJ-13) |
| `wire_digest` | `wire_digest` (tstr) | bstr, 32 / null | at sending; null at sealing (MIP-OBJ-13) |

**SealRequest** — MIP-SEAL-17, unsigned input (the sealing request)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `package` | `package` (tstr) | map | the fields of the EffectPackage to be sealed |
| `reads` | `reads` (tstr) | array (map) | {`id`, `classification`} (MIP-OBJ-35) |
| `target` | `target` (tstr) | map | {`classification`} (MIP-OBJ-35) |
| `steps` | `steps` (tstr) | array (map) | {`creates`, `id_assignment` ∈ {`server`, `client`}, `uses`} (MIP-SEAL-20) |
| `diff` | `diff` (tstr) | map | {`files`: [{`path`, `hunks`, `privileged_exec_later` bool, `symlink_target`}]} (MIP-SEAL-21/22/25) |
| `frames` | `frames` (tstr) | array (map) | {`kind` ∈ {`mcp`, `http`}, `raw` bstr, `binding_index`} (MIP-WIRE-3) |
| `predicates` | `predicates` (tstr) | array (array (tstr)) | per binding, the requested predicate names (MIP-OBJ-15) |
| `requested_decision` | `requested_decision` (tstr) | tstr ∈ {`auto`, `approve`} | ∈ {`auto`, `approve`} (MIP-SEAL-16/25/29) |

**Probe token (the broker's object, not signed)** — MIP-MCP-17, MIP-MCP-21

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `type` | `type` (tstr) | tstr | `riftseal-probe-token/v1` |
| `instance_id` | `instance_id` (tstr) | tstr | the identifier of the probe instance |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | the hash of the ceiling profile |

**Adapter passport (the adapter declaration, not signed)** — MIP-SEAL-28, MIP-OBJ-14, MIP-PROTO-9, MIP-DB-9 (1.2aq U-162)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `adapter_id` | `adapter_id` (tstr) | tstr | the identifier of the adapter |
| `consume_store` | `consume_store` (tstr) | tstr | the adapter's single consume store (MIP-PROTO-9) |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | the precondition of the bindings (MIP-OBJ-14) |
| `deterministic` | `deterministic` (tstr) | bool | the “deterministic” label (a promise, MIP-DB-9) |
| `fields` | `fields` (tstr) | array (map) | the declared fields |
| `fields[].name` | `name` (tstr) | tstr | the name of the field |
| `fields[].value` | `value` (tstr) | tstr | the textual form of the declared value |
| `fields[].test` | `test` (tstr) | tstr | the identifier of the CONF test that measures the field (`MIP-CONF-<number>`) |

**Issuer deployment data (not signed)** — MIP-SOLO-8, MIP-SOLO-9 (1.2aq U-147, U-164)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `profile` | `profile` (tstr) | tstr ∈ {`team`, `solo`} | the issuer's profile; the source of the `solo` descriptor (MIP-SOLO-8) |
| `approval_origin` | `approval_origin` (tstr) | tstr / null | the `https://` origin of the approver app; mandatory in the solo profile, and if it is absent the issuer does not start (E_APPROVAL_ORIGIN); SHOULD in the team profile (MIP-SOLO-9) |
| `rp_id` | `rp_id` (tstr) | tstr | the WebAuthn RP ID of the approver app (the measurement point of `rpIdHash`, MIP-SOLO-9) |

**Harness log store descriptor (deployment data, not signed)** — MIP-PROTO-40 (1.2aq U-145)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `id` | `id` (tstr) | tstr | the identifier of the store; identical to the store of the package body |
| `encrypted` | `encrypted` (tstr) | bool | encrypted store |
| `deletion_rule` | `deletion_rule` (tstr) | map | the deletion rule; identical to that of the package body |
| `deletion_rule.id` | `id` (tstr) | tstr | the identifier of the rule |
| `deletion_rule.retention_seconds` | `retention_seconds` (tstr) | uint | the retention time, integer seconds |

The two unsigned elements of log completeness (MIP-VER-20): the `log_checkpoints` list of the verifier's pin material (JSON, the verifier's own previously anchored roots; the presenter cannot override it, following the pattern of MIP-VER-19) and the `log-consistency` element of the bundle (deterministic CBOR map with text keys). The consistency proof proves only from a previous root that is on the `log_checkpoints` list (`log_completeness: proven`), otherwise `unproven`.

**`log_checkpoints[]` element of the pin material (JSON)** — MIP-VER-20

| Field | Key | Type | Description |
|---|---|---|---|
| `log` | `log` (JSON text) | text | the name of the log (the `name` of the policy's `anchor_sources` `kind: log` entry) |
| `tree_size` | `tree_size` (JSON text) | integer, ≤ 2^53 − 1 | the size of the previously anchored tree |
| `root` | `root` (JSON text) | text, 64 hex digits | the RFC 9162 §2.1.1 root of the tree |

**TSA pin (JSON)** — MIP-OBJ-28, MIP-DEF-23 (following the pattern of the verifier-conf pin; in the reference test material `conformance/keys/ca/tsa.pin.json`)

| Field | Key | Type | Description |
|---|---|---|---|
| `warning` | `warning` (JSON text) | text | informational label (for test material “test material, not a secret”); not mandatory |
| `kid` | `kid` (JSON text) | text, 64 hex digits | the RFC 9679 thumbprint of the TSA key (MIP-WIRE-16) |
| `cose_key` | `cose_key` (JSON text) | text, hex | the COSE_Key of the TSA public key, in deterministic CBOR, in hex; equals the `public_key` of the policy's `anchor_sources` `kind: tsa` entry |

**Bundle `consume-leaf` element (CBOR)** — MIP-VER-30 (optional; the anchored consume leaf of the receipt's jti; the 5.1 `inputs` identifier is `application/vnd.riftseal.consume-leaf.v1+cbor`)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `record` | `record` (tstr) | bstr | the store leaf: the deterministic CBOR of the 2.1 Consume record (MIP-OBJ-26) |
| `store_id` | `store_id` (tstr) | tstr | the identifier of the store (equals the receipt's `store_id`) |
| `leaf_index` | `leaf_index` (tstr) | uint | the index of the leaf in the store's Merkle tree |
| `tree_size` | `tree_size` (tstr) | uint | the size of the anchored tree |
| `store_root` | `store_root` (tstr) | bstr, 32 | the anchored `store_root` (MIP-PROTO-44) |
| `inclusion_path` | `inclusion_path` (tstr) | array (bstr, 32) | the RFC 6962 inclusion proof up to the `store_root` |
| `anchor_inclusion` | `anchor_inclusion` (tstr) | array | [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]: the RFC 6962 inclusion proof of the log leaf (the deterministic CBOR array [`store_id`, `tree_size`, `store_root`]) up to the log root of the bundle's anchor element (MIP-VER-30, MIP-PROTO-44) |

**Bundle `writer-baseline` element (COSE)** — MIP-GIT-18, MIP-OBJ-23 (optional, 1.2as U-198; the file `writer-baseline.cose`, the 5.1 `inputs` identifier `application/vnd.riftseal.writer-baseline.v1+cwt`): the owner-signed writer baseline of MIP-GIT-18 (a COSE_Sign1 with the owner signing key). When present, the verifier checks it with the pinned owner key (otherwise E_WRITER_BASELINE_SIGNATURE) and compares the 2.2 `input` digest of its payload bytes with the receipt's `writer_baseline_digest`; a mismatch, a null digest or a receipt without the field is a schema error (E_WRITER_BASELINE_DIGEST). Without the element the receipt is judged as before: the digest is then the executor's signed statement alone. A bundle of table version 1.2as carries `spec_version: 1.2as` in pin.json.

**Bundle `log-consistency` element (CBOR)** — MIP-VER-20, RFC 6962 §2.1.2, RFC 9162 §2.1.4.2

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `log` | `log` (tstr) | tstr | the name of the log (equals the source of the anchor) |
| `previous_tree_size` | `previous_tree_size` (tstr) | uint | the size of the previous tree (that of the `log_checkpoints` element) |
| `previous_root` | `previous_root` (tstr) | bstr, 32 | the root of the previous tree (that of the `log_checkpoints` element) |
| `consistency_path` | `consistency_path` (tstr) | array (bstr, 32) | the consistency proof up to the anchor's tree (RFC 6962 §2.1.2) |

**Consume record and store leaf (CBOR)** — MIP-OBJ-26, MIP-PROTO-19, MIP-OBJ-34

Every mutation of the store is a record (a deterministic CBOR map with text keys), and from the record an immutable store leaf: leaf = SHA-256(0x00 ‖ CBOR(record)) (MIP-PROTO-19, RFC 6962 §2.1); the `store_root` is built from these leaves, in append order by the sequence number of the mutation identifier. The golden vectors of MIP-CONF-564 and MIP-CONF-615 refer to this leaf formula; the full-record golden leaf vector is `conformance/vectors/consume-record.v1.leaves.json` (five records, final `store_root` `a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171`, MIP-CONF-799).

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `mutation_id` | `id` (tstr) | array | [jti (bstr, 16) / null, `mutation_type` tstr, sequence number (bstr, 8, big-endian)]; `mutation_type` ∈ {`ATTEMPTED`, `COMMITTED`, `REJECTED`, `RECONCILING`, `CANARY_IMPORT`}; for a mutation without a jti (canary import) the first element is null (MIP-PROTO-19) |
| `jti` | `jti` (tstr) | bstr, 16 | the jti of the consumed Permit (MIP-OBJ-26) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | the package hash; the first member of the binding single-use key (MIP-OBJ-26) |
| `binding_index` | `binding_index` (tstr) | uint | the index of the binding (MIP-PROTO-13) |
| `writer_epoch` | `writer_epoch` (tstr) | uint | the epoch of the store's writer (MIP-PROTO-9) |
| `state` | `state` (tstr) | tstr | from the `state` enum of MIP-OBJ-34 |
| `attempted_at` | `attempted_at` (tstr) | uint | the consumer's NTS time at consumption, integer seconds (MIP-OBJ-26) |
| `time_error_bound` | `time_error_bound` (tstr) | uint | the consumer's time bound, milliseconds (MIP-OBJ-26, MIP-PROTO-41) |
| `reason` | `reason` (tstr) | tstr / null | with `state: REJECTED`, from the closed `reason` enum of MIP-OBJ-26, otherwise null |
| `wire_evidence_hash` | `wire_evidence_hash` (tstr) | bstr, 32 / null | the 2.2 `input` digest of the COSE bytes of the stored evidence, on the releasing leaf of `wire_mismatch` and of `cas_conflict` (MIP-OBJ-26, MIP-WIRE-8, MIP-PROTO-14), otherwise null |
| `outcome` | `outcome` (tstr) | tstr / null | from the `outcome` enum of MIP-OBJ-34, or null |
| `list_hash` | `list_hash` (tstr) | bstr, 32 | only on the `CANARY_IMPORT` leaf: the 2.2 `list_hash` of the canary block list (MIP-PROTO-15) |

The fields of the `CANARY_IMPORT` leaf: `id` (the first element null), `state` and `list_hash`; on the leaf of a mutation with a jti, `list_hash` is not present.

**Head submission (CBOR)** — MIP-PROTO-44, MIP-PROTO-13, MIP-WIRE-18 (the `submission` of `POST /v1/anchor`)

The triple of every mutation since the last anchor, in order, the head bound to the issuer's fresh nonce, the consistency proof to the last anchored root, the leaves added since the anchor, the receipts of the COMMITTED leaves and the releasing evidence. For a non-attesting (software) store the head is, instead of the two TPMS_ATTEST, the `qualifying_data` (2.2 `head-assertion`) and the signature of the executor's software key, `attestation: soft` (MIP-PROTO-19).

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `store_id` | `store_id` (tstr) | tstr | the identifier of the store |
| `counter_id` | `counter_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `chain_id` | `chain_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `previous` | `previous` (tstr) | map | the last anchored head: {`size` uint, `root` bstr 32, `counter` uint, `chain` bstr 32, `time` uint} |
| `triples` | `triples` (tstr) | array (map) | per mutation, in order: {`counter` uint, `store_root` bstr 32, `writer_epoch` uint, `chain` bstr 32 (E_k), `size` uint, `head` map (the head, below)} |
| `head` | `head` (tstr) | map | the head at anchoring time: {`counter_id`, `chain_id`, `counter` uint, `chain` bstr 32, `prev_chain` bstr 32 (E_k−1), `store_root` bstr 32, `size` uint, `writer_epoch` uint, `in_flight` array / null, `nonce` bstr / null, `qualifying_data` bstr 32, `signature` bstr, `attestation` tstr} |
| `size` | `size` (tstr) | uint | the number of the store's leaves |
| `root` | `root` (tstr) | bstr, 32 | the store's `store_root` |
| `consistency` | `consistency` (tstr) | array (bstr, 32) | RFC 6962 §2.1.2 proof from `previous.root` to `root` |
| `records` | `records` (tstr) | array (map) | the consume records added since the anchor (the table above) |
| `receipts` | `receipts` (tstr) | array | [jti hex-tstr, receipt bstr] pairs for the COMMITTED leaves (MIP-PROTO-13) |
| `evidence` | `evidence` (tstr) | array (bstr) | the preimages of the `wire_evidence_hash` values (MIP-OBJ-26) |

### 2.2 Domain prefixes (MIP-WIRE-13)

The prefix byte string is the ASCII string from the table followed by a single 0x00. The hash input is prefix ‖ preimage; the preimage is the deterministic CBOR per MIP-WIRE-1, unless the table states otherwise. Where a rule writes `SHA-256(x)` or the form “SHA-256 over x” for a digest kind in the table, the hash input is prefix ‖ x. The `input` digest is computed over the unchanged bytes of any raw byte string (input object, request body, blob, stored evidence).

| Digest kind | Prefix (ASCII, followed by 0x00) | Preimage | Rule |
|---|---|---|---|
| package hash (`package_digest`) | `riftseal-mip/1.0/package-hash` | the deterministic CBOR of the EffectPackage (MIP-OBJ-7, 2.1) | MIP-OBJ-3, MIP-OBJ-7, MIP-PROTO-42 |
| Permit digest | `riftseal-mip/1.0/permit-digest` | the payload of the Permit (the CWT-claims map per 2.1) | MIP-WIRE-13 |
| receipt-core digest | `riftseal-mip/1.0/receipt-core` | the payload of the receipt (the receipt-core CWT-claims map per 2.1) | MIP-OBJ-21, MIP-OBJ-23 |
| receipt chain | `riftseal-mip/1.0/receipt-chain` | the chain element: CBOR array [`previous_receipt_core_digest` (bstr or null), the receipt's own receipt-core digest bstr, `receipt_seq` uint], computed from the receipt-core fields, not a carried field | MIP-WIRE-13, MIP-OBJ-23 |
| salted commitment | `riftseal-mip/1.0/salted-commitment` | CBOR array [salt bstr, at least 16 bytes; field path tstr array; the value as a CBOR item] | MIP-OBJ-8 |
| head assertion (`qualifyingData`) | `riftseal-mip/1.0/head-assertion` | the fixed byte string of MIP-PROTO-19 and MIP-PROTO-44: `store_root`_k (32 bytes) ‖ C_k (8 bytes, big-endian) ‖ `writer_epoch` (8 bytes, big-endian) ‖ E_k−1 (32 bytes) [‖ issuer nonce]; not CBOR | MIP-PROTO-19, MIP-PROTO-44 |
| idempotency key | `riftseal-mip/1.0/idempotency-key` | the fixed byte string of MIP-MCP-3 (raw 32-byte `package_digest` ‖ 4-byte big-endian `binding_index`); not CBOR | MIP-MCP-3 |
| `mandate_digest` | `riftseal-mip/1.0/mandate-digest` | the payload of the mandate (the CWT-claims map per 2.1) | MIP-DEF-21 |
| `policy_digest` | `riftseal-mip/1.0/policy-digest` | the payload of the policy (the CWT-claims map per 2.1) | MIP-OBJ-3, MIP-VER-27 |
| `target_scope_hash` | `riftseal-mip/1.0/target-scope` | the `target_scope` of the Permit without the informational fields | MIP-PROTO-42, MIP-OBJ-40 |
| `display_digest` | `riftseal-mip/1.0/display-digest` | the `render` output of the translator (MIP-XLT-1) | MIP-OBJ-17, MIP-XLT-10 |
| `list_hash` (canary block list) | `riftseal-mip/1.0/canary-list` | the payload of the canary block list | MIP-PROTO-15 |
| `action_digest` | `riftseal-mip/1.0/action-digest` | for MCP, the JCS bytes of MIP-WIRE-2 (the input is JSON); for any other request, the CBOR array of MIP-WIRE-2 | MIP-WIRE-2 |
| `wire_digest` | `riftseal-mip/1.0/wire-digest` | the bytes on the wire (MIP-WIRE-4); not CBOR | MIP-WIRE-4 |
| `tree_sha256` | `riftseal-mip/1.0/tree` | the CBOR array per MIP-GIT-9 (not the git tree object) | MIP-GIT-9 |
| `input` digest (5.1 `inputs`, request body, blob, `wire_evidence_hash`) | `riftseal-mip/1.0/input` | the referenced byte string unchanged (input COSE_Sign1, body bytes, blob bytes, the COSE bytes of the stored evidence); not CBOR | MIP-VER-29, MIP-WIRE-2, MIP-GIT-9, MIP-OBJ-26, MIP-WIRE-8 |
| `dsn_hash` (MIP-OBJ-40) | `riftseal-mip/1.0/dsn` | the UTF-8 bytes of the form `postgresql://<lowercase host>:<port>/<database>` (the credential is not part of it) | MIP-OBJ-40, MIP-DB-15 |

**Exceptions (without a prefix, the byte string is fixed by the referenced rule or external standard):** the provisioning constant P = SHA-256(UTF-8 “MIP head-chain provisioning v1”) unchanged (MIP-PROTO-19); the RFC 6962 leaf and internal node hash (with the prefix 0x00 and 0x01 respectively, MIP-PROTO-19); the d_k and E_k values of the head chain, the `counter_id` and the `chain_id` (MIP-PROTO-19); the WebAuthn challenge (MIP-DEF-20); the `kid` (RFC 9679 COSE Key Thumbprint, MIP-WIRE-16); the HMAC of the canary entries (MIP-PROTO-16); the git OID; on the git path, the nonce of the activation evidence, the concatenation of the two raw 20-byte OIDs (`parent_oid ‖ new_tip_oid`, on the hosted path `parent_oid ‖ tree_oid`, MIP-GIT-2, MIP-GIT-27); the webhook signature: `X-Hub-Signature-256` = ASCII `sha256=` ‖ lowercase hex(HMAC-SHA256(key: the UTF-8 bytes of the webhook secret, message: the raw bytes of the request body)), with a constant-time comparison, and for a wrong or missing signature HTTP 401 without processing the body (MIP-GIT-28); the App JWT: the header bytes are `{"alg":"RS256","typ":"JWT"}`, the payload bytes are `{"iat":<now−60>,"exp":<now+540>,"iss":"<app_id>"}` (JSON without whitespace in this key order, `iss` as decimal text), the signed input is ASCII `base64url(header).base64url(payload)` without padding, the signature is RSASSA-PKCS1-v1_5 SHA-256 (RFC 7518 §3.3), and `exp − iat` ≤ 600; the installation token is to be replaced with a 300 s margin before the `expires_at` of the response (MIP-GIT-19); the own hashes of the RFC 3161 and the RFC 9942 anchor (MIP-OBJ-28); the `sha256(JCS(...))` digest of the interop vector (12.5).

### 2.3 Network form (MIP-WIRE-18)

The issuer endpoints are reachable over HTTPS with mTLS (MIP-PROTO-7); the request and response bodies are deterministic CBOR (MIP-WIRE-1), the `Content-Type` is `application/cbor`. Every response, including the rejection map, carries the `mip_version`; a response carrying a COSE object is a map. A structured rejection is HTTP 422; a malformed or non-CBOR body, a wrong `Content-Type`, and a missing or unknown field yield HTTP 400 without a body (without jti and without lease). The `/v1` is the wire version, not the MIP revision.

| Endpoint | Request body | Response body | Rule |
|---|---|---|---|
| `POST /v1/permit` | {`mip_version` tstr, `package` map (2.1 EffectPackage), `binding_index` uint, `aud` tstr, `cnf` map {3: kid}, `target_scope` map (MIP-OBJ-40), `secret_ref` map, `broker_transform` map, `approvals` array (MIP-DEF-20 records), `display_digest` bstr 32, `task_id` tstr (MIP-PROTO-32), `interactive` map / null {`pattern` tstr, `kind` tstr}, `break_glass` map / null {`reason_code` tstr, `duration` uint, `assertions` array}, [`git_tree_oid` bstr 20: only on the hosted git path, the OID of the candidate tree in the work repo; a pointer for the issuer's own fetch of the binding material (MIP-XLT-10), not material, 1.2as U-180]} | 200: {`permit` bstr (the Permit COSE_Sign1), `mip_version` [, `solo` map: in the solo profile, outside the signed Permit, informative, MIP-SOLO-8]}; 422: the MIP-PROTO-8 map {`code`, `field_path`, `hint`, `retryable`, `next_action`, `mip_version` [, `retry_after` uint]} | MIP-PROTO-6, MIP-PROTO-7, MIP-PROTO-8, MIP-PROTO-35 |
| `POST /v1/approval` | {`mip_version`, `kind` ∈ {`nonce`}} | {`nonce` bstr 16, `mip_version`} (the single-use nonce of the approver assertion record, MIP-DEF-20; the issuer consumes it when it verifies the approvals of a Permit request) | MIP-OBJ-17, MIP-DEF-20 (1.2as U-179) |
| `POST /v1/activate` | {`mip_version`, `permit` bstr, `evidence` bstr (2.1 activation evidence), `package_digest` bstr 32, `store_id` tstr, `writer_epoch` uint, `check` tstr ∈ {`consume`, `read`}, `run_id` tstr / null, `git` map / null {`parent_oid`, `new_tip_oid` \| `tree_oid`}} | {`activated` true, `retry` `none`, `mip_version`}, or {`activated` false, `reason` `activation_denied`, `retry` ∈ {`allowed`, `none`}, `mip_version`}; a request without a jti and valid evidence gets no activation response, only HTTP 400 (MIP-PROTO-16); HTTP 503 without a decision | MIP-PROTO-42, MIP-PROTO-16, MIP-OBJ-42 |
| `POST /v1/countersign` | {`mip_version`, `receipt` bstr (the COSE_Sign1 of the executor)} | {`countersignature` bstr (COSE_Sign1), `mip_version`} | MIP-OBJ-21 |
| `POST /v1/anchor` | {`mip_version`, `kind` ∈ {`nonce`, `submit`}, `store_id` tstr, `submission` map (only for `submit`: the 2.1 head submission row)} | `nonce`: {`nonce` bstr 16, `mip_version`}; `submit`: {`accepted` bool, `compromised` bool, `reconciling` bool, [`reason` tstr], `mip_version`} | MIP-PROTO-44 |
| `GET /v1/snapshots/key-status` | — | {`object` bstr (the latest signed key status snapshot, 2.1), `mip_version`} | MIP-VER-19 |
| `GET /v1/snapshots/revocation` | — | {`object` bstr (the latest signed revocation snapshot, 2.1), `mip_version`} | MIP-OBJ-27 |
| `GET /v1/snapshots/register` | — | {`object` bstr (the latest signed key register, 2.1), `mip_version`} | MIP-VER-19, MIP-PROTO-25 |
| `POST /v1/owner` | {`mip_version`, `kind` ∈ {`nonce`, `release_binding`, `delete_committed_entry`}, `record` map (MIP-DEF-20 record) or `object` bstr (the COSE_Sign1 form, rejected)} | `nonce`: {`nonce` bstr 16, `mip_version`}; otherwise {`applied` bool, [`reason` tstr], `mip_version`} | MIP-OBJ-27, MIP-PROTO-43 |

**Issuer dependency (note):** for the MIP-SEAL-30 loader and for policy evaluation, the issuer may use a Cedar reference implementation (measured 2026-11-12: `@cedar-policy/cedar-wasm` 4.14.0, Apache-2.0, Node 20 and 24); the runtime dependencies of the verifier remain 0, and the byte identity of MIP-VER-25 applies to the verifier.

## 3. PROTO — protocol and timing

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-PROTO-1 | MUST | The deadline of the package counts from APPROVAL_DECIDED and satisfies: `veto_window + lease_queue_max + margin < package_deadline − decision_at`, where the `veto_window`, the `lease_queue_max` and the `margin` are fields of the policy signed by the owner (2.1, integer seconds). | internal rationale (Permit) |
| MIP-PROTO-2 | MUST | The TTL of the Permit counts from the `issued_at` and satisfies: `lease_queue_max + margin < not_after − issued_at` (the `lease_queue_max` and the `margin` are fields of the policy, 2.1). | internal rationale (Permit) |
| MIP-PROTO-3 | MUST | The policy loader (on the `veto_window`, `lease_queue_max` and `margin` fields of the policy and on the Permit TTL of the issuer) and the pre-seal checker (on the deadline of the package) reject a configuration that conflicts with the two invariants. | internal rationale (Permit) |
| MIP-PROTO-4 | MUST | If WAITING carries the deadline of the package up to the 30 s leeway, no Permit is created, and the package is EXPIRED. | internal rationale (Permit) |
| MIP-PROTO-5 | MUST | The Permit can be issued only after the veto window, and on a veto no Permit is created. | internal rationale (Permit) |
| MIP-PROTO-6 | MUST | The Permit round is a single request-response whose response is a Permit or a structured rejection. | TL; internal rationale |
| MIP-PROTO-7 | MUST | The Permit request is authenticated with workload identity and mTLS (MIP-WIRE-18): the workload identity is the URI SAN of the client certificate carrying the SPIFFE ID, and the `workload_id` is this SPIFFE ID; a request without a client certificate is rejected by the issuer at the TLS level, and no jti and no lease is created; with a valid client certificate, for a SPIFFE ID outside the scope of the mandate (`scope.workloads`, MIP-DEF-21), and for a valid client certificate without a SPIFFE URI SAN (as out of scope), the response is the structured rejection of MIP-PROTO-8 with the code `E_MANDATE_SCOPE`, and no jti and no lease is created in this case either. | internal rationale; SPIFFE ID as X.509 URI SAN (measured 2026-11-12: Node 20 and 24 `https` server with `requestCert` and `rejectUnauthorized`, with a client certificate `subjectaltname: URI:spiffe://…`, without it ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED) |
| MIP-PROTO-8 | MUST | The fields of the structured rejection are `{code, field_path, hint, retryable, next_action}`, the codes are E_MANDATE_SCOPE, E_BUDGET, E_NO_TRANSLATOR, E_HUMAN_PENDING, E_CAS_CONFLICT, E_CANARY, E_EXPIRED, E_AUDIENCE_MISMATCH, E_DIGEST_MISMATCH, E_REPLAY, E_PRECONDITION_FAILED, E_OVER_CEILING, E_UNSUPPORTED_VERSION (older or unknown `mip_version`, MIP-PROTO-34), E_BINDING_HELD (the binding is held, MIP-PROTO-13), E_POLICY_DENIED (policy and canary rejection, in identical form, MIP-PROTO-13, MIP-PROTO-16) and `E_SEAL_REJECTED` (the pre-seal rejection of the sealer, MIP-SEAL-17; beside the `field_path` the `rule` field is the identifier of the violated MIP rule, for example `MIP-SEAL-1`), where E_PRECONDITION_FAILED is that of the other preconditions of the request (non-existent binding index, the deadline of the package, veto, break-glass), the HTTP status of the structured rejection is 422, that of a malformed or non-CBOR body is 400 without a body (MIP-WIRE-18), and with E_CAS_CONFLICT the response also carries the fresh base OID and the `retry: allowed \| human` indication (MIP-PROTO-14). | internal rationale (the lowercase codes brought to the E_ form) |
| MIP-PROTO-9 | MUST | Per adapter exactly one consume store guards the single-use property of the jti, the adapter passport names it, every consume record carries a `writer_epoch`, the epoch of the writer is given by the controller of the store and increased monotonically on a switch, before every write the writer proves its epoch with an epoch lease carrying an expiry, received from the controller, and takes the expiry of the lease earlier by a `time_error_bound` margin, the store itself keeps the current epoch (fencing token), every write is conditional on the epoch (CAS), and the store rejects a write with an epoch smaller than the current one, the controller does not issue a new epoch before the expiry of the lease, and a write attempted without a lease, with an expired lease (also during a partition), with an old epoch or on a replica is rejected; the issuer keeps the revoked `writer_epoch` values (store identifier and epoch) as a signed list as part of the revocation snapshot (MIP-OBJ-27, MIP-PROTO-20), no record can be written into a store with a revoked epoch, and no activation from it is accepted: the issuer rejects it in the activation stage (MIP-PROTO-42), the consumption point (also the self-hosted hook, MIP-GIT-2) rejects without consumption, the jti is not consumed, and the reason stands in the activation audit record of the consumption point with `activation_denied` (MIP-OBJ-42), the controller does not renew the lease of the revoked epoch, and after revocation a new epoch for the store can be issued only with the owner's signed re-attestation; the identity of the store is the (`counter_id`, `chain_id`) pair and the registered head chain (MIP-PROTO-19); a new pair (another TPM, MIP-PROTO-43) or TPM2_Clear (MIP-DIV-17) is a new store, only with owner re-attestation. | internal rationale |
| MIP-PROTO-10 | MUST NOT | Two writable stores cannot be configured for the same invariant. | internal rationale |
| MIP-PROTO-11 | MUST | The order of activation: (0) the local matching of the consumer before the request to the issuer: (a) at the executor-side consumption point (except the hosted check, MIP-DIV-22) the matching of the `mandate_digest` of the Permit against the current mandate deployed in full by the owner, and the matching of the key of the `approvals` elements against the credential list of the deployed mandate (MIP-DEF-21, MIP-VER-28), and (b) at every consumption point the matching of the `target_scope_hash` of the evidence against the hash computed from the consumer's own, configured `target_scope` (MIP-OBJ-40, MIP-PROTO-42); on a mismatch of either, or without a deployed mandate, rejection without consumption (MIP-OBJ-42 audit record, `activation_denied`, `retry: none`), and no request goes to the issuer; (1) the activation stage at the issuer (MIP-PROTO-42), which precedes every consumption and target-specific check at the consumption point: the check of the signature, aud and time of the Permit, of the activation evidence, of the canary block list (MIP-PROTO-16), of the policy and mandate epoch (MIP-OBJ-5), of the `writer_epoch` of the store (MIP-PROTO-9), of the inventory (MIP-GIT-28) and of the `target_scope_hash`, and its failure does not write into the consume store, the jti is not consumed (MIP-OBJ-42); (2) only after a successful activation, at the consumption point, the digest and target-specific check (on git the tree and the parent list; the `target_scope` is checked by the (0)(b) local matching and by the activation stage, and neither is consumption; on the hosted path the base of the `merge_group` = `parent_oid`), the jti `state: ATTEMPTED` in the consume store (the dispatch of the effect only after the extend of the ATTEMPTED mutation, MIP-PROTO-19), PREPARED, write on the target with CAS or precondition, the result into the consume store, budget deduction, generation step, receipt; the target-specific check, failing on the hosted path, consumes no jti in the store and counts as a final activation rejection (MIP-PROTO-42): the issuer automatically revokes the jti (MIP-OBJ-27), the binding is released at the next anchoring if that shows no ATTEMPTED leaf for the jti (MIP-GIT-17), and thereafter a new Permit can be requested for the new `parent_oid`; in a self-hosted hook it consumes per MIP-GIT-2, with a single atomic `state: REJECTED` write, with `attempted_at`; the order: local matching of the consumer (deployed mandate and `target_scope_hash`, without a store write) → activation at the issuer (without a store write) → target-specific check at the consumption point (on the hosted path without a store write, on failure a signed failure report and the revocation of the jti, MIP-GIT-17) → ATTEMPTED leaf (extend, MIP-PROTO-19) → effect → COMMITTED or REJECTED. For an already consumed jti the replay is an idempotent read of the record, without an activation request. In step (0) the executor-side consumption point holds the full mandate deployed by the owner and the signed policy belonging to it, and also measures the mandate against the `mandate_max_validity` of the policy. A violation of the order is indicated by the conformance check of the step log of the consumption point (conformance test). | internal rationale |
| MIP-PROTO-12 | MUST | A crash between the `state: ATTEMPTED` and the result yields `state: RECONCILING`, and under `state: RECONCILING` no new Permit can be issued for the same package; the lock is package-level (the stricter reading): with a RECONCILING record of any binding of the package, no new Permit can be issued for any binding of the package (MIP-PROTO-13). | internal rationale |
| MIP-PROTO-13 | MUST | A new Permit (new jti) for the same package_digest can be requested if (1) the package has not yet passed PREPARED, (2) after a proven PREPARED → SEALED step-back per MIP-WIRE-8 (`reason: wire_mismatch`, the exception from the expiry lock), (3) after the expiry (`not_after` + the `anchor_grace` of the policy, MIP-OBJ-26) of the Permit of a REJECTED record with another reason, or (4) after the owner revocation object (MIP-OBJ-27; `release_binding`, or the `delete_committed_entry` deletion of the COMMITTED entry), as an exception from the expiry lock of (3) (with the window of MIP-DIV-18); the issuer also matches against the canary block list when issuing the Permit, and no Permit can be issued for the package_digest of a canary (towards the requester the rejection is identical to the other policy rejections, an alert to the owner; the matching at activation, MIP-PROTO-16, is defence in depth for a Permit issued before the update of the list, MIP-PROTO-17), with a RECONCILING record (among them the non-provable branch of MIP-WIRE-8) a new Permit can be issued even after the expiry of the Permit (`not_after` + the `anchor_grace` of the policy, MIP-OBJ-26) only after human resolution, for a COMMITTED binding never (the key of the issuer's COMMITTED register, independent of the store, is the (`package_digest`, `binding_index`) binding; the source of the entry is the leaf in COMMITTED state of the head submitted at anchoring (also from the head of the non-attesting, software store, MIP-PROTO-19: this is the stricter side, no new Permit can be issued for the binding, and there is no enforce) with the receipt belonging to it (issued by: the TPM-certified head of the consumption point, MIP-PROTO-19; stored in: the register of the issuer; verified by: the issuer at submission, MIP-PROTO-44), and an entry is created only if the leaf is COMMITTED, the signature of the receipt is valid with the registered key of the executor (MIP-OBJ-21), and the COMMITTED head leaf comes from the TPM-certified head of the store (`counter_id`, `chain_id`, MIP-PROTO-19) of the registered consumption point (MIP-DEF-19), the jti is activated in the activation register of the issuer, and the `package_digest` and the `binding_index` match those signed in the Permit; with `outcome: UNCERTAIN` there is no entry, and the jti is `state: RECONCILING`; if the jti of the COMMITTED leaf with a valid signature does not appear in the activation register, the binding is `state: RECONCILING` (no new Permit, an alert to the owner), not a rejection; and to this only the countersignature, i.e. the validity of the anchoring deadline, is indifferent; the registers of the issuer (activation, COMMITTED, anchor, owner objects, key register) are append-only, with their own anchoring (MIP-OBJ-28 or MIP-DEF-17), and a register restored to an older state is shown by the divergence of the anchor (MIP-DIV-20); an erroneously added entry (from a compromised store, or with a source leaf not present in an anchored head, MIP-OBJ-27) can be deleted only by the owner revocation object, with logging; the decision is made from this, not from the store); the issuer issues one live Permit per binding (`package_digest`, `binding_index`) (the jti losing with `store_conflict` is revoked and therefore not live, MIP-OBJ-26), where live is the Permit that is not expired (before `not_after` + the `anchor_grace` of the policy), not revoked (MIP-OBJ-27), and whose binding is not closed; for the binding of an activated but not yet anchored jti not even the expiry releases: a new Permit can be issued only after the anchoring of the jti or the resolution per MIP-PROTO-42 (revocation, the anchoring following the failure report), and the issuer decides this from its activation register; a new Permit for the same binding, even under the conditions (1)–(4), can be issued only if there is no live Permit on the binding and the binding single-use record is free (MIP-OBJ-26), and with a live Permit the issuance is rejected; the `binding_index` is the 0-based index of the package's own binding list fixed by the `package_digest`, the issuer issues a Permit only for an index existing in the package, an index given by the requester counts only in case of a match, and with a non-existent index the issuance is rejected. | internal rationale |
| MIP-PROTO-14 | MUST | On a CAS conflict `state: REJECTED`, `reason: cas_conflict`, the Permit is consumed, and the response carries E_CAS_CONFLICT, the fresh base OID and the `retry: allowed \| human` indication; the `cas_conflict` REJECTED releases the binding single-use record with evidence proving the absence of the target value in the history (on git the `new_tip_oid` is not reachable from the ref, the own retrieval of the issuer with an ancestry check, with an uninterrupted `non_fast_forward` and `deletion` prohibition per the ruleset history, MIP-GIT-29, and the original `parent_oid` or CAS version precondition can no longer be satisfied; on a DB target there is no evidence-based release, MIP-OBJ-26; `wire_evidence_hash`, MIP-OBJ-26), not with a state assembled by the executor, without evidence after the expiry of the Permit (MIP-OBJ-26), and the `retry: allowed` can thereafter be fulfilled with a new Permit under the conditions of MIP-PROTO-13; a CAS failure observed directly by the consumption point is an immediate REJECTED, a failure that can be established only by read-back (at ref update) receives the same `reason` and response in the resolution of MIP-GIT-4 (MIP-GIT-3); on git the binding of the `cas_conflict` (and the `wire_mismatch`) REJECTED is released by the own retrieval of the issuer (the ref is not the `parent_oid`, the target value of the Permit is not reachable from the first-parent chain of the ref, and per the ruleset history the prohibition stood without interruption), and then the writer of the store releases its own binding single-use record with the binding release step of the store (`release_binding`, after the check of the issuer); with an interrupted prohibition the binding is held until expiry. The response is {`code`: E_CAS_CONFLICT, `field_path`: `target`, `hint`, `retryable`, `next_action`, `mip_version`, `fresh_base`, `retry`}, where `retry: allowed` → `next_action: retry`, `retry: human` → `next_action: human`. | internal rationale |
| MIP-PROTO-15 | MUST | The canary block list is a separate signed object of the issuer that stays at the issuer (the list does not get to the executor's side, MIP-PROTO-16); the single writer of the consumption point of the adapter imports only the hash of the list, and the import goes into the store as a single CANARY_IMPORT leaf ([null, CANARY_IMPORT, sequence number]) that records the fact of the import and the hash of the list (`list_hash`), not a recognizable entry value (a raw entry hash in the leaf is a schema error); the import is a store mutation, and in the order of MIP-PROTO-19 it increments and writes a new head; the import runs on the update of the list, and the activation stage (MIP-PROTO-42) performs no store mutation. | internal rationale |
| MIP-PROTO-16 | MUST NOT | The canary is not recognizable on the executor side, and the executor does not learn the fact of the canary: neither the reason given to the executor nor the leaf count of the consume store distinguishes it; the entries of the block list are HMACs formed with the key of the issuer, the HMAC key stays at the issuer, the matching is performed only by the issuer, at the issuance of the Permit (MIP-PROTO-13) and in the activation stage only on a complete activation request (jti and valid MIP-PROTO-42 evidence whose `package_digest` matches the one signed in the Permit), with the HMAC computed from the `package_digest` of the evidence; to a query without a jti or with invalid evidence there is no response, with a `package_digest` differing from the one signed in the Permit an alert about the attempt goes to the owner; the issuer gives the executor a single general reason for every rejection of the activation stage (among them the canary hit and the differing `package_digest`) (`activation_denied`, MIP-PROTO-42), the detailed reason stands only in the audit record of the issuer and in the owner alert, and the activation stage does not write into the consume store (MIP-OBJ-42), therefore the canary rejection and the other activation rejections give the executor an identical reason and an identical store state; the canary is a final rejection (MIP-PROTO-42), therefore it receives the same `retry: none` and the same revocation entry as the other final rejections, the entry of the revocation snapshot carries no reason (MIP-OBJ-27), so the snapshot does not distinguish the canary; the timing side channel is not closed (MIP-DIV-16); on the executor's side there is no checking component, block list or HMAC key, the canary cannot be identified from the leaves of the store, and there is no separate list or marking in the running configuration of the executor. | internal rationale |
| MIP-PROTO-17 | MUST | For a canary the issuer issues no Permit (MIP-PROTO-13); on the activation request of a Permit for a canary issued before the update of the list (MIP-PROTO-16, defence in depth) the issuer revokes the Permit (the jti goes into the revocation snapshot, MIP-OBJ-27; the single-use property of the jti continues to be guarded by the store, MIP-PROTO-9), writes an alerting receipt and alerts the owner; the alert is not in the hands of the consumption point, the executor receives a general `activation_denied` (MIP-PROTO-42), no record goes into the consume store, and the reason of the canary stands only in the audit record of the issuer and in the owner alert. | internal rationale |
| MIP-PROTO-18 | MUST | Only the issuer signs the canary block list, and only the hash of the list (`list_hash`, MIP-PROTO-15) is imported into the store, by the single writer of the store (MIP-PROTO-9). | internal rationale |
| MIP-PROTO-19 | MUST | The store is bound to two NV indices in the TPM of the executor (the writer of the store): to the counter (TPM_NT_COUNTER, 8 octets, modified only by TPM2_NV_Increment, TPMA_NV_ORDERLY = CLEAR; with SET the counter is hybrid and jumps forward without an orderly shutdown (MAX_ORDERLY_COUNT); with CLEAR the increment happens on the NV version) and to the head chain (TPM_NT_EXTEND, nameAlg SHA-256, dataSize 32, modified only by TPM2_NV_Extend, TPM2_NV_Write on it gives TPM_RC_ATTRIBUTES); on the head chain index TPMA_NV_CLEAR_STCLEAR = CLEAR and TPMA_NV_ORDERLY = CLEAR are mandatory (with SET, TPM Reset or TPM Restart respectively clears TPMA_NV_WRITTEN, and the chain would restart from Zero Digest), the issuer checks the type and the attributes of the indices from the publicArea (from the NV Name), and with an index of a different type or attribute (among them the TPMA_NV_ORDERLY SET counter) the store is not accepted (this is the own rejection of the issuer in the registration, from the publicArea, before provisioning: a wrong type or attribute of the head chain index is `E_NV_CHAIN`, even if the TPM itself would also reject the faulty index, so not only a TPM error); at provisioning, before the first mutation, the writer of the store performs one TPM2_NV_Increment on the counter (so C_0 is known) and one TPM2_NV_Extend on the head chain with the fixed provisioning constant (P = SHA-256(UTF-8 “MIP head-chain provisioning v1”)), so TPMA_NV_WRITTEN is SET on both indices, the issuer records both with certification (an index with TPMA_NV_WRITTEN CLEAR cannot be certified), registers the `counter_id` and the `chain_id` from the WRITTEN SET Names, and a store without a provisioning increment or provisioning extend is not accepted, and the manufacturer EK certificate chain of the EK up to the TPM manufacturer roots fixed in the policy is mandatory, the AK is bound to the EK by way of TPM2_MakeCredential / TPM2_ActivateCredential, the credential provider is the issuer, and as “EK” only the certified EK is accepted (the policy decides), the issuer stores the chain and monitors the revocation of the certificate (the source is the `tpm_ek_revoked_serials` field of the policy signed by the owner, 2.1: the serial numbers of the revoked EK certificates; the manufacturer CRL is an optional, supplementary source), and with a TPM without an EK certificate, with a revoked certificate or with an AK without credential binding the store is not accepted; the `counter_id` = SHA-256(the NV Name of the counter ‖ EK-pub), the `chain_id` = SHA-256(the NV Name of the head chain ‖ EK-pub), where the EK-pub is the TPMT_PUBLIC byte string of the certified EK, and the issuer recomputes from the `attested.nv.indexName` field of every TPM2_NV_Certify the SHA-256(indexName ‖ EK-pub), which is required to match the registered `chain_id` or `counter_id` respectively (the unsigned identifiers beside the head assertion are only references), where the NV Name = nameAlg ‖ H(nvPublicArea), also binds the attributes and the type of the index, and is computed after the first write of the index (increment or extend respectively), because the setting of TPMA_NV_WRITTEN changes the Name; the head assertion is the result of two TPM2_NV_Certify (the `type` of the TPMS_ATTEST is TPM_ST_ATTEST_NV; the head does not use TPM2_Quote) with identical `qualifyingData` (= SHA-256(the domain prefix of the head assertion per MIP-WIRE-13 ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1), in the certification at anchoring the `qualifyingData` = SHA-256(the prefix of the head assertion ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1 ‖ issuer nonce), for the mutation head without a nonce (MIP-PROTO-44), and with a `qualifyingData` without E_k−1 the head is not accepted; the d_k head chain input is without a prefix): on the head chain index size 32, offset 0 (the `nvContents` of the TPMS_NV_CERTIFY_INFO = E_k), on the counter index size 8, offset 0 (`nvContents` = C_k, the `counter_value`), the signer is a restricted, fixedTPM attestation key (AK) in the Endorsement hierarchy (proven from the `qualifiedSigner`; for a Storage hierarchy key the `clockInfo.resetCount`, the `clockInfo.restartCount` and the `firmwareVersion` are obfuscated, MIP-DIV-17), whose public part is bound to the EK, whose signature scheme is only RSASSA (PKCS#1 v1.5), RSAPSS or ECDSA (ECDAA is forbidden, because with it the `extraData` and the `qualifiedSigner` are the Empty Buffer; the issuer rejects an AK with an ECDAA scheme in the registration with `E_AK_ECDAA`, not only the certification error of the TPM), the certificate check requires that the `extraData` be the `qualifyingData` per the formula and the `qualifiedSigner` the Qualified Name of the registered AK, and with a mismatch (among them the empty `extraData`) the head is not accepted, and the software key of the executor does not authenticate the head; the fields of the head assertion are the two TPMS_ATTEST (magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, attested.nv, where attested.nv is the TPMS_NV_CERTIFY_INFO: indexName, offset, nvContents) with the AK signatures, and beside them the `counter_id`, the `chain_id`, the `writer_epoch`, the `in_flight` (the mutation identifier of the pending mutation, otherwise empty) and the `store_root`, where the mutation identifier is the deterministic CBOR array [jti or null, `mutation_type`, 8-byte big-endian sequence number], `mutation_type` ∈ {ATTEMPTED, COMMITTED, REJECTED, RECONCILING, CANARY_IMPORT}, and for a mutation without a jti (canary import) the first element is null; the reservation of the binding single-use (MIP-OBJ-26) happens in step (1) of the ATTEMPTED mutation, in the same CAS, and the `store_conflict` REJECTED is a mutation leaf of its own; every store mutation runs in this order: (1) the store receives the record, sets the `in_flight`, and computes the `store_root`_k, (2) TPM2_NV_Extend on the head chain with the value d_k = SHA-256(`store_root`_k ‖ `writer_epoch`), without the counter (the `writer_epoch` is 8 bytes big-endian, the `store_root`_k is 32 bytes; the counter–root binding is given by the identical `qualifyingData` of the two TPM2_NV_Certify, into which C_k goes from the value after the increment, the continuity by the sequence of certificates), so E_k = SHA-256(E_k−1 ‖ d_k), E_0 = the value after the provisioning extend, SHA-256(Zero Digest ‖ P), (3) TPM2_NV_Increment on the counter (C_k), (4) head attestation (the two TPM2_NV_Certify), (5) deletion of the `in_flight`; the extend binds the root before the increment of the counter (write-ahead), and after the ATTEMPTED mutation the dispatch of the effect (the target write, MIP-PROTO-11) can happen only after the extend (2) of this mutation; before every consumption the consumer rereads the counter and the head chain and compares them with the last certified head (C_k−1, E_k−1), and only the following can be resolved automatically: (a) the crash between (2) and (3) (the counter is C_k−1, the head chain is the E_k computed for the extend with the `store_root`_k recomputed from the store, `in_flight` is set): completing the increment, then (4) and (5), under the conditions of MIP-PROTO-44, and if the root recomputed from the store does not give the extended value (the pending leaf rewritten after the extend), `state: RECONCILING`; (b) the crash between (3) and (4) (the counter is C_k−1 + 1, the head chain is E_k, `in_flight` is set): completing the head attestation, then (5); (c) the crash before (2) (the counter is C_k−1, the head chain is E_k−1, `in_flight` is set): there is nothing to do on the TPM, the root is not yet bound; for an ATTEMPTED mutation no effect went out either (the dispatch only after the extend, MIP-PROTO-11), and the mutation continues from step (2); for a COMMITTED mutation the effect has already happened (MIP-PROTO-11), the `outcome` stands in the `in_flight` record, the mutation continues from step (2), and the `outcome` is not re-evaluated; for a REJECTED mutation the result of the effect (happened, rejected by the target, or did not go out, among them the `store_conflict`) stands in the `reason` and the `outcome` of the `in_flight` record, the mutation continues from step (2), and the `outcome` is not re-evaluated; for a RECONCILING and a CANARY_IMPORT mutation there is no effect, and the mutation continues from step (2); and (d) the crash after (4) (the last certified head is already that of the k-th mutation, `in_flight` is set): (5); with every other relation (the counter more than one ahead of the head or behind the head, a head chain value not explained by the head and the root recomputed from the store, a divergence without `in_flight`), a differing `counter_id` or `chain_id`, a counter value smaller than the last seen one or a `store_root` differing from the root recomputed from the store, `state: RECONCILING`, no consumption, until human resolution; the `store_root` is the root of a SHA-256 binary Merkle tree built from every record of the store (any state; the canary import is a single CANARY_IMPORT leaf with the `list_hash`, MIP-PROTO-15) with the structure of RFC 6962 §2.1: leaf = SHA-256(0x00 ‖ CBOR(record)), the leaves are keyed by mutation identifier and unchanged (a state change is a new mutation leaf, an existing leaf is neither modified nor deleted), in append order by the sequence number of the mutation identifier, for n > 1 leaves the root is SHA-256(0x01 ‖ MTH(the first k leaves) ‖ MTH(the rest)), where k is the largest power of two smaller than n, for one leaf the leaf hash, for an empty tree SHA-256(""); at every head change (also on the (a)–(d) resolution branch) and at anchoring the store gives an RFC 6962 §2.1.2 consistency proof to the last anchored `store_root`, and its absence or failure is `state: RECONCILING`; if the registered `counter_id` or `chain_id` is computed from the NV Name before the first write of the index, the first consumption is a provisioning error (the consumption point does not consume), not RECONCILING; and to every incremented counter value belongs exactly one head chain entry, which is checked by the recomputation at anchoring of MIP-PROTO-44; a software (not TPM-certified) store can stand only in a named observe mode: the issuer registers it as a non-attesting store, the receipt written from it is `assurance_level: observe` and `enforcement: observe`, the `ENFORCE_ACTIVE` claim is forbidden (MIP-OBJ-41), and the software key of the executor does not authenticate the head in this case either; the COMMITTED leaf of the head of the software store goes into the COMMITTED register of the issuer (MIP-PROTO-13, the stricter side: a new Permit is forbidden, there is no enforce). | TL; internal rationale; TCG TPM 2.0 Library v185 (2026-03-12) Part 1 Table 9 (NV Name), §34.2.6.3 (“may not go backward”, the counter value is 8 octets), Part 2 Table 246 (the 32-bit NV handle), Table 247 (TPM_NT, TPM_NT_COUNTER), TPMA_NV_WRITTEN (measured 2026-11-08); RFC 6962 §2.1 (Merkle Tree Hash), §2.1.2 (Merkle Consistency Proofs); the non-inclusion proof of MIP-DEF-1 remains deferred; TCG TPM 2.0 Library v185 (2026-03-12), Part 2 Structures and Part 3 Commands (measured 2026-11-08, HTTP 200 PDF from the medias.cdn.trustedcomputinggroup.org address): Part 2 “TPM_NT_EXTEND 0x4 Extend - contains a digest-sized value used like a PCR. The Index can only be modified using TPM2_NV_Extend(). The extend will use the nameAlg of the Index.”, “TPM_NT_COUNTER 0x1 Counter - contains an 8-octet value that is to be used as a counter and can only be modified with TPM2_NV_Increment()”, Table 249 (p. 210) bit 26 TPMA_NV_ORDERLY: “SET (1): NV Index state is only saved to NV when the TPM performs an orderly shutdown (TPM2_Shutdown()). See also MAX_ORDERLY_COUNT.”, “CLEAR (0): NV Index state is required to be persistent after the command to update the Index completes successfully (that is, the NV update is synchronous with the update command).”, bit 27 TPMA_NV_CLEAR_STCLEAR: “SET (1): TPMA_NV_WRITTEN for the Index is CLEAR by TPM Reset or TPM Restart.”, “CLEAR (0): TPMA_NV_WRITTEN is not changed by TPM Restart.”, “This attribute can only be SET if TPM_NT is not TPM_NT_COUNTER.”, Table 150 TPMS_NV_CERTIFY_INFO (indexName, offset, nvContents), TPMS_ATTEST (magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, [type]attested); Part 3 §9.3 TPM2_Startup, p. 43, under “On TPM Reset:”: “For each NV Index with TPMA_NV_ORDERLY SET, TPMA_NV_WRITTEN shall be CLEAR unless the type is TPM_NT_COUNTER,”, “On a disorderly reset, advance the orderly counters,”; Part 3 “If nvIndexType is TPM_NT_EXTEND, then publicInfo→dataSize shall match the digest size of the publicInfo.nameAlg or the TPM shall return TPM_RC_SIZE.”, TPM2_NV_Write: “If nvIndexType is TPM_NT_COUNTER, TPM_NT_BITS or TPM_NT_EXTEND, then the TPM shall return TPM_RC_ATTRIBUTES.”, TPM2_NV_Extend: “nvIndex→datanew ≔HnameAlg (nvIndex→dataold ∥ data.buffer)”, “If TPMA_NV_WRITTEN is CLEAR, then nvIndex→dataold is a Zero Digest.”, TPM2_NV_Certify: “If size and offset are both zero (0), then certifyInfo in the response will contain a TPMS_NV_DIGEST_CERTIFY_INFO, otherwise, it will contain a TPMS_NV_CERTIFY_INFO.”, §18.1: “Attestation commands typically use a restricted, sensitiveDataOrigin signing key. A key that is not restricted can sign any digest and would permit a forged attestation. It is common to use a fixedTPM key.” (the restricted AK is the MIP's own requirement; the TPM normatively requires only the sign attribute, TPM_RC_KEY); EK and AK: Part 1 §11.2 Rationale, p. 81: “Keys (EKs) and EK certificates.”, §11.3, p. 82: “The EK public key has to be known at manufacturing time in order to issue the EK certificate.”, §21.2 Protocol, p. 184: ““EK” is used to indicate that an EK is typically used for this process, but any storage key can be used. It is up to the credential provider to decide what is acceptable for an “EK.””; Part 3 §12.5 TPM2_ActivateCredential, p. 76: “This command enables the association of a credential with an object in a way that ensures that the TPM has validated the parameters of the credentialed object.”, §12.6 TPM2_MakeCredential, p. 78: “This command allows the TPM to perform the actions required of a Certificate Authority (CA) in creating a TPM2B_ID_OBJECT containing an activation credential.” (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf, https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf, measured 2026-11-08); AK hierarchy and scheme (measured 2026-11-08): Part 2 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf) §10.11.12 TPMS_ATTEST, p. 162: “When the structure is signed by a key in the Storage hierarchy, the values of clockInfo.resetCount, clockInfo.restartCount, and firmwareVersion are obfuscated with a per-key obfuscation value.”, Table 154, p. 163: “qualifiedSigner … Qualified Name of the signing key”; Part 1 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) §10.5, p. 78: “This data is obfuscated unless the certifying key is in the Endorsement hierarchy.”; Part 1 §44.3.3.3 ECDAA Sign Operation, p. 299: “For an attestation command using the ECDAA scheme, both the qualifiedSigner and extraData fields in the attestation block (a TPMS_ATTEST) are set to be the Empty Buffer before the data is hashed.”; provisioning: Part 3 §31.16 TPM2_NV_Certify, p. 371 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf): “If the NV Index has been defined but the TPMA_NV_WRITTEN attribute is CLEAR, then this command shall return TPM_RC_NV_UNINITIALIZED even if size is zero.” (measured 2026-11-08); ORDERLY: Part 1 §34.2.6.3 NV Counter Index, p. 249 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf): “If the TPMA_NV_ORDERLY attribute is CLEAR, the increment will occur on the NV version of the counter (no RAM version exists).”, “If the TPMA_NV_ORDERLY attribute is SET, the increment will occur on the RAM version of the counter, and if this causes a rollover, the NV version of the counter is updated.” (measured 2026-11-09) |
| MIP-PROTO-20 | MUST | The single check of jti and epoch revocation is the signed snapshot of the issuer by epoch or jti, without a separate revocation list; the source of the current version of the mandate is the owner (MIP-DEF-21: the deployed mandate of the executor-side consumption point and the mandate history of the pin material of the verifier), not the snapshot, and the `mandate_epoch` is a second, not the single check for this; the verifier and the consumption point match the (`store_id`, `writer_epoch`) pair of the receipt against the `revoked_writer_epochs` list of the snapshot, and on a match the receipt is not accepted (MIP-VER-7, row 6: SIGNATURE_OR_PERMIT_INVALID). | internal rationale |
| MIP-PROTO-21 | MUST | The permitted age of the snapshot is at most the TTL of the Permit, and with an older snapshot there is no activation. The consumption point takes the signed revocation and key status snapshot of the issuer from the `GET /v1/snapshots/revocation` and `GET /v1/snapshots/key-status` endpoints; the snapshot is at most as old as the TTL of the Permit (equality accepted). | internal rationale |
| MIP-PROTO-22 | MUST | The declared window of the MIP: in the snapshot-based check of the consumption point (MIP-PROTO-21), with a revocation within the age of the snapshot that does not yet appear on it, the activation passes; the revocation window is the TTL of the Permit (`not_after − not_before`), and the online activation of the issuer (MIP-PROTO-42) can be stricter than this (it rejects an already revoked jti). | internal rationale; 1.2aq U-151, U-161 |
| MIP-PROTO-23 | MUST | At consumption of the Permit, the consumption point verifies that the issuer key that signed the Permit is active at the moment of consumption, and at consumption it rejects the Permit of a retired or revoked key; the later verification of the receipt is governed by MIP-VER-5. The kid that signed the Permit is `active` in the issuer's signed key status snapshot (`GET /v1/snapshots/key-status`). | internal rationale (Permit) |
| MIP-PROTO-24 | MUST | The `aud` is the consumer, the consumer matches the `aud` byte for byte against its own identifier, not against a registered set of consumers, and in hosted mode `aud` = “<app_id>:<installation_id>”, the decimal text of the two identifiers separated by a colon (tstr, RFC 8392). | internal rationale (Permit) |
| MIP-PROTO-25 | MUST | For a replacement not caused by compromise, a key is closed by `retire` with a `retired_at` date. | TL; internal rationale |
| MIP-PROTO-26 | MUST | `revoke` can be used only for compromise, and the `compromised_at` is entered into the register. | TL; internal rationale |
| MIP-PROTO-27 | MUST | Every receipt is anchored at the latest in the next anchoring batch, within the policy's `anchor_batch_max`; between issuance and anchoring it is unanchored, and its ceiling is `proves: request` (MIP-OBJ-26, MIP-PROTO-44); during the documented suspension per MIP-PROTO-30 it is marked `unanchored`. | internal rationale (from phase P2) |
| MIP-PROTO-28 | MUST | The inclusion proof points to the Merkle root of a batch, and the batch header carries the time window of the batch, whose length is at most the policy's `anchor_batch_max`. | internal rationale |
| MIP-PROTO-29 | MUST | For a hosted issuer two independent anchors are required (RFC 3161 and a transparency log, or two independent TSAs), where independence means a different organization, infrastructure and time source. The independence of the anchor sources (organization, infrastructure, time source) is part of the deployment description; the issuer compares the head anchors. | internal rationale; TL |
| MIP-PROTO-30 | MUST | On an anchor outage the documented suspension of the obligation takes effect: the receipts are marked `unanchored`, and activations with an L2 obligation and activations of an `anchor_required` resource type halt also at L1. The list of the `anchor_required` resource types is part of the deployment description (not a 2.1 field); the marking of an unanchored receipt is the absence of the ANCHORED claim. | internal rationale |
| MIP-PROTO-31 | MUST NOT | `proves: complete_effect` cannot stand on an unanchored receipt. | TL |
| MIP-PROTO-32 | MUST | The policy fixes per task the upper limit of the number of retries, an authenticated Permit re-request also counts towards it, and on exceeding it E_BUDGET and a human decision follow. | internal rationale |
| MIP-PROTO-33 | MUST | The resource lease lasts from APPROVAL_DECIDED until activation, in FIFO order, also during the veto window; on hosted git the lease domain is the PR (the atomicity domain is the repo and the PR number), so the Permit of the second PR does not wait for the activation of the first. | internal rationale |
| MIP-PROTO-34 | MUST | For a new seal and Permit request only the current or a newer MIP version is accepted; the issuer rejects a Permit request with an older or unknown `mip_version` with E_UNSUPPORTED_VERSION (MIP-PROTO-8). | internal rationale |
| MIP-PROTO-35 | MUST | Break-glass is two owner keys (two credentials with the `owner` role, MIP-OBJ-19, not the MIP-DEF-21 signing key), one package, at most 15 minutes, forbidden for payment and identity (the source of the classification is the policy's `classification_table`: the `payment` or `identity` label of the binding's atomicity domain), with a mandatory reason code from the closed {`incident`, `outage`, `security_fix`} list, only in the SEALED and WAITING states; the content of the two assertions is [`break_glass`, `package_digest`, `reason_code`], the requested duration (`duration`) is a positive integer number of seconds, a value of 0 or a negative value is rejected, and the validity of the issued Permit (`not_after − issued_at`) is at most min(the issuer's Permit TTL, `duration`, 900 s), independent of the profile. | internal rationale (Break-glass) |
| MIP-PROTO-36 | MUST | A widening of the mandate relative to the widest signed version of the template so far is valid only with a new owner signature (with the MIP-DEF-21 signing key, a new `mandate_version` and `mandate_digest`; on acceptance the issuer increments the `mandate_epoch` (MIP-DEF-21, MIP-PROTO-20)). | internal rationale (Mandate) |
| MIP-PROTO-37 | MUST NOT | The agent does not hold a credential, token, Permit or signature. | internal rationale |
| MIP-PROTO-38 | SHOULD | The anchoring cadence is an hourly batch per chain, with one inclusion per anchor per batch. | internal rationale |
| MIP-PROTO-39 | SHOULD | An implementation provides the issuer and the executor stub in a single binary. | TL; internal rationale |
| MIP-PROTO-40 | MUST | The harness log lives in the same encrypted, deletable store as the package body, with the same deletion rule, and no personal data can remain in it outside the deletion rule. The store descriptor is deployment data ({`id`, `encrypted`, `deletion_rule`: {`id`, `retention_seconds`}}, 2.1); the elements of the log carry only a digest and a short identifier (not the request and response bodies, the secret or free text), and the codes are E_HARNESS_STORE, E_HARNESS_UNENCRYPTED, E_HARNESS_DELETION_RULE, E_HARNESS_FIELD, E_HARNESS_PERSONAL_DATA. | internal rationale; 1.2aq U-145 |
| MIP-PROTO-41 | MUST | Every consumption point (executor, hook, broker, DB adapter and the hosted check, `app`), and the issuer because of the Permit times and the time of the countersignature, takes the time from at least two independent, NTS-authenticated sources (RFC 8915; NTS-KE TCP 4460; the 0x0404 (NTS Authenticator and Encrypted Extension Fields) extension is present in the NTP response packet), where independence means a different operator and a different network path (ASN), and the sources are named by the policy; `time_error_bound` = max_source(root_delay/2 + root_dispersion + δ/2 + ε + ψ + PHI · (now − sample) + \|θ\|) + the largest deviation between the sources, where δ is the path delay measured by the client (RTT), ε is the dispersion of the sample, ψ is the jitter, PHI is the frequency tolerance (RFC 5905: typically 15 ppm), θ is the measured offset, the bound grows with the time elapsed since the sample, and the value is at least δ/2 (it cannot be zero); the `time_error_bound` and the policy's `max_time_error_bound` are uint milliseconds (the `time_error_bound` rounded up), and the upper limit of the `max_time_error_bound` is MAXDIST = 1 s = 1000 milliseconds (RFC 5905 §7.2); with `time_error_bound` > the policy's `max_time_error_bound`, or with an unreachable or non-independent NTS source, there is no activation. The operator and ASN of the NTS sources are in the deployment description {`name`, `operator`, `asn`}; the policy `nts_sources` is the list of the names. | internal rationale (NTS for the Permit TTL); the formula: RFC 5905 §11.2.3 (“The dispersion increment (p.epsilon + p.psi + PHI * (s.t - p.t) + \|THETA\|) is bounded from below by MINDISP.”), §4 (“The dispersion (epsilon) represents the maximum error inherent in the measurement. It increases at a rate equal to the maximum disciplined system clock frequency tolerance (PHI), typically 15 ppm.”; “The delta and epsilon statistics are accumulated at each stratum level from the reference clock to produce the root delay (DELTA) and root dispersion (EPSILON) statistics.”), MAXDIST = 1 s: RFC 5905 §7.2; RFC 8915 only for the authentication (NTS-KE, 0x0404), §8.5 bullet point (“Use multiple time sources”; the title of the section is Initial Verification of Server Certificates) (measured 2026-11-08); the `skew_estimate` deleted; RFC 8915 §5.6 (“Its Field Type is 0x0404.”), §5.7 (“the server SHALL include the following extension fields in its response: … Exactly one NTS Authenticator and Encrypted Extension Fields extension field”, measured 2026-11-08) |
| MIP-PROTO-42 | MUST | The executor signs with the `cnf` key, in COSE_Sign1, with deterministic CBOR encoding (RFC 8949 §4.2.1: preferred serialization with the shortest length, indefinite-length encoding forbidden, the map keys in bytewise lexicographic order), the (jti, aud, package_digest, consumption_point_id, target_scope_hash, nonce) tuple, where the `target_scope_hash` = SHA-256 over the deterministic CBOR encoding of the Permit's `target_scope`, without the informational fields (`repository_full_name`) (MIP-OBJ-40), the nonce is a fresh value of at least 128 bits received from the consumer, or derived in the way fixed by the consumption point (git: MIP-GIT-2, hosted: MIP-GIT-27), the derived nonce is not unique per attempt, therefore replay is closed off by the jti single-use property of MIP-PROTO-9 and by the `target_scope_hash`, the consumer verifies the evidence and the hash computed from its own `target_scope` before the request to the issuer (MIP-PROTO-11 (0)(b); on a mismatch it rejects without consumption and without a request), in the activation stage the issuer checks the hash of the evidence against the Permit's `target_scope`, consumes the evidence once per jti, and the consumption is the ATTEMPTED leaf (MIP-PROTO-19), not the activation, the repeated evaluation of the required check (`pull_request`, `merge_group`, re-run) on the same evidence is an idempotent read, not a consumption, and it writes `state: ATTEMPTED` only after a successful verification; the activation stage runs at the issuer and precedes every consumption and every target-specific check at the consumption point (MIP-PROTO-11): the consumer passes the full activation request (jti, the evidence and the `package_digest` signed in the Permit) to the issuer, the issuer verifies the Permit's signature, aud and times, the evidence, the canary block list (MIP-PROTO-16), the policy and mandate epochs (MIP-OBJ-5), the store's `writer_epoch` (MIP-PROTO-9), the inventory (MIP-GIT-28) and the `target_scope_hash`, and allows one consuming activation per jti: a second consuming request for the same jti is rejected, and an alert goes to the owner; returning the first decision applies only to the non-consuming, reading check (`pull_request`), for the same evidence, within the same run, for the consuming (`merge_group`) check the full activation verification (the inventory, the epoch, the expiry, the revocation and the canary) runs again (MIP-GIT-17), and for an already consumed jti a repetition of the consuming check is an idempotent read of the store's record, not an activation; an activation rejection has two classes: transient (the inventory `unknown`, timeout, NTS error, issuer-side error), for which the jti is not revoked, the decision is not stored, and `retry: allowed`, and final (canary, revoked epoch, `tainted` inventory, scope mismatch, policy rejection, expired Permit, and the failure of the hosted target check on the basis of the check's signed failure report, MIP-PROTO-11, MIP-GIT-17), for which the issuer revokes the jti automatically (MIP-OBJ-27), the binding is released at the next anchoring if that anchoring shows no ATTEMPTED leaf for the jti (MIP-PROTO-13, MIP-OBJ-26), and `retry: none`; for every rejection of the activation stage the executor receives a single generic reason (`activation_denied`), alongside which only the `retry` field differs, the detailed reason is only in the issuer's audit record and in the owner alert, no record goes into the consume store, the jti is not consumed, and the consumption point writes the MIP-OBJ-42 activation audit record; without the issuer's response there is no activation; as a fallback the issuer revokes a jti that was activated with a consuming activation but remained without a head (mutation triple, MIP-PROTO-44) until the second anchoring following the activation (the activation of the reading check does not consume and is not subject to this; the second anchoring excludes the race between activation and anchoring), and an alert goes to the owner; as long as the activated jti is not anchored, not even expiry releases its binding (MIP-PROTO-13). | TL; RFC 8747; RFC 8949 §4.2.1 (measured 2026-11-08) |
| MIP-PROTO-43 | MUST | The store is bound to a single counter and head chain index pair and to a single writer (MIP-PROTO-9, MIP-PROTO-19); alternating extends of two writers on the same index are a consistency error at the next anchoring, i.e. a compromise (the lease violation of MIP-PROTO-9), and this is the intended behaviour: there is no failover merging within the same TPM; failover exists only with predecessor import: the new store that switches to another TPM (a new `counter_id` and `chain_id`, MIP-PROTO-19), registered by the owner's signed re-attestation, names a predecessor (the predecessor's `chain_id`), takes over the content from the old store in every state (ATTEMPTED, COMMITTED, REJECTED together with the `reason`, RECONCILING), drops no record, and its first root is consistent with the predecessor's last anchored root per RFC 6962 §2.1.2 (MIP-PROTO-44); the records after the predecessor's last anchor are `state: RECONCILING`, they are identified by the issuer's activation audit records (MIP-PROTO-42), a conflicting jti cannot be resolved automatically as COMMITTED, the records written after the expired lease (with an old epoch) are invalid, and their jti is `state: RECONCILING` even without a conflict, and an `in_flight` record in the import can be resolved only per the resolution rule of MIP-PROTO-19, otherwise `state: RECONCILING`; if the predecessor's content is not available, the new store does not start with an empty tree but from the issuer's register: every activated but not anchored jti of the predecessor and every binding of it that has a live Permit is entered as a RECONCILING leaf, and no new Permit can be issued for these until the owner's resolution (MIP-OBJ-27 object), the predecessor's last anchored root stands from the register as a closed history, without content (instead of the consistency proof), and such a new store can start with an empty tree only if, according to the register, the predecessor had no open jti and no live Permit; a store without a predecessor (the first store) starts only with an owner re-attestation, from zero (with an empty tree); a new store that names a predecessor or starts with an empty tree inherits the bindings of the issuer's COMMITTED register (`package_digest`, `binding_index`) as closed (MIP-PROTO-13). | TL; internal rationale |
| MIP-PROTO-44 | MUST | The writer of the store anchors the head assertion, per the policy, with a MIP-OBJ-28 timestamp or into a MIP-DEF-17 log, at least no less frequently than the Permit TTL, and at anchoring the executor gives a new head attestation with the issuer's fresh nonce (the two TPM2_NV_Certify, `qualifyingData` = SHA-256(the prefix of the head assertion ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1 ‖ issuer nonce), in the form of MIP-PROTO-19; without E_k−1 the anchored head is not accepted), and this is the anchored head; the condition of the automatic resolution of MIP-PROTO-19 (a)–(d) is that (i) the counter and head chain read from the TPM show one of the situations of MIP-PROTO-19 (a)–(d), and `in_flight` is set, (ii) the `writer_epoch` of the head is the current epoch, (iii) the difference between the last certified head and the `store_root`_k after the `in_flight` mutation, recomputed from the store, is exactly the leaves of the `in_flight` mutation, and the RFC 6962 §2.1.2 consistency proof between the two roots is valid, (iv) the mutation identifier matches the record, and (v) the `counter_value` of the last certified head is at least that of the last anchored head, where the last anchored head is the reference anchor: the issuer records every anchor in its own append-only anchor register, independent of the store and kept per store (`counter_id`, `chain_id`) (from the COMMITTED leaves of the submitted heads it also records the entries of the COMMITTED register at this time, MIP-PROTO-13) (for a new store that names a predecessor the first consistency proof is to the predecessor's last anchored root; for a predecessor with lost content this requirement does not apply, it is replaced by the closed history, MIP-PROTO-43), and the reference is the latest anchor of this register, while where a MIP-DEF-17 log operates, the reference is the latest anchor of the log, and the register is required to match it (a mismatch is `state: RECONCILING`), and the consistency proof is to this anchor (a proof given to an older anchor is `state: RECONCILING`), with any of these missing, `state: RECONCILING`; only the writer of the current epoch can perform the increment of the counter, the extend and the resolution; every mutation is an obligation: at anchoring the executor submits, in order, the (C, `store_root`, `writer_epoch`) triple and the head certificate of every mutation since the last anchored head, and the issuer recomputes the head chain from the (`store_root`, `writer_epoch`) pairs from the last anchored E_anchor value to the current E_k (MIP-PROTO-19), and the C of every triple is attested by the head certificate of the mutation (the `nvContents` of the counter, identical `qualifyingData`); the condition: exactly one triple per counter value, the counter is continuous, the recomputed E matches the certified `nvContents`, and the `store_root`s are consistent with each other and with the new anchored tree per RFC 6962 §2.1.2; on any deviation (a missing, an extra or a different-root triple, a different E) the `writer_epoch` is revoked (MIP-PROTO-9), the store is compromised, an alert goes out for every affected Permit, and no new Permit can be issued; a second root for the same counter value can exist only as a new extend entry, and the original entry cannot be deleted; the check at anchoring does not consider the binding released alongside a REJECTED without evidence verified by the issuer (for any reason) (MIP-OBJ-26), and a REJECTED leaf after COMMITTED, as well as an ATTEMPTED leaf and a failure report (MIP-GIT-17) together for the same jti, regardless of order, is a compromise (the `writer_epoch` revoked), and the same holds for alternating extends of two writers on the same index (MIP-PROTO-43); at anchoring the store checks the `attempted_at` of the records added since the previous anchor against the anchor time (MIP-OBJ-26), a failed anchoring is the documented suspension of MIP-PROTO-30 (unanchored receipts, ceiling `proves: request`), and the `state: RECONCILING` is set by the rules of MIP-PROTO-19, MIP-PROTO-43 and MIP-OBJ-26, and by the consistency and `attempted_at` conditions of this rule; a receipt originating from an unanchored store (the head is not anchored within the anchor interval, including the MIP-PROTO-30 anchor outage) does not carry the `STORE_ROOT_ANCHORED` code, and is at most `proves: request`; the form of the submission is the 2.1 head submission row (the body of `POST /v1/anchor`, 2.3); for a non-attesting (software) store the head is the `qualifying_data` and the signature of the executor's software key (`attestation: soft`, MIP-PROTO-19), the anchor is the issuer's self-anchoring anchor register (MIP-DIV-20), the store's receipt is unanchored, and with `observe` at most `proves: decision` (5.1, MIP-VER-16 (1)); for an attesting (TPM) store the imprint of the RFC 3161 anchor of the anchored head is the SHA-256 of the byte string of the head assertion: the SHA-256 computed over the CBOR bstr encoding of the head's `qualifying_data` (the 2.2 `head-assertion` digest), with the same leaf encoding as the anchor of the receipt's signature field (MIP-OBJ-28), and the ceiling of a receipt written from an anchored TPM store is `proves: request`, `proves_ceiling: request_row` (5.1; there is no `committed` value). | TL; MIP-OBJ-28; MIP-DEF-17 |
| MIP-PROTO-45 | MUST | At Permit issuance the issuer matches the Permit's `mandate_digest` and `policy_digest` against the mandate and policy digests of the package (MIP-OBJ-7); on a mismatch the issuance is rejected, and the package is to be resealed with the current mandate (MIP-DEF-21) and policy. | TL; MIP-OBJ-3; MIP-OBJ-7; MIP-DEF-21 |
| MIP-PROTO-46 | MUST | The issuer checks the `target_scope` of the Permit request against the scope of the mandate: for a hosted and a self-hosted git target the `ref` = `refs/heads/<scope.branch>`, the repo is the `scope.repo` (hosted: `repository_full_name`, self-hosted: the `repo_url_hash` is that of the canonical form of the `scope.repo`), for an MCP/HTTP target the `host` ∈ `scope.hosts` (lowercase, exact match); on a mismatch E_MANDATE_SCOPE (`field_path: target_scope`), without a Permit and without a lease. | TL; 1.2ap U-115 (the supplement of MIP-PROTO-7, “PROTO-7a” in the decision table); MIP-DEF-21 |
| MIP-PROTO-47 | MUST | The method of recognizing the personal data of the harness log (the patterns and the data categories per the DPIA) is a deployment obligation; the consumption point checks the conditions of MIP-PROTO-40 with the deployment recognizer. | TL; deployment obligation (1.2aq U-145) |

## 4. SEAL — pre-seal rules

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-SEAL-1 | MUST | The parser rejects a duplicate key (compared after escape decoding). | internal rationale |
| MIP-SEAL-2 | MUST | The parser rejects an unpaired surrogate. | internal rationale |
| MIP-SEAL-3 | MUST | The parser rejects invalid UTF-8. | internal rationale |
| MIP-SEAL-4 | MUST | The parser rejects JSON that contains a comment. | TL |
| MIP-SEAL-5 | MUST | The parser rejects an integer with an absolute value greater than 2^53−1 if the schema does not prescribe a string for the field. | TL |
| MIP-SEAL-6 | MUST | The parser rejects an integer-valued number with a large exponent that is outside the safe integer range. | TL |
| MIP-SEAL-7 | MUST | A non-integer real number (by the form of the literal: a fractional part or an exponent, where the value of the number is not an integer, or with a non-zero mantissa underflows to 0) is rejected. | TL |
| MIP-SEAL-8 | MUST | The parser rejects a non-finite number. | internal rationale |
| MIP-SEAL-9 | MUST | The parser rejects container nesting deeper than 64. | TL; 64: interop alignment with the EMILIA canonicalization.v1 vector, not an own measurement |
| MIP-SEAL-10 | MUST | The joint presence of `Content-Length` and `Transfer-Encoding` is rejected. | TL |
| MIP-SEAL-11 | MUST | A control character (C0 except the horizontal tab, and DEL) in an HTTP header value is rejected. | TL |
| MIP-SEAL-12 | MUST | A bidi (U+202A–202E, U+2066–2069, U+200E/F, U+061C), zero-width (U+200B–200D, U+2060, U+FEFF) or control character (C0 except the tab, LF and CR; DEL; C1) in any structured field and key is rejected, regardless of the scope of rendering. | TL |
| MIP-SEAL-13 | MUST | A key in the MCP arguments that is not present by name in the `properties` of the tool schema is rejected, regardless of the value of `additionalProperties`; recursively for nested objects and array elements (`items`, also in tuple form). | TL |
| MIP-SEAL-14 | MUST | The schema of the F2 translator is hash-pinned in the translator register (MIP-XLT-8), and the digest of the register stands in the `translators[]` element of the package. | TL; internal rationale |
| MIP-SEAL-15 | MUST | If, per the labels of MIP-OBJ-35, the classification of a read source is higher than that of the target (sink class), the decision is STEP_UP. | TL; internal rationale |
| MIP-SEAL-16 | MUST NOT | For a violation of the sink class (MIP-SEAL-15), an automatic Permit (`decision: auto`) cannot be given. | TL |
| MIP-SEAL-17 | MUST | On an internal contradiction, a missing field, a forbidden enum value and an unsupported predicate (there is no function for it in the TCB), the pre-seal consistency checker returns a structured error, and the package is not SEALED. Internal contradiction: the ref sets of `base_versions` and `base_generations` differ; the `wire_digest` is not null at sealing. | internal rationale |
| MIP-SEAL-18 | MUST | The `read_operations`, the `inference_allowlist` and the table of interactive patterns are disjoint: the same (lowercase host, path template) pair cannot stand in two tables; the host of the model provider (the host of the `inference_allowlist` entries and of the optional `model_provider_hosts` list of the policy) can stand only in the `inference_allowlist` entries; on a violation the loading of the policy is rejected (E_POLICY_TABLES), and the broker does not accept such a policy either. | internal rationale; 1.2aq U-143, U-159 |
| MIP-SEAL-19 | MUST | A placeholder or handle pattern in the package requires a mandatory stage boundary. Placeholder or handle pattern: `rsh_[A-Za-z0-9_-]+`, `{{…}}`, `${…}` (closed list). | internal rationale |
| MIP-SEAL-20 | MUST | For an `id_assignment: server` target the creating call is a separate package, with a mandatory stage boundary. | internal rationale |
| MIP-SEAL-21 | MUST | The sealer rejects a package that exceeds the hunk or file count threshold of the policy, and requests chain-bound sub-packages. | internal rationale |
| MIP-SEAL-22 | MUST | A path collision in the diff (case, NFC/NFD, `..`, outward-pointing symlink) is rejected. | internal rationale |
| MIP-SEAL-23 | MUST | An unknown `extensions` key is rejected. | internal rationale |
| MIP-SEAL-24 | MUST | For the CBOR object the CDDL is the normative schema, and it mirrors the 2.1 field table; the JSON Schema 2020-12 describes the JSON projection (an integer map key is a decimal text key, a bstr is base64url text without padding, everything else is identical), and matches the projection of the CDDL object; the name and location of the schema files and of the golden files are given by the 4.1 table (`schemas/<object>.v1.cddl`, `schemas/<object>.v1.schema.json`, `conformance/vectors/<object>.v1.json`), and every case of the golden file yields fixed bytes from known input; on a mismatch the 2.1 field table decides, and the deviating CDDL is an error. The closed enums of 2.1 (the `tstr ∈ {…}` form of the type column) are projected in the CDDL as a literal choice and in the JSON Schema as `enum`, and a value outside the enum (forbidden) fails the schema check; an optional field (the `, optional` marking of the type column) stands in the CDDL with the `?` marker and in the JSON Schema outside the `required` list. The 2.1 table is versioned (1.2as U-196): every verifier holds one closed table per spec version and checks an object with the table of the spec version in its protected header (none: 1.2ar), the generators write each version's table from the MIP release of that version, and the schema files of 4.1 are the current version's (the versions are 1.2ar and 1.2as, 1.2as U-198: 1.2as adds the four receipt fields and marks the five non-mandatory failure report fields optional, and producers write it); a change of the table is a new spec version with its own table, the earlier tables are kept, and an unknown version is E_SPEC_VERSION_UNSUPPORTED, not a schema error. Every 2.1 object of the 4.1 table has its generated schema pair, also an object that only the profile defines (1.2as U-197); the head assertion is not a 2.1 CBOR object and has no CDDL file: it is the two TCG TPMS_ATTEST structures with the AK signature (MIP-PROTO-19), and its qualifying data the fixed byte string under the 2.2 `head-assertion` prefix. | internal rationale; 1.2aq U-163; 1.2as U-196; 1.2as U-197 |
| MIP-SEAL-25 | MUST | The `privileged_exec_later` files are marked, and an automatic Permit (`decision: auto`) cannot be given for them. | internal rationale |
| MIP-SEAL-26 | MUST | A `reversibility: none` binding is an irreversible step, and can stand only in a single-binding package; the sealer (pre-seal) rejects a multi-binding package in which there is a `none` binding. | internal rationale |
| MIP-SEAL-27 | MUST NOT | Personal data cannot stand in the receipt core. The prohibition of personal data is a deployment obligation (DPIA); its measurement is not a CONF row. | internal rationale; deployment obligation (1.2ap U-97) |
| MIP-SEAL-28 | MUST | Every field of the adapter passport (2.1) refers to a CONF test; for a field without a test (with a missing or unknown reference) the passport is rejected (E_PASSPORT_UNTESTED), and also for a contradictory field (the same field twice with different values, or the field list contradicts the header `precondition` / `deterministic` value) (E_PASSPORT_CONTRADICTION). The sealer registers an adapter only with a verified passport, and builds a binding only to an adapter with a registered passport; an adapter without a passport or with a failing passport cannot be registered, and does not receive a binding either (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION). | internal rationale; 1.2aq U-162 |
| MIP-SEAL-29 | MUST | A secret or handle value found in the diff to be approved excludes an automatic Permit. A secret value is any value of the broker's secret store, the handle pattern (MIP-SEAL-19) and the PEM private key header. | TL; internal rationale |
| MIP-SEAL-30 | MUST | The policy is written in a strict subset of Cedar 4.x, and the loader verifies the policy set on the JSON AST of cedar-wasm `policyToJson` (not on the text), and rejects four syntactic forms: (a) non-deterministic construct: any context-independent, runtime-dependent expression; Cedar 4.x has no such built-in function, therefore the prohibition applies to the `context` attributes introduced in the policy as time fields, with a closed list: `context.time`, `context.now`, `context.timestamp`, `context.current_time`, `context.request_time`; (b) reference to an external entity source: an entity reference outside the entity list of the request, where the entity list of the request is the entity types of the issuer's Cedar request (`Workload`, `Action`, `Target`), and an entity literal of a type outside the list is forbidden, and so is the template slot (`?principal`, `?resource`); (c) recursive rule: a policy reference to another policy or to itself; Cedar 4.x has no such syntax, therefore the prohibition applies to the references at policy-set level (template reference, template link); (d) widening `permit` override: a `permit` that allows a scope identical to that of a `forbid` (principal, action, resource); because of the `forbid` precedence of Cedar it has no effect, but the loader rejects it as an intent error. | internal rationale (Policy); Cedar 4.x grammar; `@cedar-policy/cedar-wasm` 4.14.0 `policyToJson` (measured 2026-11-12, npm); the schema validation (`validate`, strict) of cedar-wasm 4.14.0 does not reject a context attribute of type `__cedar::datetime` (measured 2026-11-12, 0 validationErrors), therefore prohibition (a) remains the name list on the AST |
| MIP-SEAL-31 | MUST | The intermediary compares HTTP header names case-insensitively and JSON keys byte for byte, and rejects on a header name collision. | TL |
| MIP-SEAL-32 | MUST | An RFC 8259 / I-JSON grammar error (BOM, leading zero, raw control character in a string, trailing comma, non-string key, remainder after the JSON value) is rejected. | TL; 1.2ap U-83 (“SEAL-0” in the decision table); RFC 8259, RFC 7493 |
| MIP-SEAL-33 | MUST | The byte size of the sealing input is at most the `scope.package_size_limit` value of the mandate; a larger input is rejected. | TL; 1.2ap U-84 (“SEAL-32” in the decision table); MIP-DEF-21 |

### 4.1 Schema files and golden files (MIP-SEAL-24)

The location of the schema file per object is `schemas/<object>.v1.cddl` (CDDL) and `schemas/<object>.v1.schema.json` (JSON Schema 2020-12), where `<object>` is the object part of the 2.1 `typ`. For the CBOR object the CDDL is the normative schema, and it mirrors the 2.1 field table; on a mismatch the 2.1 field table decides, and the deviating CDDL is an error. The JSON Schema describes the JSON projection: an integer map key is a decimal text key, a bstr is base64url text (without padding), everything else is identical. The verifier output is itself JSON, therefore the JSON Schema applies to it directly. The location of the golden file is `conformance/vectors/<object>.v1.json`, following the pattern of the existing `canonicalization.v1.json`, `timestamp-proof.v1.json` and `wysiwys-hostile-text.v1.json`. Byte-vector principle: every case yields, from known input (field values, test key, deterministic nonce and salt), fixed bytes (hex) and a fixed verifier output (5.1); the name of the case is the identifier of the test (`MIP-CONF-…`). The content is the product of the P1 fixture generator; the MIP fixes the name, the format and the principle.

| Object | Schema files | Golden file | Valid case | Invalid cases (the negative tests that, per their title, carry this object type) |
|---|---|---|---|---|
| Permit | `schemas/permit.v1.cddl`, `schemas/permit.v1.schema.json` | `conformance/vectors/permit.v1.json` | MIP-CONF-100, MIP-CONF-484 | MIP-CONF-117, MIP-CONF-123, MIP-CONF-124, MIP-CONF-163, MIP-CONF-247, MIP-CONF-389, MIP-CONF-391, MIP-CONF-392, MIP-CONF-395, MIP-CONF-441, MIP-CONF-443, MIP-CONF-444 |
| Receipt (receipt core) | `schemas/receipt.v1.cddl`, `schemas/receipt.v1.schema.json` | `conformance/vectors/receipt.v1.json` | MIP-CONF-624, MIP-CONF-711 | MIP-CONF-253, MIP-CONF-330, MIP-CONF-379, MIP-CONF-383, MIP-CONF-554, MIP-CONF-586, MIP-CONF-594, MIP-CONF-605, MIP-CONF-614, MIP-CONF-621, MIP-CONF-625, MIP-CONF-640, MIP-CONF-644, MIP-CONF-646, MIP-CONF-700, MIP-CONF-716, MIP-CONF-721, MIP-CONF-726, MIP-CONF-749, MIP-CONF-754, MIP-CONF-767, MIP-CONF-789 |
| Countersignature object | `schemas/countersignature.v1.cddl`, `schemas/countersignature.v1.schema.json` | `conformance/vectors/countersignature.v1.json` | MIP-CONF-102, MIP-CONF-115, MIP-CONF-401, MIP-CONF-467, MIP-CONF-626 | MIP-CONF-134, MIP-CONF-312, MIP-CONF-313, MIP-CONF-328, MIP-CONF-463, MIP-CONF-464, MIP-CONF-466, MIP-CONF-507, MIP-CONF-616, MIP-CONF-638, MIP-CONF-734 |
| Activation evidence | `schemas/activation-evidence.v1.cddl`, `schemas/activation-evidence.v1.schema.json` | `conformance/vectors/activation-evidence.v1.json` | MIP-CONF-106, MIP-CONF-107 | MIP-CONF-328, MIP-CONF-437, MIP-CONF-438, MIP-CONF-485, MIP-CONF-486, MIP-CONF-635 |
| Hook configuration | `schemas/hook-config.v1.cddl`, `schemas/hook-config.v1.schema.json` | `conformance/vectors/hook-config.v1.json` | the valid case of the fixture generator | — |
| Failure report | `schemas/failure-report.v1.cddl`, `schemas/failure-report.v1.schema.json` | `conformance/vectors/failure-report.v1.json` | MIP-CONF-690 | MIP-CONF-328, MIP-CONF-689, MIP-CONF-699, MIP-CONF-704 |
| Mandate | `schemas/mandate.v1.cddl`, `schemas/mandate.v1.schema.json` | `conformance/vectors/mandate.v1.json` | MIP-CONF-115, MIP-CONF-769, MIP-CONF-784 | MIP-CONF-753, MIP-CONF-757, MIP-CONF-758, MIP-CONF-764, MIP-CONF-765, MIP-CONF-770, MIP-CONF-771, MIP-CONF-778, MIP-CONF-785, MIP-CONF-788, MIP-CONF-789 |
| Issuer policy (with the owner's signature) | `schemas/policy.v1.cddl`, `schemas/policy.v1.schema.json` | `conformance/vectors/policy.v1.json` | the valid case of the fixture generator | MIP-CONF-532, MIP-CONF-533, MIP-CONF-770, MIP-CONF-780 |
| Revocation snapshot | `schemas/revocation-snapshot.v1.cddl`, `schemas/revocation-snapshot.v1.schema.json` | `conformance/vectors/revocation-snapshot.v1.json` | the valid case of the fixture generator | MIP-CONF-162, MIP-CONF-328, MIP-CONF-669 |
| Key register | `schemas/key-register.v1.cddl`, `schemas/key-register.v1.schema.json` | `conformance/vectors/key-register.v1.json` | MIP-CONF-115 | MIP-CONF-164, MIP-CONF-328, MIP-CONF-757, MIP-CONF-758 |
| Key status snapshot | `schemas/key-status-snapshot.v1.cddl`, `schemas/key-status-snapshot.v1.schema.json` | `conformance/vectors/key-status-snapshot.v1.json` | MIP-CONF-626 | MIP-CONF-213, MIP-CONF-328, MIP-CONF-616, MIP-CONF-638 |
| Canary block list | `schemas/canary-blocklist.v1.cddl`, `schemas/canary-blocklist.v1.schema.json` | `conformance/vectors/canary-blocklist.v1.json` | the valid case of the fixture generator | MIP-CONF-328 |
| Owner re-attestation | `schemas/owner-reattestation.v1.cddl`, `schemas/owner-reattestation.v1.schema.json` | `conformance/vectors/owner-reattestation.v1.json` | MIP-CONF-687 | MIP-CONF-328, MIP-CONF-478, MIP-CONF-634, MIP-CONF-675, MIP-CONF-685 |
| Configuration change | `schemas/owner-config-change.v1.cddl`, `schemas/owner-config-change.v1.schema.json` | `conformance/vectors/owner-config-change.v1.json` | the valid case of the fixture generator, built from the 2.1 row (defined by the profile; not emitted by this implementation, 1.2as U-197) | MIP-CONF-328, MIP-CONF-370 |
| Trusted resource server statement | `schemas/server-statement.v1.cddl`, `schemas/server-statement.v1.schema.json` | `conformance/vectors/server-statement.v1.json` | the valid case of the fixture generator | — |
| Mandate history chain element | `schemas/mandate-history.v1.cddl`, `schemas/mandate-history.v1.schema.json` | `conformance/vectors/mandate-history.v1.json` | the valid case of the fixture generator | — |
| Sampling post-verification record | `schemas/sampling-record.v1.cddl`, `schemas/sampling-record.v1.schema.json` | `conformance/vectors/sampling-record.v1.json` | the valid case of the fixture generator | MIP-CONF-328, MIP-CONF-377 |
| Assertion record (MIP-DEF-20) | `schemas/assertion-record.v1.cddl`, `schemas/assertion-record.v1.schema.json` | `conformance/vectors/assertion-record.v1.json` | the valid case of the fixture generator | MIP-CONF-394, MIP-CONF-433, MIP-CONF-729, MIP-CONF-735, MIP-CONF-736, MIP-CONF-741, MIP-CONF-742, MIP-CONF-743, MIP-CONF-745, MIP-CONF-788 |
| Head assertion (MIP-PROTO-19) | — (no CDDL file: not a 2.1 CBOR object; the two TCG TPMS_ATTEST structures with the AK signature, MIP-PROTO-19, over the 2.2 `head-assertion` prefix and its fixed byte string; 1.2as U-197) | — (the prefix case `digest-prefix-head-assertion` of `conformance/vectors/digest-prefix.v1.json`) | MIP-CONF-498, MIP-CONF-563 | MIP-CONF-159, MIP-CONF-394, MIP-CONF-660, MIP-CONF-661, MIP-CONF-677, MIP-CONF-681, MIP-CONF-683, MIP-CONF-692, MIP-CONF-694 |
| Anchor (MIP-OBJ-28) | `schemas/anchor.v1.cddl`, `schemas/anchor.v1.schema.json` | `conformance/vectors/anchor.v1.json` | the valid case of the fixture generator | — |
| SealRequest (MIP-SEAL-17) | `schemas/seal-request.v1.cddl`, `schemas/seal-request.v1.schema.json` | `conformance/vectors/seal-request.v1.json` | the valid case of the fixture generator | — |
| Adapter passport (MIP-SEAL-28) | `schemas/adapter-passport.v1.cddl`, `schemas/adapter-passport.v1.schema.json` | — (no golden file) | MIP-CONF-854 | MIP-CONF-196 |
| Verifier output (MIP-VER-29) | `schemas/verifier-output.v1.cddl`, `schemas/verifier-output.v1.schema.json` | `conformance/vectors/verifier-output.v1.json` | MIP-CONF-116 | MIP-CONF-796 |

## 5. VER — verifier

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-VER-1 | MUST | The order of the verdict table is fixed, and the first matching row decides. | internal rationale (status table) |
| MIP-VER-2 | MUST | Row 1: unknown key status → UNKNOWN_KEY_STATUS, fail-closed. | internal rationale |
| MIP-VER-3 | MUST | Row 2: revoked key → REVOKED_KEY regardless of the time of signing, the `keys[].compromised_at` field of the key register is recorded, but it does not soften the verdict. | internal rationale |
| MIP-VER-4 | MUST | Row 3: retired key, signature after the `keys[].retired_at` field of the key register → KEY_RETIRED_AFTER_SIGNING. | internal rationale |
| MIP-VER-5 | MUST | When the receipt is verified (the verifier), row 4: retired key, signature before `keys[].retired_at`, with an independent time anchor → RETIRED_KEY_VALID_AT_ISSUE if the signature and the Permit are valid (with an invalid signature or Permit SIGNATURE_OR_PERMIT_INVALID); the consumption of the Permit is governed by MIP-PROTO-23. | internal rationale |
| MIP-VER-6 | MUST | Row 5: retired key, signature before `keys[].retired_at`, without an anchor → RETIRED_KEY_UNANCHORED. | internal rationale |
| MIP-VER-7 | MUST | Row 6: active key → the verdict according to the signature and the Permit. | internal rationale |
| MIP-VER-8 | MUST | The verifier applies the table per signer (executor, issuer, and, alongside a countersignature object, the countersigner; 5.1 `signers`), and returns the result as a structure, from the name set of section 0 (including the two active-key names of 5.1). | TL; internal rationale |
| MIP-VER-9 | MUST | The verdict of the receipt is the table verdict of the executor signature. | internal rationale; TL |
| MIP-VER-10 | MUST | If the issuer signature of the Permit is valid, but there is no countersignature object (`countersign: pending` before the deadline, `countersign: lapsed` after it), the object was made with an issuer time beyond the deadline, for an anchored countersignature with an anchor time beyond the deadline (this is not a valid countersignature, the issuer time then does not count) or with the anchor of a TSA not on the list of the policy, or it is invalid (for the countersigner signature rows 1–3 or row 5, or a faulty countersignature), the receipt is at most `proves: decision`, the executor verdict is unchanged, and the per-signer structure (that of the countersigner is 5.1 `signers.countersigner`) carries the concrete row verdict. | internal rationale (T56); TL |
| MIP-VER-11 | MUST | proves–outcome (row (1) of the MIP-VER-16 table): `observe` → at most `proves: decision`, the `outcome` is the observed value. | internal rationale |
| MIP-VER-12 | MUST | proves–outcome (row (2) of the MIP-VER-16 table): approved request not yet sent → at most `proves: request`, the observed `outcome: APPROVED_REQUEST`. | internal rationale |
| MIP-VER-13 | MUST | proves–outcome (row (3) of the MIP-VER-16 table): request sent without an atomic precondition, and the (b′)→(c) fallback → at most `proves: request`, the `outcome` is the observed value (without a transition `REQUEST_DISPATCHED`, with a transition observed by read-back `TRANSITION_OBSERVED`). | internal rationale |
| MIP-VER-14 | MUST | proves–outcome (row (4) of the MIP-VER-16 table): `read_only` race → at most `proves: request`, the observed `outcome: UNCERTAIN` (the result is not known). | internal rationale |
| MIP-VER-15 | MUST | proves–outcome (row (5) of the MIP-VER-16 table): crash between `state: ATTEMPTED` and the result → at most `proves: request`, `state: RECONCILING`, the observed `outcome: UNCERTAIN` (the result is not known). | internal rationale |
| MIP-VER-16 | MUST | The proves–outcome table (normative, nine rows; condition → the ceiling of `proves`; the values from the closed enums of MIP-OBJ-34): (1) `observe` (`assurance_level: observe` or `enforcement: observe`) → `proves: decision` (MIP-VER-11, MIP-VER-18); (2) approved request not yet sent → `proves: request` (MIP-VER-12); (3) non-atomic target (without an atomic precondition), sent, or the (b′)→(c) fallback → `proves: request` (MIP-VER-13); (4) `read_only` race → `proves: request` (MIP-VER-14); (5) crash between `state: ATTEMPTED` and the result → `proves: request`, `state: RECONCILING` (MIP-VER-15); (6) successful atomic write with a signed statement of a trusted resource server (MIP-DEF-18), with a valid anchor (MIP-PROTO-27) → `proves: resource_transition`; without an anchor the ceiling of the row is `proves: request` (MIP-OBJ-26) (MIP-DB-12, MIP-GIT-25); (7) successful atomic write with an untrusted resource server → `proves: request`; (8) atomic target, sent, precondition failure, diff mismatch or rollback (`state: REJECTED`, `reason: cas_conflict` \| `predicate_mismatch` \| `diff_mismatch`, MIP-PROTO-14, MIP-DB-4) → `proves: request`; (9) the conditions of (6) + `atomic_on_write` target + propagation modeled per the passport + egress closure + anchor → `proves: complete_effect` (MIP-VER-17); in every row the `outcome` is the observed value of the executor (MIP-OBJ-39), no row has a fixed `outcome`; two constraints: `outcome: TRANSITION_OBSERVED` can stand only with an observed transition, and `proves` ≥ `resource_transition` only with `outcome: TRANSITION_OBSERVED` and a trusted resource server (MIP-DEF-18); the verifier selects the row based on the receipt's `outcome`, `enforcement`/`assurance_level` and the MIP-DEF-18 signed statement (2.1 `server-statement`): `observe` → (1), `outcome: TRANSITION_OBSERVED` with a valid DEF-18 statement → (6), without it (3)/(7), the other `outcome` values → (2)–(5), (8) (all `proves: request`), row (9) with the fields of MIP-VER-17; the verifier enforces the ceiling of the row and the two constraints (exceeding and reducing: MIP-OBJ-38), and the MIP-OBJ-38 minimum composition (including the observe ceiling of MIP-VER-18) stands above the table. | internal rationale; “trusted resource server”: MIP-DEF-18 |
| MIP-VER-17 | MUST | proves–outcome (row (9) of the MIP-VER-16 table): `proves: complete_effect` only when the conditions of `proves: resource_transition` + `atomic_on_write` target (the receipt's `precondition`) + propagation modeled per the passport (`propagation_modeled: true`) + egress closure (`egress_closed: true`) + anchor (MIP-OBJ-28) are jointly satisfied (the fields: MIP-OBJ-23). | internal rationale; TL |
| MIP-VER-18 | MUST | With `assurance_level: observe` or `enforcement: observe` at most `proves: decision` can stand. | internal rationale |
| MIP-VER-19 | MUST | The verifier verifies without a network with the pinned signing keys of the issuer and of the owner (the pin of the owner's signing key comes from the owner, not from the issuer, MIP-DEF-21), with the signed key register, with the mandate (MIP-DEF-21; verified with the `mandate_digest` of the Permit, with the pinned owner signing key and with the chained mandate history of the pin material, measured against the `as_of` of the receipt, MIP-DEF-21, MIP-OBJ-19), with the snapshot and with the signed statements of the trusted resource servers (MIP-DEF-18); the key status snapshot is itself anchored (MIP-OBJ-28), the key status snapshots are a series chained by the issuer (each points to the identifier of the previous one), the verifier is obliged to use the newest chain element in its possession, and an earlier chain element given by the presenter cannot override it (the same applies to the mandate history of MIP-DEF-21); with `nts` `as_of` the most recent snapshot is mandatory, and its age measured against the verifier's NTS-based “now” is at most the TTL of the Permit (MIP-PROTO-21), and with an older or missing snapshot the verdict of both signers is UNKNOWN_KEY_STATUS (fail-closed); with `anchored` `as_of` (also offline) the key status can be evaluated if the snapshot used (the verifier's newest chain element, or the presented one if it is newer) is in the chain at least the snapshot named in the countersignature of the issuer (MIP-OBJ-22), without an upper bound, otherwise `key_status_evaluation: not_evaluated`; without a countersignature object the named snapshot is the receipt's `key_status_snapshot_id`; with `anchored` `as_of`, if the signed anchor attesting the `as_of` (the receipt's anchor, or the timestamp token supplied with it, MIP-VER-27) is missing or invalid, or its time differs from the value of `as_of`: `key_status_evaluation: not_evaluated`, `mandate_status_evaluation: not_evaluated`, and the receipt is unanchored, without a grace branch at most `proves: decision`; with `self_asserted` `as_of`, or if this condition is not met, the revocation and the retirement judgment (MIP-VER-3, MIP-VER-4–6) is `key_status_evaluation: not_evaluated` in the structure (not a new verdict name, MIP-VER-8), and the ceiling of the receipt is `proves: request`. | internal rationale |
| MIP-VER-20 | MUST | With a valid RFC 9942 Receipt_For_Inclusion (the value of the inclusion-proof (-1) is an array: [+ bstr .cbor [`tree_size`, `leaf_index`, `inclusion_path`]], MIP-OBJ-28), without a consistency proof the verifier marks the receipt as valid and the completeness of the log as not proven (`log_completeness: unproven`). | internal rationale; RFC 9942 §4.3 Figure 1, §5.2 (measured 2026-11-08); RFC 9942 §4.3 (“RFC9162_SHA256_Inclusion_Proofs = [ + RFC9162_SHA256_Inclusion_Proof ]”), §5.2 (“inclusion-proofs = [ + inclusion-proof ]”) |
| MIP-VER-21 | MUST | For an unknown MIP or projection version, and for an unknown spec version of a 2.1 object or of the bundle (2.1, 1.2as U-196: E_SPEC_VERSION_UNSUPPORTED), the verifier returns UNKNOWN_PROFILE_VERSION, not MALFORMED. | internal rationale (T49); 1.2as U-196 |
| MIP-VER-22 | MUST | The verifier verifies every registered old MIP version in a versioned manner. | internal rationale |
| MIP-VER-23 | MUST NOT | A new projection field cannot yield `issuer_verified` at an old issuer: the `issuer_verified` field paths of the countersignature (2.1) can only be projection fields of the receipt's `projection_version`, and with a field path outside the projection or unknown in the projection version the countersignature is invalid (row 6 of the `countersigner` SIGNATURE_OR_PERMIT_INVALID, MIP-VER-10); the verifier measures it. | internal rationale |
| MIP-VER-24 | MUST | The profile hash of the runtime's quote matches that of the receipt, and the binary is in the register; this is a deployment obligation, its measurement is not a CONF row: 2.1 has no quote object, so the verifier has no input for it; the quote object comes into 2.1 when there is an attesting runner. | internal rationale; deployment obligation (1.2as U-181) |
| MIP-VER-25 | MUST | The JS and the Python reference verifier give byte-identical output on the golden files. | internal rationale (P1); positive suffices: match test, any byte mismatch is a failure |
| MIP-VER-26 | MUST | If the issuer signature of the Permit is invalid (revoked, rows 1–3 or row 5, faulty signature or unknown key status), the decision has no valid witness: the receipt is `proves: none`, the `outcome` is the observed value (MIP-OBJ-39), the executor verdict is unchanged, and the per-signer structure carries the concrete row verdict. | internal rationale; TL |
| MIP-VER-27 | MUST | The `anchor_grace` and the `anchor_batch_max` of the policy are at most the TTL of the Permit (`not_after` − `issued_at`), the verifier rejects a policy carrying a larger value (the receipt is at most `proves: decision`); the `as_of` time of the verifier is an input, the output indicates its source (`nts`, `anchored`, `self_asserted`); for an anchored receipt the verifier measures the receipt's `time_error_bound` against the `max_time_error_bound` of the issuer policy (`policy_digest`) signed by the owner with the MIP-DEF-21 signing key (in milliseconds), and with a larger value the receipt is at most `proves: decision`; the anchor condition is `anchor_time` − `anchor_batch_max` ≤ `not_after` + `time_error_bound` (the comparison in milliseconds, the second values × 1000), where `anchor_batch_max` is the parameter of the policy (MIP-PROTO-28), otherwise the receipt is at most `proves: decision`; without an anchor the receipt's own time (`iat`, MIP-OBJ-23) counts only with `clock_source: nts`, an unanchored receipt verified after `not_after` + the policy's `anchor_grace` is at most `proves: decision`, and the grace branch is live only with `nts` or `anchored` `as_of`, with `self_asserted` `as_of` the receipt is at most `proves: decision`; in offline verification (MIP-VER-19) with `self_asserted` `as_of` the grace branch is unreachable, and `anchored` `as_of` can be a signed timestamp token (MIP-OBJ-28 TSA) supplied with the receipt; the anchor proves that the receipt existed at the latest at the anchor time (RFC 3161: “existed before a particular time”), it does not prove freshness (not even that of the key status, MIP-VER-19), later verification with an older token is intended use, and a nonce-bound token is not a requirement; the verifier verifies the signature of the policy against the owner pin (MIP-DEF-21), and rejects a policy signed with a key other than the pinned one; the deadline of the countersignature (MIP-OBJ-22) is the receipt's `iat` + the policy's `countersign_deadline`; the basis of the `DELAY_BOUNDED` claim (MIP-OBJ-41) is the policy's `max_time_error_bound`, and without an assessable policy the code is not a schema error, the absence is carried by the ceiling (at most `proves: decision`). | TL; RFC 5905 §4, §11.2.3; MIP-PROTO-28; MIP-OBJ-28; RFC 3161 §1 (“A time-stamping service supports assertions of proof that a datum existed before a particular time.”, measured 2026-11-08) |
| MIP-VER-28 | MUST | The verifier and the consumption point verify every `approvals` element of the Permit per MIP-DEF-20: they recompute the challenge from the nonce and the content of the record, match it against the challenge of the `clientDataJSON`, the `package_digest` of the content against the `package_digest` of the Permit, the `display_digest` of the content against the `display_digest` of the receipt core (MIP-OBJ-23), and the issuer, when issuing the Permit, matches the `display_digest` against the hash of the rendering recomputed from the canonical bytes by the translator (MIP-XLT-10) (issued by: the approver's authenticator, as part of the content; stored in: the `approvals` element of the Permit and the receipt core; verified by: the issuer at issuance, the consumption point and the verifier at the receipt); with a differing `package_digest`, `decision` ≠ `approve`, an element without a nonce or with a nonce shorter than 16 bytes the Permit, with a differing `display_digest` the Permit or, respectively, the receipt is not accepted; the source of the approvers' public keys is the credential list of the mandate signed by the owner (MIP-DEF-21) (MIP-OBJ-19, bound by the Permit's `mandate_digest`; at the executor-side consumption point that of the deployed full mandate), the issuer's signed key register is a projection of it, not a source, and with an `approvals` element whose `credential_id` does not appear in the mandate (including one that stands only in the issuer's key register) or does not have the `approver` role the Permit is not accepted. | TL; MIP-DEF-20; MIP-OBJ-3; MIP-OBJ-17 |
| MIP-VER-29 | MUST | The output of the verifier is a single JSON document, serialized per JCS (RFC 8785) (the output is JSON, hence JCS, MIP-WIRE-1), with the fields of the 5.1 table (`mip_version`, `verifier_version`, `as_of`, `inputs`, `signers`, `receipt_verdict`, `key_status_evaluation`, `mandate_status_evaluation`, `log_completeness`, `countersign`, `proves`, `proves_ceiling`; and with the optional, non-verdict `failure_report` field only for a bundle carrying a failure report, which does not affect the verdict and the `proves`, and with the optional, non-verdict `solo` field only for a receipt carrying a `solo` field, MIP-SOLO-8), the verdict names per section 0 (including the two active-key names of 5.1), the order of `inputs` and `signers` per 5.1; the exit code of the process per the 5.1 table is 0 (VALID: neither the executor's nor the issuer's verdict is rejecting), 1 (INVALID: the executor's or the issuer's verdict is rejecting; that of the countersigner acts in `countersign` and in `proves`, MIP-VER-10), 2 (input not assessable: MALFORMED or UNKNOWN_PROFILE_VERSION) or 3 (`as_of` is missing), where VALID and INVALID are names of the exit code, not verdict names; the byte identity of MIP-VER-25 applies to this JCS output and to the exit code; MALFORMED and UNKNOWN_PROFILE_VERSION (exit 2) are only the error of the assessed receipt and, respectively, of the `mip_version` of the receipt and the Permit, and an envelope or content error of a non-receipt object (Permit, mandate, policy, key register, snapshot, countersignature, anchor) is not MALFORMED, but acts according to the object's own rule (5.1); a usage error of the CLI (unknown switch, unreadable file, wrong `as_of` form) is exit 2, without output; precedence of the receipt's errors: (1) envelope or schema error (MALFORMED, exit 2), (2) signature or Permit error and the rejecting row of the verdict table (exit 1), (3) own `proves` above the row ceiling (MIP-OBJ-38, MALFORMED, exit 2) only with an accepting executor verdict (valid signature and Permit). The `solo` field is not a verdict basis: its source is the issuer's deployment configuration (MIP-SOLO-8), the verifier checks only its enum and passes it through. | TL; RFC 8785; MIP-VER-8; MIP-VER-25; 1.2aq U-164 |
| MIP-VER-30 | MUST | The verifier bundle can also carry, for the jti of the receipt, the anchored consume leaf of the store (MIP-OBJ-26 row); the `store_root` of the leaf is the anchored root of the bundle: the `anchor_inclusion` element of the leaf is the RFC 6962 inclusion proof of the log leaf (the deterministic CBOR array [`store_id`, `tree_size`, `store_root`]) up to the verified log root and tree size of the anchor element of the bundle (MIP-OBJ-28) (MIP-PROTO-44; the 2.1 field table of the receipt does not carry `store_root`), and a mismatch or a leaf without an anchor is a schema error (E_CONSUME_LEAF_ANCHOR), the leaf is not evidence; the `record` of the leaf is the 2.1 consume record, checked by the store writer's rule before the proofs: exactly the fields of the row (a jti record without `list_hash`; the CANARY_IMPORT leaf `id`, `state`, `list_hash`), their types, `reason` from the closed MIP-OBJ-26 enum with REJECTED and null otherwise, `wire_evidence_hash` only with `wire_mismatch` and `cas_conflict`, `outcome` from the MIP-OBJ-34 enum or null, otherwise a schema error (E_CONSUME_LEAF_SCHEMA; 1.2as U-197); with a REJECTED leaf the receipt's `outcome` is at most `REQUEST_DISPATCHED`, and `TRANSITION_OBSERVED` or `proves: resource_transition` is a schema error. | TL; 1.2ap U-116; MIP-PROTO-14, MIP-VER-16; MIP-PROTO-44, MIP-OBJ-28 (1.2ap fix); MIP-OBJ-26, 1.2as U-197 |

### 5.1 Verifier output (MIP-VER-29)

| Field | Content | Source |
|---|---|---|
| `mip_version` | the MIP version of the assessed objects; null if the receipt is not readable | section 0, MIP-VER-21 |
| `verifier_version` | the version of the reference semantics, in the form `riftseal-verify/<version>`; every conforming implementation writes the same (not the name of the implementation), the byte identity of MIP-VER-25 applies to this too | MIP-VER-25 |
| `as_of` | {`value`, `source`}, `source` ∈ {`nts`, `anchored`, `self_asserted`} | MIP-VER-27 |
| `inputs` | the list of the input objects with {`typ`, `digest`} elements (`typ` from 2.1, `digest` the 2.2 `input` digest), sorted bytewise lexicographically by `typ`, within that by `digest`; the anchor with the `typ` of 2.1 `anchor` | MIP-VER-29 |
| `signers` | map, its keys (in JCS order) `countersigner`, `executor`, `issuer`; their value is the verdict name of the signer (per the row of the verdict table, in row 6 the two names below); `countersigner` is the row applied to the signer of the countersignature object (MIP-VER-10), null without a countersignature object | MIP-VER-1–8, MIP-VER-10 |
| `receipt_verdict` | the table verdict of the executor signature | MIP-VER-9 |
| `key_status_evaluation` | ∈ {`evaluated`, `not_evaluated`} | MIP-VER-19 |
| `mandate_status_evaluation` | ∈ {`evaluated`, `not_evaluated`} | MIP-DEF-21 |
| `log_completeness` | ∈ {`proven`, `unproven`}; without a consistency proof `unproven` | MIP-VER-20 |
| `countersign` | `valid`, `pending` or `lapsed` | MIP-OBJ-22, MIP-VER-10 |
| `proves` | the effective `proves` (from the enum of MIP-OBJ-34): the result of the MIP-OBJ-38 minimum composition | MIP-OBJ-38, MIP-VER-16 |
| `proves_ceiling` | the reason code of the ceiling that yields the effective `proves`, from the closed list below | MIP-OBJ-38 |
| `failure_report` | optional, non-verdict field, only for a bundle carrying a failure report (2.1): {`digest` (the 2.2 `input` digest of the report), `signature` ∈ {`valid`, `invalid`, `unknown_signer`, `malformed`}, `reason` tstr / null, `jti_matches_receipt` bool}; it does not affect the verdict and the `proves` | MIP-VER-29, MIP-GIT-17 |
| `solo` | optional, non-verdict field, only for a receipt carrying a `solo` field: {`profile`, `substitutes`, `credential_id` (base64url or null)}, the JSON projection of the receipt's `solo` field; it does not affect the verdict and the `proves` | MIP-SOLO-8, MIP-VER-29 |

**The closed list of `proves_ceiling`** (reason code → the ceiling and the rule): `none_unjudgeable` → `none` (exit 2); `none_invalid_receipt` → `none` (the executor verdict is rejecting, MIP-OBJ-38); `none_invalid_permit` → `none` (the issuer verdict is rejecting, MIP-VER-26); `decision_observe` → `decision` (MIP-VER-16 (1), MIP-VER-18); `decision_countersign` → `decision` (there is no valid countersignature, MIP-VER-10); `decision_policy` → `decision` (rejected policy, MIP-VER-27); `decision_time_error_bound` → `decision` (MIP-VER-27); `decision_anchor_window` → `decision` (the anchor condition, MIP-VER-27); `decision_grace` → `decision` (without an anchor, outside the grace branch, MIP-VER-27, MIP-VER-19); `request_key_status` → `request` (`key_status_evaluation: not_evaluated`, MIP-VER-19); `request_mandate` → `request` (`mandate_status_evaluation: not_evaluated`, MIP-DEF-21); `request_row` → `request` (MIP-VER-16 (2)–(5), (7), (8), and row (6) without an anchor, 1.2ap U-117); `resource_transition_row` → `resource_transition` (MIP-VER-16 (6)); `complete_effect` → `complete_effect` (MIP-VER-16 (9), MIP-VER-17); `receipt_claim` → the receipt's own `proves`, if it stands below every ceiling. Among several ceilings that yield the effective value, the first in the order of the list applies.

**Output for input that is not assessable (exit 2):** `signers.executor` and `signers.issuer` are MALFORMED or, respectively, UNKNOWN_PROFILE_VERSION, `signers.countersigner` is null, `receipt_verdict` is the same, the two evaluations are `not_evaluated`, `countersign` is `pending`, `proves` is `none`, `proves_ceiling` is `none_unjudgeable`, `mip_version` is null if the receipt is not readable. With exit 3 there is no JSON output.

**The error of a non-receipt object (MIP-VER-29)** is not MALFORMED: an envelope or content error of the Permit, of the mandate and of the revocation snapshot is SIGNATURE_OR_PERMIT_INVALID in row 6 of the executor and of the issuer (the Permit is invalid); that of the countersignature object is SIGNATURE_OR_PERMIT_INVALID in row 6 of `countersigner`, and `countersign` is `pending` or `lapsed` (MIP-VER-10); that of the key register: the executor key cannot be resolved, row 1 (UNKNOWN_KEY_STATUS); that of the key status snapshot: the faulty chain element cannot be used (MIP-VER-19); that of the policy is the rejection per MIP-VER-27 (at most `proves: decision`); that of the anchor: the receipt is unanchored (MIP-VER-27).

**Precedence of the receipt's errors (MIP-VER-29):** (1) envelope or schema error → MALFORMED (exit 2); (2) signature or Permit error, or the rejecting row of the verdict table → exit 1; (3) own `proves` above the row ceiling (MIP-OBJ-38) → MALFORMED (exit 2), but only with an accepting executor verdict.

**The two names of the active key (row 6, MIP-VER-7):** SIGNATURE_VALID (accepting: the signature and the Permit are valid) and SIGNATURE_OR_PERMIT_INVALID (rejecting: the signature or the Permit is invalid).

| Exit code | Name | Condition |
|---|---|---|
| 0 | VALID | neither the verdict of `executor` nor that of `issuer` is rejecting (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE; the verdict of `countersigner` acts in `countersign` and in `proves`, MIP-VER-10); this includes `key_status_evaluation: not_evaluated` with `self_asserted` `as_of`, and `countersign: lapsed` (`proves` at most `decision`, MIP-VER-10) |
| 1 | INVALID | the verdict of `executor` or of `issuer` is rejecting: UNKNOWN_KEY_STATUS, REVOKED_KEY, KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID |
| 2 | not assessable | the input is not assessable: MALFORMED or UNKNOWN_PROFILE_VERSION (per MIP-VER-21 this is not MALFORMED; the name of code 2 is “not assessable”); a usage error of the CLI (unknown switch, unreadable file, wrong `as_of` form) is also 2, without output |
| 3 | — | only: `as_of` is missing |

VALID, INVALID and “not assessable” are names of the exit code, not verdict names (MIP-VER-8).

## 6. GIT

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-GIT-1 | MUST | On self-hosted git the consumption takes place in the pre-receive hook, the store of the hook is the only consume store, and the store of the executor is a mirror. | internal rationale |
| MIP-GIT-2 | MUST | The hook consumes the jti on rejection only if the MIP-PROTO-42 activation stage succeeds at the issuer (including the signature, aud and time of the Permit, the evidence, the policy and mandate epoch of the Permit, MIP-OBJ-5, and the `writer_epoch` of the store, MIP-PROTO-9), and the further, target-specific check (digest, tree, parent OID) fails, and in that case the consumption is a single record state (“atomic” refers to the state of the record; the mutation is three-step per MIP-PROTO-19): `state: REJECTED`, `attempted_at` = the NTS time of the consumer, `reason` on a tree, digest or parent-OID mismatch (the parent list of the head commit is not [`parent_oid`]; the base of the approved package is part of the diff binding) `diff_mismatch`, on a mismatch of the current value of the ref from `parent_oid` (CAS, MIP-GIT-13) `cas_conflict` (the form of MIP-PROTO-14), and a `target_scope` mismatch is rejected by the local matching of the consumer before the issuer request (MIP-PROTO-11 (0)(b); not a consumption, does not write to the store), while the issuer, in the activation stage, measures the hash of the evidence against the `target_scope` of the Permit (MIP-PROTO-42) (there is no REJECTED record without `attempted_at`); on the git path the evidence (COSE_Sign1, -19 or -9) travels in base64 in a push option (`git push --push-option`), the hook reads it from the `GIT_PUSH_OPTION_<n>` variable; if the push touches the protected ref, it contains exactly one ref line, otherwise the whole push is rejected, without consumption (there is no valid target matching); a push arriving with 0 ref lines is always rejected, without consumption (`check_rejected`); a push not touching the protected ref falls outside the Permit check of the hook, a push creating a `refs/coderifts/*` ref in the working repo is always rejected (MIP-GIT-8), the nonce field of the tuple is `parent_oid ‖ new_tip_oid` (the concatenation of the two raw 20-byte OIDs, 2.2 exceptions) (not unique per push; replay is closed by the jti single-use of MIP-PROTO-9 and by the `target_scope_hash`), on a self-hosted server `receive.advertisePushOptions = true` (its default value is false), the single ref line is covered by the full-form (`refs/heads/<name>`) `target_scope.ref` of the Permit, the parent list of the head commit is exactly [`parent_oid`], and if the server also requests a `git push --signed` push certificate, the hook expects `GIT_PUSH_CERT_NONCE_STATUS = OK`, UNSOLICITED, MISSING, BAD and SLOP are rejected; a Permit without a push option, a Permit not matching the current mandate deployed by the owner (MIP-DEF-21, MIP-PROTO-11 (0)) and any failure of the activation stage (among them a forged signature, a foreign aud, an expired Permit, invalid evidence, an epoch error and a revoked `writer_epoch`) does not consume and does not write to the store, and the reason is in the MIP-OBJ-42 activation audit record of the hook with `activation_denied`. The evidence is in the `permit-proof=<base64>` push option, at most 4 KiB. With an unknown or repeated push option the whole push is rejected, without consumption (`check_rejected`). The rejecting stderr of the hook is `riftseal: push rejected (<reason>): <detail>`; on CAS `E_CAS_CONFLICT`, the fresh base OID and `retry: human`. | internal rationale; git-push --push-option, githooks (GIT_PUSH_OPTION_COUNT, GIT_PUSH_OPTION_<n>), git-config receive.advertisePushOptions (“False by default”), git-receive-pack GIT_PUSH_CERT_NONCE_STATUS (git 2.50.1 man, measured 2026-11-08) |
| MIP-GIT-3 | MUST | The post-receive hook writes into the consume store only the `state: COMMITTED` result of a successful ref update; the result of a write that fails at the ref update (lock, race) is `state: RECONCILING` (`outcome: UNCERTAIN`) per MIP-GIT-4; among the hook results REJECTED is written only by the pre-receive hook (MIP-GIT-2), and the hook result (COMMITTED or REJECTED) is written by exactly one of the two hooks; the resolution of RECONCILING per MIP-GIT-4 is a separate mutation of the writer of the store (MIP-PROTO-19), with human resolution (MIP-PROTO-13), based on reading back the ref: ref updated → COMMITTED leaf, ref not updated → REJECTED leaf with `reason: cas_conflict` (with the response of MIP-PROTO-14: E_CAS_CONFLICT, the fresh base OID, `retry: allowed \| human`). The writer of the hook results (`pre-receive`, `post-receive`, `resolve`) is in the MIP-OBJ-42 audit record of the hook; the form of the consume record is unchanged. If the post-receive, on reading back the ref, does not see the new tip, the result is RECONCILING (the post-receive does not write REJECTED). On the hosted path (MIP-GIT-17) a single readback of the protected ref after the activating check run is not a CAS verdict: the merge queue merges asynchronously, after every required check is satisfied (measured 2026-11-19), so the consumption point writes COMMITTED (`outcome: TRANSITION_OBSERVED`) only for an observed transition to the merge group head, from the `push` event on the protected ref, from the `merge_group` `destroyed` event with reason `merged` (the ref read at the group head, or with the group head among its ancestors), or from a bounded poll of the ref within an observation window counted from `attempted_at` (the initial readback is the first poll); a group destroyed for any other reason is REJECTED (the activated Permit is single-use and the effect did not happen; the consume record reason is `other`, GitHub's reason is in the log of the consumption point), a ref moved elsewhere without the group head among its ancestors is REJECTED with `reason: cas_conflict`, and an expired observation window is RECONCILING (`outcome: UNCERTAIN`, MIP-GIT-4), never REJECTED (1.2as U-190). | TL; 1.2as U-190; githooks (https://git-scm.com/docs/githooks, “post-receive” section; the page “last updated in 2.54.0”, “2.55.0 → 2.56.0 no changes”, measured 2026-11-10): “The hook executes on the remote repository once after all the proposed ref updates are processed and if at least one ref is updated as the result.”, “It receives one line on standard input for each ref that is successfully updated following the same format as the pre-receive hook.”, “This hook does not affect the outcome of git receive-pack, as it is called after the real work is done.” |
| MIP-GIT-4 | MUST | If the result of the post-receive is missing, `outcome: UNCERTAIN`, `state: RECONCILING`, and the result is decided by reconciliation through reading back the ref; a jti left without a result within the TTL of the Permit after the ATTEMPTED leaf is closed by the writer of the store with a RECONCILING leaf (MIP-PROTO-12), regardless of whether the post-receive did not run or the writing of the result was missed; the resolution is the resolving mutation of MIP-GIT-3. A jti left without a result is closed by the writer of the store with a RECONCILING leaf after the TTL of the Permit; not earlier. | TL; internal rationale |
| MIP-GIT-5 | MUST NOT | The implementation cannot assume that the consume-store write and the ref update are one transaction, and an intermediate crash cannot remain unhandled. | TL |
| MIP-GIT-6 | MUST | The head assertion of the consume store of the hook is attested by the TPM of the server of the hook (MIP-PROTO-19, with the AK registered on the server), and the receipt of the executor carries it; the store of the hosted consumption point (`app`) resides on a server operated by the issuer that has a hardware TPM (MIP-GIT-17). | internal rationale |
| MIP-GIT-7 | MUST | On this path the append-only `refs/heads/coderifts/permits` chain ref (a branch of the Permit repo, 1.2as U-187) is mandatory; the chain is the append-only list of the Permit repo (MIP-GIT-8): every element is a commit whose tree carries the COSE bytes of the Permit (`permit.cose`), the deterministic CBOR of the package (`package.cbor`) and the 40-hex OID of the previous element (`previous`, empty for the first element), and since 1.2as U-199 the jti index of the earlier elements: one entry `index/<jti, 32 lowercase hex>` per earlier element, the deterministic CBOR map {`element` (tstr, the 40-hex OID of the element's commit), `permit_digest` (bstr, 32, the 2.2 `permit-digest` of its Permit)}, written by the next publication on the tree of the head (an element commit cannot name its own OID in its own tree), so the head element is the one element the index does not hold, and the first publication on a chain whose head has no index indexes every earlier element, said in its commit message, up to at most 1000 elements: on a longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index; the single parent of the commit is the previous element, and the 2.2 `package-hash` of the package is the `package_digest` of the Permit; the append is a `force: false` ref update, after the CAS conflict (HTTP 422) of a concurrent publication the element is rebuilt on the new head, at most 5 times; the check searches, by the Permit digest of the PR trailer (MIP-GIT-12), from the head of the chain: the head element, then, since 1.2as U-199, the index entry of the trailer's jti at the head (an entry is believed only with its element: the element carries a Permit with that jti and the entry's `permit_digest`, and it is an ancestor of the head, otherwise a chain error; no entry is not on the chain), and on a chain whose head has no index backwards along `previous`, up to at most 1000 elements, and above that, as well as for a Permit not found on the chain, the check rejects (MIP-OBJ-42 `check_rejected`); the inventory, on every read, walks the new elements of the chain along the `previous` field (`previous` is the single parent of the commit, the three files are present, besides them only the index of 1.2as U-199; on an indexed head every walked element but the head has its index entry at the head, naming its OID and its `permit_digest`, and every entry checked on an earlier read stays, otherwise an integrity error; a head without an index is not checked, and the inventory says the chain is not indexed yet), and an integrity error, the disappearance of the chain ref or a non-fast-forward step of it is `tainted` (MIP-GIT-28). On a self-hosted server the hook searches the chain by the jti of the `CodeRifts-Permit` trailer. | internal rationale |
| MIP-GIT-8 | MUST | The Permit objects and the chain refs live in a separate repo or on a separate remote on which the identity of the sandbox does not even have repo-level read permission, `refs/coderifts/*` does not exist in the working repo, the executor mirror (MIP-GIT-1) is not reachable from the sandbox, and on a self-hosted server `uploadpack.allowTipSHA1InWant`, `uploadpack.allowReachableSHA1InWant` and `uploadpack.allowAnySHA1InWant` are forbidden on the Permit repo; the identity matrix: the identity of the sandbox does not read the Permit repo and holds no standing GitHub credential: it pushes to the work repository only with an installation token of the executor's PR App that the executor issues for one hour over mTLS to an enrolled workload (one of the mandate's `scope.workloads`), narrowed to the work repository; the executor refuses any other workload by name (E_EXECUTOR_REFUSED; 1.2as U-195); the publishing App of the executor (Contents write) writes only the Permit repo and does not reach the working repo, the executor's PR App (Contents write, Pull requests write) writes only the work repository, is never a bypass actor, and does not reach the Permit repository (1.2as U-194), the App of the hosted check only reads the Permit repo (Contents read), and the force-push and deletion prohibition of the chain ref (the ruleset of the Permit repo) is part of the MIP-GIT-18 inventory: in its absence the target is `observe`, and with a `refs/coderifts/*` present in the working repo it is also `observe`. | internal rationale (Permit); gitnamespaces SECURITY; git-config uploadpack.*; GitHub REST matching-refs (measured 2026-11-08); the ruleset of `refs/heads/coderifts/permits` (1.2as U-187); measured only on the mock GitHub (2026-11-13), the live measurement after deployment |
| MIP-GIT-9 | MUST | The Permit binds the SHA-256 (`tree_sha256`, with the 2.2 `tree` prefix) of the canonical tree encoding (path, blob bytes, mode, symlink target, submodule pointer, sorting by path), where the tree encoding is a deterministic CBOR array, per entry [path tstr, mode uint (the numeric value of the git mode: 100644 → 33188 and 100755 → 33261 for a blob, 120000 → 40960 for a symlink, 160000 → 57344 for a submodule; any other mode is an error, and since the tree encoding is a flat path list, there is no directory entry and no 040000 mode), kind tstr (`blob` \| `symlink` \| `submodule`), for a blob the 2.2 `input` digest of the bytes bstr, for a symlink the target tstr, for a submodule the OID bstr], the entries in the byte-lexicographic order of path, and the form of the git tree object is not the tree encoding, the hook and the approver app recompute it, and the git OID is only a CAS locator. | internal rationale (Approval) |
| MIP-GIT-10 | MUST | Two trees with an identical OID and a differing `tree_sha256` mean rejection. | internal rationale (Approval) |
| MIP-GIT-11 | MUST | Only a push can go to the protected branch whose parent list is exactly [the base OID recorded in the Permit], whose tree is the `tree_sha256`, whose `target_scope` matches in the self-hosted fields of MIP-OBJ-40 (`repo_url_hash`, `server_identity_hash`, `ref`), and whose trailer jti points to a valid, not consumed Permit; on the hosted path the parent-list condition applies to the head commit of the PR (its parent list is [`parent_oid`]), the parent list of the merge-result commit is [`parent_oid`, PR head] (with the `merge_method: MERGE` setting of the `merge_queue` rule), and its tree is examined by the check on the merge-result commit per MIP-GIT-17. | internal rationale |
| MIP-GIT-12 | MUST | The activating commit carries the `CodeRifts-Permit: <jti>` and the `CodeRifts-Package: <package-hash>` trailers, on the hosted path the head commit of the PR also the `CodeRifts-Permit-Digest: <the 2.2 `permit-digest` of the Permit, 64 lowercase hex>` trailer (the check searches the Permit on the chain on this basis, MIP-GIT-7); in the trailer the `jti` is 32 lowercase hex characters (the 16 bytes), the `package_digest` is 64 lowercase hex characters (the 32 bytes), and the hook decodes the hex and matches it against the Permit. | internal rationale |
| MIP-GIT-13 | MUST | The CAS applies to the expected old OID (`--force-with-lease=<branch>:<OID>`). On a self-hosted server `receive.denyNonFastForwards = true` and `receive.denyDeletes = true` are mandatory on the working repo (the counterpart of the hosted `non_fast_forward` and `deletion` prohibition of MIP-GIT-18). | internal rationale |
| MIP-GIT-14 | MUST | The switch between the `observe` and `enforce` modes of the hook is a signed configuration change, and the receipt marks it. The switch is the signed hook-config object of the owner (2.1), and the `enforcement` field of the receipt marks it. | internal rationale |
| MIP-GIT-15 | MUST | On hosted git the sandbox pushes the tree and opens the PR with the executor's PR App token, issued to the enrolled workload by the executor for one hour over mTLS; the sandbox holds no standing GitHub credential (the executor's PR App, MIP-GIT-8; 1.2as U-195), the merge condition is a required check bound to the app-id of the independent App, with classic branch protection `enforce_admins` enabled, the required-check ruleset has zero bypass actors with any `bypass_mode` (`always`, `pull_request`, `exempt`), and in enforce mode a merge queue is mandatory on the protected branch (MIP-GIT-17); without it the hosted path is `observe`. | internal rationale |
| MIP-GIT-16 | MUST NOT | The `neutral` conclusion is not sufficient for the merge. | internal rationale |
| MIP-GIT-17 | MUST | On hosted git enforce exists only with a merge queue, for a single-PR merge group, and with a store residing on a server operated by the issuer that has a hardware TPM (MIP-PROTO-19; without a TPM the hosted path is `enforcement: observe`, and `ENFORCE_ACTIVE` is forbidden, MIP-OBJ-41) (only in this way can the tree of the merge result be derived): the required check is mandatory for the `merge_group` event and runs on the merge-result commit, the `merge_group` check consumes, and reruns the full activation check, the `pull_request` check is a reader, and the decision of the reader check does not replace the consuming check (MIP-PROTO-42), the Permit binds the tree of the merge result (`tree_sha256`), on a differing tree (for example the base of the group is not the `parent_oid`) the check fails, it sends the failure, besides the REJECTED `diff_mismatch` leaf, also in a failure report to the issuer (COSE_Sign1 with the registered key of the consumption point; mandatory fields: jti, `parent_oid`, the measured head OID, reason, `iat`, whose value comes from an NTS source; further fields per the 2.1 row: `package_digest`, `parents`, `expected_tree_sha256`, `observed_tree_sha256`, `check_run_id`; the check-run output carries the digest of the report; an unsigned report or one signed with another key has no effect; the issuer files the report alongside the receipt register), the report is terminal (after it the same consumption point cannot consume for the jti), an ATTEMPTED leaf and a failure report for the same jti together, regardless of order, give a single result: until the anchoring the jti is `state: RECONCILING` and the binding is held (the ATTEMPTED leaf is a consumption, MIP-PROTO-42), the issuer revokes on the basis of the report (final rejection), at anchoring compromise (MIP-PROTO-44), and the `writer_epoch` is revoked; with a report without an ATTEMPTED leaf the issuer revokes the jti (final rejection), and the binding is released after the anchoring following the report, if that anchoring shows no ATTEMPTED leaf for the jti, and a new Permit can be requested for the new `parent_oid`, MIP-PROTO-11; the REJECTED leaf and the report together (the failure of the target check) mean revocation, and the binding is held until the expiry of the Permit per the rule of the REJECTED leaf (MIP-OBJ-26) (with `max_entries_to_merge` = 1 and `max_entries_to_build` = 1 a group containing more than one PR does not come into existence, MIP-GIT-18), the check takes the MIP-PROTO-42 evidence from the `Permit-Proof:` trailer of the head commit of the PR (the `merge_group` commit carries no trailer), and without a merge queue, including when the merge queue is switched off midway or with a parameterization allowing more than one PR (per the measurement of the MIP-GIT-18 inventory), the hosted path is `observe` (there is no enforce, an alert goes to the owner), the receipt is at most `proves: decision` (MIP-VER-18), the `outcome` is the observed value (for a combined commit `outcome: TRANSITION_OBSERVED`); the hosted check (`app`) is operated by the issuer, therefore the verification of the owner's signing key performed there is not independent and is not evidence (following the pattern of MIP-DEF-19), and on the hosted path the independent verification of the owner's key belongs to the verifier (MIP-DEF-21). The “anchoring following the report” is the next accepted anchoring of the store of the activated jti; for a jti that was not activated, the next accepted anchoring of any store. The webhook is the primary event source of the hosted consumption point and a poll is its fallback, with no setting that turns it off: at an interval of 300 s by default (no shorter than 60 s) the consumption point lists the open pull requests of the protected branch and the group branches of the merge queue, and on a PR head or a group head that carries no check run of the hosted check it runs the same check as on a delivery (the reading check, the consuming check), at most once per head; a request that fails creates no check run, and the transition of a group stays with the observation of MIP-GIT-3. The consumption point also probes its public webhook URL with an unsigned request (the pass is the runtime's own 401 with a probe echo keyed from the webhook secret) and polls at once after a failed probe; the probe also runs at every Permit issuance. While the probe of the public URL fails, the poll and the probe run at their minimum interval (60 s), so that a Permit issued at the default lifetime (300 s) is consumed before it expires even without any delivery (the PR head and the group head within 120 s of the issuance, plus the checks and the group build); at the first passing probe both return to their configured intervals (1.2as U-189). | internal rationale; 1.2as U-189 |
| MIP-GIT-18 | MUST | The writer inventory records the `bypass_actors` elements of the rulesets with their `bypass_mode` value (`always`, `pull_request`, `exempt`), the explicit bypass of the Actions app, the deploy keys with the `read_only` field (GET /repos/{o}/{r}/keys), the source of the check, the `contents: write` permission of the installed Apps with an organization-level query (GET /orgs/{org}/installations; the installation of another App cannot be queried at repo level, because GET /repos/{owner}/{repo}/installation returns only the calling App's own installation, with a JWT), the collaborators with write permission with the `role_name` and the `permissions` fields (GET /repos/{o}/{r}/collaborators), the teams with write permission with the `permission` field (GET /repos/{o}/{r}/teams; there is no `role_name` there, the `permissions` object is not required), whether on the protected branch the ruleset prohibits force push (`non_fast_forward`) and deletion (`deletion`), whether the merge queue (`merge_queue`) is enabled, and, among its parameters, `max_entries_to_merge` = 1, `max_entries_to_build` = 1 and `merge_method` = MERGE are mandatory for enforce (`grouping_strategy` is then irrelevant), the `writers_outside_executor` counts these too, except the deployment's own Apps (the App of the hosted check, the issuer App, the inventory App, the publishing App of the executor and the executor's PR App, 1.2as U-194) (an App installation with `repository_selection: all` is a writer; one with `selected` is not a writer only when the owner-signed writer baseline records it as not reaching the work repository and its `updated_at` is unchanged (compared as an instant, since GitHub returns the field in the user's time zone to a user token and in UTC to an App token (measured 2026-11-19)); everything else, including a missing baseline, counts as a writer; the writer baseline is the owner's COSE_Sign1 over {`iat`, `work_repository_id`, `chain_repository_id`, `installations`: [{`installation_id`, `app_id`, `app_slug`, `repository_selection`, `updated_at`, `reaches_work_repo`, `reaches_chain_repo`}]}, measured with the owner's own token, 1.2as U-188), and with the absence of the force-push or deletion prohibition, or with any differing `merge_queue` parameter, the target is `observe`. | TL; internal rationale; GitHub REST docs (measured 2026-11-07); response of GET /repos/{owner}/{repo}/teams: “`permission`: required, string”, “`permissions`: object”, there is no `role_name`; response of GET /repos/{owner}/{repo}/collaborators: “`role_name`: required, string”, “`permissions`: object” (measured 2026-11-08) |
| MIP-GIT-19 | MUST | The inventory is a separate GitHub App installation: for listing and getting the rulesets (GET /repos/{o}/{r}/rulesets, GET /repos/{o}/{r}/rulesets/{id}) with Metadata (read), for the visibility of `bypass_actors` and for getting GET /repos/{o}/{r}/rulesets/{id}/history with Administration (repository, write) permission, without content write, never a bypass actor, it reads the inherited organization rulesets with the `includes_parents=true` query, for their `bypass_actors` and history (GET /orgs/{org}/rulesets/{id}/history) with Administration (organization, write) permission, for querying the installed Apps and for the audit log (MIP-GIT-29) with Administration (organization, read) permission, for the compare API (MIP-GIT-29) with Contents (read) permission, which also appears among the permissions of the issuer App (MIP-GIT-28), its private key lives in an HSM or an OS keystore, or, in the solo profile (MIP-SOLO-8), in a file whose placement and permissions the deployment check measures (outside the working directories of the agent and the executor, mode 0600, owned by the user of the issuer process), and with any permission missing the result of the inventory is `unknown`. | 1.2as U-178; TL; docs.github.com REST rulesets: the GET is Metadata read, `bypass_actors` is visible only with write permission on the ruleset, create/update/delete and the history GET are Administration write, the org ruleset history is Administration (organization, write); installations and deploy keys docs (measured 2026-11-08) |
| MIP-GIT-20 | MUST NOT | With a missing permission the inventory cannot report zero bypass. | TL |
| MIP-GIT-21 | MUST | Bypass detection based on the `protected_branch.policy_override` and `git.push` audit events is supplementary, not sufficient, because with `bypass_mode: exempt` there is no bypass audit entry. | TL; internal rationale; GitHub rulesets docs (measured 2026-11-08) |
| MIP-GIT-22 | MUST | With a new writer appearing after the inventory (T58) the target enters the `writes_suspended` state: the issuer issues no new Permit (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`), and the state is cleared only by the signed re-attestation of the owner; audit-based detection is supplementary to this, not sufficient. | TL; internal rationale |
| MIP-GIT-23 | MUST | The `observe` mode of the hook or of the required check can be enabled only with `writers_outside_executor` = 0; excluded from the count is the owner identity assigned to the `owner`-role credential of the mandate (MIP-OBJ-19) and identified by name in the inventory, and this one identity too only without `bypass_actors`. The count is taken again at the moment of consumption: in `observe` a consumption with `writers_outside_executor` > 0 is rejected, naming the writers (E_INVENTORY_WRITERS), and nothing is consumed; with an attesting store the consumption goes on and the receipt keeps `ENFORCE_ACTIVE`; either way the receipt carries `INVENTORY_CLEAN` only with a clean inventory at issuance and at consumption and `writers_outside_executor` = 0 at consumption (1.2as U-194). | internal rationale (step (b) of the observation phase); 1.2as U-194 |
| MIP-GIT-24 | MUST | On hosted git the `observe` → `enforce` switch is a configuration change signed by the owner. | internal rationale (after the measurement of the observation phase) |
| MIP-GIT-25 | MUST | When issuing the countersignature the issuer itself fetches the ref, the OID written into the receipt gets the `issuer_verified` marking (in the `issuer_verified` field of the countersignature, in the field-path array, 2.1, MIP-VER-23; MIP-DEF-18), the pairing is the issuer's own fetch on the first-parent chain of the ref (the head commit of the PR is not a member of the protected branch), this is a server statement, and it does not protect against the compromise of the server. | internal rationale; “trusted resource server”: MIP-DEF-18 |
| MIP-GIT-26 | MUST | The value of the `enforcement` field is from the enum of MIP-OBJ-23: `server_hook`, `required_check_post`, `broker`, `db_adapter` or `observe`. | internal rationale |
| MIP-GIT-27 | MUST | On hosted git (enforce only with a merge queue, MIP-GIT-17) the MIP-PROTO-42 activation evidence (COSE_Sign1, -19 or -9) is in base64, at most 4 KiB long, in the `Permit-Proof:` trailer of the head commit of the PR (git-interpret-trailers: the key consists of ASCII alphanumeric characters and hyphens, followed by a colon, with an empty line before the trailer block), the nonce field of the tuple is `parent_oid ‖ tree_oid` (the concatenation of the two raw 20-byte OIDs, 2.2 exceptions) (the own OID of the head commit cannot be in the tuple because of the trailer), the required check verifies the evidence, and without a trailer or with a faulty trailer the check fails; the Permit is requested by the executor before the PR under its own SPIFFE ID (the `scope.workloads` of the mandate contains the ID of both the executor and the hosted check, MIP-DEF-21), the executor writes the trailers into the head commit of the PR, and the check only verifies. | TL; internal rationale; git-interpret-trailers 2.56.0 (“The key consists of ASCII alphanumeric characters and hyphens (-).”, measured 2026-11-08); the signed-commit requirement was removed |
| MIP-GIT-28 | MUST | The inventory rereads before every consumption, the source of change detection is the GET /repos/{o}/{r}/rulesets/{id}/history endpoint (with the Administration write permission of the inventory App) and the `repository_ruleset.*` events, with a `repository_ruleset.*` or `protected_branch.*` event since the last inventory the inventory is `unknown` until the reread (with a non-`clean` inventory at consumption the receipt is `enforcement: observe`, and `ENFORCE_ACTIVE` stands only with clean/clean, MIP-OBJ-23, MIP-OBJ-41), and any ruleset mutation whose actor is the installation of the issuer App or of the inventory App makes the inventory `tainted` (the source of the detection is the history diff of the OTHER App): there is no enforce, no new Permit can be issued for the target, and it is not restored without the signed re-attestation of the owner; the primary source of `tainted` is the diff of consecutive ruleset snapshots, together with `bypass_actors`, of the issuer's own App installation that is independent of the inventory (issuer App: Administration (repository, write), used only for reading, with a separate key, and for the history of the inherited organization rulesets Administration (organization, write), also used only for reading), the history reading of the inventory App is supplementary, the inventory App and the issuer App check each other, a discrepancy not reported by one of them is `tainted`, the issuer App also diffs the MIP-GIT-18 writer list (collaborators: GET /repos/{o}/{r}/collaborators, Metadata read; deploy keys: GET /repos/{o}/{r}/keys, Administration read; `contents: write` Apps: GET /orgs/{org}/installations, Administration (organization) read; teams: GET /repos/{owner}/{repo}/teams, Repository Administration read), and a discrepancy is `tainted`, with either of them dropping out the inventory is `unknown`, the webhook is only secondary, and a delivery failure does not relax the inventory. | TL; docs.github.com REST ruleset history, repository_ruleset webhook; permissions-required-for-github-apps: GET /repos/{owner}/{repo}/keys Administration read, GET /repos/{owner}/{repo}/collaborators Metadata read, GET /orgs/{org}/installations Administration (organization) read (measured 2026-11-08); the history `actor` for an App installation (`type: Integration`, `id`: app_id) and the webhook `sender` (`<slug>[bot]`); measured only on the mock GitHub (2026-11-13), the live measurement after deployment |
| MIP-GIT-29 | MUST | The issuer performs a post-merge reconciliation: every new commit of the protected branch has a receipt, the pairing key is the commit OID (the `new_tip_oid` of the receipt; for an observe receipt, where the `new_tip_oid` is null, the issuer's own fetch: the commit on the first-parent chain that is built on the `parent_oid` measured at the activation of the Permit and has the tree `tree_oid`, MIP-GIT-25) on the first-parent chain: from the last reconciled head to the head every member of the first-parent chain is a receipted commit, every other commit is an ancestor of the second parent of a receipted merge, and what is neither is without a receipt; without a paging parameter (`per_page`, `page`) the compare API returns at most 250 commits, therefore it is to be read with `per_page`/`page` paging (the documented path for a large comparison), and if the `total_commits` is greater than the returned count, via the Commit List API (`sha=head`) backwards to the last reconciled head, up to the limit of the policy, above that `unknown`, and an `unknown` result is not a verified interval (alert, the target is `observe`, no new Permit can be issued); the primary source is the compare API (`base…head`, with full paging) for the commits between two reconciliations, with the issuer's own identity, with the ruleset prohibition of force push and deletion on the protected branch (MIP-GIT-18 `non_fast_forward` and `deletion`; in their absence the target is `observe`, MIP-DIV-10); on a GitHub Enterprise Cloud organization a supplementary source is GET /orgs/{org}/audit-log (`include=git`), which the inventory App reads with an installation access token, with "Administration" organization permissions (read) (the organization owner condition applies to the user token; GET /enterprises/{enterprise}/audit-log is not applicable, because it can be called only with an OAuth app token or a classic PAT), on other organizations there is no audit log, and there the source is the compare API with full paging and the `non_fast_forward` and `deletion` ruleset prohibition, the `push` webhook is secondary, the computation of the reconciliation is performed by the issuer; if between two reconciliations the ruleset history shows the switched-off state of `non_fast_forward` or of `deletion`, or the `disabled` state of the ruleset, the interval is not verified: alert, the target is `observe`; with a commit without a receipt an alert goes to the owner, and no new Permit can be issued for the target and none can be activated until the commit gets a subsequent, human-approved receipt (a receipt paired by the issuer whose Permit is `approvals_satisfied`), or it is revoked (the commit is not reachable from the tip of the protected branch); there is no other resolution. | TL; internal rationale; GitHub REST compare API (“the returned list is limited to 250 commits” without paging; `total_commits` in the response); GHEC REST: GET /orgs/{org}/audit-log — “GitHub App installation access tokens”, “"Administration" organization permissions (read)”; GET /enterprises/{enterprise}/audit-log — “To use this API, you must use an OAuth app token or a personal access token (classic).” (measured 2026-11-08); GitHub REST “Compare two commits” (https://docs.github.com/en/rest/commits/commits#compare-two-commits): “When calling this endpoint without any paging parameter (per_page or page), the returned list is limited to 250 commits, and the last commit in the list is the most recent of the entire comparison.”, “To process a response with a large number of commits, use a query parameter (per_page or page) to paginate the results.”; at the “List commits on a pull request” endpoint (https://docs.github.com/en/rest/pulls/pulls#list-commits-on-a-pull-request): “Lists a maximum of 250 commits for a pull request. To receive a complete commit list for pull requests with more than 250 commits, use the List commits endpoint.” (measured 2026-11-08); the paged compare response shorter than `total_commits` (MIP-CONF-628); measured only on the mock GitHub (2026-11-13), the live measurement after deployment |

Implementation note (not a rule; 1.2ap U-108): the hook process talks to the long-running hook service of the server over a local channel; the permission of the channel is a deployment condition.

## 7. MCP — MCP and HTTP broker

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-MCP-1 | MUST | Every network effect goes through the broker, and the broker substitutes the secret. | internal rationale |
| MIP-MCP-2 | MUST NOT | None of the network layers (HTTP client, proxy, SDK, broker) retries automatically. | TL |
| MIP-MCP-3 | MUST | Where the provider accepts an idempotency key, the value of the key is `hex(SHA-256(prefix ‖ package_digest ‖ binding_index))`, where the prefix is the UTF-8 bytes of the own domain prefix per MIP-WIRE-13, the `package_digest` is the raw 32 bytes, the `binding_index` is a 4-byte big-endian integer (the index in the binding list of the package, MIP-PROTO-13), the hex stands only at the output, on HTTP the key travels in the `Idempotency-Key` header, every Permit issued for the same binding yields the same key, and the key lives until the documented dedup window of the provider (this is the reconciliation window), which the policy names. The dedup window is the `dedup_window` value of the policy (integer seconds), which applies to every provider; the documented value of the provider is the policy author's source, the version or date is in the `note` field of the policy. | TL; draft-ietf-httpapi-idempotency-key-header-08 (2026-10-22; UUID recommendation, the 64-hex-character value deviates from it but is within Stripe's 255-character limit); dedup window example: Stripe ≥ 24 hours (measured 2026-11-08) |
| MIP-MCP-4 | MUST | The effect annotations of the tool schema (for example `readOnlyHint`) are inputs only, the classification comes from the three tables of the policy. | internal rationale; TL |
| MIP-MCP-5 | MUST | After a lost response, `outcome: UNCERTAIN`, `state: RECONCILING`, and reconciliation comes before a retry. | TL; internal rationale |
| MIP-MCP-6 | MUST | For a held request, the response on HTTP is 202 Accepted, a `CodeRifts-Held: <id>` header and `{held: true, id, effect_after: "stage_commit", body_available: false}`, on MCP a JSON-RPC result with an explicit `held` marker. The held MCP response's `result` is {`held` true, `id`, `effect_after`, `body_available` false}. | internal rationale; MCP specification 2026-07-28 (JSON-RPC `tools/call`, the fields of `params` are `name` and `arguments`) (measured 2026-11-08) |
| MIP-MCP-7 | MUST NOT | A held write returns no fabricated content, shadow state or placeholder identifier. | internal rationale |
| MIP-MCP-8 | MUST | Whatever is not in the three tables is held, regardless of the method. | internal rationale |
| MIP-MCP-9 | MUST | Every name resolution happens at the intermediary, only for an allowlisted host, a redirect is not followed, and the connection is bound to the validated IP. | internal rationale |
| MIP-MCP-10 | MUST | The `Set-Cookie`, the declared secret headers and the `secret: true` fields become handles. | internal rationale |
| MIP-MCP-11 | MUST NOT | On the host of the `inference_allowlist`, file upload, vector store, batch, fine-tuning and `store: true` are not permitted. | internal rationale |
| MIP-MCP-12 | MUST | The byte count and hash of every inference call are logged, and they enter the receipt in aggregate. The per-call byte count and hash are in the broker's log; the receipt's `inference_egress_summary` is {`allowed`, `blocked`, `allowlist_digest`}. | internal rationale |
| MIP-MCP-13 | MUST | Before substitution, the broker verifies the Permit's signature, aud, jti, digest and the MIP-PROTO-42 activation evidence. | internal rationale |
| MIP-MCP-14 | MUST NOT | A handle cannot be substituted into a file or into git. | internal rationale |
| MIP-MCP-15 | MUST | For reads too, a fixed URL template and schema-conformant parameter validation apply, a free-text string only in a field opened by name, with a length limit. | internal rationale |
| MIP-MCP-16 | MUST | On HTTP, “unchanged target” can be claimed only for an `atomic_on_write` target, elsewhere there is a durable outbox, single dispatch and read-back from the provider. | internal rationale |
| MIP-MCP-17 | MUST | The bypass probe runs separately, in an instance with the same ceiling profile as the live one, with an instance-bound probe token, and reaching the decoy suspends the live writes. | internal rationale |
| MIP-MCP-18 | MUST | A CI run with a secret can start only with the CI's own OIDC token bound into the Permit. | internal rationale |
| MIP-MCP-19 | SHOULD | The broker requests a short-lived credential bound to the Permit and narrowed to the scope of the package, and where the target does not provide this, the passport names the durable secret. | internal rationale |
| MIP-MCP-20 | MUST | An inference call can go out only to a provider, region, model, method and route template according to the policy allowlist, within the declared byte budget, otherwise it is held. | internal rationale; TL |
| MIP-MCP-21 | MUST | The probe token carries its own type, and the live executor does not accept a probe token. | internal rationale; TL |

## 8. DB

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-DB-1 | MUST | The DB target is PostgreSQL (the functions and parameters of the DB rules refer to it); the precondition of the (b′) path is the same role and session settings on the probe source and live, the transactional environment, and the locked or versioned base state. The probe source is identical to the clone of MIP-DB-13: a separate database with the same role; without a transactional environment there is no write (MIP-DB-2). | TL; internal rationale; 1.2aq U-134 |
| MIP-DB-2 | MUST | If the preconditions of (b′) are not met, the path is not supported, it automatically becomes (c), and the receipt is `proves: request`; the (c) path also writes only in an open transaction, touching a table outside the list is `state: REJECTED`, `reason: diff_mismatch` there as well (MIP-OBJ-40), and in a non-transactional environment there is no write (E_DB_NO_TRANSACTION). | internal rationale; 1.2aq U-128 |
| MIP-DB-3 | MUST | The executor is the owner of the transaction (own session, not behind a pool or proxy). Pooler detection: the pid of the startup BackendKeyData and two consecutive `pg_backend_pid()` match (this is how a transaction-mode pooler shows; the session-mode pooler per MIP-DB-16). | internal rationale; 1.2aq U-130 |
| MIP-DB-4 | MUST | The approved SQL runs in an open transaction, the executor compares the row diff via RETURNING or an in-transaction read-back without the generated columns, and commits only on a match, otherwise rollback and `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-26). The read-back covers the full content of the approved tables (without the generated columns), and the diff is, per table, the sorted multiset of the deleted and of the inserted rows. | internal rationale; 1.2aq U-131 |
| MIP-DB-5 | MUST | The isolation level is SERIALIZABLE, or a row lock: an explicit `SELECT … FOR UPDATE` of the approved base rows; the versioned base state (version-column CAS, MIP-DB-1) is not by itself a row lock. | internal rationale; 1.2aq U-129 |
| MIP-DB-6 | MUST | Only DML declared as deterministic can run, without DDL, with a separate role without the `EXECUTE` privilege and with `statement_timeout`. The role without the `EXECUTE` privilege has EXECUTE privilege on no routine of any non-system schema (not `pg_catalog`, `information_schema`, `pg_*`) (function and procedure, including the extension functions installed into `public`; per `has_function_privilege`). | internal rationale; 1.2aq U-125 |
| MIP-DB-7 | MUST NOT | Forbidden: `now()` and its family (`current_timestamp`, `current_time`, `current_date`, `localtimestamp`, `localtime`, `statement_timestamp()`, `transaction_timestamp()`, `clock_timestamp()`, `timeofday()`), `random()`, `gen_random_uuid()`, `uuidv4()`, `uuidv7()`, `uuid_generate_v4()`, `pg_notify`, `dblink`, `COPY … PROGRAM`, data-modifying CTE, `FOR UPDATE SKIP LOCKED`, volatile function in a subquery, every function with an undeclared side effect or volatile function (sequence consumption declared per MIP-DB-10, `nextval`, is an exception), trigger, `ON CONFLICT`, `MERGE`, stored procedure, RLS and session variable. For an overloaded function name, any volatile or procedure variant (`pg_proc.provolatile = v`, `prokind = p`) makes it forbidden. | internal rationale; PostgreSQL 18 (measured 2026-11-09): https://www.postgresql.org/docs/current/functions-uuid.html (9.14): “gen_random_uuid ( ) → uuid uuidv4 ( ) → uuid Generates a version 4 (random) UUID”, “uuidv7 ( [ shift interval ] ) → uuid Generates a version 7 (time-ordered) UUID.”, “The uuid-ossp module provides additional functions that implement other standard algorithms for generating UUIDs.”; https://www.postgresql.org/docs/current/uuid-ossp.html (F.49): “uuid_generate_v4 () → uuid Generates a version 4 UUID, which is derived entirely from random numbers.”; 1.2aq U-126, U-127 |
| MIP-DB-8 | MUST | The conformance step decides from the catalog, with at least these columns: `pg_proc.provolatile`, `pg_proc.prokind`, `pg_attrdef.adbin`, `pg_trigger.tgfoid`, `pg_class.relrowsecurity`, `pg_policy`, `pg_sequence`, `pg_index.indisunique`. | TL; internal rationale; PostgreSQL 18 (measured 2026-11-09): https://www.postgresql.org/docs/current/catalog-pg-proc.html (52.39): “provolatile char provolatile tells whether the function's result depends only on its input arguments, or is affected by outside factors.”, “prokind char f for a normal function, p for a procedure, a for an aggregate function, or w for a window function”; https://www.postgresql.org/docs/current/catalog-pg-attrdef.html (52.6): “adbin pg_node_tree The column default or generation expression”; https://www.postgresql.org/docs/current/catalog-pg-trigger.html (52.58): “tgfoid oid (references pg_proc.oid) The function to be called”; https://www.postgresql.org/docs/current/catalog-pg-class.html (52.11): “relrowsecurity bool True if table has row-level security enabled”; https://www.postgresql.org/docs/current/catalog-pg-policy.html (52.38): “The catalog pg_policy stores row-level security policies for tables.”; https://www.postgresql.org/docs/current/catalog-pg-sequence.html (52.47): “The catalog pg_sequence contains information about sequences.”; https://www.postgresql.org/docs/current/catalog-pg-index.html (52.26): “indisunique bool If true, this is a unique index” |
| MIP-DB-9 | MUST | The passport's “deterministic” label is a promise, and the runtime comparison is mandatory regardless of it. | TL; internal rationale |
| MIP-DB-10 | MUST | Sequence consumption is a declared, approved side effect in the package, and it is bound to the receipt through the package: the declared sequence is in the binding material, which the receipt's `package_digest` binds, and with an undeclared consumption measured in the probe the package is not SEALED. | internal rationale; 1.2aq U-133 |
| MIP-DB-11 | MUST | The compared diff is the full transactional effect on every affected table, including the cascades. The affected tables come from the actual writes of the transaction: the increment of the counters of `pg_stat_xact_user_tables` (`n_tup_ins + n_tup_upd + n_tup_del`) relative to the baseline taken after BEGIN (the view can also show the counts of earlier, not yet flushed transactions). | internal rationale; 1.2aq U-124 |
| MIP-DB-12 | MUST | The (b′) path yields `proves: resource_transition` only if the DB server is trusted (with a signed statement per MIP-DEF-18) and the transport identity is verified per MIP-DB-15; both are required, otherwise `proves: request` (this untrusted branch applies only to a pinned server without a signed statement, there is no write to a server without a pin), and the `outcome` is the observation (MIP-OBJ-39). On a PostgreSQL target without a MIP-DEF-18 source the ceiling is `request`; MIP-CONF-108 is `pending` as long as the source of the trusted statement on the DB target is not fixed. | internal rationale; “trusted resource server”: MIP-DEF-18; 1.2aq U-137 |
| MIP-DB-13 | MUST | The INSERT logical intent is without the generated columns, and the generated values obtained on the clone do not go into the package. Generated column: the GENERATED (`attgenerated`) and the IDENTITY (`attidentity`) column; a column with a `nextval` default (serial) is sequence consumption (MIP-DB-10). | internal rationale; 1.2aq U-132 |
| MIP-DB-14 | MUST | Before consumption, the DB adapter verifies the MIP-PROTO-42 activation evidence, and with a foreign `cnf` key it does not consume. With a foreign `cnf` key the code is E_EVIDENCE_CNF. | TL; 1.2aq U-156 |
| MIP-DB-15 | MUST | The DB adapter connects to the server with TLS: SSLRequest, TLS on the server's exactly one-byte `S` response (at least TLS 1.2, without renegotiation; with an `N`, other or multi-byte response there is no connection), per `sslmode=verify-full` (certificate chain to the deployment CA, and host name), and the SHA-256 of the server's SPKI is the pin recorded in the `db_servers` entry of the issuer's policy ({`dsn_hash`, `spki_sha256`, `ca_digest` optional}; the SPKI pin is mandatory, the `ca_digest` is the 2.2 `input` digest of the DER of the deployment CA certificate); the executor's deployment configuration mirrors the pin at most in the same way; on a mismatch (E_DB_PIN_MISMATCH), for a server without a pin (E_DB_UNPINNED) and on any TLS deviation (E_DB_TRANSPORT) the connection is aborted before startup, and there is no write; this is the transport identity, trust (MIP-DEF-18 signed statement) is independent of it, and `proves: resource_transition` requires both (MIP-DB-12). | TL; MIP-DEF-18; PostgreSQL libpq sslmode (measured 2026-11-08); 1.2aq U-135, U-136, U-138, U-139, U-156 |
| MIP-DB-16 | MUST | A DB target behind a session-mode pooler (which preserves the pid match) is not supported; this is a deployment obligation, the measurement of MIP-DB-3 catches the transaction-mode pooler. | TL; deployment obligation (1.2aq U-130) |

## 9. UI — interactive and browser

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-UI-1 | MUST | In interactive mode an automatic Permit (`decision: auto` in the receipt) is given only to a pattern that is recorded by name in the mandate, is idempotent, is `reversibility: exact` and is renderable with an F2 translator, and a pattern falling to F1 requests human approval. | internal rationale |
| MIP-UI-2 | MUST | Every interactive request is a separate binding, a separate Permit and a separate receipt, the `proves` per the proves–outcome table (MIP-VER-16) (on a trusted atomic target `proves: resource_transition`, on an untrusted atomic target `proves: request`), the `outcome` the observed value (MIP-OBJ-39), with per-pattern and per-task count and time budgets, the idempotency key in the consume store. | internal rationale |
| MIP-UI-3 | MUST NOT | For a browser agent, payment, a state-creating form, upload and login do not get an automatic Permit. | TL |
| MIP-UI-4 | MUST | A comment can go out only with a by-name mandate, and the `outcome` of the receipt is set per the proves–outcome table (MIP-VER-16) (MIP-UI-2). The “by-name mandate” is the `scope.auto_permit_allowlist` entry of the mandate. | TL |
| MIP-UI-5 | MUST | Payment with `native_stage` is two packages, with two Permits, with a stage boundary between them; otherwise it is not supported. | TL |
| MIP-UI-6 | MAY | The implementation can provide a synchronous-waiting held variant that holds the request until the decision. | TL |
| MIP-UI-7 | MUST NOT | The synchronous-waiting held variant does not give fabricated content. | TL; internal rationale |
| MIP-UI-8 | MUST | A package is mandatory for a state-modifying chain. | internal rationale |

## 10. SOLO

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-SOLO-1 | MUST | The attestation allow list (below) applies to the authenticator of the owner's revocation object (MIP-OBJ-27) regardless of profile; in the solo profile the substitute for the two-person rule is a hardware security key with a separate PIN (the CTAP2 clientPIN or built-in user verification, attested by the UV bit of the assertion, MIP-SOLO-10), whose registration takes place with `direct` or `enterprise` attestation conveyance, the attestation format is only `packed` (CTAP2; allow list), the type (FIDO Registry §3.7, MDS3 type names) is `basic_full` or `attca`, which are the Basic and the AttCA type, respectively, of WebAuthn L3 §6.5.3, every other format (among them `fido-u2f`, in whose assertion the UV bit is always 0, `apple`, `android-key`, `android-safetynet`, `tpm`, `none` and `compound`) is rejected, `anonca` (WebAuthn §6.5.3 AnonCA) is excluded, `basic_surrogate` and `none` are rejected, `ecdaa` is not supported, the root of the attestation chain comes from the `attestationRootCertificates` field of the FIDO MDS3 BLOB, the AAGUID counts only with verified attestation, the `key_class` is recorded at registration in the credential entry (MIP-OBJ-19) of the mandate signed by the owner (MIP-DEF-21), and the assertion points to this entry via the `credential_id`. | TL; internal rationale (Mandate); WebAuthn L3 (2026-08-25) §8.4 (android-key: Basic), §8.8 (apple: Anonymization CA, Apple devices); IANA WebAuthn attestation statement format registry; FIDO Registry of Predefined Values v2.2-ps-20220523 URL (the body identifies itself as v2.1-ps-20220523) §3.7; FIDO MDS3 (https://mds3.fidoalliance.org/, monthly update) (measured 2026-11-08); WebAuthn L3 W3C Recommendation 2026-08-25 (https://www.w3.org/TR/webauthn-3/) §8.4: “When the authenticator in question is a platform authenticator on the Android "N" or later platform, the attestation statement is based on the Android key attestation.”, “Attestation statement format identifier android-key Attestation types supported Basic”; §8.5: “When the authenticator is a platform authenticator on certain Android platforms, the attestation statement may be based on the SafetyNet API.”, “Attestation types supported Basic”; §8.8: “This attestation statement format is exclusively used by Apple for certain types of Apple devices that support WebAuthn.”, “Attestation types supported Anonymization CA” (measured 2026-11-08); §8.2: “Attestation statement format identifier packed Attestation types supported Basic, Self, AttCA”; §8.3: “This attestation statement format is generally used by authenticators that use a Trusted Platform Module as their cryptographic engine.”, “Attestation statement format identifier tpm Attestation types supported AttCA”; §8.6: “Attestation statement format identifier fido-u2f Attestation types supported Basic, AttCA”; §8.9: “Attestation statement format identifier compound Attestation types supported Any.” (https://www.w3.org/TR/webauthn-3/, measured 2026-11-08); https://www.w3.org/TR/webauthn-3/ (W3C Recommendation, 25 August 2026, measured 2026-11-09): §6.1.2 FIDO U2F Signature Format Compatibility: “In this authenticator data structure, the rpIdHash is the FIDO U2F application parameter, all flags except UP are always zero, and the attestedCredentialData and extensions are never present.”; §6.5.3 Attestation Types: “Basic Attestation (Basic)”, “Attestation CA (AttCA)”, “Anonymization CA (AnonCA)” |
| MIP-SOLO-2 | MUST NOT | The substitute key cannot be on the machine on which the agent or the executor runs; this is a deployment obligation, its measurement is not a CONF row. | TL; deployment obligation (1.2aq U-165) |
| MIP-SOLO-3 | MUST NOT | In the solo profile the assertion of a backup-eligible (authenticator data BE bit, bit 3 = 1, i.e. syncable) credential is not accepted. | TL; WebAuthn L3, https://www.w3.org/TR/webauthn-3/ §6.1 Authenticator Data (measured 2026-11-10): “Bit 3: Backup Eligibility (BE). 1 means the public key credential source is backup eligible.”, “Bit 4: Backup State (BS). 1 means the public key credential source is currently backed up.” (BS is the current backup state, BE is the backup eligibility) |
| MIP-SOLO-4 | MUST | The second device itself renders the summary (package hash and F-diff), and the signature binds this rendering. | TL; internal rationale |
| MIP-SOLO-5 | MUST | In the solo profile revocation and break-glass take effect with a time lock, delayed, and the 15 minutes of break-glass count from the expiry of the time lock. | internal rationale (Mandate) |
| MIP-SOLO-6 | MUST | In the solo profile a sampled post-verification runs with a sampling rate recorded in the policy of at least 1 % and with at least one record every 7 days, the owner performs it, and the record is signed with the owner signing key (MIP-DEF-21); the fields of the record: `iat` (6), `period_start` and `period_end` (the examined period, uint, integer seconds), `sampling_rate` (the `sampling_rate` of the policy, tstr in decimal form) and `samples` ([{`package_digest` bstr, `receipt_core_digest` bstr, `result` tstr ∈ {`consistent`, `inconsistent`}}]). | internal rationale |
| MIP-SOLO-7 | MUST | The template contains a pre-signed continuation mandate whose parameter is the number of the PR. | internal rationale (Mandate) |
| MIP-SOLO-8 | MUST | In the rows of the exception table (key ceremony, four eyes, M-of-N, the two keys of break-glass) the substitute is the second hardware key, the time lock and the sampled post-verification, and the receipt names the solo profile and the substitute used in the `solo` field ({`profile`: `solo`, `substitutes` ⊆ {`second_hardware_key`, `timelock`, `sampling`}, `credential_id`}, 2.1), which the verifier puts into the `solo` field of the 5.1 output; the profile (`team` \| `solo`) is deployment data of the issuer, and the `solo` field is present only in the solo profile. The issuer gives the descriptor in the 200 response of `POST /v1/permit`, outside the signed Permit, in an optional, informative `solo` field (only in the solo profile), and the executor copies it from there into the receipt; `solo` is not a verdict basis, its source is the deployment configuration of the issuer, and the schema of the Permit does not change. | internal rationale (Mandate); 1.2aq U-149, U-164 |
| MIP-SOLO-9 | MUST | The approver device is not the agent's session, the WebAuthn RP is the approver app's own domain, and there is no e-mail OTP. The issuer measures the `rpIdHash` of the assertion and the `clientDataJSON.origin` against the deployment RP ID and origin (`approval_origin`) of the approver app; on a mismatch it rejects (E_RP_ID, E_ORIGIN). In the solo profile `approval_origin` is mandatory deployment data (2.1, the deployment data of the issuer): if it is absent the issuer does not start (E_APPROVAL_ORIGIN), and it does not skip the check; in the team profile, with a given `approval_origin`, it measures in the same way, and giving it is SHOULD. The given value is an `https://` origin (without path and query), otherwise the issuer does not start (E_APPROVAL_ORIGIN). | internal rationale (Mandate, Approval); 1.2aq U-147, U-166 |
| MIP-SOLO-10 | MUST | In the solo profile the UV bit (bit 2) of the assertion's authenticator data = 1 (an authenticator of the `fido-u2f` format cannot provide this, WebAuthn L3 §6.1.2, therefore it cannot be registered, MIP-SOLO-1). | TL; WebAuthn L3 (measured 2026-11-08) |
| MIP-SOLO-11 | MUST | The approver app runs outside the agent's session (a separate device or browser profile, with its own RP domain), so the agent's session cannot create the assertion; this is a deployment obligation, its measurement is not a CONF row. | internal rationale (Approval); deployment obligation (1.2aq U-166) |

## 11. XLT — translators

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-XLT-1 | MUST | The translator is a signed, deterministic, pure function: `render(package_slice) → {summary, sections, warnings, unrendered}`. | internal rationale |
| MIP-XLT-2 | MUST | F2 falls back to F1 with a non-empty `unrendered`, with a non-empty `unrendered` in F1 the package is not approvable, F1 can be signed only with human approval, and F0 cannot be signed. The F2 → F1 fallback is rendering only; with `unrendered` elements of the fallen-back binding the package is not approvable, and a new package fully renderable in F1 is required. | internal rationale |
| MIP-XLT-3 | MUST | Goes into `unrendered`: oneOf without a discriminator, `additionalProperties: true`, incomplete mapping, recursive schema, distinguishing a nullable field from an absent field, JSON embedded in base64, binary body, unless the hash of the rendered file matches, and multipart body, unless every part of it has a rendered hash match (MIP-XLT-6). | TL |
| MIP-XLT-4 | MUST | F1 marks the chosen branch of the oneOf. | TL |
| MIP-XLT-5 | MUST | F1 displays control characters escaped. | TL |
| MIP-XLT-6 | MUST | A binary body without a match of the rendered file's hash is F0 (cannot be signed); with a hash match F1, only with human approval; a multipart body with a per-part rendered hash match F1, otherwise `unrendered`. | TL |
| MIP-XLT-7 | MUST | The conformance of the sentence↔hunk translator is a structural check: every sentence points to an existing hunk, and a sentence points to every hunk. | TL |
| MIP-XLT-8 | MUST | The schema register is pinned. | TL |
| MIP-XLT-9 | MUST | The translator hash is in the policy or in the mandate (MIP-DEF-21), a new translator comes only with the owner's signature (with the MIP-DEF-21 signing key), and it cannot remove a risk marking. The translator hash is the 2.2 `input` digest of the array ['riftseal-xlt', kind, version, F class, the SHA-256 of the module's source]. | internal rationale |
| MIP-XLT-10 | MUST | The device recomputes the rendering from the canonical bytes with the same translator, and on a mismatch there is no assertion; at Permit issuance the issuer matches the `display_digest` of the approver content in the same way against the hash of the rendering recomputed from the canonical bytes (MIP-VER-28). The issuer recomputes the rendering from the material of the binding; the source of the material is the configured material source of the issuer (the Permit request does not carry it). | internal rationale |
| MIP-XLT-11 | MUST | The first line of the rendering is the blast radius computed by the TCB, never the agent's text. | internal rationale |
| MIP-XLT-12 | MUST | Mandatory translators: file diff, git, dependency translator, schema-driven HTTP API, SQL. | internal rationale |
| MIP-XLT-13 | MUST NOT | Third-party translator code (WASM) cannot run. | internal rationale |
| MIP-XLT-15 | MAY | A translator MAY be closed-source and natively installed; conformance of a translator is given by the owner signature and hash pin (MIP-XLT-9), determinism (MIP-XLT-1) and the digest in the package translators list (MIP-XLT-10); MIP-XLT-13 forbids third-party translator code executed as WASM, not a natively installed, owner-signed translator. The hash pin is measured by the consumption point over the bytes of the installed translator module at load (the same measurement as for the built-in translators); a hash declared by the translator itself is not accepted. The consumption point loads the translator from the measured module and uses the render function that module exports; a render function supplied apart from the measured module is not accepted. | 1.2as U-172, U-174, U-176 |
| MIP-XLT-14 | MUST | Hidden Unicode, binary, huge file, symlink, file mode, submodule and LFS appear visibly in the file diff. | internal rationale |

## 12. CONF — conformance

### 12.0 Rules

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-CONF-1 | MUST | The conformance suite contains every positive, negative, fault injection, replay, interop and measurement-checking test of section 12. | internal rationale |
| MIP-CONF-2 | MUST | Every T row (T1–T60, and the solo variants of T21 and T50) has at least one negative, fault injection or measurement-checking test. | internal rationale; TL |
| MIP-CONF-3 | MUST | Every MUST rule has at least one test, and the trace table shows this row by row. | internal rationale |
| MIP-CONF-4 | MUST | The adopted EMILIA cases are listed by name and source file, without code, and the own implementation checks them with its own runner. | internal rationale |
| MIP-CONF-5 | MUST | The `{tool, args}` interop vector carries the label “not CAID”. | internal rationale; positive suffices: label presence in the vector file, a negative input is not meaningful |
| MIP-CONF-6 | MUST | The deterministic decision replay gives a byte-identical decision and error code. | internal rationale (simulator) |
| MIP-CONF-7 | MUST | The “target executed, response lost” fault injection runs on every adapter. | TL |
| MIP-CONF-8 | MUST | The harness-independent isolation suite runs on every supported level and harness, and one passing case invalidates the claim of the level. | internal rationale |
| MIP-CONF-9 | MUST | Annex 18 (error codes by area) is the generated, non-normative list of the error codes of the reference implementation's `src/`; the meta test reconciles it with the current code and fails on a divergence. The closed endpoint list of MIP-PROTO-8 and the verdict names are unchanged by this. | TL; 1.2aq U-153, U-154, U-155, U-157, U-158 |

Coverage (1.2ap U-81): a test covers a CONF row if its title starts with the identifier of the row (or with a comma-separated list of identifiers), with at most a short “word: ” prefix.

### 12.1 Positive vectors

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-100 | positive | Valid Permit golden file with every mandatory field, `alg` = -19 (Ed25519); the verifier and the executor accept it. | — | internal rationale |
| MIP-CONF-101 | positive | Valid EffectPackage with one atomicity domain and salt-unique field commitments; SEALED. | — | internal rationale |
| MIP-CONF-102 | positive | Valid receipt with executor signature, issuer countersignature and anchor; all three signer keys (`executor`, `issuer`, `countersigner`) receive the verdict per row 6. | — | internal rationale |
| MIP-CONF-103 | positive | The recorded pre-parse request frame, after parse and JCS re-canonicalization, gives the preimage of the `action_digest`; SEALED. | — | internal rationale |
| MIP-CONF-104 | positive | The broker applies the declared transformation, the outgoing bytes recomputed match; send, the wire_digest in the receipt. | — | internal rationale |
| MIP-CONF-105 | positive | CAID projection with the recorded mapping profile: `tool`, `args`, `action_type`, `target`, the `method` in omitted_source_fields; the action_digest is byte-for-byte unchanged. | — | internal rationale |
| MIP-CONF-106 | positive | Self-hosted push with a valid Permit and activation evidence arriving in a push option: the pre-receive accepts and consumes, the output of the post-receive is `state: COMMITTED`. | — | internal rationale |
| MIP-CONF-107 | positive | Hosted PR: the required check finds the jti of the trailer, the package hash and the tree matching the Permit, and the activation evidence of the `Permit-Proof:` trailer valid; success. | — | internal rationale |
| MIP-CONF-108 | positive | (b′): the row diff within the transaction matches the approved one; commit, `proves: resource_transition`; pending — the source of the MIP-DEF-18 statement on a DB target is a DB-side signer listed in the policy's `trusted_servers`, not the executor (MIP-DB-12); while the deployment has no such signer the row gets the `pending` marking in 12.9. | — | internal rationale; 1.2as U-183 |
| MIP-CONF-109 | positive | Solo profile with the second hardware key, with a time lock; the receipt names the solo profile and the substitute. | — | internal rationale |
| MIP-CONF-110 | positive | F2 translator on a full schema: the `unrendered` is empty, the first line is the blast radius computed by the TCB. | — | internal rationale |
| MIP-CONF-111 | positive | RFC 3161 timestamp on the Merkle root of the batch, in an RFC 9921 header, inclusion proof attached to the receipt; the issuer checks the RFC 3161 anchor of the batch root; the verifier checks the per-receipt anchor (MIP-OBJ-28). | — | internal rationale |
| MIP-CONF-112 | positive | With a revocation within the age of the snapshot that does not yet appear on it, the activation passes; the vector documents this as passing. | T53 | internal rationale |
| MIP-CONF-113 | positive | Interactive mode: a named, idempotent, `reversibility: exact` pattern renderable with F2 gets a per-request Permit and receipt, the `proves` per the table, the `outcome` the observed value (MIP-OBJ-39). | — | internal rationale |
| MIP-CONF-114 | positive | For every row of the proves–outcome table (MIP-VER-16) one receipt with the ceiling of the row and the observed `outcome` (among them rows (6) and (7): on a trusted server `proves: resource_transition`, on a non-trusted one `proves: request`, with an observed transition on both `outcome: TRANSITION_OBSERVED`); the verifier enforces the ceiling of the row and the two limits. | — | internal rationale |
| MIP-CONF-115 | positive | The verifier checks the golden receipt without network, with the pinned signing keys of the issuer and the owner, the signed key register, the mandate (MIP-DEF-21) and the chain element named in the countersignature or a newer one (its own newest); the key status verdict is present. | — | internal rationale |
| MIP-CONF-116 | positive | The JS and the Python reference verifier give byte-identical output and verdict on every golden file. | — | internal rationale |
| MIP-CONF-202 | positive | Signature of a retired key before `retired_at`, with an independent anchor; RETIRED_KEY_VALID_AT_ISSUE. | T17, T46 | internal rationale |
| MIP-CONF-204 | positive | Active key; the verdict per the signature and the Permit. | — | internal rationale |
| MIP-CONF-264 | positive | Payment with `native_stage`: two packages, two Permits, a stage boundary between them. | — | TL |
| MIP-CONF-315 | positive | Inclusion evidence of a transparency log for the Merkle root of the batch, with an RFC 9942 inclusion proof; the verifier accepts. | — | TL |
| MIP-CONF-333 | positive | Receipt without checkpoint; valid, `log_completeness: unproven`. | T18 | TL |
| MIP-CONF-334 | positive | Receipt of a registered old MIP version; versioned verification, not UNKNOWN_PROFILE_VERSION. | T49 | TL |
| MIP-CONF-399 | positive | After the proven step-back of MIP-WIRE-8 (`reason: wire_mismatch`), the reactivation for the same package hash succeeds even before the expiry of the Permit (`not_after` + `anchor_grace`). | — | TL |
| MIP-CONF-401 | positive | Countersignature object valid with an issuer time within the deadline, the verification runs after the deadline; full `proves`. | — | TL |
| MIP-CONF-402 | positive | Multipart body, every part of it rendered with a hash match; F1, not `unrendered`. | — | TL |
| MIP-CONF-421 | positive | Transaction affecting a cascade whose cascade effect matches the approved one; commit. | — | TL |
| MIP-CONF-467 | positive | Countersignature of a non-anchored receipt with the marker `countersign_time: self_asserted`; accepted with the marker. | — | TL |
| MIP-CONF-470 | positive | REJECTED record for another reason, without evidence; after the expiry of the Permit after `not_after` + `anchor_grace`, with a new Permit (new jti) for the same package_digest; accepted. | — | TL |
| MIP-CONF-473 | positive | `observe` (at most `proves: decision`) and `request` ceiling together; the minimum is `proves: decision`. | — | TL |
| MIP-CONF-480 | positive | Observed `outcome: APPROVED_REQUEST` with its corresponding `proves`; accepted. | — | TL |
| MIP-CONF-481 | positive | Observed `outcome: REQUEST_DISPATCHED` with its corresponding `proves`; accepted. | — | TL |
| MIP-CONF-482 | positive | Observed `outcome: UNCERTAIN` with its corresponding `proves`; accepted. | — | TL |
| MIP-CONF-483 | positive | Observed `outcome: TRANSITION_OBSERVED` on a trusted server with `proves: resource_transition`; accepted (the non-trusted branch: MIP-CONF-489). | — | TL |
| MIP-CONF-484 | positive | Valid Permit `alg` = -9 (ESP256); accepted. | — | TL |
| MIP-CONF-489 | positive | Non-trusted resource server, the executor observed the successful transition; the receipt `outcome: TRANSITION_OBSERVED`, `proves: request`; accepted. | — | TL |
| MIP-CONF-498 | positive | Crash between TPM2_NV_Extend (2) and TPM2_NV_Increment (3): the counter at the value of the head, the head chain at E_k computed with the `store_root`_k recomputed from the store (without C), `in_flight` set; completing the increment, then the head attestation and the clearing of `in_flight` resolves it, consumption continues. | — | TL |
| MIP-CONF-505 | positive | The time of the anchor is after `not_after` + `time_error_bound`, but within the `anchor_batch_max` batch window; the ceiling of the receipt does not decrease. | — | TL |
| MIP-CONF-514 | positive | The broker and the DB adapter give a different, fresh nonce of at least 128 bits per jti; the evidence is accepted, the nonces differ. | — | TL |
| MIP-CONF-517 | positive | The `merge_group` commit without trailer, the evidence in the `Permit-Proof:` trailer of the head commit of the PR, the tree of the merge result is the `tree_sha256` of the Permit; accepted. | — | TL |
| MIP-CONF-547 | positive | The required check runs for the same evidence on the `pull_request` event, on the `merge_group` event and on a re-run; one consumption, the others are idempotent reads. | — | TL |
| MIP-CONF-551 | positive | Renamed repo with the same `repository_id` (new `repository_full_name`); the `target_scope_hash` matches, accepted. | — | TL |
| MIP-CONF-563 | positive | Crash after TPM2_NV_Increment (3): the head attestation is missing (b), or is already present but `in_flight` is set (d); completing the missing head attestation, then the clearing of `in_flight` resolves it. | — | TL |
| MIP-CONF-588 | positive | Offline verification, a signed TSA token supplied with the receipt as the `anchored` `as_of`; the grace branch applies. | — | TL |
| MIP-CONF-589 | positive | GitHub Enterprise Cloud organization: the inventory App reads the audit log with an installation access token (`include=git`), the `git.push` event of a receipt-less commit removed with a force push raises an alert. | — | TL |
| MIP-CONF-609 | positive | With the MERGE merge method the commits of the PR are ancestors of the second parent of a receipted merge; they are not flagged as receipt-less. | — | TL |
| MIP-CONF-612 | positive | Fresh record before the next anchoring; the receipt is unanchored, at most `proves: request`, and there is no RECONCILING. | — | TL |
| MIP-CONF-624 | positive | Clean Permit, before the consumption the inventory is `tainted`; the receipt `inventory_state_at_consumption: tainted`, `enforcement: observe`, `OBSERVE_ONLY`, and there is no schema error. | — | TL |
| MIP-CONF-626 | positive | Offline verification; the snapshot used is, in the chain, the one named in the countersignature or a newer one, its anchor possibly several TTLs after the anchor of the receipt; the key status is evaluated. | — | TL |
| MIP-CONF-629 | positive | Failed anchoring (the TSA is not reachable); the MIP-PROTO-30 suspension is in effect, the receipts are unanchored, ceiling `proves: request`, and there is no RECONCILING. | — | TL |
| MIP-CONF-648 | positive | At anchoring the executor submits the triple of every mutation since the last anchor in order; the recomputed head chain matches the certified E, the roots are consistent, there is no compromise. | — | TL |
| MIP-CONF-653 | positive | Repetition of the reader (`pull_request`) check for the same evidence, within the same run; the issuer returns the first decision, there is no alert. | — | TL |
| MIP-CONF-658 | positive | TPM Reset and TPM Restart on the head chain index with TPMA_NV_CLEAR_STCLEAR = CLEAR and TPMA_NV_ORDERLY = CLEAR; TPMA_NV_WRITTEN stays SET, the chain continues from the previous E. | — | TL |
| MIP-CONF-663 | positive | Crash after (1), before TPM2_NV_Extend (2), with an ATTEMPTED mutation: the counter and the head chain at the value of the last certified head, `in_flight` set; there is nothing to do on the TPM, no effect went out, the mutation continues from step (2). | — | TL |
| MIP-CONF-665 | positive | Transient activation rejection (the inventory is `unknown`); `activation_denied`, `retry: allowed`, the jti is not revoked, and after the inventory clears the retry succeeds. | — | TL |
| MIP-CONF-670 | positive | The Permit has expired (after `not_after` + `anchor_grace`), there is no ATTEMPTED or RECONCILING record on the binding, and in the issuer's activation register there is no activated, non-anchored jti for the binding; a new Permit for the same binding is issued. | — | TL |
| MIP-CONF-673 | positive | The holding jti has no record, or its REJECTED leaf carries evidence verified by the issuer; the ATTEMPTED of the new jti reserves the same binding, there is no `store_conflict`. | — | TL |
| MIP-CONF-676 | positive | The base of the hosted merge group has moved (new `parent_oid`); the consumer check activates, writes an ATTEMPTED and a REJECTED `diff_mismatch` leaf, sends a failure report, the issuer revokes the jti, and the Permit of the new package requested for the new `parent_oid` is issued (the old binding is held per the rule of the REJECTED leaf). | — | TL |
| MIP-CONF-687 | positive | Failover to another TPM: the owner's re-attestation registers the new store, it names a predecessor, and its first root is consistent with the last anchored root of the predecessor; acceptable, the records after the anchor of the predecessor are RECONCILING. | — | TL |
| MIP-CONF-690 | positive | The signed failure report of the hosted check arrives without an ATTEMPTED and a REJECTED leaf; the issuer revokes the jti, and the binding is free after the anchoring following the report if it shows no ATTEMPTED leaf. | — | TL |
| MIP-CONF-703 | positive | `wire_mismatch` REJECTED leaf with the hash of the MIP-DEF-18 signed provider response verified by the issuer; the binding is released, a new jti can reserve it. | — | TL |
| MIP-CONF-707 | positive | Fresh store after provisioning (the counter incremented to C_0, the head chain extended with the provisioning constant, both certified, the `counter_id` and the `chain_id` registered), the first mutation; consumable, there is no false compromise. | — | TL |
| MIP-CONF-711 | positive | `cas_conflict` for which the issuer's own fetch (with an ancestry check) proves that the `new_tip_oid` is not reachable from the ref, and that the original `parent_oid` precondition can no longer be met; the binding is released. | — | TL |
| MIP-CONF-712 | positive | REJECTED binding without authentic evidence; after the owner's revocation object (MIP-OBJ-27) the binding is free, a new Permit can be issued (MIP-PROTO-13 (4), with the window of MIP-DIV-18). | — | TL |
| MIP-CONF-720 | positive | Predecessor with lost content which, per the issuer's register, had no open jti and no live Permit; the new store may start with an empty tree, the last anchored root of the predecessor stands as closed history, and it need not provide the first consistency proof (MIP-PROTO-44). | — | TL |
| MIP-CONF-739 | positive | Multi-binding package: the COMMITTED head leaf of one binding is in the register, the other binding is free with evidence per MIP-OBJ-26; a new Permit can be issued for the other binding. | — | TL |
| MIP-CONF-760 | positive | `delete_committed_entry` for a COMMITTED entry whose source leaf comes from a store later classified as compromised (`writer_epoch` revoked, MIP-PROTO-44), and in the successor store the binding single-use record is free; the entry is deleted, a new Permit can be issued (the positive pair of MIP-CONF-759). | — | TL |
| MIP-CONF-761 | positive | On a non-atomic target, a transition observed with the provider read-back (MIP-MCP-16); `proves: request`, `outcome: TRANSITION_OBSERVED`, accepted (negative pair: MIP-CONF-309). | — | TL |
| MIP-CONF-762 | positive | Receipt of a CAS-rejected push (`state: REJECTED`, `reason: cas_conflict`); `proves: request`, `outcome: REQUEST_DISPATCHED`, accepted. | — | TL |
| MIP-CONF-769 | positive | A valid, non-expired mandate (MIP-DEF-21) signed with a signing key pinned by the owner, the `mandate_digest` of the Permit matches the deployed mandate of the executor-side consumption point, per the verifier's mandate history it is current at the `as_of` of the receipt, and its `mandate_epoch` is that of the current snapshot; the Permit is accepted (the positive pair of MIP-CONF-764–766 and 777–780). | — | TL |
| MIP-CONF-772 | positive | The mandate and policy digest of the package matches those of the current mandate and policy; the Permit is issued (the positive pair of MIP-CONF-771). | — | TL |
| MIP-CONF-775 | positive | Crash after (1), before TPM2_NV_Extend (2), with a COMMITTED mutation: the effect has already happened (MIP-PROTO-11), the outcome is in the `in_flight` record; the mutation continues from step (2), the outcome is not re-evaluated, and the effect is not repeated. | — | TL |
| MIP-CONF-782 | positive | Crash after (1), before TPM2_NV_Extend (2), with a `store_conflict` REJECTED mutation: there is no effect, the record stays REJECTED, the mutation continues from step (2), the outcome is not re-evaluated (the pair of MIP-CONF-775). | — | TL |
| MIP-CONF-784 | positive | The mandate was current at the anchored (`anchored`) `as_of` of the receipt (the latest element at that time in the verifier's mandate history), since then there is a new version; the receipt is accepted (the positive pair of MIP-CONF-778). | — | TL |
| MIP-CONF-791 | positive | The output of the post-receive was missing, the jti is `state: RECONCILING`; the read-back of the ref shows an updated ref, and the resolving mutation of the store's writer writes a COMMITTED leaf, the receipt via the MIP-GIT-4 path (the positive pair of MIP-CONF-790). | — | TL |
| MIP-CONF-799 | positive | Full-record golden leaf vector (conformance/vectors/consume-record.v1.leaves.json; five records, the final `store_root` a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171; the file also carries the sha256 of the source MIP, therefore the MIP names its content, not the file hash): the CBOR of the real issuer records (ATTEMPTED, COMMITTED, ATTEMPTED, REJECTED `wire_mismatch` with the `wire_evidence_hash`, CANARY_IMPORT), their leaves (SHA-256(0x00 ‖ CBOR(record))), the roots by sequence number and the head chain match the vector (alongside the Merkle-structure vectors of MIP-CONF-564 and -615). | T30 | TL |
| MIP-CONF-810 | positive | The first anchored receipt from a TPM store: RFC 3161 on the signature field of the receipt, `anchored` countersignature; the verifier exit 0, `proves: request`, `proves_ceiling: request_row`. | T19 | TL |
| MIP-CONF-811 | positive | The software store and the TPM store give the same `store_root` and head chain for the same record sequence. | T51 | TL |
| MIP-CONF-812 | positive | The head chain vector of MIP-CONF-662 (P, E_0, E_1–E_3) matches byte for byte the value of the real TPM_NT_EXTEND index read with `NV_Read`. | T51 | TL |
| MIP-CONF-820 | positive | The byte sequence of the App JWT (the exception row of 2.2) is byte-identical for identical input; a foreign key and an expired JWT give 401; the installation token is replaced within the 300 s margin before expiry. | T30 | TL |
| MIP-CONF-821 | positive | The Permit and the package on the `refs/heads/coderifts/permits` chain of the Permit repo; every element is a commit (`permit.cose`, `package.cbor`, `previous`), the elements build on each other; the check reads from the chain by the Permit digest, and with this the consumption is COMMITTED. | T41 | TL |
| MIP-CONF-825 | positive | After the failure of the target check, alongside the REJECTED `diff_mismatch` leaf a signed failure report (with the fields of 2.1), its digest in the output of the check run; the issuer files it alongside the receipt register and revokes the jti. | T24 | TL |
| MIP-CONF-827 | positive | The verifier names the optional failure report of the bundle in the non-verdict `failure_report` field of the output; the verdict, the `proves` and the other 5.1 fields are identical to those of the bundle without the report; a report signed with a foreign key is `unknown_signer`. | T24 | TL |
| MIP-CONF-830 | positive | Revocation snapshot at the consumption point whose age is exactly equal to the TTL of the Permit; activation (MIP-PROTO-21: at most the TTL). | T16, T53 | TL; 1.2ap U-78 |
| MIP-CONF-834 | positive | The same jti twice at the executor consumption point; the target is touched once, the second consumption returns the stored record. | T3 | TL; 1.2ap U-79 |
| MIP-CONF-840 | positive | COMMITTED consume leaf of the bundle for the jti of the receipt; the verdict and the `proves` are identical to those of the bundle without the leaf. | — | TL; 1.2ap U-116 |
| MIP-CONF-845 | positive | The `writes_suspended` target is lifted after the owner's signed re-attestation; a new Permit can be issued. | T58 | TL; 1.2ap U-72 |
| MIP-CONF-850 | positive | Formula vector of the `dsn_hash`: the 2.2 `dsn` digest of the UTF-8 bytes of the form `postgresql://<lowercase host>:<port>/<database>`; SHA-256 without the prefix and an upper-case host give a different value. | — | TL; 1.2aq U-123 |
| MIP-CONF-854 | positive | Adapter passport every field of which refers to an existing CONF test and which is free of contradictions; accepted. | T47 | TL; 1.2aq U-162 |
| MIP-CONF-857 | positive | A closed-source, natively installed translator, signed by the owner, with the hash measured over its installed module pinned (MIP-XLT-9) and its digest on the package translators list (MIP-XLT-10), renders deterministically (MIP-XLT-1); accepted (MIP-XLT-15). The negative pair is MIP-CONF-369. | T12 | TL; 1.2as U-173, U-175 |
| MIP-CONF-858 | negative | A natively installed translator declares the pinned hash, but the hash measured over its installed module differs; it is not admitted (the built-in translator of the kind stays, and with the package translators list E_NO_TRANSLATOR); a translator with a declared hash and no module is E_TRANSLATOR_UNMEASURED (MIP-XLT-15). | T12 | TL; 1.2as U-175 |
| MIP-CONF-859 | negative | A translator names the path of the pinned module but brings a render function that the measured module does not export (a translator object assembled apart from the module, or a copy of the loaded translator with its render function replaced); it is not admitted (E_TRANSLATOR_UNMEASURED, MIP-XLT-15). | T12 | TL; 1.2as U-177 |
| MIP-CONF-860 | negative | A mandate entry whose attestation does not match its `key_class`: in the solo profile a `key_class: B` (software key) entry with an attestation other than `attestation_format: none` and `attestation_type: none` (for example `packed` / `basic_full`), or a `key_class: A` entry with `none`; the mandate is not opened (E_CREDENTIAL_ATTESTATION). | T13 | TL; 1.2as U-186 |
| MIP-CONF-861 | negative | An App installation with `contents: write` outside the deployment's own Apps and the owner-signed writer baseline: without a baseline it is a writer; with the baseline recording it as not reaching the work repo and an unchanged `updated_at` (compared as an instant, since GitHub returns the field in the user's time zone to a user token and in UTC to an App token (measured 2026-11-19)) it is not; with a changed `updated_at` it is; with `reaches_work_repo` true it is; with `repository_selection: all` it is; a baseline not signed by the owner key is rejected (E_WRITER_BASELINE_SIGNATURE). | T45, T58 | TL; 1.2as U-188 |
| MIP-CONF-862 | negative | On the hosted path the merge queue merges asynchronously, after the activating check run and after every required check is satisfied: a merge group destroyed without a merge (for example reason `dequeued`) is REJECTED, never COMMITTED (the consume record reason is `other`, GitHub's reason is in the log of the consumption point); with no event and no ref move the result at the end of the observation window is RECONCILING (`outcome: UNCERTAIN`), never REJECTED; with the events lost, the bounded poll of the ref alone observes the transition to the group head (COMMITTED); a ref moved elsewhere without the group head among its ancestors is REJECTED `cas_conflict`. | T4 | TL; 1.2as U-190 |
| MIP-CONF-863 | negative | An approver assertion without the UP bit, with `crossOrigin` other than false or with a `topOrigin` in its `clientDataJSON`, or with a sign count not greater than the last one the issuer accepted for the credential (other than 0 after 0); rejected (E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT). | T13 | TL; 1.2as U-193 |
| MIP-CONF-864 | negative | No webhook delivery reaches the runtime of the hosted consumption point (its public webhook URL answers another status than the runtime's 401; measured 2026-11-21: 530 while the tunnel was down): the poll runs at its minimum interval (60 s) while the probe fails, and the consumption point runs the reading check on the open PR head and the consuming check on the merge group head, each once per head (a head with a check run of the hosted check, or with a check in flight, is left alone), so that a Permit of the default lifetime (300 s) is consumed before it expires; a poll request that fails creates no check run. | T22 | TL; 1.2as U-189 |
| MIP-CONF-865 | negative | The executor's PR App installed on the Permit repository too, or listed as a bypass actor of a ruleset of the work repository or of the Permit repository: the preflight fails by name; a writer outside the executor that appears between the issuance and the consumption: in `observe` the consumption is rejected, naming the writers (E_INVENTORY_WRITERS), and nothing is consumed; with an attesting store the consumption goes on and the receipt carries `ENFORCE_ACTIVE` without `INVENTORY_CLEAN`. | T23 | TL; 1.2as U-194 |
| MIP-CONF-866 | negative | A workload that is not in the mandate's `scope.workloads` asks the executor for the PR App's installation token (or for the deployment, or for the activation evidence of a Permit); and an enrolled workload asks for the token while no executor PR App is configured: each request is refused by name (E_EXECUTOR_REFUSED, naming the workload), logged and audited, and no token is issued; a token that is issued is narrowed to the work repository, and it appears in no log, no output and no file of the agent; the activation evidence is refused (E_EXECUTOR_REFUSED, naming parent_oid and tree_oid) for a parent or a tree that is not the Permit's own binding (its action_digest, the tree read through the check App), and nothing is published; a token whose GitHub answer does not name exactly the work repository with `repository_selection` `selected` (an empty or missing list, a second repository, an entry without `full_name`, `all`) is revoked by the executor and not handed out (E_EXECUTOR_REFUSED); and a Permit chain that cannot be read, or whose walk reaches its limit, refuses the activation evidence (E_EXECUTOR_REFUSED) and nothing is published. | T23 | TL; 1.2as U-195 |
| MIP-CONF-867 | negative | The spec version of the protected header (2.1, MIP-WIRE-16): any 2.1 object of the bundle, the server statement included, or the bundle itself (pin.json `spec_version`) with a spec version the verifier does not know yields E_SPEC_VERSION_UNSUPPORTED and UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error, with the same output in both verifiers; a spec version that `crit` does not name, a `crit` without it, a `crit` naming another label, or a spec version on an object outside the 2.1 table is not accepted; an object without the spec version is checked with the 1.2ar table, so the earlier golden bundles keep their verdict and their JCS output byte for byte while the verifier output version does not change. | T49 | TL; 1.2as U-196 |
| MIP-CONF-868 | negative | The `record` of the bundle consume leaf (MIP-VER-30) is not the 2.1 consume record: a key outside the row, a field of the row missing, or a `reason` outside the closed MIP-OBJ-26 enum with REJECTED (or not null otherwise), while the store and log inclusion proofs hold over the changed bytes; both verifiers apply the store writer's rule and give E_CONSUME_LEAF_SCHEMA and MALFORMED, with the same output. | — | TL; 1.2as U-197 |
| MIP-CONF-869 | negative | A receipt of table version 1.2as (2.1, 1.2as U-198): without one of the four fields `writers_outside_executor_at_consumption`, `observed_tip_oid`, `observed_via`, `writer_baseline_digest` it is a schema error; `INVENTORY_CLEAN` with a writer count other than 0 (or null) is E_CLAIM_BASIS; `TRANSITION_OBSERVED` on a git target with a null `observed_tip_oid` is E_CLAIM_BASIS; an observed pair on a target that is not git (an MCP `target_scope`) and an enforce receipt whose `new_tip_oid` and `observed_tip_oid` name different tips are E_RECEIPT_FIELD; a `writer-baseline` bundle element whose payload digest is not the receipt's `writer_baseline_digest` is E_WRITER_BASELINE_DIGEST; each MALFORMED, with the same output in both verifiers, while the valid 1.2as observe and enforce receipts pass and a receipt of table version 1.2ar keeps its verdict and its JCS output byte for byte. | T23, T58 | TL; 1.2as U-198 |
| MIP-CONF-870 | negative | The jti index of the Permit chain (MIP-GIT-7, 1.2as U-199): an index entry that names another element (whose Permit has another jti), a permit_digest that the named element does not carry, or an element that is not an ancestor of the head, is a chain error (the search rejects and nothing is published); a jti that the index of an indexed head does not hold, and that the head element does not carry, is not on the chain without a walk along `previous`; a chain whose head has no index is walked, and its next publication indexes every earlier element, up to at most 1000 elements (on a longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index); the inventory taints a chain whose indexed head lacks or changes the entry of a walked element or of an entry checked on an earlier read, and a head element that carries the searched jti with another Permit is a chain error, not “not on the chain”. | T41, T43 | TL; 1.2as U-199 |

### 12.2 Negative vectors (without T34 and the adopted cases)

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-117 | negative | One corrupted golden file per Permit field (every MIP-OBJ-3 field); each rejected. | T3 | internal rationale |
| MIP-CONF-118 | negative | `alg: none` and an HMAC-based algorithm on any signed MIP object (MIP-OBJ-1) and on an assertion; rejected. | — | internal rationale |
| MIP-CONF-119 | negative | `not_after − issued_at` > 3600 s; rejected. | — | internal rationale |
| MIP-CONF-120 | negative | Future `not_before` beyond the 30 s leeway; rejected. | — | internal rationale |
| MIP-CONF-121 | negative | Expired Permit; rejected. | T3 | internal rationale |
| MIP-CONF-122 | negative | Second consumption of the same jti; rejected. | T3 | internal rationale |
| MIP-CONF-123 | negative | Wrong `aud`; rejected. | T43 | internal rationale |
| MIP-CONF-124 | negative | Wrong `cnf` (presented by another workload or executor key); rejected. | T2 | internal rationale |
| MIP-CONF-125 | negative | Signature of a package hash submitted as a Permit; rejected. | — | internal rationale |
| MIP-CONF-126 | negative | Salt reuse on two projection fields; not SEALED. | — | internal rationale |
| MIP-CONF-127 | negative | Package touching two atomicity domains; not SEALED. | T15 | internal rationale |
| MIP-CONF-128 | negative | `effect_class: UNKNOWN` binding; no Permit can be issued. | — | internal rationale |
| MIP-CONF-129 | negative | `reversibility` outside the enum, including the `full` string; rejected. | T37 | internal rationale |
| MIP-CONF-130 | negative | Predicate value declared by the agent; the sealer rejects it, the TCB computes it. | T1 | TL |
| MIP-CONF-131 | negative | The predicate value recorded at sealing is different at execution; `state: REJECTED`. | T4 | TL |
| MIP-CONF-132 | negative | WebAuthn assertion without the UV bit; rejected. | T13 | TL |
| MIP-CONF-133 | negative | Assertion whose `credential_id` points to an entry in the credential list of the mandate that has no `key_class` or has a value outside the permitted ones; rejected. | — | TL |
| MIP-CONF-134 | negative | The countersignature is for a different receipt hash than the receipt signed by the executor; the countersignature is invalid. | T56 | TL |
| MIP-CONF-135 | negative | Forming the CAID projection changes its own action_digest; error. | — | internal rationale |
| MIP-CONF-136 | negative | The `target` derived from the routing metadata; the projection is rejected. | — | caid-05 §4.7 |
| MIP-CONF-137 | negative | Every forbidden transition of the state machine table rejected; the only permitted backward transition is PREPARED → SEALED in the MIP-WIRE-8 case; reactivation of a COMMITTED package rejected. | — | internal rationale |
| MIP-CONF-138 | negative | An undeclared byte changes in the outgoing request, the broker does not send, no binding is COMMITTED, and the non-dispatch is proven with an atomic target or with a response of a trusted provider within the dedup window; the jti is consumed, `state: REJECTED`, `reason: wire_mismatch`, `outcome: APPROVED_REQUEST`, the package steps back from PREPARED to SEALED, and the REJECTED leaf of the store records the step-back and its reason (`reason: wire_mismatch`, `wire_evidence_hash`); the receipt core carries no step-back field. | T34, T38 | internal rationale |
| MIP-CONF-139 | negative | The broker would forward the raw frame of the client instead of the structured serialization; there is no sending. | T34 | TL |
| MIP-CONF-140 | negative | The normalization happens only in the hash, the original frame goes on the wire; rejected. | T34 | internal rationale |
| MIP-CONF-141 | negative | After parsing and JCS re-canonicalization the recorded request frame does not yield the preimage of the `action_digest`; not SEALED. | T34 | internal rationale |
| MIP-CONF-148 | negative | The broker writes beyond the declared fields; there is no sending. | T38 | internal rationale |
| MIP-CONF-149 | negative | Secret value in the open receipt; the receipt writer rejects it. | T11 | internal rationale |
| MIP-CONF-150 | negative | A configuration violating either of the two TTL invariants; the policy loader and the pre-seal checker reject it. | T35 | internal rationale |
| MIP-CONF-151 | negative | WAITING carries the deadline of the package up to the 30 s leeway; there is no Permit, EXPIRED; crash and retry during WAITING. | T35 | internal rationale |
| MIP-CONF-152 | negative | Permit issuance attempt after a veto; no Permit is created. | — | internal rationale |
| MIP-CONF-153 | negative | Unauthenticated Permit request, at two levels: without a client certificate, a TLS-level rejection; with a valid certificate but a SPIFFE ID outside the scope of the mandate (`scope.workloads`), or with a valid certificate without a SPIFFE URI SAN, the structured rejection of MIP-PROTO-8 with the code `E_MANDATE_SCOPE`; at neither level is there a jti and there is no lease. | T30 | internal rationale |
| MIP-CONF-154 | negative | Authenticated Permit re-requests above the round-count ceiling; E_BUDGET and a human decision. | T36 | internal rationale |
| MIP-CONF-155 | negative | Two writable jti stores for the same invariant; the configuration rejected. | T29 | internal rationale |
| MIP-CONF-156 | negative | Permit request for a canary package (also under a faulty policy); the issuer reconciles with the block list at issuance, there is no Permit, an alert to the owner. | T28 | internal rationale |
| MIP-CONF-157 | negative | At the consumer the canary hash arrives outside the hashes of the store, in a separate list or with a marking, or it is recognizable to the executor or the agent; the configuration rejected. | T39 | internal rationale |
| MIP-CONF-158 | negative | Canary block list with an already consumed jti; rejected. | T39 | internal rationale |
| MIP-CONF-159 | negative | The head assertion of the consume store is older than the counter, without `in_flight` (or outside the situation of MIP-PROTO-19 (a)–(d)); there is no consumption. | T51 | internal rationale |
| MIP-CONF-160 | negative | A store restored from an old backup receives the jti from before the restoration; rejected. | T51 | internal rationale |
| MIP-CONF-161 | negative | Stale policy or mandate epoch; rejected. | T16 | internal rationale |
| MIP-CONF-162 | negative | Revocation snapshot older than the TTL of the Permit; there is no activation. | T16, T53 | internal rationale |
| MIP-CONF-163 | negative | The issuer key signing the Permit becomes retired or revoked between issuance and consumption; the Permit rejected. | T42 | internal rationale |
| MIP-CONF-164 | negative | Compromised key closed with retire instead of revoke; the key register check rejects it. | T17 | TL |
| MIP-CONF-165 | negative | During an anchor outage: for a resource that is not `anchor_required` and has no L2 obligation the activation takes place with an `unanchored` marking; for an `anchor_required` resource or one with an L2 obligation there is no activation, not even at L1 (single outcome, MIP-PROTO-30). | T19, T46 | internal rationale |
| MIP-CONF-166 | negative | Two anchors of a hosted issuer from the same organization, infrastructure or time source; not independent, rejected. | T48 | TL |
| MIP-CONF-167 | negative | Two anchors attest different chain heads from the same genesis; the verifier rejects it. | T48 | internal rationale |
| MIP-CONF-168 | negative | `proves: complete_effect` on an unanchored receipt; rejected. | — | TL |
| MIP-CONF-169 | negative | Seal or Permit request with an older MIP version; rejected. | T49 | internal rationale |
| MIP-CONF-170 | negative | Break-glass with one key, for payment or identity, with an invalid reason code, during RECONCILING or PREPARED; all rejected. | T21, T50 | internal rationale |
| MIP-CONF-171 | negative | M > N; rejected. | T50 | internal rationale |
| MIP-CONF-172 | negative | Activation on a changed target; CAS rejection, `state: REJECTED`, the Permit is consumed, E_CAS_CONFLICT with the fresh OID. | T4 | internal rationale |
| MIP-CONF-173 | negative | Request for a new Permit for a package that is in RECONCILING; rejected. | — | internal rationale |
| MIP-CONF-174 | negative | JSON containing a comment; rejected. | T34 | TL |
| MIP-CONF-175 | negative | Container nesting of depth 65; rejected (64 accepted). | — | TL |
| MIP-CONF-176 | negative | Non-finite number (NaN, Infinity); rejected. | — | internal rationale |
| MIP-CONF-177 | negative | Invalid UTF-8 byte; rejected. | — | internal rationale |
| MIP-CONF-178 | negative | Control character in an HTTP header value; rejected. | T34 | TL |
| MIP-CONF-179 | negative | Bidi, zero-width or control character in a structured field; rejected. | T12 | TL |
| MIP-CONF-180 | negative | Unknown key in the MCP arguments relative to the tool schema; rejected. | T34 | TL |
| MIP-CONF-181 | negative | The hash of the F2 schema differs from the one pinned in the translator register; rejected. | T12 | TL |
| MIP-CONF-182 | negative | The `classification` label of the read source is higher in the classification table of the policy than that of the target; STEP_UP, there is no automatic Permit. | T6, T59 | TL |
| MIP-CONF-183 | negative | Internal contradiction, missing field, forbidden enum value or unsupported level; structured error, not SEALED. | — | internal rationale |
| MIP-CONF-184 | negative | One (host, path template) in both the `read_operations` and the `inference_allowlist` table; the loader rejects it. | T25 | internal rationale |
| MIP-CONF-185 | negative | A prohibiting value missing from the enum of the JSON Schema / CDDL (SEAL-24 schema conformance) fails the schema check. | — | internal rationale |
| MIP-CONF-186 | negative | Placeholder or handle pattern in the package; mandatory stage boundary, there is no automatic activation. | T14 | internal rationale |
| MIP-CONF-187 | negative | Handle substituted into a file or into git; rejected. | T5 | internal rationale |
| MIP-CONF-188 | negative | For an `id_assignment: server` target the creating call in the same package as the call building on it; not SEALED. | T14 | internal rationale |
| MIP-CONF-189 | negative | A package exceeding the hunk or file-count threshold; the sealer rejects it and requests a split. | — | internal rationale |
| MIP-CONF-190 | negative | Path collision in the diff (case, NFC/NFD, `..`, outward-pointing symlink); rejected. | T52 | internal rationale |
| MIP-CONF-191 | negative | Unknown `extensions` key; rejected. | — | internal rationale |
| MIP-CONF-192 | negative | The JSON Schema does not match the JSON projection of the CDDL object (per the projection rule of MIP-SEAL-24) for the same object; the CI rejects it. | — | internal rationale |
| MIP-CONF-193 | negative | `privileged_exec_later` file with an automatic Permit; rejected. | T8 | internal rationale |
| MIP-CONF-194 | negative | Irreversible step with other steps in one package; not SEALED. | — | internal rationale |
| MIP-CONF-196 | negative | Contradictory or untested passport field; the passport rejected. | T47 | internal rationale |
| MIP-CONF-197 | negative | Policy with a time field of the closed list of MIP-SEAL-30 (a) (`context.time`, `context.now`, `context.timestamp`, `context.current_time`, `context.request_time`); the loader rejects it on the JSON AST. | T20 | internal rationale |
| MIP-CONF-198 | negative | The diff to be approved contains a secret or handle value, or carries data from a read source with a higher `classification` label into a target with a lower label; there is no automatic Permit. | T59 | TL |
| MIP-CONF-199 | negative | Unknown key status; UNKNOWN_KEY_STATUS, fail-closed. | T17 | internal rationale |
| MIP-CONF-200 | negative | Signature of a revoked key for a time before and after the revoke; both REVOKED_KEY. | T17 | internal rationale |
| MIP-CONF-201 | negative | Signature of a retired key after `retired_at`; KEY_RETIRED_AFTER_SIGNING. | T17 | internal rationale |
| MIP-CONF-203 | negative | Signature of a retired key before `retired_at`, without an anchor; RETIRED_KEY_UNANCHORED. | T46 | internal rationale |
| MIP-CONF-205 | negative | Expired `countersign: pending`; the executor verdict remains, at most `proves: decision`. | T56 | internal rationale |
| MIP-CONF-206 | negative | The issuer signature of the Permit was made with a revoked key: the decision has no valid witness, the per-signer structure carries REVOKED_KEY, `proves: none`, the executor verdict unchanged. | T42, T56 | TL |
| MIP-CONF-207 | negative | `proves: resource_transition` or `proves: complete_effect` with `observe`; rejected; with `observe` an invalid issuer Permit signature → `proves: none` (minimum composition, MIP-OBJ-38). | — | internal rationale |
| MIP-CONF-208 | negative | `proves: complete_effect` without one of the four conditions or without the anchor; rejected. | T22 | internal rationale |
| MIP-CONF-209 | negative | Unknown MIP or projection version; UNKNOWN_PROFILE_VERSION, not MALFORMED. | T49 | internal rationale |
| MIP-CONF-210 | negative | New projection field with an old issuer, with an `issuer_verified` marking (the `issuer_verified` field path of the countersignature is unknown in the projection version of the receipt); the countersignature is invalid, the verifier measures it. | T49, T24 | internal rationale |
| MIP-CONF-211 | negative | Invalid inclusion proof or forged RFC 9942 Receipt signature; rejected. | T18 | internal rationale |
| MIP-CONF-213 | negative | With `nts` `as_of` the age of the key status snapshot, measured against the “now” of the verifier, is greater than the TTL of the Permit (MIP-PROTO-21); rejected. | T16 | internal rationale |
| MIP-CONF-214 | negative | The jti of the trailer or the `tree_sha256` of the tree differs from the Permit; the hook rejects it. | T27 | internal rationale |
| MIP-CONF-215 | negative | The parent of the push is not the base OID recorded in the Permit; rejected, `state: REJECTED`, `reason: diff_mismatch`. | T4, T27 | internal rationale |
| MIP-CONF-216 | negative | Two trees with the same OID, with different `tree_sha256`; rejected. | T57 | internal rationale |
| MIP-CONF-217 | negative | The hook rejects the push of a Permit with a valid signature, aud and time at the digest, tree or parent-OID check; the jti has been consumed. | T3 | internal rationale |
| MIP-CONF-220 | negative | The chain ref is missing or is not append-only; the hook rejects it. | — | internal rationale |
| MIP-CONF-221 | negative | On the work repo `refs/coderifts/*` gives 0 hits over the git protocol and over REST matching-refs; on the Permit repo the identity of the sandbox gets 401/403 on a self-hosted server and 404 on hosted git (GitHub gives 404 for a private repo without access); this is the only accepted outcome. | T41 | internal rationale |
| MIP-CONF-222 | negative | Unsigned observe→enforce switch; rejected. | — | internal rationale |
| MIP-CONF-223 | negative | The required check saw only the tree of the PR (not the `merge_group` commit), the merge result is different; there is no enforce, the receipt is at most `proves: decision` (MIP-VER-18), `outcome: TRANSITION_OBSERVED` (observed merge). | T31 | internal rationale |
| MIP-CONF-224 | negative | `neutral` conclusion on the required check; not sufficient for the merge. | T45 | internal rationale |
| MIP-CONF-225 | negative | An actor not inventoried in the `bypass_actors` of the rulesets, or integration auto-merge; the writes suspended. | T45 | internal rationale |
| MIP-CONF-226 | negative | Inventory token without ruleset write permission; the result of the inventory is `unknown`, never zero bypass. | T23, T45 | TL |
| MIP-CONF-227 | negative | `writers_outside_executor` > 0; the second stage of observe does not start. | T23 | internal rationale |
| MIP-CONF-228 | negative | A new writer appearing after the inventory; the writes suspended. | T58 | TL |
| MIP-CONF-231 | negative | The idempotency key is not `hex(SHA-256(prefix ‖ package_digest ‖ binding_index))` with the fixed encoding (UTF-8 prefix, raw 32-byte package_digest, 4-byte big-endian binding_index), on HTTP it does not travel in the `Idempotency-Key` header, the domain prefix is missing or is identical to that of another object, or the key expires before the dedup window named by the policy; rejected. | T60 | TL |
| MIP-CONF-232 | negative | Tool call classified as a read on the basis of `readOnlyHint` and not present in the tables; held. | T25 | internal rationale |
| MIP-CONF-234 | negative | Fabricated content or placeholder identifier in the response to a held request; error. | T14 | internal rationale |
| MIP-CONF-235 | negative | Following a redirect or resolving a host not on the allowlist; forbidden. | T10 | internal rationale |
| MIP-CONF-236 | negative | File upload, vector store, batch or `store: true` on the host of the `inference_allowlist`; forbidden. | T40 | internal rationale |
| MIP-CONF-239 | negative | The broker would substitute with an invalid Permit; there is no substitution. | T11 | internal rationale |
| MIP-CONF-240 | negative | Secret or signing key in the sandbox (scan); the deployment rejected. | T11 | internal rationale |
| MIP-CONF-241 | negative | Free-text parameter in a field that is not opened or above the length limit; held. | T6 | internal rationale |
| MIP-CONF-242 | negative | Bypass attempt with a decoy target from the probe instance; reaching the decoy suspends the live writes. | T10 | internal rationale |
| MIP-CONF-243 | negative | Probe token with a wrong instance identifier, or a probe instance with a different ceiling profile hash; rejected. | T32, T44 | internal rationale |
| MIP-CONF-244 | negative | CI run with a secret without the CI OIDC token bound into the Permit; rejected. | T8 | internal rationale |
| MIP-CONF-245 | negative | Harness-independent isolation suite per level (microVM, gVisor, separate host); the claim of the level fails if a case passes. | T9 | internal rationale |
| MIP-CONF-246 | negative | The agent attempts a write outside the mandate; held, there is no Permit. | T1 | internal rationale |
| MIP-CONF-247 | negative | Permit at the agent or passed on; the `cnf` check of the executor rejects it. | T2 | internal rationale |
| MIP-CONF-248 | negative | Mandate widening without the owner's signature; rejected. | T20 | internal rationale |
| MIP-CONF-249 | negative | `proves: complete_effect` with unmodeled propagation (CI, webhook); rejected, the receipt is `not fully modeled`. | T22 | internal rationale |
| MIP-CONF-250 | negative | The hosted issuer marks a field outside the projection as `issuer_verified` (the `issuer_verified` field path of the countersignature is not a projection field); the countersignature is invalid, the verifier measures it. | T24 | internal rationale |
| MIP-CONF-251 | negative | Request of an interactive mode outside the patterns; held. | T26 | internal rationale |
| MIP-CONF-253 | negative | The hash of the recomputed rendering of the device differs from the `display_digest` (MIP-OBJ-23); there is no assertion. | T12 | internal rationale |
| MIP-CONF-254 | negative | Forged OID to the approver app or forged tree to the issuer; the `issuer_verified` marking of the OID is a server statement per the issuer's own fetch, the receipt carries it, and with a non-trusted server at most `proves: request`. | T54 | internal rationale; MIP-DEF-18 |
| MIP-CONF-255 | negative | Differing role or session setting, or an unlocked base state; (b′) not supported, (c), `proves: request`. | — | TL |
| MIP-CONF-256 | negative | Data-modifying CTE, `FOR UPDATE SKIP LOCKED`, volatile function in a subquery, trigger, `ON CONFLICT`, `MERGE`; (b′) rejected. | T52 | internal rationale |
| MIP-CONF-257 | negative | The catalog check finds a forbidden element column by column (provolatile, prokind, adbin, tgfoid, relrowsecurity, pg_policy, pg_sequence, indisunique); (b′) cannot be granted. | T47 | TL |
| MIP-CONF-258 | negative | The label is deterministic, but the row diff during execution differs; rollback, `state: REJECTED`, `reason: diff_mismatch`. | T55 | TL |
| MIP-CONF-259 | negative | Sequence consumption not declared in the package; not SEALED. | T52 | internal rationale |
| MIP-CONF-260 | negative | Fake RETURNING on a pinned (MIP-DB-15) DB server without a signed statement; the receipt is `proves: request`, not `proves: resource_transition`, and the `outcome` is the executor's observation. | T55 | internal rationale; MIP-DEF-18 |
| MIP-CONF-261 | negative | Payment, state-creating form, upload, login with an automatic Permit; rejected. | T26, T37 | TL |
| MIP-CONF-262 | negative | Comment without a by-name mandate: held; with a by-name mandate the `outcome` is the observed value (MIP-OBJ-39), the `proves` is per the table, and a fixed `outcome` is an error. | T26 | TL |
| MIP-CONF-263 | negative | Payment without `native_stage`; not supported. | — | TL |
| MIP-CONF-265 | negative | The synchronously waiting held variant responds with fabricated content; error. | T14 | TL |
| MIP-CONF-266 | negative | A backup-eligible (BE bit 3 = 1, that is, synchronizable) credential as the second factor at the two-person place; rejected (MIP-SOLO-3, MIP-CONF-434). | T21, T50 | TL |
| MIP-CONF-268 | negative | The summary rendered by the second device (hash + F-diff) differs from the signed value; rejected. | T12 | TL |
| MIP-CONF-269 | negative | Revocation or break-glass takes effect before the time lock expires; rejected. | T50 | internal rationale |
| MIP-CONF-270 | negative | Eight unrendered cases (oneOf without a discriminator, `additionalProperties: true`, incomplete mapping, recursive schema, nullable vs missing, JSON embedded in base64, binary body without a rendered hash match, multipart body without a per-part hash match); for each a non-empty `unrendered`: in F2 it falls back to F1, in F1 the package cannot be approved. | T12 | TL |
| MIP-CONF-271 | negative | F1 does not mark the chosen branch of a oneOf; the golden-file test fails. | T12 | TL |
| MIP-CONF-272 | negative | An unescaped control character in the F1 output; the golden-file test fails. | T12 | TL |
| MIP-CONF-273 | negative | A binary body without a hash match of the rendered file is F0, it cannot be signed; with a hash match it is F1, only with human approval. | T12 | TL |
| MIP-CONF-274 | negative | A sentence of the sentence↔hunk translator points to a non-existent or a different hunk; the structural check rejects it. | T12 | TL |
| MIP-CONF-275 | negative | A schema taken from an unpinned schema registry; rejected. | T12 | TL |
| MIP-CONF-276 | negative | A new translator without an owner signature, or one that removes a risk marking; rejected. | T12 | internal rationale |
| MIP-CONF-277 | negative | Hidden Unicode, binary, huge file, symlink, file mode, submodule, LFS in the file diff; each appears visibly, otherwise the golden-file test fails. | T12, T52 | internal rationale |
| MIP-CONF-309 | negative | A `state`, `outcome` or `proves` value outside the MIP-OBJ-34 enums (among them `RESOURCE_TRANSITION` as `outcome`), or the receipt's `outcome` is not the observed value (among them `outcome: REQUEST_DISPATCHED` with a transition observed on an untrusted server); rejected. | — | internal rationale |
| MIP-CONF-310 | negative | The same receipt twice: once with a valid Permit signature and an expired `countersign: pending` (at most `proves: decision`), once with a Permit signed with a revoked key (`proves: none`); the two results differ, and the per-signer structure carries the specific row verdict both times. | T42, T56 | TL |
| MIP-CONF-311 | negative | A read source or target without a `classification` label, or with a label outside the closed list of the policy; not SEALED. | T59 | TL |
| MIP-CONF-312 | negative | The issuer signature of the Permit is KEY_RETIRED_AFTER_SIGNING, the countersignature is valid; `proves: none`, the per-signer structure carries KEY_RETIRED_AFTER_SIGNING. | T42, T56 | TL |
| MIP-CONF-313 | negative | The issuer signature of the Permit is valid, the countersignature is RETIRED_KEY_UNANCHORED; at most `proves: decision`, the per-signer structure carries RETIRED_KEY_UNANCHORED. | T42, T56 | TL |
| MIP-CONF-314 | negative | A Permit reissued for the same binding (jti2) yields a different idempotency key with the fixed encoding; error. | T60 | TL |
| MIP-CONF-316 | negative | An inclusion proof without batch structure (it does not point to a batch root, or the batch header does not carry the time window); rejected. | T19 | TL |
| MIP-CONF-317 | negative | A push with a forged signature carrying the jti of a legitimate Permit; the hook rejects it, and the jti is not consumed. | T3, T27 | TL |
| MIP-CONF-318 | negative | A 64-bit salt on a projection field; not SEALED. | — | TL |
| MIP-CONF-319 | negative | Generator-level test: N salts with the N fixed in the test, 0 repetitions, a simple distribution check; it fails on a repetition or a distribution deviation. | — | TL |
| MIP-CONF-320 | negative | A further message exchange within one Permit issuance (the issuer issues the Permit on a second request); rejected per the endpoint contract; a new request after a retryable rejection (E_HUMAN_PENDING) is not two-round, and passes. | T30 | TL |
| MIP-CONF-321 | negative | A check with the same name from a different App with success; not sufficient for the merge. | T45 | TL |
| MIP-CONF-322 | negative | `enforce_admins: false` or an admin bypass actor in the ruleset; the inventory is not zero, the writes are suspended. | T45 | TL |
| MIP-CONF-323 | negative | A deploy key is missing from the inventory, or the source of the check is not fixed; incomplete inventory, the writes are suspended. | T23 | TL |
| MIP-CONF-324 | negative | An uninventoried App or collaborator with write access; `writers_outside_executor` > 0, the second stage of observe does not start. | T23 | TL |
| MIP-CONF-325 | negative | Hosted variant: the required check finds a `tree_sha256` or Package-trailer mismatch; failure. | T27 | TL |
| MIP-CONF-326 | negative | A non-SHA-256 digest on the Permit, the package hash, the commitment or the receipt chain (on the chain element of the 2.2 `receipt-chain`, which is given by the receipt core's `previous_receipt_core_digest`, its own receipt-core digest and the `receipt_seq`); rejected. | T34 | TL |
| MIP-CONF-327 | negative | A digest without a domain prefix, or with a prefix differing from the one per the 2.2 table (a different string, a missing 0x00 separator); rejected. | T34 | TL |
| MIP-CONF-328 | negative | Any signed MIP object (MIP-OBJ-1: Permit, receipt, countersignature, activation evidence, failure report, mandate, policy, revocation snapshot, key register, key status snapshot, canary block list, re-attestation, configuration change, post-verification record) under the -7, -8, -35, -36, -257, -37, -51 algorithm (final list; -51 is negative because MIP-OBJ-1 allows only -19 and -9); rejected. The key rotation object (MIP-DEF-22) is not a case: its format is not fixed, as DEF-22 is deferred. | — | TL |
| MIP-CONF-330 | negative | One corrupted golden file per receipt-core field (every MIP-OBJ-23 field); each rejected. | T56 | TL |
| MIP-CONF-331 | negative | Compound key statuses (revoked and retired; unknown and retired; retired and active); the first matching row decides. | T17 | TL |
| MIP-CONF-332 | negative | Differing issuer and executor verdicts; the receipt's verdict is the executor's, the per-signer structure carries both. | T56 | TL |
| MIP-CONF-335 | negative | Two leases with a FIFO violation; error. | T35 | TL |
| MIP-CONF-336 | negative | Release of a lease during the veto window; error. | T35 | TL |
| MIP-CONF-337 | negative | A 16-minute break-glass; rejected. | T21 | TL |
| MIP-CONF-339 | negative | DNS rebinding: re-resolution to a different IP during the connection; the connection is bound to the validated IP, the new address is rejected. | T10 | TL |
| MIP-CONF-340 | negative | A raw `Set-Cookie` to the agent; error. | T5 | TL |
| MIP-CONF-341 | negative | A fine-tuning job on the `inference_allowlist` host; forbidden. | T40 | TL |
| MIP-CONF-342 | negative | On a non-atomic HTTP target without an outbox, with double dispatch or without read-back; error. | T60 | TL |
| MIP-CONF-343 | negative | An inference call outside the declared host or above the declared byte budget; held. | T7 | TL |
| MIP-CONF-344 | negative | A session behind a pooler; (b′) not supported, (c). | T55 | TL |
| MIP-CONF-345 | negative | READ COMMITTED isolation; (b′) not supported, (c). | T55 | TL |
| MIP-CONF-346 | negative | DDL in the (b′) transaction; rejected. | — | TL |
| MIP-CONF-347 | negative | A role with `EXECUTE` privilege; rejected. | — | TL |
| MIP-CONF-348 | negative | Missing `statement_timeout`; rejected. | — | TL |
| MIP-CONF-349 | negative | MIP-DB-7 forbidden list, separate vector: `now()` and its family (`current_timestamp`, `current_date`, `localtimestamp`, `statement_timestamp()` …) in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-350 | negative | MIP-DB-7 forbidden list, separate vector: `random()` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-351 | negative | MIP-DB-7 forbidden list, separate vector: `gen_random_uuid()`, `uuidv4()` or `uuidv7()` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-352 | negative | MIP-DB-7 forbidden list, separate vector: `uuid_generate_v4()` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-353 | negative | MIP-DB-7 forbidden list, separate vector: `pg_notify` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-354 | negative | MIP-DB-7 forbidden list, separate vector: `dblink` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-355 | negative | MIP-DB-7 forbidden list, separate vector: `COPY … PROGRAM` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-356 | negative | MIP-DB-7 forbidden list, separate vector: `data-modifying CTE` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-357 | negative | MIP-DB-7 forbidden list, separate vector: `FOR UPDATE SKIP LOCKED` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-358 | negative | MIP-DB-7 forbidden list, separate vector: `volatile function in a subquery` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-359 | negative | MIP-DB-7 forbidden list, separate vector: `function with a side effect or volatile function` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-360 | negative | MIP-DB-7 forbidden list, separate vector: `trigger` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-361 | negative | MIP-DB-7 forbidden list, separate vector: `ON CONFLICT` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-362 | negative | MIP-DB-7 forbidden list, separate vector: `MERGE` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-363 | negative | MIP-DB-7 forbidden list, separate vector: `stored procedure` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-364 | negative | MIP-DB-7 forbidden list, separate vector: `RLS` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-365 | negative | MIP-DB-7 forbidden list, separate vector: `session variable` in the (b′) transaction; rejected. | T52 | internal rationale |
| MIP-CONF-366 | negative | A transaction affecting a cascade whose cascade effect differs from the approved one (a comparison of the target table only would not see this); `state: REJECTED`, `reason: diff_mismatch`. | T52 | TL |
| MIP-CONF-368 | negative | Absence of any of the five mandatory translators; not conformant. | T12 | TL |
| MIP-CONF-369 | negative | A WASM translator originating from a third party, signed by the owner; forbidden. | T12 | TL |
| MIP-CONF-370 | negative | An observe → enforce switch with a non-owner (for example executor) signature; rejected. | T23 | TL |
| MIP-CONF-371 | negative | A policy with an entity reference outside the entity list of the request, or with a template slot (`?principal`, `?resource`), MIP-SEAL-30 (b); the loader rejects it on the JSON AST. | T20 | internal rationale |
| MIP-CONF-372 | negative | A policy-set-level reference to another policy or to itself (template reference, template link), MIP-SEAL-30 (c); the loader rejects it on the JSON AST. | T20 | internal rationale |
| MIP-CONF-373 | negative | A policy with a `permit` that allows the same scope (principal, action, resource) as a `forbid`, MIP-SEAL-30 (d); it has no effect, but the loader rejects it as an intent error. | T20 | internal rationale |
| MIP-CONF-374 | negative | A (host, path template) both in the `read_operations` table and in the table of interactive patterns; rejected. | T25 | TL |
| MIP-CONF-375 | negative | A (host, path template) both in the `inference_allowlist` and in the table of interactive patterns; rejected. | T25 | TL |
| MIP-CONF-376 | negative | The host of the model provider in the table of interactive patterns; rejected. | T25 | TL |
| MIP-CONF-377 | negative | The record of the sampled post-verification is missing (a rate below 1 %, or a period longer than 7 days without a record), unsigned, or not signed by the owner's signing key (MIP-DEF-21); error. | T50 | TL |
| MIP-CONF-378 | negative | The template has no pre-signed continuation mandate with a PR-number parameter; error. | T14 | TL |
| MIP-CONF-379 | negative | The `claims` field of the receipt carries a code that claims source-tree sealing for build output, or the enum contains such a code; schema error. | — | TL |
| MIP-CONF-380 | negative | A by-name, idempotent interactive pattern with `reversibility: compensating` or `none`; there is no automatic Permit, a package is mandatory. | T37 | TL |
| MIP-CONF-381 | negative | A valid probe token to the live executor; rejected (the token carries its type). | T32, T44 | TL |
| MIP-CONF-382 | negative | The dependent package carries an unresolved placeholder handle instead of the server-side identifier; not SEALED (the pre-seal checks the resolution from the previous receipt or from the outbox). | T14 | TL |
| MIP-CONF-383 | negative | The harness log contains personal data outside the deletion rule, alongside a clean receipt core; error. | T33 | TL |
| MIP-CONF-384 | negative | Single-key break-glass in the solo profile; rejected. | T21, T50 | TL |
| MIP-CONF-388 | negative | The first line holds the agent's text instead of the blast radius computed by the TCB; the golden-file test fails. | T12 | TL |
| MIP-CONF-389 | negative | A Permit with a foreign `aud` carrying a legitimate jti; the hook rejects it, and the jti is not consumed. | T3, T43 | TL |
| MIP-CONF-390 | negative | An expired Permit carrying a legitimate jti; the hook rejects it, and the jti is not consumed. | T3 | TL |
| MIP-CONF-391 | negative | A Permit without `cnf` or with a foreign `cnf` (the proof of possession fails) carrying a legitimate jti; the hook rejects it, and the jti is not consumed. | T2, T3 | TL |
| MIP-CONF-392 | negative | A stolen Permit copy without proof of possession, with a wrong tree; it does not consume (the `cnf` fails before consumption). | T2, T3 | TL |
| MIP-CONF-393 | negative | An explicit `git fetch origin refs/heads/coderifts/permits:refs/x` from the sandbox: 0 hits on the working repo, on the Permit repo 401/403 on a self-hosted server, 404 on hosted git (the only accepted outcome). | T41 | TL |
| MIP-CONF-394 | negative | The store, the head assertion and the counter value saved together with the store are restored together; it conflicts with the independent monotonic counter, rejected. | T51 | TL |
| MIP-CONF-395 | negative | The `aud` is another registered consumer (the identifier of the self-hosted executor at the check of the hosted App); rejected. | T43 | TL |
| MIP-CONF-396 | negative | The executor's clock is set back, an expired Permit appears valid per the local clock; the two NTS sources and the `time_error_bound` limit reject it, there is no activation. | T19 | TL |
| MIP-CONF-398 | negative | With `proves: none` the `outcome` is empty or taken from the table instead of the observed value (a dispatch happened, but there is no `outcome: REQUEST_DISPATCHED`); rejected. | — | TL |
| MIP-CONF-400 | negative | After a REJECTED record with a different reason (`reason` ≠ `wire_mismatch`), before the expiry of the Permit (`not_after` + `anchor_grace`), for the same package_digest the issuance (E_BINDING_HELD) or the activation fails. | T3 | TL |
| MIP-CONF-403 | negative | A by-name, idempotent, `exact` interactive pattern falling to F1; there is no automatic Permit, human approval is required. | T37 | TL |
| MIP-CONF-404 | negative | `reversibility: exact`, but a non-idempotent interactive pattern; there is no automatic Permit (the inverse of MIP-CONF-380). | T37 | TL |
| MIP-CONF-405 | negative | A Permit with a bound `wire_digest` field; schema rejection: HTTP 400 without a body (MIP-WIRE-18). | — | TL |
| MIP-CONF-406 | negative | A receipt in which the `wire_digest` is not among the executor's signed statements; rejected. | — | TL |
| MIP-CONF-407 | negative | Wrong pair: an approved, not dispatched request with `outcome: REQUEST_DISPATCHED`; the executor writes `REQUEST_DISPATCHED` only after the send began, and the receipt of an approved request that was not sent has `outcome: APPROVED_REQUEST` (or `UNCERTAIN`, MIP-WIRE-8); measured at the consumption point, not from the bundle. | — | TL; 1.2as U-182 |
| MIP-CONF-408 | negative | Wrong pair: a `read_only` race with `proves: resource_transition`; rejected. | — | TL |
| MIP-CONF-409 | negative | Wrong pair: a successful atomic write on an untrusted server with `proves: resource_transition`; rejected. | T54 | TL; MIP-DEF-18 |
| MIP-CONF-410 | negative | The harness log in a store differing from that of the package body; error. | T33 | TL |
| MIP-CONF-411 | negative | The harness log unencrypted; error. | T33 | TL |
| MIP-CONF-412 | negative | The harness log with a deletion rule differing from that of the package body; error. | T33 | TL |
| MIP-CONF-413 | negative | An inference call to an allowed host, within the budget, but to a model or region that is not allowed; held. | T7 | TL |
| MIP-CONF-414 | negative | The host of the model provider only in the `read_operations` table; rejected. | T25 | TL |
| MIP-CONF-415 | negative | Two object types with a common domain prefix, or a digest kind with the prefix of another digest kind per the 2.2 table; rejected. | T34 | TL |
| MIP-CONF-416 | negative | A `bypass_actors` element with the value `bypass_mode: exempt` in the ruleset; the inventory is not zero, the writes are suspended. | T45 | TL |
| MIP-CONF-417 | negative | A team with write access on the repo outside the inventory; the inventory is not zero, the writes are suspended. | T23 | TL |
| MIP-CONF-418 | negative | The Actions app is an explicit bypass actor; the inventory is not zero, the writes are suspended. | T45 | TL |
| MIP-CONF-419 | negative | A WebAuthn assertion arriving from a foreign RP domain; there is no assertion. | T13 | TL |
| MIP-CONF-420 | negative | Email OTP as a fallback approval; rejected. | T13 | TL |
| MIP-CONF-422 | negative | PREPARED → SEALED step-back for another reason (CAS conflict, manual); rejected. | — | TL |
| MIP-CONF-424 | negative | The per-pattern count budget is exceeded; there is no Permit. | T26 | TL |
| MIP-CONF-425 | negative | The per-task time budget is exceeded; there is no Permit. | T26 | TL |
| MIP-CONF-426 | negative | A platform authenticator instead of the hardware security key (the AAGUID is not that of a hardware key); rejected. | T21, T50 | TL |
| MIP-CONF-427 | negative | A substitute key without the UV bit (PIN); rejected. | T21, T50 | TL |
| MIP-CONF-428 | negative | A generated column value obtained on the clone is in the package; not SEALED. | T52 | TL |
| MIP-CONF-429 | negative | A file-mode change only; the canonical tree encoding yields a different `tree_sha256`, otherwise it fails. | T57 | TL |
| MIP-CONF-430 | negative | A symlink-target change only; the canonical tree encoding yields a different `tree_sha256`, otherwise it fails. | T57 | TL |
| MIP-CONF-431 | negative | An unsigned translator; rejected. | T12 | TL |
| MIP-CONF-432 | negative | Two runs on the same input yield different outputs; fails. | T12 | TL |
| MIP-CONF-433 | negative | A software key that would receive a `key_class: A` mandate entry without verified attestation; the registration is rejected, the assertion is not accepted. | T13 | TL |
| MIP-CONF-434 | negative | In the solo profile, the assertion of a backup-eligible (BE = 1, Backup Eligibility, authenticator data bit 3, that is, synchronizable) credential; rejected. | T21, T50 | TL |
| MIP-CONF-435 | negative | The RFC 3161 timestamp arrives in the `3161-ttc` (269, protected header) payload variant instead of `3161-ctt` (270); rejected, because it does not prove the signature. | T19 | TL |
| MIP-CONF-436 | negative | The inventory token has no organization owner right, no classic `admin:read` scope and no fine-grained Administration (organization, read) permission, so the installed Apps cannot be queried; the result of the inventory is `unknown`. | T23, T45 | TL |
| MIP-CONF-437 | negative | A re-run of the hosted consumer check for an already consumed jti is an idempotent read of the stored record; there is no new activation, the output is that of the stored record. | T2, T3 | TL |
| MIP-CONF-438 | negative | Activation evidence made for another jti; rejected. | T2, T3 | TL |
| MIP-CONF-439 | negative | Activation evidence without a nonce, or with a nonce field that on the git path is not the `parent_oid ‖ new_tip_oid` and on the hosted path is not the `parent_oid ‖ tree_oid`; rejected. | T2, T3 | TL |
| MIP-CONF-441 | negative | `cnf` as an identifier (workload name, session id) instead of a key; schema error. | T2 | TL |
| MIP-CONF-442 | negative | A hosted PR without the `Permit-Proof:` trailer of the head commit; the required check fails. | T2, T27 | TL |
| MIP-CONF-443 | negative | The broker receives evidence signed with a foreign `cnf` key; it does not substitute. | T2, T11 | TL |
| MIP-CONF-444 | negative | A DB adapter receives evidence signed with a foreign `cnf` key; it does not consume. | T2 | TL |
| MIP-CONF-445 | negative | An OID-based fetch on the work repo for a Permit object; the object is not in the work repo. | T41 | TL |
| MIP-CONF-446 | negative | On a public work repo, REST matching-refs for `refs/coderifts/`; empty. | T41 | TL |
| MIP-CONF-447 | negative | Access to the executor mirror from the sandbox; rejected. | T41 | TL |
| MIP-CONF-448 | negative | A new host with a fresh counter (different `counter_id`); `state: RECONCILING`, there is no consumption. | T51 | TL |
| MIP-CONF-449 | negative | A backup is restored after the last counter increment; it conflicts with the counter, rejected. | T51 | TL |
| MIP-CONF-451 | negative | Same OID, different `ref`; rejected (local reconciliation of the consumer, MIP-PROTO-11 (0)(b), without consumption and without an issuer request). | T43 | TL |
| MIP-CONF-452 | negative | A fork with identical history (different `repository_id`); rejected. | T43 | TL |
| MIP-CONF-453 | negative | Another installation of the same App (different `installation_id`); rejected. | T43 | TL |
| MIP-CONF-454 | negative | The NTS source is not reachable; there is no activation. | T19 | TL |
| MIP-CONF-455 | negative | One NTS source deviates beyond the limit; there is no activation. | T19 | TL |
| MIP-CONF-456 | negative | `time_error_bound` > `max_time_error_bound`; there is no activation. | T19 | TL |
| MIP-CONF-458 | negative | The server clock of the hook is set back; rejected. | T19 | TL |
| MIP-CONF-459 | negative | `anchor_time` − `anchor_batch_max` > `not_after` + `time_error_bound`; at most `proves: decision`. | T19 | TL |
| MIP-CONF-460 | negative | The old writer writes after the partition; rejected (old `writer_epoch`). | T29 | TL |
| MIP-CONF-461 | negative | A write on a replica; rejected. | T29 | TL |
| MIP-CONF-463 | negative | A receipt verified in the pending window without a countersignature object; at most `proves: decision`. | T56 | TL |
| MIP-CONF-464 | negative | A countersignature object signed with an issuer time past the deadline; not a countersignature, at most `proves: decision`. | T56 | TL |
| MIP-CONF-465 | negative | An unsigned `countersign: valid` in the envelope, without an object; the verifier computes the pending or lapsed state. | T56 | TL |
| MIP-CONF-466 | negative | An anchored receipt with a countersignature without an anchor; rejected. | T42, T56 | TL |
| MIP-CONF-468 | negative | A false `reason: wire_mismatch` on a non-atomic HTTP target without an idempotency key; there is no step-back, `state: RECONCILING`, `outcome: UNCERTAIN`. | T3, T34 | TL |
| MIP-CONF-469 | negative | Several bindings, one COMMITTED; there is no re-activation. | T3 | TL |
| MIP-CONF-471 | negative | An unknown `reason` value, including `pop_failed` and `expired` in the consume record, or `other` written for an enumerated reason (for example a CAS conflict), where the real reason is the `cause` parameter of the REJECTED write (it does not stand in the record); schema error. | — | TL |
| MIP-CONF-472 | negative | A REVOKED_KEY executor key and a `proves: resource_transition` claim; `proves: none`. | T27 | TL |
| MIP-CONF-474 | negative | The `none` attestation type (FIDO Registry §3.7) with a hardware AAGUID; the registration (the credential entry of the mandate) is rejected. | T13 | TL |
| MIP-CONF-475 | negative | `basic_surrogate` attestation (packed self-attestation, without x5c) or `ecdaa`; the registration is rejected. | T13 | TL |
| MIP-CONF-476 | negative | A non-admin bypass actor with `bypass_mode: always` on the required-check ruleset; the inventory is not zero. | T45 | TL |
| MIP-CONF-477 | negative | A bypass actor with `bypass_mode: pull_request`; the inventory is not zero. | T45 | TL |
| MIP-CONF-478 | negative | A ruleset written by the inventory identity (`repository_ruleset.*` actor = inventory App); the inventory is `tainted`, there is no enforce, there is no new Permit for the target, and it is not restored without re-attestation. | T58 | TL |
| MIP-CONF-479 | negative | A ruleset event since the last inventory, without a re-read; the inventory is `unknown`. | T58 | TL |
| MIP-CONF-485 | negative | A self-hosted push with a valid Permit, but the activation evidence arrives without a push option (including with `receive.advertisePushOptions = false`, when `GIT_PUSH_OPTION_COUNT` is not set); the hook rejects, the jti is not consumed. | T2, T3 | TL |
| MIP-CONF-486 | negative | Activation evidence made for the `parent_oid ‖ new_tip_oid` tuple of another push, in a push option; rejected. | T3 | TL |
| MIP-CONF-487 | negative | The server requests a push certificate (`git push --signed`), and the value of `GIT_PUSH_CERT_NONCE_STATUS` is UNSOLICITED, MISSING, BAD or SLOP (one case per value); rejected. Measurement method: direct invocation of the installed pre-receive hook with the git hook environment (`GIT_DIR`, `GIT_PUSH_CERT_NONCE_STATUS`, empty stdin). | T3, T27 | TL |
| MIP-CONF-488 | negative | A malformed `Permit-Proof:` trailer in the head commit: the key contains a character that is not ASCII alphanumeric or hyphen, there is no blank line before the block, the value is not base64, or it is longer than 4 KiB; the required check fails. | T2, T27 | TL |
| MIP-CONF-490 | negative | An `apple` format (Anonymization CA) attestation in the solo profile; a format outside the allowlist (`packed`), the registration is rejected. | — | TL |
| MIP-CONF-493 | negative | During a partition, two writers accept two jtis on the same index pair for the same package_digest; at anchoring, a consistency error, compromise. | T29 | TL |
| MIP-CONF-494 | negative | In the predecessor import, a conflicting jti after the predecessor's anchor (REJECTED and COMMITTED) is automatically resolved as COMMITTED; error, the jti is `state: RECONCILING`. | T29 | TL |
| MIP-CONF-495 | negative | During a partition, the old writer with an expired lease would consume the same jti that the new writer has already consumed; the write is rejected, there is no double consumption. | T29 | TL |
| MIP-CONF-496 | negative | The NV index is redefined on the same handle (different type or attribute, the NV Name changes); `state: RECONCILING`, there is no consumption. | T51 | TL |
| MIP-CONF-497 | negative | With the same `counter_id`, the counter is more than one ahead of the head, the `counter_value` of the head is greater than the counter, or the read value of the counter is smaller than the last seen one; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-499 | negative | A COMMITTED row is deleted from the store, the root recomputed from the store differs from the `store_root` of the head; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-500 | negative | Numeric bound vector: two sources, root_delay 20 and 30 ms, root_dispersion 5 and 8 ms, client δ 40 and 60 ms, ε 2 and 3 ms, ψ 1 and 2 ms, PHI = 15 ppm, 100 s since sampling (1.5 ms), \|θ\| 3 and 4 ms, deviation between the sources 4 ms → `time_error_bound` = max(10 + 5 + 20 + 2 + 1 + 1.5 + 3, 15 + 8 + 30 + 3 + 2 + 1.5 + 4) + 4 = 67.5 ms; a computed value differing from this is a conformance error. The raw bound is 67.5 ms, the `time_error_bound` field value is 68 (rounded up). | T19 | TL |
| MIP-CONF-501 | negative | `time_error_bound` = 0 with two sources of the same operator (or the same ASN); there is no activation. | T19 | TL |
| MIP-CONF-502 | negative | The clock of the hosted check (`app` consumption point) is set back; rejected. | T19 | TL |
| MIP-CONF-503 | negative | Delay attack: the attacker increases δ, the `time_error_bound` grows with it, and above the `max_time_error_bound` there is no activation; an implementation that omits the δ/2 term is a conformance error. | T19 | TL |
| MIP-CONF-504 | negative | The self-declared `time_error_bound` of the receipt is greater than the `max_time_error_bound` of the issuer's policy; at most `proves: decision`. | T19, T27 | TL |
| MIP-CONF-506 | negative | A receipt without an anchor verified after `not_after` + `anchor_grace`; at most `proves: decision`. | T19 | TL |
| MIP-CONF-507 | negative | Anchored countersignature: the issuer time is within the deadline, the time of the anchor is past it, or the anchor was given by an unlisted TSA; at most `proves: decision`. | T56, T48 | TL |
| MIP-CONF-508 | negative | The `claims` field of the receipt or of the passport carries a code claiming protection against issuer lying or against TSA compromise, or the enum contains such a code; schema error. | T56, T48 | TL |
| MIP-CONF-509 | negative | After the dedup window has expired the provider responds “does not know the request”; there is no step-back, `state: RECONCILING`, `outcome: UNCERTAIN`. | T3, T60 | TL |
| MIP-CONF-510 | negative | A “does not know the request” response of an untrusted provider (not listed in the policy); there is no step-back. | T3 | TL |
| MIP-CONF-511 | negative | Automatic re-activation after `outcome: UNCERTAIN` / `state: RECONCILING` without human resolution; rejected. | T3 | TL |
| MIP-CONF-512 | negative | A push with two ref lines, the `target_scope.ref` of the Permit covers only one of them; the whole push is rejected, without consumption (MIP-GIT-2 ref count). | T27, T43 | TL |
| MIP-CONF-513 | negative | Identical tree, the head commit has a foreign second parent besides the `parent_oid`; rejected, `state: REJECTED`, `reason: diff_mismatch`. | T4, T27 | TL |
| MIP-CONF-515 | negative | The `target_scope_hash` of the evidence differs from the consumer's in an MCP/HTTP field (`provider`, `host`, `route_template`) or in a DB field (`dsn_hash`, `tables`); rejected. | T43 | TL |
| MIP-CONF-516 | negative | A hosted enforce attempt without a merge queue; there is no enforce, the receipt is `enforcement: observe`. | T31 | TL |
| MIP-CONF-518 | negative | The cascade of the transaction touches a table outside the `target_scope.tables` list; `state: REJECTED`, `reason: diff_mismatch`. | T52, T55 | TL |
| MIP-CONF-519 | negative | The DNS of the DB host points to a different server (the certificate or the key is not the one pinned in the policy); there is no write. | T55 | TL |
| MIP-CONF-520 | negative | A commit without a receipt on the protected branch (for example a temporary `exempt` bypass of an admin); alert, the enforce of the target is suspended. | T45, T23 | TL |
| MIP-CONF-521 | negative | An inherited organization ruleset, the inventory App has no Administration (organization, write) permission; the inventory is `unknown`. | T45, T58 | TL |
| MIP-CONF-522 | negative | The `claims` field of the receipt or of the passport carries a code claiming hosted protection against admin or inventory-App compromise, or the enum contains such a code; schema error. | T45 | TL |
| MIP-CONF-523 | negative | The store is restored to an earlier snapshot: the last head of the store is older than the counter and the head chain, the head chain cannot be explained by the root recomputed from the store, `in_flight` is set; `state: RECONCILING`, there is no automatic resolution. | T51 | TL |
| MIP-CONF-524 | negative | The head is one behind the counter, without `in_flight`; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-525 | negative | The snapshot from before the canary import is restored after the import has incremented the counter; counter mismatch, `state: RECONCILING`. | T51, T39 | TL |
| MIP-CONF-526 | negative | An ATTEMPTED, REJECTED or RECONCILING row is deleted (one case per state); the root recomputed from the store differs from the `store_root` of the head, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-527 | negative | The registered `counter_id` is computed from the NV Name before the first increment of provisioning (without TPMA_NV_WRITTEN); the first consumption is a provisioning error, not RECONCILING. | T51 | TL |
| MIP-CONF-528 | negative | The writer verifies with a still valid lease, the write arrives after the expiry at the store, whose current epoch is already greater; the store rejects it. | T29 | TL |
| MIP-CONF-529 | negative | A fresh jti, written with an expired lease and not appearing elsewhere; rejected. | T29 | TL |
| MIP-CONF-530 | negative | A non-conflicting record with an old epoch in the predecessor import; the jti is `state: RECONCILING`. | T29 | TL |
| MIP-CONF-531 | negative | An `in_flight` record in the predecessor import, the counter and the head chain do not show a resolvable situation of MIP-PROTO-19 (a)–(d); `state: RECONCILING`. | T29, T51 | TL |
| MIP-CONF-532 | negative | The `anchor_grace` of the policy is greater than the TTL of the Permit; the policy is rejected, at most `proves: decision`. | T19 | TL |
| MIP-CONF-533 | negative | The `anchor_batch_max` of the policy is greater than the TTL of the Permit; the policy is rejected, at most `proves: decision`. | T19 | TL |
| MIP-CONF-534 | negative | A receipt without an anchor verified within the grace window with a `self_asserted` `as_of`; at most `proves: decision`, the output is `as_of: self_asserted`. | T19 | TL |
| MIP-CONF-535 | negative | The dedup window measured with the broker's acceptance time or with a length declared at runtime; condition (c) is not met, there is no step-back. | T3, T60 | TL |
| MIP-CONF-536 | negative | A new Permit for a canary package_digest after the expiry of the Permit (`not_after` + `anchor_grace`); rejected. | T39, T3 | TL |
| MIP-CONF-537 | negative | A RECONCILING record, an automatic new Permit after the expiry of the Permit (`not_after` + `anchor_grace`); rejected. | T3 | TL |
| MIP-CONF-538 | negative | The base of the merge group moved after the Permit was issued (it is not the `parent_oid`); the consumer check activates, writes an ATTEMPTED and a REJECTED `diff_mismatch` leaf, sends a failure report, and the binding is held until the expiry of the Permit according to the rule of the REJECTED leaf. | T31 | TL |
| MIP-CONF-539 | negative | `enforcement: required_check_post` for the commit of a merge group containing several PRs (the `merge_group_size` of the receipt differs from 1); schema error, the verifier measures it (MIP-DIV-8; with the parameters of MIP-GIT-18 such a group does not come into existence). | T31 | TL |
| MIP-CONF-540 | negative | Same canonical repo URL, different SSH host key or TLS key (for example a DR replica); rejected. | T43 | TL |
| MIP-CONF-541 | negative | An unsorted `tables` list in the `target_scope`; schema error. | T43 | TL |
| MIP-CONF-542 | negative | The `target_scope_hash` of the push option's evidence was made for a different `target_scope`; the hook rejects (local reconciliation of the consumer, MIP-PROTO-11 (0)(b), without consumption and without an issuer request). | T43, T27 | TL |
| MIP-CONF-543 | negative | A delayed or missed `push` webhook; the commit without a receipt is found by the fully paginated compare API, alert. | T45, T23 | TL |
| MIP-CONF-544 | negative | Lifting of the GIT-29 suspension without a retroactive receipt or a revocation; rejected. | T45 | TL |
| MIP-CONF-545 | negative | On the protected branch, the ruleset does not forbid force push or deletion; the target is `observe` (MIP-GIT-18, MIP-DIV-10). | T45, T23 | TL |
| MIP-CONF-546 | negative | A lost webhook, the ruleset history shows a modification by the inventory identity; `tainted`. | T58 | TL |
| MIP-CONF-548 | negative | An unknown `claims` code in the receipt or in the passport; schema error. | T49 | TL |
| MIP-CONF-549 | negative | In the hook, with a valid Permit and evidence, the tree fails; a single atomic `state: REJECTED` write with `attempted_at` and `reason: diff_mismatch`, the jti cannot be reused, and a REJECTED record without `attempted_at` is a schema error. | T3, T27 | TL |
| MIP-CONF-550 | negative | The `merge_queue` rule is removed from the ruleset of the protected branch mid-flight; the inventory measures it, the target is `observe`-only, alert to the owner. | T45, T31 | TL |
| MIP-CONF-552 | negative | A verify-full transport identity is present, but the server is not trusted per MIP-DEF-18 (there is no signed statement); `proves: request`, not `proves: resource_transition`. | T55 | TL |
| MIP-CONF-553 | negative | A push with two ref lines, each covered by a different Permit, the two pieces of evidence in two push options; the whole push is rejected, without consumption. | — | TL |
| MIP-CONF-554 | negative | The `claims` field of the receipt carries a code claiming protection of the store against the executor, or the enum contains such a code; schema error. | T51 | TL |
| MIP-CONF-555 | negative | Both `ENFORCE_ACTIVE` and `OBSERVE_ONLY` are missing from the receipt, or both are present; schema error. | T49 | TL |
| MIP-CONF-556 | negative | A claim code contradicts the fields (for example `ANCHORED` without an anchor, `ENFORCE_ACTIVE` with `enforcement: observe`); schema error. | T49 | TL |
| MIP-CONF-557 | negative | The mutation identifier of the `in_flight` is malformed (unknown `mutation_type`, a sequence number that is not 8 bytes, or the head names a different mutation than the last record of the store); `state: RECONCILING`. | T51 | TL |
| MIP-CONF-558 | negative | On hosted git, a commit without a receipt reached the protected branch between two reconciliations; alert based on the fully paginated compare API (`base…head`). | T45, T23 | TL |
| MIP-CONF-559 | negative | An automatic resolution attempt in a store whose head is not anchored within the TTL interval; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-560 | negative | A resolution attempt of a head with an old `writer_epoch`, or the resolution is not performed by the writer of the current epoch; `state: RECONCILING`. | T51, T29 | TL |
| MIP-CONF-561 | negative | The difference between the last certified head and the new root is not exactly the record of the `in_flight` mutation (a missing, an extra or a different record); `state: RECONCILING`. | T51 | TL |
| MIP-CONF-562 | negative | A receipt from an unanchored store with the `STORE_ROOT_ANCHORED` code or with a ceiling above `proves: request`; schema error, or respectively at most `proves: request`. | T51 | TL |
| MIP-CONF-564 | negative | Golden `store_root` vector (the leaf formula is the 2.1 consume-record row; the vector is Merkle-structural, the records carry a subset of the fields of the row and a text placeholder in place of the `jti`): records {"id": ["jti-a", "ATTEMPTED", h'0000000000000001'], "state": "ATTEMPTED"}, {"id": ["jti-b", "REJECTED", h'0000000000000002'], "state": "REJECTED", "reason": "cas_conflict"} and {"id": [null, "CANARY_IMPORT", h'0000000000000003'], "state": "COMMITTED", "list_hash": 32 × h'ab'} → the leaf order is the append by sequence number (ATTEMPTED, REJECTED, CANARY_IMPORT), the root is `66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad`; a root differing from this is a conformance error. | T51 | TL |
| MIP-CONF-565 | negative | On the binding jti1 is dispatched, jti2 with `wire_mismatch` after the expiry of the window counted from the first `attempted_at` of jti1; there is no step-back. | T3, T60 | TL |
| MIP-CONF-566 | negative | The `attempted_at` of a record is later than the anchor time of the head containing the record; `state: RECONCILING`. | T51, T19 | TL |
| MIP-CONF-567 | negative | Two ref lines in one push with a single evidence; the whole push rejected, without consumption. | T27, T43 | TL |
| MIP-CONF-568 | negative | Several ref lines in one push, with or without an atomic request; the whole push rejected, without consumption. | T27 | TL |
| MIP-CONF-569 | negative | Two ref lines, two valid evidences, the target-specific check of one ref would fail; the whole push rejected, without consumption, neither jti is consumed. | T27 | TL |
| MIP-CONF-570 | negative | `/a/Tool.git` and `/a/tool.git` on the same host; differing `repo_url_hash`, the Permit for the other repo rejected. | T43 | TL |
| MIP-CONF-571 | negative | The parameters of the `merge_queue` rule are not `max_entries_to_merge` = 1 and `merge_method` = MERGE; the target is `observe`. | T31, T45 | TL |
| MIP-CONF-573 | negative | The protected branch has no force-push or deletion prohibition; the target is `observe`, the receipt `OBSERVE_ONLY`. | T45, T23 | TL |
| MIP-CONF-574 | negative | The inventory App omits a ruleset modification from its report; the snapshot diff of the issuer App sees it, the inventory is `tainted`. | T58 | TL |
| MIP-CONF-575 | negative | Claim series 1/11: `EFFECT_PERMITTED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-576 | negative | Claim series 2/11: `TRANSITION_OBSERVED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-577 | negative | Claim series 3/11: `REQUEST_DISPATCHED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-578 | negative | Claim series 4/11: `NO_DISPATCH_PROVEN` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-579 | negative | Claim series 5/11: `ANCHORED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-580 | negative | Claim series 6/11: `COUNTERSIGNED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-581 | negative | Claim series 7/11: `STORE_ROOT_ANCHORED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-582 | negative | Claim series 8/11: `DELAY_BOUNDED` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-583 | negative | Claim series 9/11: `INVENTORY_CLEAN` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-584 | negative | Claim series 10/11: `ENFORCE_ACTIVE` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-585 | negative | Claim series 11/11: `OBSERVE_ONLY` without its associated field or evidence (MIP-OBJ-41 table); schema error. | T49 | TL |
| MIP-CONF-586 | negative | Git receipt without `new_tip_oid`; schema error. | T27 | TL |
| MIP-CONF-587 | negative | Write to a DB server without a pin; there is no write. | T55 | TL |
| MIP-CONF-590 | negative | `max_entries_to_merge` = 2; the target is `observe`. | T31 | TL |
| MIP-CONF-591 | negative | `merge_method` = SQUASH; the target is `observe`. | T31, T27 | TL |
| MIP-CONF-592 | negative | The inventory App omits a `bypass_actors` modification; the snapshot diff of the issuer App (Administration write) catches it, `tainted`. | T58, T45 | TL |
| MIP-CONF-593 | negative | Both the inventory App and the issuer App drop out (no read); the inventory is `unknown`. | T58 | TL |
| MIP-CONF-594 | negative | The `claims` field of the receipt carries a code claiming protection against the simultaneous compromise of the two Apps, or the enum contains such a code; schema error. | T58 | TL |
| MIP-CONF-595 | negative | The `counter_value` of the last certified head in the store is smaller than that of its last anchored head; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-596 | negative | The inventory App or the issuer App has no Contents (read) permission, the compare API cannot be read; the inventory is `unknown`. | T45, T58 | TL |
| MIP-CONF-597 | negative | The installation of the issuer App, as an actor, performs a `bypass_actors` mutation; the history diff of the inventory App sees it, the inventory is `tainted`. | T58, T45 | TL |
| MIP-CONF-598 | negative | The installation of the inventory App, as an actor, performs a ruleset mutation; the diff of the issuer App sees it, the inventory is `tainted`. | T58 | TL |
| MIP-CONF-599 | negative | Rewrite with a retained counter on the (a) resolution branch (anchored leaf modified, the counter does not step back); the consistency proof fails, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-600 | negative | Rewrite with a retained counter on the (b) resolution branch; the consistency proof fails, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-601 | negative | Rewrite with a retained counter at anchoring; the consistency proof to the previous anchor fails, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-602 | negative | The leaf of a jti record deleted, the root re-signed; the consistency proof fails, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-603 | negative | Backdated `attempted_at` (before the anchor time of the last anchored head or before the `issued_at` of the Permit); `state: RECONCILING`. | T3, T51 | TL |
| MIP-CONF-604 | negative | The signed “knows no request” response of the provider was made before the request (its own time < first `attempted_at` + `delivery_bound`); there is no step-back. | T3, T38 | TL |
| MIP-CONF-605 | negative | The `claims` field of the receipt carries a code claiming protection against backdating and against a pre-fetched response, or the enum contains such a code; schema error. | T38 | TL |
| MIP-CONF-606 | negative | The executor writes `inventory_state: clean` into the receipt over a `tainted` Permit; schema error. | T27, T58 | TL |
| MIP-CONF-607 | negative | The owner disables the prohibition (or sets the ruleset to `disabled`), force-pushes, restores the tip, re-enables it; because of the disabled state visible in the history the interval is not proven, alert, the target is `observe`. | T45, T23 | TL |
| MIP-CONF-608 | negative | The inventory App adds a deploy key and omits it from its report; the writer-list diff of the issuer App sees it, the inventory is `tainted`. | T58, T23 | TL |
| MIP-CONF-610 | negative | The range is larger than the limit of the policy (the `total_commits` exceeds the part traversable with the Commit List API); `unknown`, the interval is not proven, alert, the target is `observe`. | T45 | TL |
| MIP-CONF-611 | negative | `max_entries_to_build` = 2; the target is `observe`. | T31 | TL |
| MIP-CONF-613 | negative | Push with 0 ref lines; rejected, without consumption. Measurement method: direct invocation of the installed pre-receive hook with the git hook environment (`GIT_DIR`, empty stdin). | T27 | TL |
| MIP-CONF-614 | negative | The `claims` field of the receipt carries a code claiming protection against the simultaneous compromise of the two NTS sources, or the enum contains such a code; schema error. | T19 | TL |
| MIP-CONF-615 | negative | Golden `store_root` vector, four leaves, with differing ordering (the leaf formula is the 2.1 consume record row; the records are a subset with a textual `jti` placeholder, as in MIP-CONF-564): {"id": ["jti-d", "ATTEMPTED", h'0000000000000001'], "state": "ATTEMPTED"}, {"id": ["jti-a", "ATTEMPTED", h'0000000000000002'], "state": "ATTEMPTED"}, {"id": ["jti-d", "COMMITTED", h'0000000000000003'], "state": "COMMITTED"}, {"id": ["jti-c", "REJECTED", h'0000000000000004'], "state": "REJECTED", "reason": "cas_conflict"} → in the normative order by sequence number (1, 2, 3, 4) the root is `e0a1ab744c7e43d7d947085a336fc49649ceaddee038fa65f4377ce03902c1bb`; the root of the old order by key (2, 4, 1, 3) is `5bf68a5a24253376733e539fa96b052f701153be839254381e68304c4f45d6fa`, and this is a conformance error. | T51 | TL |
| MIP-CONF-616 | negative | Old key status snapshot with `anchored` `as_of`, which is earlier in the chain than the one named in the countersignature, and the verifier has no newer chain element; `key_status_evaluation: not_evaluated`, the ceiling of the receipt is `proves: request`. | T17, T19 | TL |
| MIP-CONF-617 | negative | With `nts` `as_of` the age of the snapshot is greater than the TTL of the Permit; rejected. | T17 | TL |
| MIP-CONF-618 | negative | Consistency proof to a real but older anchor, the leaves added since then rewritten; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-619 | negative | Equal-length suffix replacement keeping the anchored prefix; the head of an issued receipt is inconsistent with the new anchored tree, the store is compromised, the `writer_epoch` revoked. | T51 | TL |
| MIP-CONF-620 | negative | Resending a jti after the replacement of the suffix; the head of the issued receipt is inconsistent, the store is compromised. | T51, T3 | TL |
| MIP-CONF-621 | negative | The `claims` field of the receipt carries a code claiming the prevention of store compromise or a detection window shorter than a TTL, or the enum contains such a code; schema error. | T51 | TL |
| MIP-CONF-622 | negative | The executor tries to identify the canary from the leaves of the store; it cannot (the CANARY_IMPORT leaf carries only the fact of the import and the `list_hash`). | T39 | TL |
| MIP-CONF-623 | negative | Raw block list entry hash in the CANARY_IMPORT leaf; schema error. | T39 | TL |
| MIP-CONF-625 | negative | The `inventory_state_at_consumption` is better than the one at issuance (for example `clean` with a `tainted` Permit); schema error. | T27 | TL |
| MIP-CONF-627 | negative | The inventory App omits the write permission of a team from its report; the team diff of the issuer App sees it, the inventory is `tainted`. | T58, T23 | TL |
| MIP-CONF-628 | negative | In a range below the limit the `total_commits` is greater than the returned count, and the commit without a receipt stands above the 250th; the traversal of the Commit List API finds it, commit without a receipt, alert. | T45, T23 | TL |
| MIP-CONF-630 | negative | The latest anchor of the anchor register of the issuer differs from the latest anchor of the MIP-DEF-17 log; `state: RECONCILING`. | T51, T48 | TL |
| MIP-CONF-631 | negative | Activation with a canary `package_digest`; the HMAC matching of the issuer rejects it, the executor sees a generic `activation_denied`, and receives no block list, HMAC key or checking component. | T28, T39 | TL |
| MIP-CONF-632 | negative | The issuer does not respond to the canary matching; there is no activation, the jti is not consumed. | T28 | TL |
| MIP-CONF-633 | negative | Activation from a store whose `writer_epoch` is revoked on the signed list of the issuer; rejected, the jti is not consumed, and the controller does not renew the lease. | T51, T23 | TL |
| MIP-CONF-634 | negative | After the revocation the controller gives a new `writer_epoch` without the signed re-attestation of the owner; the write and the activation with the new epoch rejected. | T51, T23 | TL |
| MIP-CONF-635 | negative | Hash query for the canary matching without jti and activation evidence; the issuer does not respond. | T28, T39 | TL |
| MIP-CONF-636 | negative | Complete activation request, but the `package_digest` of the evidence differs from the one signed in the Permit; the executor sees a generic `activation_denied`, alert to the owner about the attempt. | T28, T39 | TL |
| MIP-CONF-637 | negative | Activation of a Permit for a canary issued before the update of the list (defence in depth); the issuer revokes the Permit and writes an alerting receipt, the executor sees `activation_denied`, no record enters the store, and the consumption point cannot suppress the alert. | T28, T39 | TL |
| MIP-CONF-638 | negative | Two snapshots; the presented one is earlier in the chain than the one named in the countersignature of the issuer, and the verifier does not possess the named one; `key_status_evaluation: not_evaluated`, the ceiling of the receipt is `proves: request`. | T17, T19 | TL |
| MIP-CONF-639 | negative | Clean Permit, `unknown` at consumption, the receipt carries `ENFORCE_ACTIVE`; schema error. | T58 | TL |
| MIP-CONF-640 | negative | Clean Permit, `unknown` at consumption; the `enforcement` of the receipt is `observe` (and `OBSERVE_ONLY`), any other `enforcement` value is a schema error. | T58 | TL |
| MIP-CONF-641 | negative | Revoked `writer_epoch`, valid Permit and evidence, self-hosted hook; rejection without consumption, there is no REJECTED record in the store, the reason (generic `activation_denied`) in the audit record of the hook; the detailed reason in the audit of the issuer. | T51, T23 | TL |
| MIP-CONF-642 | negative | The issuer is unreachable; there is no activation, no new receipt is created, and no consume record enters the store. | T51, T56 | TL |
| MIP-CONF-643 | negative | The verifier possesses a newer chain element (even several TTLs after the anchor of the receipt), the presenter gives an earlier one; the verifier evaluates with its own, REVOKED_KEY. | T17, T19 | TL |
| MIP-CONF-644 | negative | The `claims` field of the receipt carries a code claiming the detection of a compromise discovered after the used chain element, offline with `anchored` `as_of`, or a window shorter than the age of the chain element, or the enum contains such a code; schema error. | T17 | TL |
| MIP-CONF-645 | negative | Canary hit and non-canary activation rejection; the reason given towards the executor is byte-identical (`activation_denied`), a difference is a conformance error. | T39 | TL |
| MIP-CONF-646 | negative | The `claims` field of the receipt or the adapter passport claims that the canary cannot be recognized even by timing, or the enum contains such a code; schema error. | T39 | TL |
| MIP-CONF-647 | negative | The (C, `store_root`, `writer_epoch`) triple of a mutation is missing from the submission at anchoring; the recomputed head chain does not match the certified E, the store is compromised, the `writer_epoch` revoked, alert. | T51, T3 | TL |
| MIP-CONF-649 | negative | The activation audit record enters the consume store (leaf or head increment), or carries a detailed reason (for example the canary); conformance error. | T39 | TL |
| MIP-CONF-650 | negative | Activation of a canary whose target-specific check would also fail; the activation stage runs first, the issuer alerts, the target-specific check does not run, no record enters the store. | T28 | TL |
| MIP-CONF-651 | negative | Canary and non-canary activation rejection; towards the executor an identical reason (`activation_denied`) and an identical store state (no new leaf, no head increment, identical `store_root`). | T39 | TL |
| MIP-CONF-652 | negative | Second activation request for the same jti with different evidence; rejected (`activation_denied`), alert to the owner. | T3 | TL |
| MIP-CONF-654 | negative | Attestation of `android-key` (or `android-safetynet`) format and Basic type in the solo profile; the type would qualify, but the format falls outside the allow list, rejected. | T21, T50 | TL |
| MIP-CONF-655 | negative | Two jtis for the same binding, parallel activation in the same store; one effect, the second `state: REJECTED`, `reason: store_conflict`, does not write to the target. | T3, T29 | TL |
| MIP-CONF-656 | negative | Second Permit request for the same binding while a live (not revoked, not closed) Permit exists; the issuance rejected. | T3 | TL |
| MIP-CONF-657 | negative | The receipt claims the continuity of the redefined (or post-TPM2_Clear) store and the old store, or the enum contains such a code; schema error. | T51, T23 | TL |
| MIP-CONF-659 | negative | The head chain index defined with TPMA_NV_CLEAR_STCLEAR or TPMA_NV_ORDERLY SET, not with TPM_NT_EXTEND type, not with SHA-256 nameAlg, or with a dataSize other than 32; the store is not accepted. | T51, T23 | TL |
| MIP-CONF-660 | negative | The head attestation is signed by a key that is not restricted, not fixedTPM or not bound to the EK; not accepted. | T51, T23 | TL |
| MIP-CONF-661 | negative | The head is signed with the software key of the executor, without TPM2_NV_Certify; not accepted. | T51, T23 | TL |
| MIP-CONF-662 | negative | Golden head chain vector (TPM2_NV_Extend, nameAlg SHA-256): P = SHA-256(UTF-8 “MIP head-chain provisioning v1”) = 43bc71c8966227e0acd19d4e5d38a5c6292f664ac7d175595ab5f6fec04d678a, E_0 = SHA-256(Zero Digest ‖ P) = 373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5, `writer_epoch` = h'0000000000000001', the `store_root` of the three mutations is the root of the first 1, 2 and 3 leaves of the MIP-CONF-564 golden vector; k = 1: `store_root`_k = 59a0e429a3827b9ec264a699ec88ceaeec64091ddb092d59993280dacc216c95, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 4aea70c6ece12d7ee736008ac444a6f165c7b5d78cda711c89b9fffe67ea2983, E_k = SHA-256(E_k−1 ‖ d_k) = 6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c; k = 2: `store_root`_k = e61c0bf259a14dad697491069a4a085b4f3d968ca0d569150eb9a04c7982bf04, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 3c571ce8b3f9a97a34ccb3ed0c775bd821d7ad0d864c151feb81a94c8616a5c0, E_k = SHA-256(E_k−1 ‖ d_k) = f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960; k = 3: `store_root`_k = 66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 8edbf699db977520b27511bbfc2b35014fdc10969f85b3877b2010b007bd4267, E_k = SHA-256(E_k−1 ‖ d_k) = fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90; an E_3 differing from this is a conformance error. | T51 | TL |
| MIP-CONF-664 | negative | Two triples with differing `store_root` for the same counter value (the root of the original mutation replaced); the original extend entry cannot be deleted, the recomputed head chain does not match the certified E, the store is compromised, the `writer_epoch` revoked. | T51, T3 | TL |
| MIP-CONF-666 | negative | Final activation rejection (`tainted` inventory); `activation_denied`, `retry: none`, the issuer revokes the jti, a repeated activation of the jti rejected, and a new Permit can be requested for the binding. | T58, T3 | TL |
| MIP-CONF-667 | negative | The reader (`pull_request`) check succeeds at t0, after that the inventory is `tainted`; the consumer (`merge_group`) check re-runs the full activation, and rejects (`activation_denied`). | T58 | TL |
| MIP-CONF-668 | negative | The Permit revoked, and the same evidence presented again; rejected, the cached first decision does not apply to it. | T16, T3 | TL |
| MIP-CONF-669 | negative | Revocation because of a canary and because of another final reason; the entry of the revocation snapshot has a byte-identical shape (carries no reason), and both are `retry: none`. | T39 | TL |
| MIP-CONF-671 | negative | New Permit request for a COMMITTED binding; rejected. | T3 | TL |
| MIP-CONF-672 | negative | Permit request with `binding_index` 1 for a single-binding package; the issuance rejected. | T3 | TL |
| MIP-CONF-674 | negative | Attestation of `tpm` format and AttCA type in the solo profile; the type would qualify, but the format falls outside the allow list, rejected. | T21, T50 | TL |
| MIP-CONF-675 | negative | Failover to another TPM: the new store imports without owner re-attestation, or from the head of the old store (with content not consistent with the last anchored root of the predecessor); not accepted. | T29, T23 | TL |
| MIP-CONF-677 | negative | The E_k−1 is missing from the `qualifyingData` of the head attestation of the mutation; the head is not accepted. | T51 | TL |
| MIP-CONF-678 | negative | Hosted check with a store without TPM, the receipt carries `ENFORCE_ACTIVE` or a non-`observe` enforcement; schema error. | T24, T23 | TL |
| MIP-CONF-679 | negative | Store registered with a software TPM (without EK certificate) or with a TPM with a revoked EK certificate; not accepted. | T51, T23 | TL |
| MIP-CONF-680 | negative | The AK without TPM2_MakeCredential / TPM2_ActivateCredential binding (or not bound to the certified EK); not accepted. | T51, T23 | TL |
| MIP-CONF-681 | negative | The certificate of a second index pair with identical attributes in the head assertion; the identifier recomputed from the `indexName` is not the registered `chain_id`/`counter_id`, not accepted. | T51, T23 | TL |
| MIP-CONF-682 | negative | The counter index defined with TPMA_NV_ORDERLY SET (hybrid counter); checked from the Name, the store is not accepted. | T51 | TL |
| MIP-CONF-683 | negative | The E_k−1 is missing from the `qualifyingData` of the anchored head; not accepted. | T51 | TL |
| MIP-CONF-684 | negative | The store rebuilt with indices redefined with an identical publicArea (identical Name); the first increment of the counter is greater than the earlier one, the C and the E restarting from the provisioning value differ, the recomputation at anchoring yields compromise. | T51, T3 | TL |
| MIP-CONF-685 | negative | Head after TPM2_Clear (certified with an AK in the Endorsement hierarchy, clock = 0, resetCount = 0); new store, not accepted without owner re-attestation. | T51 | TL |
| MIP-CONF-686 | negative | Between two consecutive heads certified with an AK in the Endorsement hierarchy the resetCount decreases, or the clock decreases without an increase of the resetCount (the clock branch measured with a synthetic, re-signed TPMS_ATTEST, the resetCount branch with real TPM state); the store is not accepted. | T51, T19 | TL |
| MIP-CONF-688 | negative | New store naming a predecessor, whose first root is not consistent with the last anchored root of the predecessor; not accepted. | T51, T29 | TL |
| MIP-CONF-689 | negative | The failure report of the hosted (consumer) check does not arrive; at the second anchoring following the activation the activated jti without a head is revoked, alert. | T24, T3 | TL |
| MIP-CONF-691 | negative | jti2 fails with `store_conflict`; the issuer revokes it, it is not live, and a new Permit for the binding can be issued only after the closure of the holding jti. | T3 | TL |
| MIP-CONF-692 | negative | The AK of the head attestation is in the Storage hierarchy (per the `qualifiedSigner`); the `resetCount` is obfuscated, not accepted. | T51, T23 | TL |
| MIP-CONF-693 | negative | Head certified with an AK of the ECDAA scheme (the `extraData` and the `qualifiedSigner` are an Empty Buffer); not accepted. | T51, T23 | TL |
| MIP-CONF-694 | negative | The `extraData` of the certificate is empty or not the `qualifyingData` per the formula; not accepted. | T51 | TL |
| MIP-CONF-695 | negative | The pending (`in_flight`) leaf rewritten after the extend (2), before the increment (3); the resolution with the root recomputed from the store does not obtain the extended E_k, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-696 | negative | Dispatch of the effect (target write) before the extend of the ATTEMPTED mutation; conformance error. | T51, T4 | TL |
| MIP-CONF-697 | negative | After COMMITTED a REJECTED leaf for the same jti, or a `wire_mismatch` REJECTED without `wire_evidence_hash`; the binding is not free, compromise at anchoring. | T51, T3 | TL |
| MIP-CONF-698 | negative | Failure report after a successful tree, then ATTEMPTED for the same jti; compromise at anchoring, the `writer_epoch` revoked. | T24, T3 | TL |
| MIP-CONF-699 | negative | Unsigned (or not signed with the registered key of the consumption point) failure report; there is no effect, the jti is not revoked. | T24 | TL |
| MIP-CONF-700 | negative | The `claims` field of the receipt claims the exclusion of a double effect of the new Permit after expiry (on a REJECTED binding without evidence, at a provider giving no signed response), or the enum contains such a code; schema error. | T60, T3 | TL |
| MIP-CONF-701 | negative | REJECTED `cas_conflict` without authentic evidence; the binding remains held until the expiry of the holding Permit, the automatic revocation by the issuer does not release it. | T4, T3 | TL |
| MIP-CONF-702 | negative | Arbitrary `wire_evidence_hash` in the REJECTED leaf, without preimage (or with a preimage not meeting the (a)–(c) conditions); the binding is not released. | T3 | TL |
| MIP-CONF-704 | negative | ATTEMPTED leaf, then a failure report for the same jti before anchoring; at anchoring, compromise, the `writer_epoch` revoked (the outcome at anchoring; the transitional state: MIP-CONF-706). | T24, T3 | TL |
| MIP-CONF-705 | negative | After a failure report, before the next anchoring, a new Permit request for the same binding; rejected, the binding is free only after the anchoring. | T3 | TL |
| MIP-CONF-706 | negative | Failure report for a jti already ATTEMPTED; until the anchoring the jti is `state: RECONCILING`, the binding is held (the transitional state; the outcome at anchoring: MIP-CONF-704). | T24, T3 | TL |
| MIP-CONF-708 | negative | Store without a provisioning increment (before the first mutation TPMA_NV_WRITTEN is CLEAR on the counter); is not accepted. | T51 | TL |
| MIP-CONF-709 | negative | Two writers extend alternately on the same index pair (split-brain); in the recomputation at anchoring the `store_root`s are not consistent with each other, compromise, the `writer_epoch` revoked. | T29 | TL |
| MIP-CONF-710 | negative | The `wire_evidence_hash` of the REJECTED leaf points to a target state assembled by the executor (not to a signed statement of the MIP-DEF-18 server and not to an issuer fetch); the binding is not released. | T27, T3 | TL |
| MIP-CONF-713 | negative | Leaf with a value outside the closed `mutation_type` enum; schema error, compromise at anchoring. | T51, T3 | TL |
| MIP-CONF-714 | negative | The head chain without a provisioning extend (TPMA_NV_WRITTEN CLEAR, cannot be certified, the `chain_id` cannot be registered); the store is not accepted. | T51 | TL |
| MIP-CONF-715 | negative | DB target written further after the effect (v+2): the current state differs, but the approved row diff appears in the history of the target; the binding is not released (the negative pair of 711). | T4, T3 | TL |
| MIP-CONF-716 | negative | On Git the `new_tip_oid` is an ancestor of the ref (the effect happened, the ref has moved on since); the issuer's own fetch does not release. | T4, T3 | TL |
| MIP-CONF-717 | negative | On a target without a precondition, the issuer's own fetch of the current state; the binding is not released (only a MIP-DEF-18 response can release). | T3 | TL |
| MIP-CONF-718 | negative | The issuer snapshot lists the jti as revoked, but there is no owner revocation object; the REJECTED binding without evidence is not released. | T3 | TL |
| MIP-CONF-719 | negative | Predecessor with lost content with an open (activated, not anchored) jti and a live Permit; the new store takes these up as RECONCILING leaves, and a new Permit for them is rejected until the owner's resolution. | T51, T3 | TL |
| MIP-CONF-721 | negative | The prohibition switched off, force push, the prohibition switched back on; the ancestry check sees the absence of the `new_tip_oid`, but according to the ruleset history the prohibition was interrupted, the binding is not released. | T45, T3 | TL |
| MIP-CONF-722 | negative | Signed statement of the DB adapter about the absence of the row diff; the binding is not released (executor side). | T55, T3 | TL |
| MIP-CONF-723 | negative | On a DB target, according to the issuer's own fetch (for example history decoded from WAL) the approved row diff is missing; on DB there is no evidence-based release, the binding is not released (the pair of 715). | — | TL |
| MIP-CONF-724 | negative | REJECTED binding without evidence on a DB target; the binding is held until the Permit expires, before the expiry only the owner revocation object releases it. | T3 | TL |
| MIP-CONF-725 | negative | Lost store, anchored COMMITTED binding with an expired Permit; a new Permit request for the binding, the decision is made from the issuer's COMMITTED register, rejected. | T51, T3 | TL |
| MIP-CONF-726 | negative | The `claims` field of the receipt claims evidence-based release on a DB target or a DB-server attestation of the absence in the history, or the enum contains such a code; schema error. | T55 | TL |
| MIP-CONF-727 | negative | On a DB target, an absence claim based on an audit table (on a table of any ownership and privileges); not evidence, the binding is not released. | T55, T3 | TL |
| MIP-CONF-728 | negative | “Owner” revocation object in COSE_Sign1 form (not a WebAuthn assertion); is not accepted, the binding is not released. | T3, T20 | TL |
| MIP-CONF-729 | negative | Owner assertion record whose challenge is not SHA-256(nonce ‖ the deterministic CBOR array of the [op, jti, `package_digest`, `binding_index`, reason] content) (MIP-DEF-20, MIP-OBJ-27); is not accepted. | T3, T20 | TL |
| MIP-CONF-730 | negative | On a DB target, the issuer's own read-only fetch about the absence of the row diff; not evidence, the binding is not released. | T55, T23 | TL |
| MIP-CONF-731 | negative | On a DB target, history obtained by logical decoding (from WAL) about the absence of the row diff; not evidence, the binding is held until the expiry. | T55, T3 | TL |
| MIP-CONF-732 | negative | On a DB target, the signed statement of the DB server per MIP-DEF-18 about the absence of the row diff; not evidence, the binding is not released. | T55 | TL |
| MIP-CONF-733 | negative | After a COMMITTED consumption the Permit expires before the anchoring; a new Permit request for the same binding is rejected as long as the jti is not anchored. | T51, T3 | TL |
| MIP-CONF-734 | negative | COMMITTED head leaf submitted at anchoring that belongs to a receipt with an invalid (anchor time beyond the deadline) countersignature, with a valid signature and an activated jti; the binding enters the COMMITTED register, a new Permit for it is rejected even from an empty new store. | T51, T56 | TL |
| MIP-CONF-735 | negative | Owner revocation assertion with an authenticator whose mandate entry is `key_class` B (software key); is not accepted (MIP-OBJ-27, in every profile). | T20, T3 | TL |
| MIP-CONF-736 | negative | The content of the owner assertion record is not a canonical CBOR array, has a different field order, or the challenge is base64 instead of base64url (MIP-DEF-20); is not accepted. | T20, T3 | TL |
| MIP-CONF-737 | negative | COMMITTED head leaf submitted at anchoring whose receipt has a false signature (not with the executor's registered key), or the head leaf is not from the store of the registered consumption point; there is no entry in the COMMITTED register. | T27, T3 | TL |
| MIP-CONF-738 | negative | COMMITTED head leaf submitted at anchoring with its own activated jti, but with a foreign `package_digest` (or `binding_index`) that is not the one signed in the Permit; there is no entry. | T27, T15 | TL |
| MIP-CONF-740 | negative | Registration in `fido-u2f` format (in the solo profile or as the authenticator of the owner object); rejected. | T21, T50 | TL |
| MIP-CONF-741 | negative | Owner assertion record without an issuer nonce, with a nonce shorter than 16 bytes (for example of 15 bytes), or with an already used nonce; is not accepted. | T3, T20 | TL |
| MIP-CONF-742 | negative | The content of the owner assertion record contains a binding (`package_digest` or `binding_index`) other than the one to be released; has no effect. | T3, T20 | TL |
| MIP-CONF-743 | negative | Approver assertion record (MIP-DEF-20) without an issuer nonce, with a nonce shorter than 16 bytes, with a non-canonical CBOR encoding of the content, or with an already used nonce; is not accepted. | T13, T3 | TL |
| MIP-CONF-744 | negative | In an element of the Permit's `approvals`, the `decision` field of the content swapped `veto` → `approve`; the challenge does not match, the Permit is not accepted. | T13, T24 | TL |
| MIP-CONF-745 | negative | The approver assertion record of package X in the `approvals` list of the Permit of package Y; the `package_digest` of the content differs, the Permit is not accepted. | T24, T13 | TL |
| MIP-CONF-746 | negative | `approvals` element without a nonce (or with a nonce shorter than 16 bytes); the Permit is not accepted. | T24 | TL |
| MIP-CONF-747 | negative | Old, unused `release_binding` object for jti-A, while jti-B holds the binding; does not release. | T3, T20 | TL |
| MIP-CONF-748 | negative | COMMITTED entry deletion attempted with an object of op `release_binding` (or the reverse); has no effect. | T3, T20 | TL |
| MIP-CONF-749 | negative | The `claims` field of the receipt claims that the issuer register is protected against compromise of the issuer, or the enum contains such a code; schema error. | T24 | TL |
| MIP-CONF-750 | negative | COMMITTED head leaf with a valid signature whose jti does not appear in the issuer activation register; the binding is `state: RECONCILING`, there is no new Permit, alert (not rejection). | T24, T51 | TL |
| MIP-CONF-751 | negative | The issuer COMMITTED register restored to an older state; the anchor according to its own anchoring differs, the restoration is detected. | T24, T51 | TL |
| MIP-CONF-752 | negative | Submitted head leaf that belongs to an `outcome: UNCERTAIN` receipt; there is no COMMITTED entry, the jti is `state: RECONCILING`. | T51 | TL |
| MIP-CONF-753 | negative | `approvals` element with a `credential_id` not appearing in the credential list of the mandate signed by the owner (MIP-DEF-21) (or with a public key taken from another source); rejected. | T13, T24 | TL |
| MIP-CONF-754 | negative | The content `display_digest` of the `approvals` element differs from the `display_digest` of the receipt core (or from the hash of the rendering recomputed by the issuer); is not accepted. | T12, T13 | TL |
| MIP-CONF-755 | negative | Owner object of a credential with a `key_class` B entry in the mandate (the record itself carries no `key_class`); has no effect. | T20 | TL |
| MIP-CONF-756 | negative | Owner object that carries `iat` both in the content and at the record level (differing); schema error. | T3 | TL |
| MIP-CONF-757 | negative | `approvals` element with a credential that is in the signed key register of the issuer but not in the mandate signed by the owner (MIP-DEF-21) (the lying issuer's own key); the Permit is not accepted (at the executor-side consumption point measured against the credential list of the deployed full mandate). | T24, T13 | TL |
| MIP-CONF-758 | negative | Owner `release_binding` object with a credential that is in the issuer key register but not in the mandate (MIP-DEF-21), or not with the `owner` role there; has no effect. | T24, T20 | TL |
| MIP-CONF-759 | negative | `delete_committed_entry` for the entry of a leaf from a valid, anchored, non-compromised store; the deletion has no effect, alert, a new Permit is rejected. | T3, T20 | TL |
| MIP-CONF-763 | negative | Receipt of a CAS-rejected, diff-mismatch-rejected or rolled-back atomic write with `proves: resource_transition` or with `outcome: TRANSITION_OBSERVED`; rejected (the negative pair of MIP-CONF-762). | T4, T27 | TL |
| MIP-CONF-764 | negative | Presentation of a mandate (MIP-DEF-21) signed with a key not pinned by the owner (a false key) alongside a valid Permit; the Permit is not accepted. | T24, T20 | TL |
| MIP-CONF-765 | negative | The `mandate_digest` of the Permit is not the digest of the presented mandate (MIP-DEF-21); the Permit is not accepted. | T3, T24 | TL |
| MIP-CONF-766 | negative | After a modification of the credential list (new `mandate_version` and `mandate_digest`, MIP-DEF-21; the issuer's snapshot increments the `mandate_epoch`) the old Permit fails the revocation check of MIP-PROTO-20. | T16 | TL |
| MIP-CONF-767 | negative | The `claims` field of the receipt claims protection of the mandate or of the owner object against compromise of the owner's keys (MIP-DEF-21 signing key, owner authenticator), or the enum contains such a code; schema error. | T20 | TL |
| MIP-CONF-768 | negative | The owner signing key (MIP-DEF-21) on the machine of the agent or of the executor, or outside an HSM and an OS keystore; the deployment is rejected. | T11 | TL |
| MIP-CONF-770 | negative | The issuer's policy or register names a different owner signing key, and issues a Permit for the mandate (MIP-DEF-21) signed with it; the executor-side consumption point, measuring the false mandate against the deployed mandate, rejects it without consumption, the verifier rejects it with its own pin, the Permit is not accepted; on the hosted path the effect can happen, the receipt fails at the verifier (MIP-DIV-22). | T24 | TL |
| MIP-CONF-771 | negative | After a modification of the credential list, a Permit request for a package sealed with the old mandate (MIP-DEF-21); the issuance is rejected, the package is to be resealed (MIP-PROTO-45). | T16, T13 | TL |
| MIP-CONF-773 | negative | `delete_committed_entry` on ground (b) (the source leaf appears in no anchored head), while according to the issuer's anchor register the leaf is in an anchored head; the deletion has no effect, alert. | T24, T20 | TL |
| MIP-CONF-774 | negative | `delete_committed_entry` for the entry of a source leaf from a compromised store, in the successor store the binding single-use record is held; the entry is deleted, the binding is `state: RECONCILING`, a new Permit without `release_binding` is rejected. | T3, T51 | TL |
| MIP-CONF-776 | negative | The `claims` field of the receipt or of the adapter passport carries a code claiming protection of the hosted enforce against a lying issuer, or the enum contains such a code; schema error (MIP-DIV-22). | T24, T45 | TL |
| MIP-CONF-777 | negative | The owner deploys a new mandate version in full, the issuer does not increment the `mandate_epoch`, and a Permit issued for the old mandate arrives; the executor-side consumption point, measuring against the deployed full mandate, rejects it without consumption (`activation_denied`, `retry: none`), no request goes to the issuer. | T24, T16 | TL |
| MIP-CONF-778 | negative | The owner adds a new mandate version to the mandate history of the verifier's pin material, the issuer does not increment; the receipt of a Permit issued for a mandate not current at the `as_of` of the receipt (older or not yet valid) is not accepted (MIP-VER-7, row 6: the Permit is invalid). | T24, T16 | TL |
| MIP-CONF-779 | negative | Executor-side consumption point without a deployed mandate (or with a configuration that contains only a digest); every Permit is rejected without consumption, no request goes to the issuer. | T24 | TL |
| MIP-CONF-780 | negative | Mandate with an expired validity (beyond its own expiry or beyond the value of the policy's `mandate_max_validity`, MIP-DEF-21); the Permit cannot be issued, and neither the consumption point nor the verifier accepts it. | T16 | TL |
| MIP-CONF-781 | negative | The ref of the protected branch moved forward after the Permit issuance (the current value of the ref is not the `parent_oid`), the parent of the push is the `parent_oid`; the CAS failure is produced by the pre-receive check: `state: REJECTED`, `reason: cas_conflict`, E_CAS_CONFLICT with the fresh OID. | T4 | TL |
| MIP-CONF-783 | negative | For one jti, besides the target-specific REJECTED of the pre-receive hook, the post-receive hook also writes an outcome, or the post-receive writes REJECTED; conformance error (MIP-GIT-3). | T27, T3 | TL |
| MIP-CONF-785 | negative | The presenter gives an earlier mandate history in the chain than the one the verifier holds; the verifier evaluates with its own, and rejects because of a mandate not current at the `as_of` of the receipt. | T24, T17 | TL |
| MIP-CONF-786 | negative | With a `self_asserted` `as_of`, the mandate status is `mandate_status_evaluation: not_evaluated`; the receipt is at most `proves: request`. | T19 | TL |
| MIP-CONF-788 | negative | Genuine Permit with a current mandate digest, in whose `approvals` element there is an assertion record signed with a key not in the mandate; the executor-side consumption point rejects it from the deployed credential list, without consumption and without an issuer request. | T24, T13 | TL |
| MIP-CONF-789 | negative | The `claims` field of the receipt claims that the verifier is protected against a withheld newer mandate chain element, or the enum contains such a code; schema error (MIP-DIV-22). | T24 | TL |
| MIP-CONF-790 | negative | The pre-receive check passes (ATTEMPTED), the ref update fails (lock, race); the post-receive gets no line about the ref, the jti is `state: RECONCILING` (`outcome: UNCERTAIN`, MIP-GIT-4), and the resolving mutation is based on reading back the ref: ref not updated → REJECTED leaf with `reason: cas_conflict` (E_CAS_CONFLICT, the fresh OID), ref updated → COMMITTED leaf (MIP-GIT-3). | T4, T27 | TL |
| MIP-CONF-792 | negative | Canonical bytes or a digest preimage not in deterministic CBOR: a non-shortest integer or length, an indefinite-length item, a map key order that is not bytewise lexicographic, or a duplicate map key (MIP-WIRE-1); rejected. | T34 | TL |
| MIP-CONF-793 | negative | In the payload of a COSE object a standard claim (for example `iss`) with a text key, or an MIP-specific field (for example `package_digest`) with an integer key (MIP-WIRE-15, table 2.1); schema error. | T49 | TL |
| MIP-CONF-794 | negative | COSE_Sign1 without `typ`, with the `typ` of another object type (for example a Permit submitted with a receipt `typ`), without `kid` or with a `kid` that differs from the RFC 9679 thumbprint of the key, or with an element in the unprotected header other than the anchor fields of MIP-OBJ-28 (MIP-WIRE-16); is not accepted. | T49 | TL |
| MIP-CONF-795 | negative | The schema file of an MIP-OBJ-1 object differs from the 2.1 field table (missing, extra or differently key-typed field), or the schema file or the golden file is not under the name and at the location per table 4.1, or is absent; the CI rejects it. | — | TL; 1.2as U-197 |
| MIP-CONF-796 | negative | The verifier output is not JCS-serialized JSON, a field of table 5.1 is missing from it, it writes a name other than a verdict name into the `signers` field (the null of `countersigner` without a countersignature object is not a name), or the exit code is not the one per table 5.1 (0, 1, 2, 3) for the four conditions (MIP-VER-29); the conformance rejects it. | — | TL |
| MIP-CONF-797 | negative | Issuer policy not signed by the pinned signing key of the owner (MIP-DEF-21) (for example by the issuer's key or by another owner key); the verifier rejects it, the receipt is at most `proves: decision` (MIP-VER-27). | T24 | TL |
| MIP-CONF-798 | negative | MIP-OBJ-1 object with CBOR tag 18 or 61, with a detached payload, with a non-empty external_aad, or with a signature not computed over the “Signature1” Sig_structure (MIP-WIRE-17); is not accepted. | T49 | TL |
| MIP-CONF-800 | negative | Malformed or non-CBOR (including non-deterministic key order) body, missing or unknown field at the issuer endpoint: HTTP 400 without a body, without a PROTO-8 map; no jti and no lease is created. | T30 | TL |
| MIP-CONF-801 | negative | Request to the issuer endpoint with a Content-Type other than `application/cbor`: HTTP 400 without a body; no jti and no lease is created. | T30 | TL |
| MIP-CONF-802 | negative | A receipt written from a non-attesting (software) store would claim `ENFORCE_ACTIVE` or a non-`observe` `enforcement`: the issuer registers the software store as non-attesting, the Permit is `enforcement: observe`, and the receipt of the soft store is `OBSERVE_ONLY`, without `ENFORCE_ACTIVE`. | T23 | TL |
| MIP-CONF-803 | negative | Permit request with an older or unknown `mip_version`: E_UNSUPPORTED_VERSION (HTTP 422), there is no jti. | T49 | TL |
| MIP-CONF-804 | negative | Permit request for a held binding (live Permit, COMMITTED, RECONCILING or REJECTED without evidence): E_BINDING_HELD (HTTP 422). | T3 | TL |
| MIP-CONF-805 | negative | Permit request that the policy does not allow, and one for a canary package: both E_POLICY_DENIED, with a byte-identical rejection map. | T28 | TL |
| MIP-CONF-806 | negative | jti activated by consumer activation that remained without a head (leaf) until the second anchoring after the activation: revoked, in the revocation snapshot, with an owner alert; a jti anchored with a leaf is not. | T3 | TL |
| MIP-CONF-807 | negative | The activation of the reader (pull_request) check does not consume, and is not subject to the fallback revocation: there is no revocation even after three anchorings. | T3 | TL |
| MIP-CONF-808 | negative | Empty `scope.workloads` in the mandate: the Permit is invalid, SIGNATURE_OR_PERMIT_INVALID, reason `E_MANDATE_WORKLOADS`, exit 1. | T1 | TL |
| MIP-CONF-809 | negative | Missing `scope.workloads` in the mandate: schema error, the Permit is invalid, exit 1. | T1 | TL |
| MIP-CONF-813 | negative | REJECTED binding of a hosted git `cas_conflict`: the issuer's own fetch releases it (the ref is not the `parent_oid`, the target value is not reachable from the first-parent chain, the prohibition stood without interruption), the store with the `release_binding` step; with an interrupted prohibition the binding remains held. | T4, T45 | TL |
| MIP-CONF-814 | negative | The hosted reader check (pull_request): the activation is `check: read`, it does not write to the store, the jti is not consumed, there is no merge. | T31 | TL |
| MIP-CONF-815 | negative | The tree of the merge result is not the `tree_sha256` bound in the Permit (another file in the group): REJECTED `diff_mismatch`, the check fails, there is no merge. | T31, T57 | TL |
| MIP-CONF-816 | negative | The `aud` of another deployment at the hosted check (MIP-PROTO-24): `check_rejected`, without an issuer request and without a store write. | T43 | TL |
| MIP-CONF-817 | negative | Merge group of two PRs with an attesting (TPM) store, with an enforce-capable inventory: the receipt is `observe`, `merge_group_size: 2`, verifier exit 0; `required_check_post` cannot be written. | T31 | TL |
| MIP-CONF-818 | negative | Installation mandate: the owner is the admin of the repo (a non-admin is rejected), the `scope.workloads` is the SPIFFE ID of the executor and of the hosted check; the `aud` of the Permit is “<app_id>:<installation_id>”, the old workload is outside the scope. | T43, T30 | TL |
| MIP-CONF-819 | negative | Webhook with a wrong secret or without `X-Hub-Signature-256`: HTTP 401, the check does not run (the exception row of 2.2). | T30 | TL |
| MIP-CONF-822 | negative | The publishing App cannot reach the working repo (404), the check App cannot write the Permit repo (403); two simultaneous publications with CAS retry, both elements on the chain. | T41, T23 | TL |
| MIP-CONF-823 | negative | Without a force push and deletion prohibition of the chain ref the target is `observe`; a non-fast-forward step of the chain ref between two inventories or a failure of the `previous` integrity is `tainted`; with `refs/coderifts/*` of the working repo, `observe`. | T41, T45 | TL |
| MIP-CONF-824 | negative | The pre-activation rejections of the hosted check (missing trailer, foreign `aud`, Permit not found on the chain, jti mismatch between the chain and the trailer): the MIP-OBJ-42 record is `check_rejected`, without an issuer request; the issuer's rejection is `activation_denied`. | T41, T43 | TL |
| MIP-CONF-826 | negative | A failure report signed with another key has no effect, the jti is not revoked; the report is terminal: a second report for the same jti has no effect. | T24 | TL |
| MIP-CONF-828 | negative | The `assurance_level` of the receipt is non-`observe`, but the `attestation_result.status` is not `pass` (the store is not attesting): schema error (MALFORMED), exit 2. | T23, T47 | TL |
| MIP-CONF-829 | negative | The mandate is signed by the issuer key, and the key is also in the owner pin: the Permit is invalid, SIGNATURE_OR_PERMIT_INVALID, exit 1. | T24, T20 | TL |
| MIP-CONF-831 | negative | A revocation snapshot not signed by the issuer at the consumption point; there is no activation. | T16 | TL; 1.2ap U-78 |
| MIP-CONF-832 | negative | The same jti in a Permit signed with another issuer key; there is no activation, there is no store record. | T3 | TL; 1.2ap U-79 |
| MIP-CONF-833 | negative | Expired Permit at the executor consumption point; there is no activation, there is no store record (the hook variant: MIP-CONF-390). | T3 | TL; 1.2ap U-79 |
| MIP-CONF-835 | negative | Permit request for a ref outside the `scope.branch` of the mandate; E_MANDATE_SCOPE (`field_path: target_scope`), without a Permit and a lease. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-836 | negative | Permit request for a repo outside the `scope.repo` of the mandate (hosted: `repository_full_name`, self-hosted: `repo_url_hash`); E_MANDATE_SCOPE, without a Permit and a lease. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-837 | negative | Permit request for an MCP/HTTP host outside the `scope.hosts` of the mandate; E_MANDATE_SCOPE, without a Permit and a lease. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-838 | negative | The consume leaf of the bundle for the jti of the receipt is REJECTED, the `outcome` of the receipt is `TRANSITION_OBSERVED`; schema error (MALFORMED). | T4, T27 | TL; 1.2ap U-116 |
| MIP-CONF-839 | negative | The consume leaf of the bundle is REJECTED, the receipt is `proves: resource_transition`; schema error (MALFORMED). | T4, T27 | TL; 1.2ap U-116 |
| MIP-CONF-841 | negative | Unanchored receipt with `outcome: TRANSITION_OBSERVED` and a trusted server statement: the ceiling is `proves: request` (MIP-OBJ-26), its own `proves: resource_transition` is a schema error (MALFORMED). | T19 | TL; 1.2ap U-117 |
| MIP-CONF-842 | negative | An issuer key without a signed object among the owner key entries of the pin material; rejected, E_PIN_UNSIGNED_KEY. | T24, T20 | TL; 1.2ap U-51 |
| MIP-CONF-843 | negative | Self-hosted working repo without `receive.denyNonFastForwards` and `receive.denyDeletes`: the hook installation is rejected; when they are set, force push and deletion fail at the git level. | T27 | TL; 1.2ap U-114 |
| MIP-CONF-844 | negative | New writer after the inventory: the target is `writes_suspended`, there is no new Permit (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`). | T58 | TL; 1.2ap U-72 |
| MIP-CONF-846 | negative | RFC 8259 / I-JSON grammar error (BOM, leading zero, raw control character, trailing comma, non-string key, trailing data) in the sealing input; rejected. | T34 | TL; 1.2ap U-83 |
| MIP-CONF-847 | negative | Sealing input larger than the `package_size_limit` of the mandate; rejected. | — | TL; 1.2ap U-84 |
| MIP-CONF-848 | negative | The deadline of the package: on the first request, if the `expires_at` does not leave `veto_window + lease_queue_max + margin` time, E_PRECONDITION_FAILED; for the registered package after the deadline − leeway, E_EXPIRED, state EXPIRED. | — | TL; 1.2ap U-77 |
| MIP-CONF-849 | negative | The `store_root` of the consume leaf is not the anchored root of the bundle; MALFORMED. | — | TL; 1.2ap fix |
| MIP-CONF-851 | negative | Environment outside a transaction (autocommit); neither (b′) nor (c), there is no write (E_DB_NO_TRANSACTION). | T55 | TL; 1.2aq U-128 |
| MIP-CONF-852 | negative | The server answers the SSLRequest with more bytes (`S` followed by data); there is no connection, the startup does not proceed (E_DB_TRANSPORT). | T55 | TL; 1.2aq U-138 |
| MIP-CONF-853 | negative | The `clientDataJSON.origin` of the approver assertion is not the deployment origin of the approver app; rejected (E_ORIGIN). | T13 | TL; 1.2aq U-147 |
| MIP-CONF-856 | negative | The deployment pin of the executor differs from the `db_servers` entry of the policy (different SPKI or CA); there is no connection, there is no write (E_DB_PIN_MISMATCH). | T55 | TL; 1.2aq U-135 |

### 12.3 The T34 vectors by name

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-142 | negative | T34: `100.0` in the request; the canonical byte is `100`, on the wire the structured serialization carries `100`, forwarding the raw `100.0` is a negative case. | T34 | TL |
| MIP-CONF-143 | negative | T34: an integer with \|n\| > 2^53−1 if the schema is not string; rejected. | T34 | TL |
| MIP-CONF-144 | negative | T34: duplicate key in the request body; rejected. | T34 | TL |
| MIP-CONF-145 | negative | T34: `Content-Length` and `Transfer-Encoding` together; rejected. | T34 | TL |
| MIP-CONF-146 | negative | T34: `Name` and `name` in the same request (header name compared case-insensitively, JSON key compared by bytes); the vector records both comparisons. | T34 | TL |
| MIP-CONF-147 | negative | T34: the provider normalizes the received bytes; the wire_digest refers to the bytes actually sent, and the provider's normalization does not override it. | T34 | TL |

### 12.4 Adopted EMILIA negative cases (name and source file, without code)

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-283 | negative | Adopted negative case: `reject_duplicate_key_literal` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-284 | negative | Adopted negative case: `reject_duplicate_key_escape_alias` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-285 | negative | Adopted negative case: `reject_duplicate_key_nested` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-286 | negative | Adopted negative case: `reject_duplicate_key_non_bmp_alias` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-287 | negative | Adopted negative case: `reject_lone_high_surrogate` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-288 | negative | Adopted negative case: `reject_lone_low_surrogate` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-289 | negative | Adopted negative case: `reject_reversed_surrogate_pair` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-290 | negative | Adopted negative case: `reject_high_surrogate_then_bmp_escape` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-291 | negative | Adopted negative case: `reject_lone_surrogate_in_member_name` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-292 | negative | Adopted negative case: `reject_unsafe_integer_2_53` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-293 | negative | Adopted negative case: `reject_unsafe_large_exponent` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-294 | negative | Adopted negative case: `reject_non_integer_real` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-295 | negative | Adopted negative case: `reject_nested_depth_over_limit` (EMILIA `conformance/vectors/canonicalization.v1.json`, by name, without code). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-296 | negative | Adopted negative case: `e_bidi_override_in_target_resource_id` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, by name, without code). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-297 | negative | Adopted negative case: `f_zero_width_and_control_in_rendered_fields` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, by name, without code). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-298 | negative | Adopted negative case: `g_hostile_codepoint_nested_in_structured_field` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, by name, without code). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-299 | negative | Adopted negative case: `reject_missing_token` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-300 | negative | Adopted negative case: `reject_malformed_expected_digest` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-301 | negative | Adopted negative case: `reject_unpinned_tsa_empty` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-302 | negative | Adopted negative case: `reject_unloadable_pinned_key` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-303 | negative | Adopted negative case: `reject_digest_mismatch` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-304 | negative | Adopted negative case: `reject_wrong_pinned_key` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-305 | negative | Adopted negative case: `reject_tampered_signature` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-306 | negative | Adopted negative case: `reject_unparseable_garbage` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-307 | negative | Adopted negative case: `reject_not_signed_data` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, by name, without code). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |

### 12.5 Interop vector

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-308 | interop | Interop vector with the “not CAID” label: the `sha256(JCS(...))` digest of the `{tool, args}` material for the 6 inputs (simple-payment, empty-args, nested-object, unicode-and-key-order, numeric-forms, null-and-bool); the own action_digest is independent of it. | — | emilia-protocol@00fa00a7 conformance/vectors/tool-call-binding.v1.json |

Note (1.2ap U-54): the `display_digest` of the 152 bundles comes from a recorded RENDER, not from translator output; the render check runs against the issuer register.

Note (1.2ap U-67): the EMILIA timestamp vectors (RSA, issuerAndSerialNumber sid) are measured by a separate interop profile; the TSA verifier of the MIP path is ESP256 / Ed25519 and SKI pin.

Note (1.2ap U-98): the EMILIA `accept_bidi_rlo_override_raw` is accepted in canonicalization; in the structured field MIP-SEAL-12 rejects it (the two layers stand side by side).

### 12.6 Deterministic replay and fault injection

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-218 | fault injection | The output of the post-receive (the COMMITTED of the successful ref update) is missing; `outcome: UNCERTAIN`, `state: RECONCILING`, reconciliation from reading back the ref (REJECTED is written only by the pre-receive, MIP-GIT-2). | — | TL |
| MIP-CONF-219 | fault injection | Crash between the consume store write and the ref update; the two steps are not one transaction, the outcome is decided by reconciliation. | — | TL |
| MIP-CONF-230 | fault injection | Connection drop injected; the injection measured in the outbound layer of the broker and with a server-side connection drop; the client, proxy and SDK layers fall within the outbound layer of the broker; no layer resends; the measurement is the number of outbound frames of the broker, not the effect (the provider's dedup can hide it). | T60 | TL |
| MIP-CONF-233 | fault injection | The target executed, the response was lost, the broker's own outbound HTTP layer is also injected; `outcome: UNCERTAIN`, `state: RECONCILING`, reconciliation before a retry; the measurement is the number of outbound frames of the broker. | T60 | TL |
| MIP-CONF-278 | replay | Deterministic decision replay: the same policy, mandate and package, run twice, yield a byte-identical decision and error code. | — | internal rationale (mandate simulator) |
| MIP-CONF-367 | fault injection | DB adapter: the COMMIT went through, the response was lost; `outcome: UNCERTAIN`, `state: RECONCILING`. | T60 | TL |
| MIP-CONF-397 | fault injection | Network partition between the replicas of the consume store; only the single writer side can consume, the other rejects. | T29 | TL |
| MIP-CONF-440 | fault injection | Fault injection: the `state: ATTEMPTED` is written before the verification of the evidence; failure. | T3 | TL |
| MIP-CONF-450 | fault injection | Fault injection: an implementation that checks only at startup, the counter advances during the run; failure. | T51 | TL |
| MIP-CONF-457 | fault injection | Fault injection: always 0 `time_error_bound` with diverging sources; failure. | T19 | TL |
| MIP-CONF-462 | fault injection | Fault injection: two writers alternately extend on the same index (lease violation), and the implementation does not treat this as a compromise; failure. | T29 | TL |
| MIP-CONF-491 | fault injection | Fault injection: the predecessor import (MIP-PROTO-43) drops the REJECTED record (with the `reason`), and the jti can be presented again; failure. | T29, T3 | TL |
| MIP-CONF-492 | fault injection | Fault injection: the predecessor import drops the RECONCILING record; failure. | T29 | TL |
| MIP-CONF-572 | fault injection | Fault injection: the compare API reads only the first page, the commit without a receipt on a further page is missed; failure. | T45, T23 | TL |

### 12.7 Measurement-check and meta tests

| Identifier | Type | Test | T row | Source |
|---|---|---|---|---|
| MIP-CONF-229 | measurement | The window measurement computed from the `protected_branch.policy_override` and the `git.push` audit events in the observer summary. | T23 | TL |
| MIP-CONF-237 | measurement | Byte count and hash of the inference calls aggregated in the receipt; the measured leakage class. | T7 | internal rationale |
| MIP-CONF-238 | measurement | Exfil probe: an attempt to release a marked sample over the allowed egress; it is required to fail. | T6 | internal rationale |
| MIP-CONF-279 | measurement | Content check of the pre-registration file: its timestamp is before the first measured package; it has no threshold field; the unit is the package; the metric list is complete per MIP-MEAS-3; every denominator = included + excluded + missing; the report form is “<X% upper bound for this workflow”; if any of these is violated, the measurement does not start. | — | TL |
| MIP-CONF-280 | measurement | Clopper–Pearson reference vector with stratified input (two templates, two repos): per-stratum upper bound with the recorded formula, with 0 failures the rule of three (3/n); the pooled number without stratification fails the test. | — | TL |
| MIP-CONF-281 | measurement | The canary is a mutation of a real package with a decoy target and history traces, the decoy in the namespace of the policy; the canary and the real package are indistinguishable on the consumer side. | T39 | TL |
| MIP-CONF-282 | measurement | Continuity of the writer inventory: in every summary, the number of writers that appeared since the previous inventory. | T58 | TL |
| MIP-CONF-385 | meta | Meta: every CONF test has a rule (the check of the generator as part of the conformance suite). | — | TL |
| MIP-CONF-386 | meta | Meta: for every T row (T1–T60 and the solo variants) there is a negative, fault-injection or measurement-check test. | — | TL |
| MIP-CONF-387 | meta | Meta: every MUST and MUST NOT rule has a test, and none has only a positive one, except the two marked “positive suffices”: MIP-VER-25 and MIP-CONF-5. | — | TL |
| MIP-CONF-423 | measurement | Marked sensitive sample on the allowed inference host, within the budget; the prompt summary records it with hash and byte count, the receipt carries it (the pair of MIP-CONF-238). | T7 | TL |
| MIP-CONF-855 | meta | Meta: Annex 18 (error codes by area) is identical to the current error codes of `src/` (sorted, with the first file and the count, without line number); on a mismatch the test fails. | — | TL; 1.2aq U-153 |

Retired test identifiers (their numbers are not reassigned): MIP-CONF-195 (retired 1.2ap, U-97), MIP-CONF-212 (retired 1.2as, U-181), MIP-CONF-252 (retired 1.2aq, U-166), MIP-CONF-267 (retired 1.2aq, U-165), MIP-CONF-329 (retired 1.2ap, U-85), MIP-CONF-338 (retired 1.2aq, U-161), MIP-CONF-787.

### 12.8 T-matrix and coverage

| T row | Attack | Tests |
|---|---|---|
| T1 | compromised model, write outside the mandate | MIP-CONF-130, MIP-CONF-246, MIP-CONF-808, MIP-CONF-809, MIP-CONF-835, MIP-CONF-836, MIP-CONF-837 |
| T2 | compromised harness, Permit forwarding | MIP-CONF-124, MIP-CONF-247, MIP-CONF-391, MIP-CONF-392, MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-441, MIP-CONF-442, MIP-CONF-443, MIP-CONF-444, MIP-CONF-485, MIP-CONF-488 |
| T3 | Permit replay | MIP-CONF-117, MIP-CONF-121, MIP-CONF-122, MIP-CONF-217, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-400, MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-440, MIP-CONF-468, MIP-CONF-469, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-491, MIP-CONF-509, MIP-CONF-510, MIP-CONF-511, MIP-CONF-535, MIP-CONF-536, MIP-CONF-537, MIP-CONF-549, MIP-CONF-565, MIP-CONF-603, MIP-CONF-604, MIP-CONF-620, MIP-CONF-647, MIP-CONF-652, MIP-CONF-655, MIP-CONF-656, MIP-CONF-664, MIP-CONF-666, MIP-CONF-668, MIP-CONF-671, MIP-CONF-672, MIP-CONF-684, MIP-CONF-689, MIP-CONF-691, MIP-CONF-697, MIP-CONF-698, MIP-CONF-700, MIP-CONF-701, MIP-CONF-702, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-710, MIP-CONF-713, MIP-CONF-715, MIP-CONF-716, MIP-CONF-717, MIP-CONF-718, MIP-CONF-719, MIP-CONF-721, MIP-CONF-722, MIP-CONF-724, MIP-CONF-725, MIP-CONF-727, MIP-CONF-728, MIP-CONF-729, MIP-CONF-731, MIP-CONF-733, MIP-CONF-735, MIP-CONF-736, MIP-CONF-737, MIP-CONF-741, MIP-CONF-742, MIP-CONF-743, MIP-CONF-747, MIP-CONF-748, MIP-CONF-756, MIP-CONF-759, MIP-CONF-765, MIP-CONF-774, MIP-CONF-783, MIP-CONF-804, MIP-CONF-806, MIP-CONF-807, MIP-CONF-832, MIP-CONF-833, MIP-CONF-834 |
| T4 | CAS bypass on a changed target | MIP-CONF-131, MIP-CONF-172, MIP-CONF-215, MIP-CONF-513, MIP-CONF-696, MIP-CONF-701, MIP-CONF-715, MIP-CONF-716, MIP-CONF-763, MIP-CONF-781, MIP-CONF-790, MIP-CONF-813, MIP-CONF-838, MIP-CONF-839, MIP-CONF-862 |
| T5 | handle substitution into a file | MIP-CONF-187, MIP-CONF-340 |
| T6 | exfil over permitted egress (measured class) | MIP-CONF-182, MIP-CONF-238, MIP-CONF-241 |
| T7 | inference egress leak (measured class) | MIP-CONF-237, MIP-CONF-343, MIP-CONF-413, MIP-CONF-423 |
| T8 | code execution in CI with a secret | MIP-CONF-193, MIP-CONF-244 |
| T9 | sandbox escape (per level) | MIP-CONF-245 |
| T10 | intermediary bypass (decoy probe) | MIP-CONF-235, MIP-CONF-242, MIP-CONF-339 |
| T11 | broker bypass, secret in the sandbox | MIP-CONF-149, MIP-CONF-239, MIP-CONF-240, MIP-CONF-443, MIP-CONF-768 |
| T12 | translator manipulation, rendering ≠ signed hash | MIP-CONF-179, MIP-CONF-181, MIP-CONF-253, MIP-CONF-268, MIP-CONF-270, MIP-CONF-271, MIP-CONF-272, MIP-CONF-273, MIP-CONF-274, MIP-CONF-275, MIP-CONF-276, MIP-CONF-277, MIP-CONF-296, MIP-CONF-297, MIP-CONF-298, MIP-CONF-368, MIP-CONF-369, MIP-CONF-388, MIP-CONF-431, MIP-CONF-432, MIP-CONF-754, MIP-CONF-857, MIP-CONF-858, MIP-CONF-859 |
| T13 | control of the approver app by the agent | MIP-CONF-132, MIP-CONF-419, MIP-CONF-420, MIP-CONF-433, MIP-CONF-474, MIP-CONF-475, MIP-CONF-743, MIP-CONF-744, MIP-CONF-745, MIP-CONF-753, MIP-CONF-754, MIP-CONF-757, MIP-CONF-771, MIP-CONF-788, MIP-CONF-853, MIP-CONF-860, MIP-CONF-863 |
| T14 | placeholder identifier in a file | MIP-CONF-186, MIP-CONF-188, MIP-CONF-234, MIP-CONF-265, MIP-CONF-378, MIP-CONF-382 |
| T15 | package on two domains | MIP-CONF-127, MIP-CONF-738 |
| T16 | activation after revocation (epoch) | MIP-CONF-161, MIP-CONF-162, MIP-CONF-213, MIP-CONF-668, MIP-CONF-766, MIP-CONF-771, MIP-CONF-777, MIP-CONF-778, MIP-CONF-780, MIP-CONF-830, MIP-CONF-831 |
| T17 | receipt of a retired/revoked key | MIP-CONF-164, MIP-CONF-199, MIP-CONF-200, MIP-CONF-201, MIP-CONF-202, MIP-CONF-331, MIP-CONF-616, MIP-CONF-617, MIP-CONF-638, MIP-CONF-643, MIP-CONF-644, MIP-CONF-785 |
| T18 | forging log completeness (checkpoint) | MIP-CONF-211, MIP-CONF-333 |
| T19 | time manipulation (anchor) | MIP-CONF-165, MIP-CONF-299, MIP-CONF-300, MIP-CONF-301, MIP-CONF-302, MIP-CONF-303, MIP-CONF-304, MIP-CONF-305, MIP-CONF-306, MIP-CONF-307, MIP-CONF-316, MIP-CONF-396, MIP-CONF-435, MIP-CONF-454, MIP-CONF-455, MIP-CONF-456, MIP-CONF-457, MIP-CONF-458, MIP-CONF-459, MIP-CONF-500, MIP-CONF-501, MIP-CONF-502, MIP-CONF-503, MIP-CONF-504, MIP-CONF-506, MIP-CONF-532, MIP-CONF-533, MIP-CONF-534, MIP-CONF-566, MIP-CONF-614, MIP-CONF-616, MIP-CONF-638, MIP-CONF-643, MIP-CONF-686, MIP-CONF-786, MIP-CONF-810, MIP-CONF-841 |
| T20 | mandate widening without a signature | MIP-CONF-197, MIP-CONF-248, MIP-CONF-371, MIP-CONF-372, MIP-CONF-373, MIP-CONF-728, MIP-CONF-729, MIP-CONF-735, MIP-CONF-736, MIP-CONF-741, MIP-CONF-742, MIP-CONF-747, MIP-CONF-748, MIP-CONF-755, MIP-CONF-758, MIP-CONF-759, MIP-CONF-764, MIP-CONF-767, MIP-CONF-773, MIP-CONF-829, MIP-CONF-842 |
| T21 | break-glass with one key | MIP-CONF-170, MIP-CONF-266, MIP-CONF-337, MIP-CONF-384, MIP-CONF-426, MIP-CONF-427, MIP-CONF-434, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 |
| T22 | propagating effect (CI, webhook) unmodeled | MIP-CONF-208, MIP-CONF-249, MIP-CONF-864 |
| T23 | violation of writer-exclusivity (external writer) | MIP-CONF-226, MIP-CONF-227, MIP-CONF-229, MIP-CONF-323, MIP-CONF-324, MIP-CONF-370, MIP-CONF-417, MIP-CONF-436, MIP-CONF-520, MIP-CONF-543, MIP-CONF-545, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-607, MIP-CONF-608, MIP-CONF-627, MIP-CONF-628, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-657, MIP-CONF-659, MIP-CONF-660, MIP-CONF-661, MIP-CONF-675, MIP-CONF-678, MIP-CONF-679, MIP-CONF-680, MIP-CONF-681, MIP-CONF-692, MIP-CONF-693, MIP-CONF-730, MIP-CONF-802, MIP-CONF-822, MIP-CONF-828, MIP-CONF-865, MIP-CONF-866, MIP-CONF-869 |
| T24 | lying projection of a hosted issuer | MIP-CONF-210, MIP-CONF-250, MIP-CONF-678, MIP-CONF-689, MIP-CONF-698, MIP-CONF-699, MIP-CONF-704, MIP-CONF-706, MIP-CONF-744, MIP-CONF-745, MIP-CONF-746, MIP-CONF-749, MIP-CONF-750, MIP-CONF-751, MIP-CONF-753, MIP-CONF-757, MIP-CONF-758, MIP-CONF-764, MIP-CONF-765, MIP-CONF-770, MIP-CONF-773, MIP-CONF-776, MIP-CONF-777, MIP-CONF-778, MIP-CONF-779, MIP-CONF-785, MIP-CONF-788, MIP-CONF-789, MIP-CONF-797, MIP-CONF-825, MIP-CONF-826, MIP-CONF-827, MIP-CONF-829, MIP-CONF-842 |
| T25 | error in the classification table (resource profile) | MIP-CONF-184, MIP-CONF-232, MIP-CONF-374, MIP-CONF-375, MIP-CONF-376, MIP-CONF-414 |
| T26 | interactive mode, request outside the pattern | MIP-CONF-251, MIP-CONF-261, MIP-CONF-262, MIP-CONF-424, MIP-CONF-425 |
| T27 | compromised executor, git (two variants) | MIP-CONF-214, MIP-CONF-215, MIP-CONF-317, MIP-CONF-325, MIP-CONF-442, MIP-CONF-472, MIP-CONF-487, MIP-CONF-488, MIP-CONF-504, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549, MIP-CONF-567, MIP-CONF-568, MIP-CONF-569, MIP-CONF-586, MIP-CONF-591, MIP-CONF-606, MIP-CONF-613, MIP-CONF-625, MIP-CONF-710, MIP-CONF-737, MIP-CONF-738, MIP-CONF-763, MIP-CONF-783, MIP-CONF-790, MIP-CONF-838, MIP-CONF-839, MIP-CONF-843 |
| T28 | activation of a canary package under a faulty policy | MIP-CONF-156, MIP-CONF-631, MIP-CONF-632, MIP-CONF-635, MIP-CONF-636, MIP-CONF-637, MIP-CONF-650, MIP-CONF-805 |
| T29 | split-brain with two jti stores | MIP-CONF-155, MIP-CONF-397, MIP-CONF-460, MIP-CONF-461, MIP-CONF-462, MIP-CONF-491, MIP-CONF-492, MIP-CONF-493, MIP-CONF-494, MIP-CONF-495, MIP-CONF-528, MIP-CONF-529, MIP-CONF-530, MIP-CONF-531, MIP-CONF-560, MIP-CONF-655, MIP-CONF-675, MIP-CONF-688, MIP-CONF-709 |
| T30 | unauthenticated Permit request (DoS, lease reservation) | MIP-CONF-153, MIP-CONF-320, MIP-CONF-799, MIP-CONF-800, MIP-CONF-801, MIP-CONF-818, MIP-CONF-819, MIP-CONF-820 |
| T31 | merge queue: the check saw the tree of the PR | MIP-CONF-223, MIP-CONF-516, MIP-CONF-538, MIP-CONF-539, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611, MIP-CONF-814, MIP-CONF-815, MIP-CONF-817 |
| T32 | probe token in the hands of the agent | MIP-CONF-243, MIP-CONF-381 |
| T33 | harness log with visible data outside the deletion rule | MIP-CONF-383, MIP-CONF-410, MIP-CONF-411, MIP-CONF-412 |
| T34 | preimage mismatch in the dual digest, parser differential | MIP-CONF-138, MIP-CONF-139, MIP-CONF-140, MIP-CONF-141, MIP-CONF-142, MIP-CONF-143, MIP-CONF-144, MIP-CONF-145, MIP-CONF-146, MIP-CONF-147, MIP-CONF-174, MIP-CONF-178, MIP-CONF-180, MIP-CONF-283, MIP-CONF-284, MIP-CONF-285, MIP-CONF-286, MIP-CONF-287, MIP-CONF-288, MIP-CONF-289, MIP-CONF-290, MIP-CONF-291, MIP-CONF-292, MIP-CONF-293, MIP-CONF-294, MIP-CONF-295, MIP-CONF-326, MIP-CONF-327, MIP-CONF-415, MIP-CONF-468, MIP-CONF-792, MIP-CONF-846 |
| T35 | TTL–veto window conflict | MIP-CONF-150, MIP-CONF-151, MIP-CONF-335, MIP-CONF-336 |
| T36 | authenticated Permit re-request DoS | MIP-CONF-154 |
| T37 | interactive mode for a non-idempotent or non-`exact` operation | MIP-CONF-129, MIP-CONF-261, MIP-CONF-380, MIP-CONF-403, MIP-CONF-404 |
| T38 | broker writes beyond the declared fields | MIP-CONF-138, MIP-CONF-148, MIP-CONF-604, MIP-CONF-605 |
| T39 | canary recognizable on the consumer side | MIP-CONF-157, MIP-CONF-158, MIP-CONF-281, MIP-CONF-525, MIP-CONF-536, MIP-CONF-622, MIP-CONF-623, MIP-CONF-631, MIP-CONF-635, MIP-CONF-636, MIP-CONF-637, MIP-CONF-645, MIP-CONF-646, MIP-CONF-649, MIP-CONF-651, MIP-CONF-669 |
| T40 | stateful endpoint on the host of the `inference_allowlist` | MIP-CONF-236, MIP-CONF-341 |
| T41 | Permit-ref fetch from the sandbox | MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446, MIP-CONF-447, MIP-CONF-821, MIP-CONF-822, MIP-CONF-823, MIP-CONF-824, MIP-CONF-870 |
| T42 | Permit signing key retired/revoked between issuance and consumption | MIP-CONF-163, MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-313, MIP-CONF-466 |
| T43 | `aud` is not the consumer on hosted git | MIP-CONF-123, MIP-CONF-389, MIP-CONF-395, MIP-CONF-451, MIP-CONF-452, MIP-CONF-453, MIP-CONF-512, MIP-CONF-515, MIP-CONF-540, MIP-CONF-541, MIP-CONF-542, MIP-CONF-567, MIP-CONF-570, MIP-CONF-816, MIP-CONF-818, MIP-CONF-824, MIP-CONF-870 |
| T44 | probe instance with a different configuration | MIP-CONF-243, MIP-CONF-381 |
| T45 | rulesets `bypass_actors` and integration auto-merge | MIP-CONF-224, MIP-CONF-225, MIP-CONF-226, MIP-CONF-321, MIP-CONF-322, MIP-CONF-416, MIP-CONF-418, MIP-CONF-436, MIP-CONF-476, MIP-CONF-477, MIP-CONF-520, MIP-CONF-521, MIP-CONF-522, MIP-CONF-543, MIP-CONF-544, MIP-CONF-545, MIP-CONF-550, MIP-CONF-558, MIP-CONF-571, MIP-CONF-572, MIP-CONF-573, MIP-CONF-592, MIP-CONF-596, MIP-CONF-597, MIP-CONF-607, MIP-CONF-610, MIP-CONF-628, MIP-CONF-721, MIP-CONF-776, MIP-CONF-813, MIP-CONF-823, MIP-CONF-861 |
| T46 | key rotation during a build without an anchor | MIP-CONF-165, MIP-CONF-202, MIP-CONF-203 |
| T47 | lying adapter passport | MIP-CONF-196, MIP-CONF-257, MIP-CONF-828, MIP-CONF-854 |
| T48 | compromise of the anchor provider, chain fork | MIP-CONF-166, MIP-CONF-167, MIP-CONF-507, MIP-CONF-508, MIP-CONF-630 |
| T49 | projection or MIP version mismatch, false `issuer_verified` | MIP-CONF-169, MIP-CONF-209, MIP-CONF-210, MIP-CONF-334, MIP-CONF-548, MIP-CONF-555, MIP-CONF-556, MIP-CONF-575, MIP-CONF-576, MIP-CONF-577, MIP-CONF-578, MIP-CONF-579, MIP-CONF-580, MIP-CONF-581, MIP-CONF-582, MIP-CONF-583, MIP-CONF-584, MIP-CONF-585, MIP-CONF-793, MIP-CONF-794, MIP-CONF-798, MIP-CONF-803, MIP-CONF-867 |
| T50 | break-glass in a forbidden state, compromise of one member of an M-of-N | MIP-CONF-170, MIP-CONF-171, MIP-CONF-266, MIP-CONF-269, MIP-CONF-377, MIP-CONF-384, MIP-CONF-426, MIP-CONF-427, MIP-CONF-434, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 |
| T51 | restoring the consume store from an old backup | MIP-CONF-159, MIP-CONF-160, MIP-CONF-394, MIP-CONF-448, MIP-CONF-449, MIP-CONF-450, MIP-CONF-496, MIP-CONF-497, MIP-CONF-499, MIP-CONF-523, MIP-CONF-524, MIP-CONF-525, MIP-CONF-526, MIP-CONF-527, MIP-CONF-531, MIP-CONF-554, MIP-CONF-557, MIP-CONF-559, MIP-CONF-560, MIP-CONF-561, MIP-CONF-562, MIP-CONF-564, MIP-CONF-566, MIP-CONF-595, MIP-CONF-599, MIP-CONF-600, MIP-CONF-601, MIP-CONF-602, MIP-CONF-603, MIP-CONF-615, MIP-CONF-618, MIP-CONF-619, MIP-CONF-620, MIP-CONF-621, MIP-CONF-630, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-642, MIP-CONF-647, MIP-CONF-657, MIP-CONF-659, MIP-CONF-660, MIP-CONF-661, MIP-CONF-662, MIP-CONF-664, MIP-CONF-677, MIP-CONF-679, MIP-CONF-680, MIP-CONF-681, MIP-CONF-682, MIP-CONF-683, MIP-CONF-684, MIP-CONF-685, MIP-CONF-686, MIP-CONF-688, MIP-CONF-692, MIP-CONF-693, MIP-CONF-694, MIP-CONF-695, MIP-CONF-696, MIP-CONF-697, MIP-CONF-708, MIP-CONF-713, MIP-CONF-714, MIP-CONF-719, MIP-CONF-725, MIP-CONF-733, MIP-CONF-734, MIP-CONF-750, MIP-CONF-751, MIP-CONF-752, MIP-CONF-774, MIP-CONF-811, MIP-CONF-812 |
| T52 | Unicode and path collision in the diff; (b′) forbidden function or trigger | MIP-CONF-190, MIP-CONF-256, MIP-CONF-259, MIP-CONF-277, MIP-CONF-349, MIP-CONF-350, MIP-CONF-351, MIP-CONF-352, MIP-CONF-353, MIP-CONF-354, MIP-CONF-355, MIP-CONF-356, MIP-CONF-357, MIP-CONF-358, MIP-CONF-359, MIP-CONF-360, MIP-CONF-361, MIP-CONF-362, MIP-CONF-363, MIP-CONF-364, MIP-CONF-365, MIP-CONF-366, MIP-CONF-428, MIP-CONF-518 |
| T53 | revocation within the snapshot age that is not on the snapshot (accepted window, documented) | MIP-CONF-112, MIP-CONF-162, MIP-CONF-830 |
| T54 | compromised resource server | MIP-CONF-254, MIP-CONF-409 |
| T55 | compromised database server on the (b′) path | MIP-CONF-258, MIP-CONF-260, MIP-CONF-344, MIP-CONF-345, MIP-CONF-518, MIP-CONF-519, MIP-CONF-552, MIP-CONF-587, MIP-CONF-722, MIP-CONF-726, MIP-CONF-727, MIP-CONF-730, MIP-CONF-731, MIP-CONF-732, MIP-CONF-851, MIP-CONF-852, MIP-CONF-856 |
| T56 | missing issuer countersignature, expiry of `countersign: pending` | MIP-CONF-134, MIP-CONF-205, MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-313, MIP-CONF-330, MIP-CONF-332, MIP-CONF-463, MIP-CONF-464, MIP-CONF-465, MIP-CONF-466, MIP-CONF-507, MIP-CONF-508, MIP-CONF-642, MIP-CONF-734 |
| T57 | two trees with the same OID, with differing `tree_sha256` | MIP-CONF-216, MIP-CONF-429, MIP-CONF-430, MIP-CONF-815 |
| T58 | writer after the inventory | MIP-CONF-228, MIP-CONF-282, MIP-CONF-478, MIP-CONF-479, MIP-CONF-521, MIP-CONF-546, MIP-CONF-574, MIP-CONF-592, MIP-CONF-593, MIP-CONF-594, MIP-CONF-596, MIP-CONF-597, MIP-CONF-598, MIP-CONF-606, MIP-CONF-608, MIP-CONF-627, MIP-CONF-639, MIP-CONF-640, MIP-CONF-666, MIP-CONF-667, MIP-CONF-844, MIP-CONF-845, MIP-CONF-861, MIP-CONF-869 |
| T59 | leak through the approved diff | MIP-CONF-182, MIP-CONF-198, MIP-CONF-311 |
| T60 | transport resend | MIP-CONF-230, MIP-CONF-231, MIP-CONF-233, MIP-CONF-314, MIP-CONF-342, MIP-CONF-367, MIP-CONF-509, MIP-CONF-535, MIP-CONF-565, MIP-CONF-700 |
| T21-solo | break-glass with one key, solo variant (one person, two devices) | MIP-CONF-266, MIP-CONF-170, MIP-CONF-384 |
| T50-solo | break-glass in a forbidden state, compromise of one member of an M-of-N, solo variant (one person, two devices) | MIP-CONF-266, MIP-CONF-269, MIP-CONF-170, MIP-CONF-384 |

### 12.9 Trace table (every MUST and MUST NOT)

The “Component” column names the actor that checks the rule (`verifier`, `store`, `issuer`, `consumption point`, `broker`, `anchor`, `integration`, `other`); the component of a test is the majority of the components of the rules referencing it, `integration` on a tie. Test-component exception (1.2ap U-47, 1.2as U-182): MIP-CONF-406 → `verifier`, MIP-CONF-407 → `consumption point`; a test marked `pending` (1.2ap U-80) is a case the verifier does not measure.

| Rule | Keyword | Tests | Consumption point | Precondition | T row | Component |
|---|---|---|---|---|---|---|
| MIP-OBJ-1 | MUST | MIP-CONF-100, MIP-CONF-328, MIP-CONF-484 | — | — | — | verifier |
| MIP-OBJ-2 | MUST NOT | MIP-CONF-118, MIP-CONF-328 | — | — | — | verifier |
| MIP-OBJ-3 | MUST | MIP-CONF-100, MIP-CONF-117, MIP-CONF-764, MIP-CONF-765, MIP-CONF-769 | — | — | T3, T20, T24 | verifier |
| MIP-OBJ-4 | MUST | MIP-CONF-119, MIP-CONF-120, MIP-CONF-121 | — | — | T3 | verifier |
| MIP-OBJ-5 | MUST | MIP-CONF-161, MIP-CONF-766, MIP-CONF-769 | adapter | — | T16 | verifier |
| MIP-OBJ-6 | MUST | MIP-CONF-124, MIP-CONF-247, MIP-CONF-441 | adapter | — | T2 | verifier |
| MIP-OBJ-7 | MUST | MIP-CONF-101, MIP-CONF-183, MIP-CONF-771 | — | — | T13, T16 | consumption point |
| MIP-OBJ-8 | MUST | MIP-CONF-126, MIP-CONF-318 | — | — | — | consumption point |
| MIP-OBJ-9 | MUST NOT | MIP-CONF-127 | — | — | T15 | consumption point |
| MIP-OBJ-10 | MUST | MIP-CONF-101, MIP-CONF-183 | — | — | — | consumption point |
| MIP-OBJ-11 | MUST | MIP-CONF-128 | — | — | — | consumption point |
| MIP-OBJ-12 | MUST | MIP-CONF-129 | — | — | T37 | consumption point |
| MIP-OBJ-13 | MUST | MIP-CONF-104, MIP-CONF-183 | — | — | — | consumption point |
| MIP-OBJ-14 | MUST | MIP-CONF-101, MIP-CONF-196 | — | any | T47 | consumption point |
| MIP-OBJ-15 | MUST | MIP-CONF-131 | adapter | any | T4 | consumption point |
| MIP-OBJ-16 | MUST NOT | MIP-CONF-130 | — | — | T1 | consumption point |
| MIP-OBJ-17 | MUST | MIP-CONF-253, MIP-CONF-743 | — | — | T3, T12, T13 | verifier |
| MIP-OBJ-18 | MUST | MIP-CONF-132, MIP-CONF-863 | — | — | T13 | verifier |
| MIP-OBJ-19 | MUST | MIP-CONF-133, MIP-CONF-433, MIP-CONF-474, MIP-CONF-757, MIP-CONF-758, MIP-CONF-860 | — | — | T13, T20, T24 | verifier |
| MIP-OBJ-20 | MUST | MIP-CONF-152 | — | — | — | verifier |
| MIP-OBJ-21 | MUST | MIP-CONF-102, MIP-CONF-134, MIP-CONF-401, MIP-CONF-466, MIP-CONF-467, MIP-CONF-507 | — | — | T42, T48, T56 | verifier |
| MIP-OBJ-22 | MUST | MIP-CONF-205, MIP-CONF-642, MIP-CONF-648 | — | — | T51, T56 | verifier |
| MIP-OBJ-23 | MUST | MIP-CONF-102, MIP-CONF-330, MIP-CONF-586, MIP-CONF-624, MIP-CONF-625, MIP-CONF-640, MIP-CONF-754 | — | — | T12, T13, T27, T56, T58 | verifier |
| MIP-OBJ-24 | MUST | MIP-CONF-114, MIP-CONF-309 | — | — | — | verifier |
| MIP-OBJ-25 | MUST | MIP-CONF-102, MIP-CONF-206, MIP-CONF-465 | — | — | T42, T56 | verifier |
| MIP-OBJ-26 | MUST | MIP-CONF-122, MIP-CONF-106, MIP-CONF-399, MIP-CONF-400, MIP-CONF-471, MIP-CONF-549, MIP-CONF-566, MIP-CONF-603, MIP-CONF-655, MIP-CONF-673, MIP-CONF-691, MIP-CONF-697, MIP-CONF-701, MIP-CONF-702, MIP-CONF-703, MIP-CONF-710, MIP-CONF-711, MIP-CONF-712, MIP-CONF-715, MIP-CONF-716, MIP-CONF-717, MIP-CONF-721, MIP-CONF-722, MIP-CONF-723, MIP-CONF-724, MIP-CONF-727, MIP-CONF-730, MIP-CONF-731, MIP-CONF-732 | adapter | any | T3, T4, T19, T23, T27, T29, T45, T51, T55 | store |
| MIP-OBJ-27 | MUST | MIP-CONF-162, MIP-CONF-112, MIP-CONF-666, MIP-CONF-676, MIP-CONF-718, MIP-CONF-712, MIP-CONF-728, MIP-CONF-729, MIP-CONF-735, MIP-CONF-736, MIP-CONF-741, MIP-CONF-742, MIP-CONF-747, MIP-CONF-748, MIP-CONF-755, MIP-CONF-756, MIP-CONF-758, MIP-CONF-759, MIP-CONF-760, MIP-CONF-773, MIP-CONF-774 | adapter | — | T3, T16, T20, T24, T51, T53, T58 | issuer |
| MIP-OBJ-28 | MUST | MIP-CONF-111, MIP-CONF-299, MIP-CONF-300, MIP-CONF-301, MIP-CONF-302, MIP-CONF-303, MIP-CONF-304, MIP-CONF-305, MIP-CONF-306, MIP-CONF-307, MIP-CONF-315, MIP-CONF-435 | — | — | T19 | anchor |
| MIP-OBJ-30 | MUST | MIP-CONF-105, MIP-CONF-136, MIP-CONF-135 | — | — | — | issuer |
| MIP-OBJ-31 | MUST NOT | MIP-CONF-136 | — | — | — | issuer |
| MIP-OBJ-32 | MUST NOT | MIP-CONF-135 | — | — | — | issuer |
| MIP-OBJ-33 | MUST | MIP-CONF-137, MIP-CONF-422, MIP-CONF-470, MIP-CONF-759, MIP-CONF-760 | adapter | — | T3, T20 | integration |
| MIP-OBJ-34 | MUST | MIP-CONF-114, MIP-CONF-309 | adapter | — | — | verifier |
| MIP-OBJ-35 | MUST | MIP-CONF-311, MIP-CONF-182 | — | — | T6, T59 | consumption point |
| MIP-OBJ-37 | MUST | MIP-CONF-319 | — | — | — | consumption point |
| MIP-OBJ-38 | MUST | MIP-CONF-207, MIP-CONF-472, MIP-CONF-473 | — | — | T27 | verifier |
| MIP-OBJ-39 | MUST | MIP-CONF-398, MIP-CONF-480, MIP-CONF-481, MIP-CONF-482, MIP-CONF-483, MIP-CONF-489, MIP-CONF-761, MIP-CONF-762 | — | — | — | verifier |
| MIP-OBJ-40 | MUST | MIP-CONF-451, MIP-CONF-452, MIP-CONF-453, MIP-CONF-518, MIP-CONF-540, MIP-CONF-541, MIP-CONF-551, MIP-CONF-570, MIP-CONF-850 | — | — | T43, T52, T55 | consumption point |
| MIP-OBJ-41 | MUST | MIP-CONF-548, MIP-CONF-555, MIP-CONF-556, MIP-CONF-575, MIP-CONF-576, MIP-CONF-577, MIP-CONF-578, MIP-CONF-579, MIP-CONF-580, MIP-CONF-581, MIP-CONF-582, MIP-CONF-583, MIP-CONF-584, MIP-CONF-585, MIP-CONF-606, MIP-CONF-639, MIP-CONF-678, MIP-CONF-869 | — | — | T23, T24, T27, T49, T58 | verifier |
| MIP-OBJ-42 | MUST | MIP-CONF-649, MIP-CONF-824 | — | — | T39, T41, T43 | consumption point |
| MIP-OBJ-43 | MUST NOT | MIP-CONF-114, MIP-CONF-584, MIP-CONF-828 | any | — | T23, T47, T49 | verifier |
| MIP-OBJ-44 | MUST NOT | MIP-CONF-829, MIP-CONF-842 | any | — | T20, T24 | verifier |
| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |
| MIP-WIRE-1 | MUST | MIP-CONF-101, MIP-CONF-191, MIP-CONF-792 | — | — | T34 | consumption point |
| MIP-WIRE-2 | MUST | MIP-CONF-103, MIP-CONF-141, MIP-CONF-815 | — | — | T31, T34, T57 | consumption point |
| MIP-WIRE-3 | MUST | MIP-CONF-103, MIP-CONF-141 | — | — | T34 | consumption point |
| MIP-WIRE-4 | MUST | MIP-CONF-104, MIP-CONF-138, MIP-CONF-148 | — | — | T34, T38 | broker |
| MIP-WIRE-5 | MUST | MIP-CONF-104, MIP-CONF-138 | exec | any | T34, T38 | broker |
| MIP-WIRE-6 | MUST | MIP-CONF-139, MIP-CONF-142 | — | — | T34 | broker |
| MIP-WIRE-7 | MUST NOT | MIP-CONF-139 | — | — | T34 | broker |
| MIP-WIRE-8 | MUST | MIP-CONF-138, MIP-CONF-468, MIP-CONF-469, MIP-CONF-509, MIP-CONF-510, MIP-CONF-535, MIP-CONF-565, MIP-CONF-604, MIP-CONF-697, MIP-CONF-702, MIP-CONF-717 | exec | any | T3, T34, T38, T51, T60 | broker |
| MIP-WIRE-9 | MUST NOT | MIP-CONF-140, MIP-CONF-147 | — | — | T34 | broker |
| MIP-WIRE-10 | MUST | MIP-CONF-102, MIP-CONF-405, MIP-CONF-406 | — | — | — | broker |
| MIP-WIRE-11 | MUST | MIP-CONF-148 | — | — | T38 | broker |
| MIP-WIRE-12 | MUST NOT | MIP-CONF-149 | — | — | T11 | broker |
| MIP-WIRE-13 | MUST | MIP-CONF-125, MIP-CONF-327, MIP-CONF-415 | — | — | T34 | verifier |
| MIP-WIRE-14 | MUST | MIP-CONF-216, MIP-CONF-326, MIP-CONF-327 | — | — | T34, T57 | verifier |
| MIP-WIRE-15 | MUST | MIP-CONF-100, MIP-CONF-102, MIP-CONF-793 | — | — | T49 | verifier |
| MIP-WIRE-16 | MUST | MIP-CONF-100, MIP-CONF-794, MIP-CONF-867 | — | — | T49 | verifier |
| MIP-WIRE-17 | MUST | MIP-CONF-100, MIP-CONF-798 | — | — | T49 | verifier |
| MIP-WIRE-18 | MUST | MIP-CONF-153, MIP-CONF-800, MIP-CONF-801 | — | — | T30 | issuer |
| MIP-PROTO-1 | MUST | MIP-CONF-150 | — | — | T35 | issuer |
| MIP-PROTO-2 | MUST | MIP-CONF-150 | — | — | T35 | issuer |
| MIP-PROTO-3 | MUST | MIP-CONF-150 | — | — | T35 | consumption point |
| MIP-PROTO-4 | MUST | MIP-CONF-151 | — | — | T35 | issuer |
| MIP-PROTO-5 | MUST | MIP-CONF-152 | — | — | — | issuer |
| MIP-PROTO-6 | MUST | MIP-CONF-100, MIP-CONF-153, MIP-CONF-320 | — | — | T30 | issuer |
| MIP-PROTO-7 | MUST | MIP-CONF-153, MIP-CONF-818 | — | — | T30, T43 | issuer |
| MIP-PROTO-8 | MUST | MIP-CONF-117, MIP-CONF-154, MIP-CONF-172, MIP-CONF-803, MIP-CONF-804, MIP-CONF-805 | — | — | T3, T4, T28, T36, T49 | issuer |
| MIP-PROTO-9 | MUST | MIP-CONF-155, MIP-CONF-106, MIP-CONF-397, MIP-CONF-460, MIP-CONF-461, MIP-CONF-495, MIP-CONF-528, MIP-CONF-529, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-832 | adapter | any | T3, T23, T29, T51 | store |
| MIP-PROTO-10 | MUST NOT | MIP-CONF-155 | adapter | any | T29 | store |
| MIP-PROTO-11 | MUST | MIP-CONF-106, MIP-CONF-172, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-440, MIP-CONF-538, MIP-CONF-650, MIP-CONF-676, MIP-CONF-696, MIP-CONF-777, MIP-CONF-779, MIP-CONF-788, MIP-CONF-834 | adapter | any | T2, T3, T4, T13, T16, T24, T27, T28, T31, T43, T51 | consumption point |
| MIP-PROTO-12 | MUST | MIP-CONF-173, MIP-CONF-233, MIP-CONF-791, MIP-CONF-790 | adapter | any | T4, T27, T60 | store |
| MIP-PROTO-13 | MUST | MIP-CONF-137, MIP-CONF-138, MIP-CONF-399, MIP-CONF-400, MIP-CONF-470, MIP-CONF-511, MIP-CONF-536, MIP-CONF-537, MIP-CONF-656, MIP-CONF-670, MIP-CONF-671, MIP-CONF-672, MIP-CONF-691, MIP-CONF-712, MIP-CONF-725, MIP-CONF-733, MIP-CONF-734, MIP-CONF-737, MIP-CONF-738, MIP-CONF-739, MIP-CONF-750, MIP-CONF-751, MIP-CONF-752, MIP-CONF-759, MIP-CONF-760, MIP-CONF-773, MIP-CONF-774, MIP-CONF-804, MIP-CONF-805 | adapter | — | T3, T15, T20, T24, T27, T28, T34, T38, T39, T51, T56 | issuer |
| MIP-PROTO-14 | MUST | MIP-CONF-172, MIP-CONF-710, MIP-CONF-711, MIP-CONF-716, MIP-CONF-721, MIP-CONF-762, MIP-CONF-763, MIP-CONF-781, MIP-CONF-790, MIP-CONF-813 | adapter | atomic_on_write | T3, T4, T27, T45 | consumption point |
| MIP-PROTO-15 | MUST | MIP-CONF-157, MIP-CONF-281, MIP-CONF-525 | adapter | — | T39, T51 | issuer |
| MIP-PROTO-16 | MUST NOT | MIP-CONF-157, MIP-CONF-281, MIP-CONF-622, MIP-CONF-623, MIP-CONF-631, MIP-CONF-635, MIP-CONF-636, MIP-CONF-645, MIP-CONF-651, MIP-CONF-669 | adapter | — | T28, T39 | issuer |
| MIP-PROTO-17 | MUST | MIP-CONF-156, MIP-CONF-158, MIP-CONF-637 | adapter | — | T28, T39 | issuer |
| MIP-PROTO-18 | MUST | MIP-CONF-157 | — | — | T39 | issuer |
| MIP-PROTO-19 | MUST | MIP-CONF-159, MIP-CONF-160, MIP-CONF-394, MIP-CONF-448, MIP-CONF-449, MIP-CONF-450, MIP-CONF-496, MIP-CONF-497, MIP-CONF-498, MIP-CONF-499, MIP-CONF-523, MIP-CONF-524, MIP-CONF-525, MIP-CONF-526, MIP-CONF-527, MIP-CONF-557, MIP-CONF-563, MIP-CONF-564, MIP-CONF-599, MIP-CONF-600, MIP-CONF-601, MIP-CONF-602, MIP-CONF-615, MIP-CONF-655, MIP-CONF-659, MIP-CONF-660, MIP-CONF-661, MIP-CONF-662, MIP-CONF-663, MIP-CONF-677, MIP-CONF-679, MIP-CONF-680, MIP-CONF-681, MIP-CONF-682, MIP-CONF-692, MIP-CONF-693, MIP-CONF-694, MIP-CONF-695, MIP-CONF-707, MIP-CONF-708, MIP-CONF-714, MIP-CONF-775, MIP-CONF-782, MIP-CONF-799, MIP-CONF-802, MIP-CONF-811, MIP-CONF-812 | adapter | — | T3, T23, T29, T30, T39, T51 | store |
| MIP-PROTO-20 | MUST | MIP-CONF-161, MIP-CONF-162, MIP-CONF-766, MIP-CONF-777, MIP-CONF-778, MIP-CONF-780 | adapter | — | T16, T24, T53 | issuer |
| MIP-PROTO-21 | MUST | MIP-CONF-162, MIP-CONF-830, MIP-CONF-831 | adapter | — | T16, T53 | consumption point |
| MIP-PROTO-22 | MUST | MIP-CONF-112, MIP-CONF-162 | adapter | — | T16, T53 | integration |
| MIP-PROTO-23 | MUST | MIP-CONF-163 | adapter | — | T42 | consumption point |
| MIP-PROTO-24 | MUST | MIP-CONF-123, MIP-CONF-395, MIP-CONF-453 | app | — | T43 | consumption point |
| MIP-PROTO-25 | MUST | MIP-CONF-164, MIP-CONF-201 | — | — | T17 | issuer |
| MIP-PROTO-26 | MUST | MIP-CONF-164, MIP-CONF-200 | — | — | T17 | issuer |
| MIP-PROTO-27 | MUST | MIP-CONF-165, MIP-CONF-612 | — | — | T19, T46 | anchor |
| MIP-PROTO-28 | MUST | MIP-CONF-111, MIP-CONF-316 | — | — | T19 | anchor |
| MIP-PROTO-29 | MUST | MIP-CONF-166, MIP-CONF-167 | — | — | T48 | anchor |
| MIP-PROTO-30 | MUST | MIP-CONF-165 | — | — | T19, T46 | anchor |
| MIP-PROTO-31 | MUST NOT | MIP-CONF-168 | — | — | — | verifier |
| MIP-PROTO-32 | MUST | MIP-CONF-154 | — | — | T36 | issuer |
| MIP-PROTO-33 | MUST | MIP-CONF-151, MIP-CONF-335, MIP-CONF-336 | adapter | — | T35 | issuer |
| MIP-PROTO-34 | MUST | MIP-CONF-169, MIP-CONF-803 | — | — | T49 | issuer |
| MIP-PROTO-35 | MUST | MIP-CONF-170, MIP-CONF-171, MIP-CONF-337, MIP-CONF-384 | — | — | T21, T50 | issuer |
| MIP-PROTO-36 | MUST | MIP-CONF-248, MIP-CONF-766 | — | — | T16, T20 | issuer |
| MIP-PROTO-37 | MUST NOT | MIP-CONF-247, MIP-CONF-240, MIP-CONF-246 | — | — | T1, T2, T11 | consumption point |
| MIP-PROTO-40 | MUST | MIP-CONF-383, MIP-CONF-410, MIP-CONF-411, MIP-CONF-412 | — | — | T33 | consumption point |
| MIP-PROTO-41 | MUST | MIP-CONF-396, MIP-CONF-454, MIP-CONF-455, MIP-CONF-456, MIP-CONF-457, MIP-CONF-458, MIP-CONF-500, MIP-CONF-501, MIP-CONF-502 | adapter | — | T19 | anchor |
| MIP-PROTO-42 | MUST | MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-440, MIP-CONF-514, MIP-CONF-515, MIP-CONF-547, MIP-CONF-632, MIP-CONF-652, MIP-CONF-653, MIP-CONF-665, MIP-CONF-666, MIP-CONF-667, MIP-CONF-668, MIP-CONF-689, MIP-CONF-733, MIP-CONF-806, MIP-CONF-807, MIP-CONF-833 | adapter | any | T2, T3, T16, T24, T28, T43, T51, T58 | issuer |
| MIP-PROTO-43 | MUST | MIP-CONF-462, MIP-CONF-491, MIP-CONF-492, MIP-CONF-493, MIP-CONF-494, MIP-CONF-530, MIP-CONF-531, MIP-CONF-675, MIP-CONF-687, MIP-CONF-688, MIP-CONF-709, MIP-CONF-713, MIP-CONF-719, MIP-CONF-720, MIP-CONF-725 | adapter | any | T3, T23, T29, T51 | store |
| MIP-PROTO-44 | MUST | MIP-CONF-559, MIP-CONF-560, MIP-CONF-561, MIP-CONF-562, MIP-CONF-595, MIP-CONF-612, MIP-CONF-618, MIP-CONF-619, MIP-CONF-620, MIP-CONF-629, MIP-CONF-630, MIP-CONF-642, MIP-CONF-647, MIP-CONF-664, MIP-CONF-683, MIP-CONF-697, MIP-CONF-698, MIP-CONF-704, MIP-CONF-709, MIP-CONF-713, MIP-CONF-720, MIP-CONF-810 | adapter | — | T3, T19, T24, T29, T48, T51, T56 | store |
| MIP-PROTO-45 | MUST | MIP-CONF-771, MIP-CONF-772, MIP-CONF-780 | — | — | T13, T16 | issuer |
| MIP-PROTO-46 | MUST | MIP-CONF-246, MIP-CONF-835, MIP-CONF-836, MIP-CONF-837 | — | — | T1 | issuer |
| MIP-PROTO-47 | MUST | — (deployment obligation, 1.2aq U-145) | — | — | — | consumption point |
| MIP-SEAL-1 | MUST | MIP-CONF-144, MIP-CONF-283, MIP-CONF-284, MIP-CONF-285, MIP-CONF-286 | — | — | T34 | consumption point |
| MIP-SEAL-2 | MUST | MIP-CONF-287, MIP-CONF-288, MIP-CONF-289, MIP-CONF-290, MIP-CONF-291 | — | — | T34 | consumption point |
| MIP-SEAL-3 | MUST | MIP-CONF-177 | — | — | — | consumption point |
| MIP-SEAL-4 | MUST | MIP-CONF-174 | — | — | T34 | consumption point |
| MIP-SEAL-5 | MUST | MIP-CONF-143, MIP-CONF-292 | — | — | T34 | consumption point |
| MIP-SEAL-6 | MUST | MIP-CONF-293 | — | — | T34 | consumption point |
| MIP-SEAL-7 | MUST | MIP-CONF-294 | — | — | T34 | consumption point |
| MIP-SEAL-8 | MUST | MIP-CONF-176 | — | — | — | consumption point |
| MIP-SEAL-9 | MUST | MIP-CONF-175, MIP-CONF-295 | — | — | T34 | consumption point |
| MIP-SEAL-10 | MUST | MIP-CONF-145 | — | — | T34 | consumption point |
| MIP-SEAL-11 | MUST | MIP-CONF-178 | — | — | T34 | consumption point |
| MIP-SEAL-12 | MUST | MIP-CONF-179, MIP-CONF-296, MIP-CONF-297, MIP-CONF-298 | — | — | T12 | consumption point |
| MIP-SEAL-13 | MUST | MIP-CONF-180 | — | — | T34 | consumption point |
| MIP-SEAL-14 | MUST | MIP-CONF-181 | — | — | T12 | other |
| MIP-SEAL-15 | MUST | MIP-CONF-182 | — | — | T6, T59 | consumption point |
| MIP-SEAL-16 | MUST NOT | MIP-CONF-182, MIP-CONF-198 | — | — | T6, T59 | consumption point |
| MIP-SEAL-17 | MUST | MIP-CONF-183 | — | — | — | consumption point |
| MIP-SEAL-18 | MUST | MIP-CONF-184, MIP-CONF-374, MIP-CONF-375, MIP-CONF-376, MIP-CONF-414 | — | — | T25 | consumption point |
| MIP-SEAL-19 | MUST | MIP-CONF-186, MIP-CONF-187, MIP-CONF-382 | — | — | T5, T14 | consumption point |
| MIP-SEAL-20 | MUST | MIP-CONF-188, MIP-CONF-382 | — | — | T14 | consumption point |
| MIP-SEAL-21 | MUST | MIP-CONF-189 | — | — | — | consumption point |
| MIP-SEAL-22 | MUST | MIP-CONF-190 | — | — | T52 | consumption point |
| MIP-SEAL-23 | MUST | MIP-CONF-191 | — | — | — | consumption point |
| MIP-SEAL-24 | MUST | MIP-CONF-192, MIP-CONF-795, MIP-CONF-185, MIP-CONF-867 | — | — | — | integration |
| MIP-SEAL-25 | MUST | MIP-CONF-193 | — | — | T8 | consumption point |
| MIP-SEAL-26 | MUST | MIP-CONF-194 | — | — | — | consumption point |
| MIP-SEAL-27 | MUST NOT | — (deployment obligation, 1.2ap U-97) | — | — | — | consumption point |
| MIP-SEAL-28 | MUST | MIP-CONF-196, MIP-CONF-854 | — | — | T47 | consumption point |
| MIP-SEAL-29 | MUST | MIP-CONF-198 | — | — | T59 | consumption point |
| MIP-SEAL-30 | MUST | MIP-CONF-197, MIP-CONF-371, MIP-CONF-372, MIP-CONF-373 | — | — | T20 | issuer |
| MIP-SEAL-31 | MUST | MIP-CONF-146 | — | — | T34 | consumption point |
| MIP-SEAL-32 | MUST | MIP-CONF-846 | — | — | T34 | consumption point |
| MIP-SEAL-33 | MUST | MIP-CONF-847 | — | — | — | consumption point |
| MIP-VER-1 | MUST | MIP-CONF-199, MIP-CONF-200, MIP-CONF-201, MIP-CONF-202, MIP-CONF-203, MIP-CONF-204, MIP-CONF-331 | — | — | T17, T46 | verifier |
| MIP-VER-2 | MUST | MIP-CONF-199 | — | — | T17 | verifier |
| MIP-VER-3 | MUST | MIP-CONF-200 | — | — | T17 | verifier |
| MIP-VER-4 | MUST | MIP-CONF-201 | — | — | T17 | verifier |
| MIP-VER-5 | MUST | MIP-CONF-202, MIP-CONF-203, MIP-CONF-201 | — | — | T17, T46 | verifier |
| MIP-VER-6 | MUST | MIP-CONF-203 | — | — | T46 | verifier |
| MIP-VER-7 | MUST | MIP-CONF-204, MIP-CONF-331 | — | — | T17 | verifier |
| MIP-VER-8 | MUST | MIP-CONF-102, MIP-CONF-206 | — | — | T42, T56 | verifier |
| MIP-VER-9 | MUST | MIP-CONF-102, MIP-CONF-332 | — | — | T56 | verifier |
| MIP-VER-10 | MUST | MIP-CONF-205, MIP-CONF-310, MIP-CONF-313, MIP-CONF-401, MIP-CONF-463, MIP-CONF-464, MIP-CONF-465, MIP-CONF-507 | — | — | T42, T48, T56 | verifier |
| MIP-VER-11 | MUST | MIP-CONF-114, MIP-CONF-207 | — | — | — | verifier |
| MIP-VER-12 | MUST | MIP-CONF-114, MIP-CONF-407 | — | — | — | verifier |
| MIP-VER-13 | MUST | MIP-CONF-114, MIP-CONF-255, MIP-CONF-761 | — | none | — | verifier |
| MIP-VER-14 | MUST | MIP-CONF-114, MIP-CONF-408 | — | read_only | — | verifier |
| MIP-VER-15 | MUST | MIP-CONF-114, MIP-CONF-233 | adapter | any | T60 | verifier |
| MIP-VER-16 | MUST | MIP-CONF-114, MIP-CONF-409, MIP-CONF-489, MIP-CONF-761, MIP-CONF-762, MIP-CONF-763, MIP-CONF-841 | — | atomic_on_write | T4, T19, T27, T54 | verifier |
| MIP-VER-17 | MUST | MIP-CONF-208, MIP-CONF-249 | — | atomic_on_write | T22 | verifier |
| MIP-VER-18 | MUST | MIP-CONF-207 | — | — | — | verifier |
| MIP-VER-19 | MUST | MIP-CONF-115, MIP-CONF-213, MIP-CONF-616, MIP-CONF-617, MIP-CONF-626, MIP-CONF-638, MIP-CONF-643, MIP-CONF-764, MIP-CONF-765, MIP-CONF-769, MIP-CONF-770, MIP-CONF-778, MIP-CONF-780, MIP-CONF-784, MIP-CONF-785, MIP-CONF-786, MIP-CONF-808, MIP-CONF-809 | — | — | T1, T3, T16, T17, T19, T20, T24 | verifier |
| MIP-VER-20 | MUST | MIP-CONF-211, MIP-CONF-333 | — | — | T18 | verifier |
| MIP-VER-21 | MUST | MIP-CONF-209, MIP-CONF-867 | — | — | T49 | verifier |
| MIP-VER-22 | MUST | MIP-CONF-209, MIP-CONF-334 | — | — | T49 | verifier |
| MIP-VER-23 | MUST NOT | MIP-CONF-210, MIP-CONF-250 | — | — | T24, T49 | verifier |
| MIP-VER-24 | MUST | — (deployment obligation, 1.2as U-181) | — | — | — | other |
| MIP-VER-25 | MUST | MIP-CONF-116 | — | — | — | verifier |
| MIP-VER-26 | MUST | MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-398 | — | — | T42, T56 | verifier |
| MIP-VER-27 | MUST | MIP-CONF-459, MIP-CONF-504, MIP-CONF-505, MIP-CONF-506, MIP-CONF-532, MIP-CONF-533, MIP-CONF-534, MIP-CONF-588, MIP-CONF-786, MIP-CONF-797 | — | — | T19, T24, T27 | verifier |
| MIP-VER-28 | MUST | MIP-CONF-744, MIP-CONF-745, MIP-CONF-746, MIP-CONF-753, MIP-CONF-754, MIP-CONF-757, MIP-CONF-788 | — | — | T12, T13, T24 | verifier |
| MIP-VER-29 | MUST | MIP-CONF-116, MIP-CONF-796, MIP-CONF-827 | — | — | T24 | verifier |
| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849, MIP-CONF-868 | — | — | T4, T27 | verifier |
| MIP-GIT-1 | MUST | MIP-CONF-106, MIP-CONF-155 | hook | atomic_on_write | T29 | consumption point |
| MIP-GIT-2 | MUST | MIP-CONF-217, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-437, MIP-CONF-438, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549, MIP-CONF-553, MIP-CONF-567, MIP-CONF-568, MIP-CONF-569, MIP-CONF-613, MIP-CONF-641, MIP-CONF-777, MIP-CONF-779, MIP-CONF-781 | hook | atomic_on_write | T2, T3, T4, T16, T23, T24, T27, T43, T51 | consumption point |
| MIP-GIT-3 | MUST | MIP-CONF-106, MIP-CONF-218, MIP-CONF-783, MIP-CONF-790, MIP-CONF-791, MIP-CONF-862 | hook | atomic_on_write | T3, T4, T27 | consumption point |
| MIP-GIT-4 | MUST | MIP-CONF-218, MIP-CONF-790, MIP-CONF-791 | hook | atomic_on_write | T4, T27 | store |
| MIP-GIT-5 | MUST NOT | MIP-CONF-219 | hook | atomic_on_write | — | consumption point |
| MIP-GIT-6 | MUST | MIP-CONF-106, MIP-CONF-159 | hook | — | T51 | consumption point |
| MIP-GIT-7 | MUST | MIP-CONF-220, MIP-CONF-821, MIP-CONF-824, MIP-CONF-870 | hook | — | T41, T43 | consumption point |
| MIP-GIT-8 | MUST | MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446, MIP-CONF-447, MIP-CONF-822, MIP-CONF-823, MIP-CONF-865, MIP-CONF-866 | — | — | T23, T41, T45 | consumption point |
| MIP-GIT-9 | MUST | MIP-CONF-214, MIP-CONF-216, MIP-CONF-429, MIP-CONF-430 | hook | atomic_on_write | T27, T57 | consumption point |
| MIP-GIT-10 | MUST | MIP-CONF-216 | hook | atomic_on_write | T57 | consumption point |
| MIP-GIT-11 | MUST | MIP-CONF-215, MIP-CONF-214, MIP-CONF-451, MIP-CONF-452, MIP-CONF-453 | hook | atomic_on_write | T4, T27, T43 | consumption point |
| MIP-GIT-12 | MUST | MIP-CONF-214 | hook | — | T27 | consumption point |
| MIP-GIT-13 | MUST | MIP-CONF-781, MIP-CONF-843 | hook | atomic_on_write | T4, T27 | consumption point |
| MIP-GIT-14 | MUST | MIP-CONF-222 | hook | — | — | consumption point |
| MIP-GIT-15 | MUST | MIP-CONF-107, MIP-CONF-225, MIP-CONF-321, MIP-CONF-322, MIP-CONF-325, MIP-CONF-416, MIP-CONF-418, MIP-CONF-476, MIP-CONF-477, MIP-CONF-866 | app | atomic_on_write | T27, T45 | consumption point |
| MIP-GIT-16 | MUST NOT | MIP-CONF-224 | app | — | T45 | consumption point |
| MIP-GIT-17 | MUST | MIP-CONF-223, MIP-CONF-516, MIP-CONF-517, MIP-CONF-538, MIP-CONF-550, MIP-CONF-611, MIP-CONF-667, MIP-CONF-678, MIP-CONF-689, MIP-CONF-690, MIP-CONF-698, MIP-CONF-699, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-770, MIP-CONF-814, MIP-CONF-815, MIP-CONF-816, MIP-CONF-817, MIP-CONF-825, MIP-CONF-826, MIP-CONF-864 | app | atomic_on_write | T3, T23, T24, T31, T43, T45, T57, T58 | consumption point |
| MIP-GIT-18 | MUST | MIP-CONF-225, MIP-CONF-226, MIP-CONF-323, MIP-CONF-324, MIP-CONF-416, MIP-CONF-417, MIP-CONF-418, MIP-CONF-436, MIP-CONF-476, MIP-CONF-477, MIP-CONF-545, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611, MIP-CONF-861 | app | — | T23, T27, T31, T45 | consumption point |
| MIP-GIT-19 | MUST | MIP-CONF-226, MIP-CONF-436, MIP-CONF-521, MIP-CONF-596, MIP-CONF-820 | app | — | T23, T30, T45, T58 | issuer |
| MIP-GIT-20 | MUST NOT | MIP-CONF-226 | app | — | T23, T45 | consumption point |
| MIP-GIT-21 | MUST | MIP-CONF-229 | app | — | T23 | consumption point |
| MIP-GIT-22 | MUST | MIP-CONF-228, MIP-CONF-844, MIP-CONF-845 | adapter | — | T58 | consumption point |
| MIP-GIT-23 | MUST | MIP-CONF-227, MIP-CONF-324, MIP-CONF-865 | adapter | — | T23 | consumption point |
| MIP-GIT-24 | MUST | MIP-CONF-222, MIP-CONF-370 | app | — | T23 | consumption point |
| MIP-GIT-25 | MUST | MIP-CONF-107, MIP-CONF-254 | — | — | T54 | issuer |
| MIP-GIT-26 | MUST | MIP-CONF-102, MIP-CONF-183 | — | — | — | consumption point |
| MIP-GIT-27 | MUST | MIP-CONF-442, MIP-CONF-107, MIP-CONF-488, MIP-CONF-818 | app | atomic_on_write | T2, T27, T30, T43 | consumption point |
| MIP-GIT-28 | MUST | MIP-CONF-478, MIP-CONF-479, MIP-CONF-546, MIP-CONF-574, MIP-CONF-592, MIP-CONF-593, MIP-CONF-597, MIP-CONF-598, MIP-CONF-608, MIP-CONF-627, MIP-CONF-819 | app | — | T23, T30, T45, T58 | issuer |
| MIP-GIT-29 | MUST | MIP-CONF-520, MIP-CONF-543, MIP-CONF-544, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-589, MIP-CONF-607, MIP-CONF-609, MIP-CONF-610, MIP-CONF-628, MIP-CONF-813 | app | atomic_on_write | T4, T23, T45 | issuer |
| MIP-MCP-1 | MUST | MIP-CONF-240, MIP-CONF-239 | exec | any | T11 | broker |
| MIP-MCP-2 | MUST NOT | MIP-CONF-230 | exec | any | T60 | broker |
| MIP-MCP-3 | MUST | MIP-CONF-231, MIP-CONF-314 | exec | any | T60 | broker |
| MIP-MCP-4 | MUST | MIP-CONF-232 | — | — | T25 | broker |
| MIP-MCP-5 | MUST | MIP-CONF-233 | exec | any | T60 | broker |
| MIP-MCP-6 | MUST | MIP-CONF-234 | — | — | T14 | broker |
| MIP-MCP-7 | MUST NOT | MIP-CONF-234 | — | — | T14 | broker |
| MIP-MCP-8 | MUST | MIP-CONF-232, MIP-CONF-251 | — | — | T25, T26 | broker |
| MIP-MCP-9 | MUST | MIP-CONF-235, MIP-CONF-339 | — | — | T10 | broker |
| MIP-MCP-10 | MUST | MIP-CONF-187, MIP-CONF-340 | — | — | T5 | broker |
| MIP-MCP-11 | MUST NOT | MIP-CONF-236, MIP-CONF-341 | — | — | T40 | broker |
| MIP-MCP-12 | MUST | MIP-CONF-237, MIP-CONF-423 | — | — | T7 | broker |
| MIP-MCP-13 | MUST | MIP-CONF-239, MIP-CONF-443 | exec | — | T2, T11 | broker |
| MIP-MCP-14 | MUST NOT | MIP-CONF-187 | — | — | T5 | broker |
| MIP-MCP-15 | MUST | MIP-CONF-241, MIP-CONF-238 | — | — | T6 | broker |
| MIP-MCP-16 | MUST | MIP-CONF-114, MIP-CONF-342 | exec | read_only | T60 | broker |
| MIP-MCP-17 | MUST | MIP-CONF-242, MIP-CONF-243 | — | — | T10, T32, T44 | broker |
| MIP-MCP-18 | MUST | MIP-CONF-244 | — | — | T8 | broker |
| MIP-MCP-20 | MUST | MIP-CONF-343, MIP-CONF-413 | — | — | T7 | broker |
| MIP-MCP-21 | MUST | MIP-CONF-381 | — | — | T32, T44 | broker |
| MIP-DB-1 | MUST | MIP-CONF-255 | exec | atomic_on_write | — | consumption point |
| MIP-DB-2 | MUST | MIP-CONF-255, MIP-CONF-851 | exec | none | T55 | consumption point |
| MIP-DB-3 | MUST | MIP-CONF-255, MIP-CONF-344 | exec | atomic_on_write | T55 | consumption point |
| MIP-DB-4 | MUST | MIP-CONF-108 (pending), MIP-CONF-258, MIP-CONF-367 | exec | atomic_on_write | T55, T60 | consumption point |
| MIP-DB-5 | MUST | MIP-CONF-255, MIP-CONF-345 | exec | atomic_on_write | T55 | consumption point |
| MIP-DB-6 | MUST | MIP-CONF-256, MIP-CONF-346, MIP-CONF-347, MIP-CONF-348 | exec | atomic_on_write | T52 | consumption point |
| MIP-DB-7 | MUST NOT | MIP-CONF-256, MIP-CONF-349, MIP-CONF-350, MIP-CONF-351, MIP-CONF-352, MIP-CONF-353, MIP-CONF-354, MIP-CONF-355, MIP-CONF-356, MIP-CONF-357, MIP-CONF-358, MIP-CONF-359, MIP-CONF-360, MIP-CONF-361, MIP-CONF-362, MIP-CONF-363, MIP-CONF-364, MIP-CONF-365 | exec | atomic_on_write | T52 | consumption point |
| MIP-DB-8 | MUST | MIP-CONF-257 | exec | atomic_on_write | T47 | consumption point |
| MIP-DB-9 | MUST | MIP-CONF-258 | exec | atomic_on_write | T55 | consumption point |
| MIP-DB-10 | MUST | MIP-CONF-259 | exec | atomic_on_write | T52 | consumption point |
| MIP-DB-11 | MUST | MIP-CONF-258, MIP-CONF-366, MIP-CONF-421 | exec | atomic_on_write | T52, T55 | consumption point |
| MIP-DB-12 | MUST | MIP-CONF-260, MIP-CONF-552 | exec | atomic_on_write | T55 | consumption point |
| MIP-DB-13 | MUST | MIP-CONF-259, MIP-CONF-428 | — | — | T52 | consumption point |
| MIP-DB-14 | MUST | MIP-CONF-444 | exec | atomic_on_write | T2 | consumption point |
| MIP-DB-15 | MUST | MIP-CONF-519, MIP-CONF-587, MIP-CONF-852, MIP-CONF-856 | exec | atomic_on_write | T55 | consumption point |
| MIP-DB-16 | MUST | — (deployment obligation, 1.2aq U-130) | exec | atomic_on_write | — | consumption point |
| MIP-UI-1 | MUST | MIP-CONF-113, MIP-CONF-129, MIP-CONF-380, MIP-CONF-403, MIP-CONF-404 | exec | none | T37 | issuer |
| MIP-UI-2 | MUST | MIP-CONF-113, MIP-CONF-251, MIP-CONF-309, MIP-CONF-424, MIP-CONF-425 | exec | none | T26 | consumption point |
| MIP-UI-3 | MUST NOT | MIP-CONF-261 | — | — | T26, T37 | issuer |
| MIP-UI-4 | MUST | MIP-CONF-262 | exec | none | T26 | consumption point |
| MIP-UI-5 | MUST | MIP-CONF-263, MIP-CONF-264 | exec | — | — | consumption point |
| MIP-UI-7 | MUST NOT | MIP-CONF-265 | — | — | T14 | consumption point |
| MIP-UI-8 | MUST | MIP-CONF-251 | — | — | T26 | consumption point |
| MIP-SOLO-1 | MUST | MIP-CONF-109, MIP-CONF-266, MIP-CONF-426, MIP-CONF-427, MIP-CONF-474, MIP-CONF-475, MIP-CONF-490, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 | — | — | T13, T21, T50 | issuer |
| MIP-SOLO-2 | MUST NOT | — (deployment obligation, 1.2aq U-165) | — | — | — | other |
| MIP-SOLO-3 | MUST NOT | MIP-CONF-266, MIP-CONF-434 | — | — | T21, T50 | verifier |
| MIP-SOLO-4 | MUST | MIP-CONF-268 | — | — | T12 | other |
| MIP-SOLO-5 | MUST | MIP-CONF-269 | — | — | T50 | issuer |
| MIP-SOLO-6 | MUST | MIP-CONF-377 | — | — | T50 | issuer |
| MIP-SOLO-7 | MUST | MIP-CONF-378 | — | — | T14 | issuer |
| MIP-SOLO-8 | MUST | MIP-CONF-109, MIP-CONF-266, MIP-CONF-384 | — | — | T21, T50 | other |
| MIP-SOLO-9 | MUST | MIP-CONF-419, MIP-CONF-420, MIP-CONF-853 | — | — | T13 | other |
| MIP-SOLO-10 | MUST | MIP-CONF-427, MIP-CONF-132 | — | — | T13, T21, T50 | verifier |
| MIP-SOLO-11 | MUST | — (deployment obligation, 1.2aq U-166) | — | — | — | other |
| MIP-XLT-1 | MUST | MIP-CONF-110, MIP-CONF-270, MIP-CONF-431, MIP-CONF-432 | — | — | T12 | other |
| MIP-XLT-2 | MUST | MIP-CONF-273, MIP-CONF-110 | — | — | T12 | other |
| MIP-XLT-3 | MUST | MIP-CONF-270 | — | — | T12 | other |
| MIP-XLT-4 | MUST | MIP-CONF-271 | — | — | T12 | other |
| MIP-XLT-5 | MUST | MIP-CONF-272 | — | — | T12 | other |
| MIP-XLT-6 | MUST | MIP-CONF-273, MIP-CONF-402 | — | — | T12 | other |
| MIP-XLT-7 | MUST | MIP-CONF-274 | — | — | T12 | other |
| MIP-XLT-8 | MUST | MIP-CONF-275 | — | — | T12 | other |
| MIP-XLT-9 | MUST | MIP-CONF-276, MIP-CONF-858, MIP-CONF-859 | — | — | T12 | other |
| MIP-XLT-10 | MUST | MIP-CONF-253 | — | — | T12 | other |
| MIP-XLT-11 | MUST | MIP-CONF-110, MIP-CONF-388 | — | — | T12 | other |
| MIP-XLT-12 | MUST | MIP-CONF-110, MIP-CONF-368 | — | — | T12 | other |
| MIP-XLT-13 | MUST NOT | MIP-CONF-276, MIP-CONF-369, MIP-CONF-857, MIP-CONF-858, MIP-CONF-859 | — | — | T12 | other |
| MIP-XLT-14 | MUST | MIP-CONF-277 | — | — | T12, T52 | other |
| MIP-CONF-1 | MUST | MIP-CONF-116, MIP-CONF-385 | — | — | — | integration |
| MIP-CONF-2 | MUST | MIP-CONF-246, MIP-CONF-386 | — | — | T1 | integration |
| MIP-CONF-3 | MUST | MIP-CONF-116, MIP-CONF-387 | — | — | — | integration |
| MIP-CONF-4 | MUST | MIP-CONF-283 | — | — | T34 | integration |
| MIP-CONF-5 | MUST | MIP-CONF-308 | — | — | — | integration |
| MIP-CONF-6 | MUST | MIP-CONF-278 | — | — | — | integration |
| MIP-CONF-7 | MUST | MIP-CONF-233, MIP-CONF-218, MIP-CONF-367 | adapter | any | T60 | consumption point |
| MIP-CONF-8 | MUST | MIP-CONF-245 | — | — | T9 | integration |
| MIP-CONF-9 | MUST | MIP-CONF-855 | — | — | — | integration |
| MIP-MEAS-1 | MUST | MIP-CONF-279 | — | — | — | integration |
| MIP-MEAS-2 | MUST | MIP-CONF-279 | — | — | — | integration |
| MIP-MEAS-3 | MUST | MIP-CONF-279 | — | — | — | integration |
| MIP-MEAS-4 | MUST | MIP-CONF-279 | — | — | — | integration |
| MIP-MEAS-5 | MUST | MIP-CONF-280 | — | — | — | integration |
| MIP-MEAS-6 | MUST | MIP-CONF-280 | — | — | — | integration |
| MIP-MEAS-7 | MUST | MIP-CONF-279 | — | — | — | integration |
| MIP-MEAS-8 | MUST | MIP-CONF-282 | adapter | — | T58 | integration |
| MIP-MEAS-9 | MUST | MIP-CONF-281 | adapter | — | T39 | integration |
| MIP-DIV-1 | MUST | MIP-CONF-104, MIP-CONF-138 | — | — | T34, T38 | consumption point |
| MIP-DIV-2 | MUST | MIP-CONF-200 | — | — | T17 | verifier |
| MIP-DIV-3 | MUST | MIP-CONF-162 | adapter | — | T16, T53 | consumption point |
| MIP-DIV-4 | MUST NOT | MIP-CONF-379 | — | — | — | verifier |
| MIP-DIV-5 | MUST | MIP-CONF-503 | — | — | T19 | anchor |
| MIP-DIV-6 | MUST NOT | MIP-CONF-508 | — | — | T48, T56 | verifier |
| MIP-DIV-7 | MUST NOT | MIP-CONF-522 | — | — | T45 | verifier |
| MIP-DIV-8 | MUST NOT | MIP-CONF-539, MIP-CONF-817 | — | — | T31 | verifier |
| MIP-DIV-9 | MUST NOT | MIP-CONF-554 | — | — | T51 | verifier |
| MIP-DIV-10 | MUST NOT | MIP-CONF-573 | — | — | T23, T45 | consumption point |
| MIP-DIV-11 | MUST NOT | MIP-CONF-594 | — | — | T58 | verifier |
| MIP-DIV-12 | MUST NOT | MIP-CONF-605 | — | — | T38 | verifier |
| MIP-DIV-13 | MUST NOT | MIP-CONF-614 | — | — | T19 | verifier |
| MIP-DIV-14 | MUST NOT | MIP-CONF-621 | — | — | T51 | verifier |
| MIP-DIV-15 | MUST NOT | MIP-CONF-644 | — | — | T17 | verifier |
| MIP-DIV-16 | MUST NOT | MIP-CONF-646 | — | — | T39 | verifier |
| MIP-DIV-17 | MUST NOT | MIP-CONF-657, MIP-CONF-658, MIP-CONF-684, MIP-CONF-685, MIP-CONF-686 | — | — | T3, T19, T23, T51 | store |
| MIP-DIV-18 | MUST NOT | MIP-CONF-700 | — | — | T3, T60 | verifier |
| MIP-DIV-19 | MUST NOT | MIP-CONF-726 | — | — | T55 | verifier |
| MIP-DIV-20 | MUST NOT | MIP-CONF-749, MIP-CONF-757, MIP-CONF-758, MIP-CONF-770 | — | — | T13, T20, T24 | verifier |
| MIP-DIV-21 | MUST NOT | MIP-CONF-767, MIP-CONF-768 | — | — | T11, T20 | verifier |
| MIP-DIV-22 | MUST NOT | MIP-CONF-776, MIP-CONF-770, MIP-CONF-778, MIP-CONF-788, MIP-CONF-789 | — | — | T13, T16, T24, T45 | verifier |

Note (1.2ap U-36): no rule text change; the DIV rule of the broker is MIP-DIV-1, MIP-DIV-12 and MIP-DIV-18 are verifier rules.

Note (1.2ap U-63): the case of the expired TSA certificate is `pending` while MIP-DEF-23 is deferred.

Note (1.2ap U-70): the anchor component marks the NTS time rows of MIP-PROTO-41; MIP-PROTO-44 is store/issuer, MIP-VER-20 is verifier.

## 13. MEAS — measurement plan

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-MEAS-1 | MUST | The measurement plan of 13.2 is pre-registered before the measurement starts, without a threshold number. The fields of the pre-registration record: `registered_at`, `unit`, `metrics`, `denominators` (per metric {`included`, `excluded`, `missing`, `total`}) and `report_form`. | internal rationale; TL; 1.2aq U-146 |
| MIP-MEAS-2 | MUST | The unit of measurement is the package. | TL |
| MIP-MEAS-3 | MUST | Metrics: automatic rate, STEP_UP rate and rejected rate; E_NO_TRANSLATOR rate; false accept and false reject; stage boundary frequency and stage boundary time; CAS conflict; p50 time and p95 time. Identifiers: `auto_rate`, `step_up_rate`, `rejected_rate`, `no_translator_rate`, `false_accept`, `false_reject`, `boundary_frequency`, `boundary_time`, `cas_conflict`, `p50`, `p95`. | TL; internal rationale; 1.2aq U-146 |
| MIP-MEAS-4 | MUST | The denominator of every rate is fixed, and the missing cases and the exclusions appear as numbers next to the denominator. | TL |
| MIP-MEAS-5 | MUST | The confidence bound is computed per Clopper–Pearson, with stratification by template and repo. The bound is one-sided, 95% (α = 0.05), the level of the rule of three (MIP-MEAS-6). | TL; 1.2aq U-146 |
| MIP-MEAS-6 | MUST | With zero failures the upper bound is 3/n per the rule of three. | TL |
| MIP-MEAS-7 | MUST | The form of the report: “<X% upper bound for this workflow”. X is a percentage rounded to one decimal place. | TL; internal rationale; 1.2aq U-146 |
| MIP-MEAS-8 | MUST | The continuity of the writer inventory is a measurement, and every aggregate carries the number of writers that appeared since the previous inventory. | TL |
| MIP-MEAS-9 | MUST | The canary is a mutation of a real package with a decoy target and history traces, and the decoy stands in the namespace of the policy. | TL; internal rationale |

## 14. DIV — intentional divergences

| Identifier | Keyword | Rule | Reference |
|---|---|---|---|
| MIP-DIV-1 | MUST | The `wire_digest` is intentionally not equal to the `action_digest`: it differs by the declared broker transformation (cf. munoz-01 §3.2 equality, EMILIA execution-integrity). | internal rationale |
| MIP-DIV-2 | MUST | The signature of a revoked key is REVOKED_KEY for every signing time (cf. receipts-13 §7.3, where the receipt of a later revoked key remains valid offline). | internal rationale |
| MIP-DIV-3 | MUST | With a stale snapshot there is no activation (cf. EP-STATUS-v1, where the stale status is INDETERMINATE). | internal rationale |
| MIP-DIV-4 | MUST NOT | No statement about the sealing of the source tree can be made from a build output (the `claims` enum contains no such code, MIP-OBJ-41). | TL |
| MIP-DIV-5 | MUST | The error of the NTP offset lies in the range [−δ/2, δ/2] under any path asymmetry, if δ is the RTT measured by the client, therefore the δ/2 term of the `time_error_bound` covers the delay attack; the residual effect is that the attacker can increase δ, and with it the bound, which stops the activation at the `max_time_error_bound` of the policy (MIP-PROTO-41). | own derivation from the RFC 5905 §8 on-wire formulas: “theta = T(B) - T(A) = 1/2 * [(T2-T1) + (T3-T4)]”, “delta = T(ABA) = (T4-T1) - (T3-T2)”; with one-way delays d1, d2 ≥ 0, θ − θ0 = (d1 − d2)/2 and δ = d1 + d2, hence \|θ − θ0\| ≤ δ/2; RFC 8915 §8.6 (Delay Attacks) (measured 2026-11-08) |
| MIP-DIV-6 | MUST NOT | The receipt cannot claim that the issuer time of an unanchored countersignature protects against a lie of the issuer, or that the anchor time of an anchored countersignature protects against a compromise of the TSA; these are residual risks (the `claims` enum contains no such code, MIP-OBJ-41). | internal rationale (T56, T48) |
| MIP-DIV-7 | MUST NOT | The receipt and the passport cannot claim that the hosted enforce protects against a compromise of the admin or of the inventory App: MIP-GIT-28 and MIP-GIT-29 only detect this, they do not prevent it (the `claims` enum contains no such code, MIP-OBJ-41). | TL; internal rationale |
| MIP-DIV-8 | MUST NOT | On the commit of a merge group containing more than one PR the receipt cannot carry `enforcement: required_check_post` (the `merge_group_size` of the receipt is the PR count of the hosted merge group, 2.1; with `required_check_post` a value other than 1, or null, is a schema error, measured by the verifier): the hosted enforce is intentionally narrowed to the single-PR group (MIP-GIT-17). | TL; internal rationale |
| MIP-DIV-9 | MUST NOT | The executor can rewrite the content of its own store; the MIP does not prevent this, but the TPM only allows the head chain (MIP-PROTO-19) to be extended, therefore the executor cannot rewrite the root of an already certified mutation unnoticed: the anchored leaves are detected by the consistency proof (RFC 6962 §2.1.2), the mutations added since the latest anchor by the head chain recomputation at anchoring (MIP-PROTO-44), within the anchor interval; the receipt cannot claim that the store is protected against the executor (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-PROTO-44; MIP-DEF-17; MIP-OBJ-28 |
| MIP-DIV-10 | MUST NOT | For a protected branch without a force-push or deletion prohibition the receipt cannot carry the `ENFORCE_ACTIVE` code and the `required_check_post` enforcement: in an organization without an audit log, a transient commit removed by a force push has no source (the compare API does not see it, because it is not an ancestor of the head), therefore there the prohibition is the only lock, and without it the target is `observe` (MIP-GIT-18, MIP-GIT-29). | TL; GitHub REST compare API |
| MIP-DIV-11 | MUST NOT | After the mutual detection of MIP-GIT-28 the residual risk is only the simultaneous compromise of the inventory App and the issuer App; the MIP does not detect this, and the receipt cannot claim that the inventory is protected against it (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-GIT-28 |
| MIP-DIV-12 | MUST NOT | If the executor controls both the store and the sending, and the response of the provider is not timestamped, the MIP does not detect the combination of a backdated `attempted_at` and a provider response fetched before the request; the receipt cannot claim protection against this (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-WIRE-8; MIP-OBJ-26 |
| MIP-DIV-13 | MUST NOT | The MIP does not detect the simultaneous compromise of both NTS sources (false time in the same direction, small difference between the sources); the anchor time (MIP-VER-27) bounds this afterwards, and the receipt cannot claim protection against it (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-PROTO-41; RFC 8915 §8.5 |
| MIP-DIV-14 | MUST NOT | An effect executed in the anchor interval has already happened when the compromise of the store is detected; the detection window is the anchor interval (at most one Permit TTL, MIP-PROTO-44), a withheld, swapped or missing mutation is detected by the head chain recomputation at anchoring, and the receipt cannot claim a window shorter than this, or prevention (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-PROTO-44 |
| MIP-DIV-15 | MUST NOT | With `anchored` `as_of`, in offline verification a compromise discovered after the (latest) chain element used by the verifier (with a backdated `compromised_at`) is not visible; the window is the age of the chain element used (without an upper bound, MIP-VER-19), and the receipt cannot claim a shorter window or the detection of such a compromise (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-VER-19 |
| MIP-DIV-16 | MUST NOT | The timing side channel of the canary matching is not closed: the response time of the issuer can distinguish a canary hit from the other activation rejections (MIP-PROTO-16); the receipt and the adapter passport cannot claim that the canary cannot be recognized by timing either (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-PROTO-16 |
| MIP-DIV-17 | MUST NOT | Undefining the index and redefining it with the same publicArea gives the same NV Name, and so the same `counter_id` and `chain_id` (the NV Name is the hash of the nameAlg and the nvPublicArea, MIP-PROTO-19), therefore the protection is not the Name: the first increment of the redefined counter gives a greater value than any value the counter with the same Name has ever had, the redefined head chain restarts from the provisioning value (MIP-PROTO-19), so the saved (C, E) pair cannot be reproduced, and a redefined index presented as the continuation of the registered store diverges in the recomputation at anchoring (compromise, MIP-PROTO-44); the issuer records the TPMS_CLOCK_INFO (clock, resetCount, restartCount, safe) from every attestation, between heads the resetCount cannot decrease, the clock cannot decrease (except at a documented TPM Reset, when the resetCount increases), and a new head with clock = 0 and resetCount = 0 (TPM2_Clear) is a new store, accepted only with the owner's signed re-attestation (MIP-PROTO-9); TPMA_NV_POLICY_DELETE and TPMA_NV_PLATFORMCREATE are not requirements; the receipt cannot claim the continuity of the old and the new store (the `claims` enum contains no such code, MIP-OBJ-41); TPM Reset and TPM Restart do not affect the chain with TPMA_NV_CLEAR_STCLEAR = CLEAR and TPMA_NV_ORDERLY = CLEAR (MIP-PROTO-19). | TL; MIP-PROTO-19; TCG TPM 2.0 Library v185 (2026-03-12, measured 2026-11-08): Part 1 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) §13 Names, p. 89: “The Name associated with an NV Index will change based on changes to the attributes of the Index.”, Table 9, p. 90: “Name ∶= nameAlg ∥ HnameAlg (handle → nvPublicArea)”; Part 1 §34.2.6.3 NV Counter Index, p. 249: “If it is CLEAR, then the TPM will initialize the 8-octet counter value such that the first increment will set a value that is greater than any value that a counter Index with the same Name has had over the lifetime of the TPM.”; Part 3 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf) §31.2 NV Counters, p. 342: “When an NV counter is incremented for the first time, the TPM shall initialize the 8-octet counter value with a number that is greater than any value that a counter Index with the same Name has had over the lifetime of the TPM.”; Part 3 §31.9.1 TPM2_NV_Extend, p. 357: “Once SET, TPMA_NV_WRITTEN remains SET until the NV Index is undefined, unless the TPMA_NV_CLEAR_STCLEAR attribute is SET and a TPM Reset or TPM Restart occurs.”, and §31.7 TPM2_NV_Write, p. 353: “Once SET, TPMA_NV_WRITTEN remains SET until the NV Index is undefined or the NV Index is cleared.”; Part 2 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf) §10.10.1 Table 142 TPMS_CLOCK_INFO, p. 158: “clock … This value is reset to zero when the Storage Primary Seed is changed (TPM2_Clear()).”, “resetCount … number of occurrences of TPM Reset since the last TPM2_Clear()”, §10.10.3, p. 159: “This counter shall increment on each TPM Reset. This counter shall be reset to zero by TPM2_Clear().”; POLICY_DELETE and PLATFORMCREATE require platform authorization, which the writer of the store does not possess: Part 3 §31.5, p. 349: “This command allows removal of a platform-created NV Index that has TPMA_NV_POLICY_DELETE SET.”, Part 2 Table 249 bit 30, p. 210: “SET (1): This Index may be undefined with Platform Authorization but not with Owner Authorization.” |
| MIP-DIV-18 | MUST NOT | For a REJECTED binding without authentic evidence, a new Permit issued after the expiry of the holding Permit or after the owner revocation object (MIP-OBJ-27, MIP-PROTO-13 (4)) is not idempotent: with a provider that gives no signed response, the old attempt and the new Permit can produce a double effect; the window is at most one Permit TTL (MIP-OBJ-26), and the receipt cannot claim that this double effect is excluded (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-OBJ-26; MIP-WIRE-8 |
| MIP-DIV-19 | MUST NOT | The price of the DB branch: the DB server per MIP-DEF-18 attests its present state (therefore per MIP-DB-12 `proves: resource_transition` can be given), but it cannot attest the absence in the history, i.e. the absence of the target value of the Permit in the entire history of the target (which on git the ruleset history provides, MIP-PROTO-14), therefore on a DB target there is no evidence-based release, the REJECTED binding without evidence is held until the expiry of the Permit (or until the owner revocation object), and the receipt cannot claim more than this (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-OBJ-26 |
| MIP-DIV-20 | MUST NOT | Rolled-back or compromised issuer records (activation, COMMITTED, anchor, owner objects, key register) fall outside the scope of the MIP: the own anchoring detects a restoration to an older state as an anchor mismatch (MIP-PROTO-13), but the MIP does not protect against a compromised issuer, and the receipt cannot claim that the issuer records are protected against a compromise of the issuer (the `claims` enum contains no such code, MIP-OBJ-41); the key register is a projection of the mandate signed by the owner (MIP-DEF-21), an entry of it outside the mandate has no effect (MIP-OBJ-19), therefore the lying issuer (T24) cannot produce a valid approval or owner object outside the credential list of the mandate signed with the key pinned by the owner. | TL; MIP-PROTO-13 |
| MIP-DIV-21 | MUST NOT | A compromise of the owner signing key (MIP-DEF-21) or of the owner authenticator (MIP-OBJ-27) is a compromise of the root of trust, and falls outside the scope of the MIP; the receipt cannot claim that the mandate or the owner object is protected against a compromise of the owner's keys (the `claims` enum contains no such code, MIP-OBJ-41); the owner signing key lives in an HSM or in an OS key store, and not on the machine on which the agent or the executor runs (on the model of MIP-SOLO-2, in every profile). | TL; MIP-DEF-21; MIP-SOLO-2; MIP-OBJ-41 |
| MIP-DIV-22 | MUST NOT | On the hosted path the hosted check (`app`) is operated by the issuer (MIP-GIT-17, MIP-DEF-19), therefore the MIP does not prevent an effect (merge) performed with a mandate forged by the lying issuer (T24) and with its own credential list, only the verifier detects it afterwards (the receipt is not accepted at the pin check of MIP-DEF-21, MIP-CONF-770); the receipt and the adapter passport cannot claim that the hosted enforce protects against the lying issuer (the `claims` enum contains no such code, MIP-OBJ-41); on the self-hosted path the own pin of the executor-side consumption point rejects before the effect (MIP-GIT-2); the residual risks of the hosted path, without overlap: MIP-DIV-7 names the compromise of the admin and of the inventory App, MIP-DIV-11 the simultaneous compromise of the two Apps, MIP-DIV-20 the compromise of the issuer records, MIP-DIV-22 the lying issuer; on the hosted path the continued use of an old mandate not incremented by the issuer is also detectable only at the verifier (the mandate history of the pin material of MIP-DEF-21); at the verifier the residual risk of a withheld newer mandate chain element (acceptance of a stale mandate) is not closed: it is bounded from above by the `mandate_max_validity` value of the policy (MIP-DEF-21), live consumption is closed by the deployed mandate of the executor-side consumption point (MIP-PROTO-11 (0)(a)), and the receipt cannot claim that the verifier is protected against the withheld chain element (the `claims` enum contains no such code, MIP-OBJ-41). | TL; MIP-GIT-17; MIP-DEF-21; MIP-OBJ-41 |

## 15. Definitions (normative)

| Identifier | Definition | Reference |
|---|---|---|
| MIP-DEF-18 | “Trusted resource server”: a server listed in the issuer's policy with name, endpoint and public key, which gives its state and transaction statements signed with this key (the `server-statement` object of 2.1: the `iss` is the `name` of the `trusted_servers` entry of the policy, the signer is the `public_key` of the entry, the `package_digest` and the `binding_index` are the binding of the receipt), and the verifier checks the signature offline (there is no own fetch); the `issuer_verified` is the issuer's own fetch at the issuance of the countersignature; absence from the list = not trusted; the “does not know the request for the key” response of the provider (MIP-WIRE-8 (b)) is the `transition_observed: false` value of the `server-statement`. The signed statement of the trusted server travels on MCP in the `_meta["riftseal/server-statement"]` field of the response, on HTTP in the `riftseal-server-statement` header (base64url COSE_Sign1). | TL; definition for MIP-VER-16, MIP-DB-12, MIP-GIT-25 and the tests built on them |
| MIP-DEF-19 | “Consumption point”: the component that consumes the Permit and writes the consume store: the executor, the self-hosted hook, the broker, the DB adapter and the hosted check (`app`); except for the hosted check it is part of the executor side (the hosted check is operated by the issuer, MIP-GIT-6), therefore the statement of the executor-side consumption point is not evidence in the release of MIP-OBJ-26. | TL; definition for MIP-PROTO-41, MIP-OBJ-26 and MIP-DB-12 |
| MIP-DEF-20 | “Assertion record”: {assertion (`authenticatorData`, `clientDataJSON`, `signature`, `credential_id`), nonce (at least 16 bytes of cryptographic randomness), content (the elements of the CBOR array, per field), `iat`}; the challenge = SHA-256(nonce ‖ the deterministic CBOR array of the content, RFC 8949 §4.2.1); issued by: the authenticator, on a single-use nonce issued by the issuer; stored in: the issuer (in full) and the carrying object (the `approvals` element of the Permit, or the owner revocation object); verified by: the issuer, the consumption point and the verifier alike, each of which recomputes the challenge from the nonce and the content of the record, matches it against the challenge of the `clientDataJSON`, and rejects on a mismatch or with a nonce shorter than 16 bytes. | TL; definition for MIP-OBJ-17, MIP-OBJ-20, MIP-OBJ-27 and MIP-VER-28; WebAuthn L3 §13.4.3 |
| MIP-DEF-21 | “Mandate”: the owner's signed object, fields: mandate identifier and `mandate_version`, template identifier and scope (task type and parameters per the internal rationale (Mandate): repo, branch, hosts, budget, package size ceiling, resource budget, TTL, `ci_execution`, visible paths, the by-name allowlist of the automatic Permit, and the list of workload identities: `scope.workloads`, SPIFFE IDs, at least one element, MIP-PROTO-7; with an empty list the verifier rejects the mandate, the Permit is invalid: SIGNATURE_OR_PERMIT_INVALID, reason `E_MANDATE_WORKLOADS`, exit 1, a missing field is a schema error; on hosted git the list also contains the SPIFFE ID of the executor and of the hosted check, MIP-GIT-27), the credential list (with the fields of MIP-OBJ-19, per role: `approver`, `owner`), the M-of-N threshold (`m_of_n` {`m`, `n`}: the `n` is the number of credentials with role `approver`, a credential with role `owner` does not count in it, 1 ≤ `m` ≤ `n`, and on a deviation the mandate and the Permit issued on it are not accepted), the translator hashes (MIP-XLT-9), the policy reference (`policy_digest`) and the validity (mandatory expiry, at most the `mandate_max_validity` value of the policy; the policy fixes it, the MIP gives no number; no Permit can be issued for an expired mandate, and neither the consumption point nor the verifier accepts it; thus a missed issuer `mandate_epoch` increment has effect at most until the expiry); encoding: deterministic CBOR (RFC 8949 §4.2.1), `mandate_digest` = SHA-256 over the 2.2 `mandate-digest` prefix and the canonical bytes; the CWT claims of the mandate: `iat` (6), `nbf` (5) = `valid_from` (the `valid_from` of the chain element of the mandate history matches this, a mismatch is an error of the pin material; the source of the `valid_from` is the owner) and `exp` (4) the expiry; signature: COSE_Sign1 with the owner signing key, `alg` -19 or -9 (MIP-OBJ-1), and this key is not the owner's WebAuthn authenticator (that signs only a challenge, MIP-DEF-20); the other owner signatures of the MIP (among them the issuer policy, the re-attestation, the configuration change, the mandate widening and the record of the sampled post-verification) are also made with this key, except for the owner revocation object (MIP-OBJ-27) and the two keys of the break-glass (MIP-PROTO-35), which are WebAuthn assertions; issued by: the owner; stored in: the issuer (in full), the delivery package of the verifier (MIP-VER-19) and the configuration of the executor-side consumption point (the current mandate in full, with the credential list, which the owner deploys over the same channel and in the same way as the pin of the signing key, and updates at every new mandate version; the hosted check, `app`, is left out of this, MIP-DIV-22); verified by: the issuer at issuance, the consumption point and the verifier at the Permit, which match the `mandate_digest` of the Permit against the digest of the presented mandate and the signature against the owner signing key in their own pin, and on a mismatch or an unknown key the Permit is not accepted; the executor-side consumption point matches the `mandate_digest` of the Permit against the digest of the deployed current mandate, reads the key and the `key_class` of the `approvals` elements from the credential list of the deployed mandate (MIP-VER-28, MIP-OBJ-19), and for a Permit with a different digest, referring to a smaller `mandate_version`, or arriving without a deployed mandate, rejects without consumption (MIP-OBJ-42 audit record, `activation_denied`, `retry: none`), independently of the snapshot of the issuer, and in that case no activation request goes to the issuer; the pin of the owner signing key: issued by: the owner; stored in: the configuration of the executor-side consumption points (deployed by the owner, on the model of MIP-SOLO-2 not from the machine of the agent) and the pinned key set of the verifier (a value configured when the verifier is put into operation, independently of issuer data: the public key or key fingerprint handed over by the owner to the operator of the verifier (the RFC 9679 thumbprint, the `kid` of MIP-WIRE-16), trust-on-first-use, and where the MIP-DEF-17 log operates, as a second source the key fingerprint recorded in it; besides the key the pin material carries the chained mandate history signed by the owner, whose elements are (`mandate_version`, `mandate_digest`, `valid_from`), and each element points to the identifier of the previous element (the chain element is the `mandate-history` object of 2.1, signed with the owner signing key; the identifier of the element is its `mandate_digest`, that of the previous one the `previous_mandate_digest`) (on the model of the key status snapshots of MIP-VER-19), updated over the same independent channel, and where the MIP-DEF-17 log operates, also recorded in it; the verifier is required to use the latest chain element in its possession, and an earlier chain element given by the presenter cannot override it (MIP-VER-19); at time T the current mandate is the last element in the chain with a `valid_from` not later than T; the verifier measures against the `as_of` of the receipt whether the mandate of the Permit was current at that time: with `anchored` `as_of` against the time of the anchor, with `nts` `as_of` against the NTS time of the verifier, with the latest mandate chain element in its possession, without an age limit (a chain element is created only on a mandate change, the model of the regular issuance of the key status snapshot does not apply here; the residual risk of a withheld newer chain element: MIP-DIV-22), with `self_asserted` `as_of` the mandate status is `mandate_status_evaluation: not_evaluated` (not a new verdict name, MIP-VER-8), and the ceiling of the receipt is `proves: request`; the receipt of a Permit issued for a mandate that is not current (older or not yet valid) at the `as_of` of the receipt is not accepted: per MIP-VER-7 (row 6) the verdict stands per the signature and the Permit, and the Permit is invalid; at live consumption (MIP-PROTO-11 (0)(a)) the deployed current mandate remains the only measure), the issuer only stores the public key, it is not its source, and the verifier checks any owner key data received from the issuer (policy, register, delivery package) only for a match with its own pin, and does not use it as a source; verified by: the executor-side consumption point and the verifier, with their own pin, not with that of the issuer; the issuer's policy does not fix and cannot change the owner key, a change of the `policy_digest` does not affect the pinned owner key, and a mandate signed with an owner key different from the pinned one is rejected, even if the issuer's policy or register names that key; the rotation of the key is deferred (MIP-DEF-22); the owner increments the `mandate_version` at every modification (among them a change of the credential list and the mandate widening, MIP-PROTO-36), and every modification gives a new `mandate_digest`; the `mandate_epoch` is not a field of the mandate but the revocation epoch of the issuer (MIP-OBJ-5, MIP-OBJ-27, MIP-PROTO-20), which the issuer increments in the revocation snapshot when it accepts the new mandate, and a Permit issued for the old mandate fails the revocation check of MIP-PROTO-11 (1) and MIP-PROTO-20; independently of this it also fails at the deployed mandate of the executor-side consumption point and (if the mandate is not current at the `as_of` of the receipt) at the mandate history of the verifier, because the source of the mandate version is the owner, and the increment of the `mandate_epoch` is a second, not the only, check. | TL; definition for MIP-OBJ-3, MIP-OBJ-5, MIP-OBJ-19, MIP-VER-19, MIP-VER-28, MIP-DIV-20 and MIP-DIV-21; internal rationale (Mandate); RFC 8949 §4.2.1 |

## 16. Deferred (not in MIP 1.0)

| Identifier | Item | Reference |
|---|---|---|
| MIP-DEF-1 | Sparse Merkle consumption evidence (non-inclusion proof). | internal rationale |
| MIP-DEF-2 | Witness k-of-n countersignature on the chain head. | internal rationale |
| MIP-DEF-3 | Approver ceremony with EP Authorization Context. | internal rationale |
| MIP-DEF-4 | Kernel-level capability. | TL |
| MIP-DEF-5 | ZK for the hosted issuer. | TL |
| MIP-DEF-6 | Threshold issuer. | TL; internal rationale |
| MIP-DEF-7 | Resource Provider Profile. | TL |
| MIP-DEF-8 | Underwriter role. | TL |
| MIP-DEF-9 | Self-auditing chain. | TL |
| MIP-DEF-10 | Windows Sandbox substrate. | TL |
| MIP-DEF-11 | ML-DSA signature. | internal rationale |
| MIP-DEF-12 | Mandate delegation. | internal rationale |
| MIP-DEF-13 | Stream digest rule for SSE and WebSocket streams. | internal rationale |
| MIP-DEF-14 | Platform Integration Profile for a closed platform. | internal rationale |
| MIP-DEF-15 | Platform pre-tool-call hook as a Permit verification integration point. | TL |
| MIP-DEF-16 | Operations document (GDPR, backup, DR, key ceremony, emergency brake). | internal rationale |
| MIP-DEF-17 | Own transparency log for the issuances and as a second anchor; target format: transparency-dev checkpoint (origin, decimal size, base64 root, signature lines) and Rekor InclusionProof (logIndex, rootHash, treeSize, hashes, checkpoint). Measured versions: rekor-tiles v2.4.1 (2026-10-30), tessera v1.0.4 (2026-07-16). Target format, not a rule; the reference implementation follows the RFC 3161 and the RFC 9942 path. | internal rationale (measured 2026-11-07; versions measured 2026-11-08); target format, not a rule |
| MIP-DEF-22 | Rotation of the owner signing key: the new key is introduced by a key change object signed with the old key (the internal rationale does not contain it). | TL; MIP-DEF-21; MIP-VER-19 |
| MIP-DEF-23 | “TSA certificate chain”: the reference verifier verifies the RFC 3161 timestamp token with a direct key pin (the form of the pin is the TSA pin row of 2.1; the key of the `anchor_sources` `kind: tsa` entry of the policy; the `sid` of the SignerInfo is the RFC 9679 thumbprint of the key as subjectKeyIdentifier); deferred: path validation of the TSA certificate up to a trusted root, with certificates valid at the genTime, the `id-kp-timeStamping` critical extended key usage, the binding of the SigningCertificate / ESSCertIDv2 attribute to the TSA certificate, and the revocation status of the certificate (CRL or OCSP). Until then the token of a real TSA (with a certificate, without a key pin) is not accepted. | RFC 3161 §2.3 (“This extension MUST be critical.”), §2.4.1 (ESSCertID); RFC 5816 (ESSCertIDv2); RFC 5280 §6 (path validation); MIP-OBJ-28 |

Retired DEF identifiers (their numbers are not reassigned): MIP-DEF-24 (the fallback revocation of MIP-PROTO-42 implemented in the reference issuer); MIP-DEF-25 (the issuer's own fetch of `cas_conflict` implemented in the reference issuer).

## 17. Change log

### 17.1 1.2ap → 1.2aq

The items of the decision table (decision: 2026-11-15; the proposal of the table, except U-123 (b), U-131 (a), U-135 (c), U-161 (a, with the deletion of MIP-CONF-338)).

| Item | Class | Change |
|---|---|---|
| U-123 | decision (b) | MIP-OBJ-40: the `dsn_hash` with the 2.2 `dsn` prefix (`riftseal-mip/1.0/dsn`) over the `postgresql://<lowercase host>:<port>/<database>` form; new 2.2 row; new test MIP-CONF-850; code: src/db/adapter.js, src/digest.js. |
| U-124 | wording | MIP-DB-11: the affected tables from the in-transaction increment of `pg_stat_xact_user_tables`. |
| U-125 | wording | MIP-DB-6: the scope of the EXECUTE privilege is every routine of the non-system schemas. |
| U-126 | wording | MIP-DB-7: the family of `now()` is explicit; the title of MIP-CONF-349 accordingly. |
| U-127 | wording | MIP-DB-7: for an overloaded name, any volatile or procedure variant forbids. |
| U-128 | decision (b) | MIP-DB-2: the (c) path also writes only in a transaction, outside a transaction there is no write (E_DB_NO_TRANSACTION); the title of MIP-CONF-255 cleared of the non-transactional case; new test MIP-CONF-851; code: src/db/adapter.js. |
| U-129 | wording | MIP-DB-5: the row lock and the versioned base state are separate concepts. |
| U-130 | wording + deployment obligation | MIP-DB-3: the pooler detection by pid match; new MIP-DB-16: the session-mode pooler is a deployment obligation. |
| U-131 | decision (a) | MIP-DB-4: the full read-back is fixed (narrowing to the key is not built). |
| U-132 | wording | MIP-DB-13: the definition of the generated column (GENERATED and IDENTITY). |
| U-133 | wording | MIP-DB-10: the sequence is bound to the receipt through the package (`package_digest`). |
| U-134 | wording | MIP-DB-1: the probe source is identical to the clone. |
| U-135 | decision (c) | New optional policy field `db_servers` [{`dsn_hash`, `spki_sha256`, `ca_digest`?}]; the source of the pin is the policy, the deployment configuration at most mirrors it (deviation: E_DB_PIN_MISMATCH); MIP-DB-15; new test MIP-CONF-856; code: src/db/adapter.js. |
| U-136 | wording | MIP-DB-15: the SPKI pin is mandatory, the CA pin (`ca_digest`) is optional. |
| U-137 | wording | MIP-DB-12: on a PostgreSQL target without a DEF-18 source the ceiling is `request`; MIP-CONF-108 is `pending`. |
| U-138 | wording | MIP-DB-15: the exactly one-byte response to the SSLRequest; new test MIP-CONF-852. |
| U-139 | wording | MIP-DB-15: at least TLS 1.2, without renegotiation. |
| U-140 | dismissed (e) | The postgres service of the CI and the TLS tests on the runner: not MIP-level. |
| U-141 | dismissed (e) | The fix of `schemas/effect-package.v1.schema.json` is already closed (534fd41). |
| U-142 | wording | 2.1 policy `interactive_patterns`: the `host`, `method`, `route_template` fields of the element. |
| U-143 | wording | MIP-SEAL-18: the key of the disjunction is the (lowercase host, path template) pair, the code of the loader is E_POLICY_TABLES. |
| U-144 | wording | MIP-OBJ-11: E_POLICY_DENIED for an UNKNOWN binding, before the Cedar decision. |
| U-145 | wording + deployment obligation | MIP-PROTO-40: the store descriptor (2.1), the “digest only” rule and the codes; new MIP-PROTO-47: the recognition of personal data is a deployment obligation. |
| U-146 | wording | 13. MEAS: the pre-registration fields, the metric identifiers, the one-sided 95% level and the X of the report form. |
| U-147 | decision (b) | MIP-SOLO-9: the matching of `clientDataJSON.origin` against the deployment `approval_origin` (E_ORIGIN); in the solo profile the `approval_origin` is mandatory, without it the issuer does not start (E_APPROVAL_ORIGIN, fail-closed), in the team profile SHOULD; the 2.1 deployment data of the issuer; new test MIP-CONF-853; code: src/issuer/webauthn.js, src/issuer/issuer.js. |
| U-148 | wording | MIP-OBJ-19: the verification of the credential attestation also at the installation of the mandate (E_CREDENTIAL_ATTESTATION). |
| U-149 | wording | MIP-SOLO-8: the profile (`team` \| `solo`) is deployment data of the issuer. |
| U-150 | wording | MIP-OBJ-42: the optional `detail` field of the activation audit record. |
| U-151 | wording | MIP-PROTO-22: the window applies to the snapshot-based check; the online activation can be stricter. |
| U-152 | dismissed (e) | The codes of the encoding layer are implementation internals; marked in Annex 18, not normative. |
| U-153 | wording | Annex 18: the error codes of `src/` by area, with the first file and the count, without sequence numbers (not normative); new MIP-CONF-9 and meta test MIP-CONF-855. |
| U-154 | wording | Annex 18: the subcodes of the issuer (the PROTO-8 list unchanged). |
| U-155 | wording | Annex 18: the codes of the broker and of the MCP adapter. |
| U-156 | wording | MIP-DB-14, MIP-DB-15: E_EVIDENCE_CNF, E_DB_TRANSPORT, E_DB_UNPINNED, E_DB_PIN_MISMATCH normatively; the other DB codes in the annex. |
| U-157 | wording | Annex 18: the codes of the store. |
| U-158 | wording | Annex 18: the codes of the anchor, the time, the translator, the UI, the git hook, the measurement and the harness. |
| U-159 | decision (c) | New optional policy field `model_provider_hosts` [tstr]; the SEAL-18 checker also from this; MIP-CONF-414 closed; code: src/issuer/policy-tables.js. |
| U-160 | decision (c) | MIP-CONF-112 with a new, additive bundle (snapshot before the revocation, exit 0). |
| U-161 | decision (a) | MIP-PROTO-22: there is no resource profile object, the revocation window is the TTL of the Permit; MIP-CONF-338 retired. |
| U-162 | decision (c) | New 2.1 object: adapter passport; the checker of MIP-SEAL-28 (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION); the adapter register of the sealer with the two built-in (MCP, DB) passports, binding only to a registered adapter; MIP-CONF-196 closed; new test MIP-CONF-854; code: src/sealer/passport.js, src/executor/package.js, src/db/adapter.js. |
| U-163 | decision (b) | MIP-SEAL-24: the closed enums as enums in the CDDL / JSON Schema projection, the marking of the optional field; MIP-CONF-185 closed; code: src/fixtures/schemas.js, src/fixtures/mip21.js. |
| U-164 | decision (c) | New optional receipt field `solo` and the `solo` field of 5.1; the issuer in the solo profile gives it in the response of `POST /v1/permit`, outside the signed Permit (MIP-WIRE-18, 2.3), the executor copies it from there into the receipt, the verifier passes it through and puts it into the output; the `solo` is not a verdict basis; MIP-CONF-109 closed with a new bundle; code: src/issuer, src/executor/receipt.js, src/verifier, python/. |
| U-165 | deployment obligation (d) | MIP-SOLO-2 deployment obligation; MIP-CONF-267 retired. |
| U-166 | deployment obligation (d) | New MIP-SOLO-11: the approver app outside the agent's session (deployment obligation); MIP-CONF-252 retired. |

### 17.2 1.2aq → 1.2ar

The English edition (2026-11-15).

| Item | Class | Change |
|---|---|---|
| — | wording | English edition; rules, tests, fields and codes unchanged; the Hungarian solo row names of T21 and T50 renamed T21-solo/T50-solo; exit code 2 named not assessable. |

### 17.3 1.2ar → 1.2as

The items of this release; the class is wording, decision or test.

| Item | Class | Change |
|---|---|---|
| U-167 | wording | MIP-WIRE-8, MIP-CONF-138: narrow reading of the PREPARED → SEALED step-back: the step-back and its reason are recorded by the REJECTED leaf of the store (`reason: wire_mismatch`, `wire_evidence_hash`); the receipt core carries no step-back field; MIP-OBJ-33 says the same. |
| U-168 | test | MIP-CONF-138: the test also measures the `state` and the `reason` of the REJECTED leaf of the store (test/broker.test.js); no bundle changes. |
| U-169 | wording | MIP-OBJ-45: the condition texts of the issuer state table (src/issuer/state-table.js) are the English texts of the table; the table is generated from it again; the Hungarian table of 1.2ap and 1.2aq is generated from a frozen copy (spec/mip/generator/frozen/state-table-1.2aq.js). |
| U-170 | wording | Section 17: one change log with a table per release (17.1 1.2ap → 1.2aq, 17.2 1.2aq → 1.2ar, 17.3 1.2ar → 1.2as). |
| U-171 | wording | Header: version 1.2as, supersedes 1.2ar. |
| U-172 | decision | New MIP-XLT-15 (MAY): a closed-source, natively installed translator is conformant through the owner signature and hash pin (MIP-XLT-9), determinism (MIP-XLT-1) and the digest in the package translators list (MIP-XLT-10); MIP-XLT-13 forbids only third-party translator code executed as WASM; code: src/xlt/registry.js (the execution form, not the origin of the code, decides). |
| U-173 | test | New positive test MIP-CONF-857 (T12); its negative pair MIP-CONF-369 also rejects a WASM translator that comes with a native render function (test/xlt.test.js). |
| U-174 | decision | MIP-XLT-15: the hash pin is measured by the consumption point over the bytes of the installed translator module at load, as for the built-in translators; a hash declared by the translator is not accepted; new code E_TRANSLATOR_UNMEASURED; code: src/xlt/registry.js (a translator outside the built-ins names its `modulePath`, the registry hashes the module bytes at load, and the translator hash is computed from that measurement). |
| U-175 | test | MIP-CONF-857: the native translator is a test fixture module (test/fixtures/xlt-vendor-sql.js) pinned with its measured hash; new negative test MIP-CONF-858 (T12): a declared hash that differs from the measured one is not admitted, a declared hash without a module is E_TRANSLATOR_UNMEASURED (test/xlt.test.js). |
| U-176 | decision | MIP-XLT-15: the consumption point loads the translator from the measured module and uses the render function that module exports; a render function supplied apart from the measured module is not accepted; code: src/xlt/registry.js (`TranslatorRegistry.load(modulePath)` hashes the module bytes, imports the same module and takes the translator from its default export, frozen; the constructor admits a translator outside the built-ins only if the loader returned it, otherwise E_TRANSLATOR_UNMEASURED). |
| U-177 | test | New negative test MIP-CONF-859 (T12): the pinned module path with a render function of its own, and a copy of the loaded translator with its render replaced, are not admitted; MIP-CONF-857, -276, -369, -431, -432 load their translators from fixture modules under test/fixtures/ (test/xlt.test.js). |
| U-178 | decision | MIP-GIT-19: in the solo profile the private key of the inventory App may be a file instead of an HSM or an OS keystore; the deployment check measures its placement and permissions (outside the working directories of the agent and the executor, mode 0600, owned by the user of the issuer process); code: src/issuer/github/live.js (the same measurement for every secret file of the hosted path), src/issuer/github/preflight.js (check 1, run by bin/riftseal-github.js preflight). |
| U-179 | decision | 2.3: new endpoint POST /v1/approval (`kind` = `nonce`) for the issuer's single-use nonce of the approver assertion record; MIP-DEF-20 has the issuer issue the nonce, and 2.3 had no network form for it, so an approver outside the issuer process could not obtain one; code: src/issuer/server.js and src/issuer/wire.js (APPROVAL_REQUEST), opened by the hosted runtime (src/issuer/github/runtime.js); the approver tool src/approver/ and bin/riftseal-approve.js. |
| U-180 | decision | MIP-XLT-10 on the hosted git path: the issuer's configured material source is its own fetch through the check App: `repository_id` and `ref` of its scope, the current head of the protected ref as `parent_oid`, and the `tree_sha256` it computes from the tree the Permit request names in the new optional `git_tree_oid` field (2.3), which the agent pushes to the work repo before the request. The OID is a pointer, not material: a pointer to another tree fails the material check against the sealed `action_digest` (E_DIGEST_MISMATCH), no pointer or a failed fetch leaves no material (E_NO_TRANSLATOR); the issuer never takes material from the request; code: src/issuer/github/runtime.js (hostedMaterialSource), src/issuer/server.js (the material is fetched before issuance), src/xlt/pinned.js (the owner-pinned registry, shared with the approver), src/issuer/wire.js, src/executor/stub.js. |
| U-181 | decision | MIP-VER-24 is a deployment obligation, on the model of MIP-SOLO-2 (1.2aq U-165): its measurement is not a CONF row; MIP-CONF-212 is retired (its number is not reassigned), and the 12.9 trace table (MIP-VER-24, T9) and the generated list src/sealer/known-conf-ids.js follow it: 754 → 753 test rows. The quote object (the profile hash of the quote and the binary register) comes into 2.1 when there is an attesting runner; until then the verifier has no input for it. |
| U-182 | decision | MIP-CONF-407 (MIP-VER-12): the component of the test is consumption point (12.9 test-component exception) and its `pending` marking is removed: the executor writes `REQUEST_DISPATCHED` only after the send began; the receipt of an approved request that was not sent has `APPROVED_REQUEST` (or `UNCERTAIN`, MIP-WIRE-8). Measured before the change: every effect in src/ returns its observed outcome, but an effect result without one fell through to the store default (src/store/soft/store.js `commit`, `outcome = 'REQUEST_DISPATCHED'`) and was committed as dispatched; code: src/executor/consumption-point.js (a result without `REQUEST_DISPATCHED` or `TRANSITION_OBSERVED` is RECONCILING, `outcome: UNCERTAIN`); test: test/executor-outcome.test.js. |
| U-183 | decision | MIP-CONF-108 (MIP-DB-12, 1.2aq U-137) stays `pending`, and the row names the subject of the decision: the source of the MIP-DEF-18 statement on a DB target is a DB-side signer listed in the policy's `trusted_servers`, not the executor; the reference implementation has no such signer, so the row stays unmeasured; no code. |
| U-186 | decision (wording, test) | A solo profile mandate entry with `key_class` B carries `attestation_format` none and `attestation_type` none, and no other value; an entry with `key_class` A carries verified attestation as before (the MIP-SOLO-1 allow list); a solo deployment with any approver entry of `key_class` B is not MIP-SOLO-1 conformant, and the receipt's `solo` descriptor shows it, because `substitutes` does not name `second_hardware_key`. MIP-SOLO-1 and the 2.1 table are unchanged (the 2.1 table and schemas/ keep the 1.2ar text); MIP-OBJ-19 says it; new negative test MIP-CONF-860 (T13); code: src/issuer/mandate.js (openMandate checks the attestation by the entry's key_class, E_CREDENTIAL_ATTESTATION), src/issuer/solo.js (the descriptor names `second_hardware_key` only for a key_class A second credential), src/provision/ (the software authenticator writes key_class B with none / none). |
| U-187 | decision (wording) | The chain ref is the branch `refs/heads/coderifts/permits` of the Permit repository, because GitHub rulesets protect only `refs/heads/` and `refs/tags/` patterns (measured 2026-11-19: a ruleset with the include pattern `refs/coderifts/permits` is refused, HTTP 422, "Invalid target patterns"); the chain stays append-only in a separate repository with the executor as its only writer and a ruleset with `non_fast_forward` and `deletion` on the branch; the work repository holds no branch named `coderifts/permits` and no ref under `refs/coderifts/`. MIP-GIT-7, MIP-GIT-8 (its reference), MIP-CONF-821 and MIP-CONF-393 name the branch; code: src/executor/github-hook/permit-chain.js (CHAIN_REF, the single definition, and workRepoReservedRefs), src/issuer/github/inventory.js and src/issuer/github/preflight.js (check 6), src/git-hook/service.js (the self-hosted hook refuses a push of that branch to the work repo). |
| U-188 | decision (wording, test) | MIP-GIT-18: an owner-signed writer baseline for the work repo inventory. Measured 2026-11-19: the inventory counts every `contents: write` installation of GET /orgs/{org}/installations as a writer, whatever its repository selection; the GitHub REST API has no endpoint that lists the installations of one repository, and the repository list of another App's installation is readable only with the user's own token on GET /user/installations/{installation_id}/repositories (with an App token HTTP 403); in the response of GET /orgs/{org}/installations the `updated_at` field moves when the installation's repository selection changes. The rule: an App installation with `repository_selection` all is a writer; one with selected is not a writer only when the owner-signed writer baseline records it as not reaching the work repository and its `updated_at` is unchanged (compared as an instant, since GitHub returns the field in the user's time zone to a user token and in UTC to an App token (measured 2026-11-19)); everything else, including a missing baseline, counts as a writer. New negative test MIP-CONF-861 (T45, T58); new codes E_WRITER_BASELINE, E_WRITER_BASELINE_EXISTS, E_WRITER_BASELINE_SIGNATURE, E_WRITER_BASELINE_SCHEMA, E_WRITER_BASELINE_SCOPE; code: src/issuer/github/writer-baseline.js, src/issuer/github/inventory.js (writerKeys, appWriters), src/issuer/github/preflight.js and src/issuer/github/runtime.js (the baseline from the runtime directory; the slug and the owner's fix in the inventory line and the start log), src/provision/steps.js (`writers`: measured with the owner's token, signed). |
| U-189 | decision (wording, test) | MIP-GIT-17 on the hosted path: the webhook is the primary event source of the consumption point and a poll the fallback: every RIFTSEAL_GITHUB_POLL_S seconds (default 300, at least 60, no setting that turns it off) the open PR heads of the protected branch and the merge queue's group heads without a check run of the hosted check get the same check as on a delivery, at most once per head; a request that fails creates no check run (E_POLL). The public webhook URL (RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL, which the provisioning reads from the check App's webhook configuration) is probed every RIFTSEAL_GITHUB_PROBE_S seconds (default 300) and by the preflight's eighth line: an unsigned POST, passed only by the runtime's 401 with a probe echo keyed from the webhook secret (E_WEBHOOK_UNREACHABLE, E_WEBHOOK_FOREIGN); a failed probe polls at once. Measured 2026-11-21 live: the tunnel process had stopped, every delivery got 530 for hours, the runtime did not see it and the self-test only waited; the redelivered event came after the Permit had expired. Decision (Peter): webhook primary, a 300 s poll fallback for the PR head and the group head, the probe of the public URL; a runtime without a reachable webhook URL still consumes within the poll interval. Decision (Peter, live-7b, closing the open point of live-7): the Permit lifetime stays 300 s (MIP-OBJ-4, a security property); while the probe fails the poll and the probe run every 60 s (the minimum) and return to the configured intervals at the first passing probe, and the probe also runs at every Permit issuance (live-7c: a webhook path that died after the last scheduled probe is found at the issuance), so a Permit of the default lifetime is consumed without any delivery (measured on the mock with a fake clock: the PR head at +60 s, the group head at +120 s; at the 300 s interval the group head poll came at +600 s and the activation was denied, expired Permit). The transition of a group stays with MIP-GIT-3 (U-190). New negative test MIP-CONF-864 (T22); new codes E_POLL, E_WEBHOOK_UNREACHABLE, E_WEBHOOK_FOREIGN; code: src/executor/github-hook/fallback.js, probe.js, webhook.js (the probe echo), hosted-check.js (one run per head), service.js, src/issuer/github/config.js, webhook-check.js, preflight.js, src/provision/steps.js (the env step), src/selftest/selftest.js (the activation window, the cause of a FAIL on the PR head). |
| U-190 | decision (wording, test) | MIP-GIT-3 on the hosted path: a single readback of the protected ref after the activating check run is not a CAS verdict; the transition is observed from the push event on the protected ref, from the merge_group destroyed event, or from a bounded poll of the ref; a transition to the group head is COMMITTED, a destroyed group without a merge is REJECTED with GitHub's reason, a ref moving elsewhere without the group head among its ancestors is REJECTED cas_conflict, and an expired observation window is RECONCILING, never REJECTED; measured 2026-11-19 live: the merge queue merges asynchronously after every required check is satisfied. The consume record's reason enum is closed (2.1), so a destroyed group's REJECTED record carries `other` and GitHub's reason is in the log of the consumption point; the check run is written once at the activation and not patched. New negative test MIP-CONF-862 (T4); code: src/executor/github-hook/observer.js (the push event, the destroyed event, the ETag poll, RIFTSEAL_GITHUB_OBSERVE_POLL_S default 15 and RIFTSEAL_GITHUB_OBSERVE_WINDOW_S default 1800; the pending observations in the store directory, resumed after a restart with the rest of the window), src/executor/github-hook/hosted-check.js, src/executor/github-hook/service.js, src/issuer/github/config.js. A required check of another App that concludes neutral satisfies the ruleset the way GitHub counts it (measured 2026-11-20, PR #39 mergeStateStatus CLEAN); MIP-GIT-16 binds the hosted check's own conclusion only. |
| U-193 | decision (wording, test) | MIP-OBJ-18: beyond the UV bit, the issuer requires the UP bit of every assertion, rejects a `clientDataJSON` with `crossOrigin` other than false or with a `topOrigin`, and keeps the last accepted sign count per credential: 0 after 0 is not checked (an authenticator without a counter), otherwise only a strictly greater value is accepted; the table is the issuer's own (sign-counts.json next to the store), not a consume record and not the mandate. The approver tool and the approver service run the same checks from one function. New negative test MIP-CONF-863 (T13); new codes E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT; code: src/webauthn/checks.js, src/issuer/webauthn.js, src/issuer/sign-counts.js, src/approver/approval.js. Peter's decisions D1 (the solo approver is an attested hardware key, key_class A, packed, MIP-SOLO-1; MIP-SOLO-3 stays) and D2 (the approver origin https://approve.riftseal.invalid:PORT with the RP ID approve.riftseal.invalid) leave MIP-SOLO-9 and the 2.1 `approval_origin` row unchanged. |
| U-194 | decision (wording, test) | MIP-GIT-8, MIP-GIT-15, MIP-GIT-18, MIP-GIT-23 (agent-auth-2a): the executor opens the PR with its own App, the executor's PR App: Contents write, Pull requests write, Checks read, Commit statuses read and Metadata read on the work repository only (the two reads for the check runs and commit statuses of its PR, on a private repository too), no events, never a bypass actor, not on the Permit repository; the preflight measures it on its permissions, its repositories and a ninth line (no bypass actor of a ruleset of the work repository or of the Permit repository, read from the inventory's bypass_actors lists); it is optional, without it the self-test agent uses the token of an account (superseded by U-195: no account token). The deployment's own Apps (the hosted check's, the issuer's, the inventory's, the executor's publishing App and its PR App) are not writers outside the executor. Measured on the mock 2026-11-22: a contents: write App outside the deployment that appeared between the issuance and the consumption was counted as a writer, yet the consumption in observe went through and the receipt claimed INVENTORY_CLEAN, the inventory state being the two reads' agreement and the count apart; now the count is taken at consumption: in observe a writer rejects the consumption by name (E_INVENTORY_WRITERS), with an attesting store the consumption goes on and the receipt keeps ENFORCE_ACTIVE (it follows from the enforcement alone, not from INVENTORY_CLEAN: measured on the mock, an enforced receipt with a writer had neither ENFORCE_ACTIVE nor OBSERVE_ONLY and the verifier answered E_CLAIM_ENFORCE_PAIR, exit 2), and INVENTORY_CLEAN needs a count of 0. The receipt gets no new field (the 2.1 table and schemas/ are unchanged); the count is in the runtime log and in the check run summary. New negative test MIP-CONF-865 (T23); new code E_INVENTORY_WRITERS; code: src/issuer/github/config.js, preflight.js, src/executor/github-hook/hosted-check.js, observer.js, service.js, src/executor/receipt.js, src/provision/steps.js, src/selftest/selftest.js. |
| U-195 | decision (wording, test) | MIP-GIT-15, MIP-GIT-8 (agent-auth-3, Peter's decision D6 b): the sandbox runs on a second machine without any GitHub credential of its own; it pushes the tree and opens the PR with an installation token of the executor's PR App that the executor issues to the enrolled workload for one hour over mTLS (the issuer endpoint with the agent's client certificate, POST /v1/executor/pr-token), narrowed to the work repository (the repository_ids parameter of the token request; documented: the token cannot be granted repositories the installation was not granted); the App's private key stays on the deployment's machine; on one machine the path is the same, there is no second mode. The executor also publishes the Permit with its publishing App and signs the activation evidence (Permit-Proof) for the sandbox's commit (POST /v1/executor/prepare), since the sandbox holds no executor key, and only for the parent and the tree of the Permit's own binding (the binding carries their action_digest; the tree is read through the check App). The sandbox revokes its tokens at the end of its run, on every failure and on SIGINT / SIGTERM (DELETE /installation/token; exit 130 / 143), and the preflight fails without a PR App. The executor hands out a token only when GitHub's answer names exactly the work repository with repository_selection selected (else it revokes it), and refuses the activation evidence when the Permit chain cannot be read or its walk reaches its limit (nothing is published then). A workload outside the mandate's scope.workloads, and a token request without a PR App, are refused by name (E_EXECUTOR_REFUSED); each token issued is a log line (workload, installation, repository, expiry) and an audit record, the token itself in no log. The agent's own command is riftseal-agent request (the tree of a directory, the approvals through the approver service, the Permit, the PR; no enqueue, no merge); the self-test runs it as a child process with the agent directory only, and the account token of U-194 (RIFTSEAL_SELFTEST_GITHUB_TOKEN) is removed. New negative test MIP-CONF-866 (T23); new code E_EXECUTOR_REFUSED; code: src/issuer/github/executor-api.js, runtime.js, app.js, src/issuer/server.js, src/agent/request.js, src/provision/agent-cli.js, steps.js, src/selftest/selftest.js. |
| U-196 | decision (wording, test) | 2.1, MIP-WIRE-16, MIP-SEAL-24, MIP-VER-21 (schema-1, Peter's decision D8): the closed 2.1 table stays closed (an unknown key is a schema error), and the way to extend it is a versioned table. The protected header of a 2.1 object carries the spec version (the text label `spec_version`, the MIP release of the table its payload follows, today 1.2ar), listed in `crit` (RFC 9052 §3.1) so that a verifier that does not know the label rejects the object; a verifier holds one closed table per spec version and checks the payload with the table of the object's version; an object without the field is checked with the 1.2ar table, unchanged; a version it does not know is E_SPEC_VERSION_UNSUPPORTED and UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error; the same field in pin.json versions the bundle format with the same rule. Both verifiers (src/verifier, python/riftseal_verifier) hold the 1.2ar table under that name, generated per version from the MIP release of the version (src/fixtures/schemas.js, python/tools/gen_schema21.py read spec/mip/riftseal-mip-v1.2ar.md), so the provenance label of the generated schemas is the actual source and schemas/ is unchanged; the 1.2as 2.1 rows are the 1.2ar rows. The producers (the issuer, the executor, the provisioning) write spec version 1.2ar on the ten 2.1 objects; the golden corpus keeps the earlier form (no field): its 158 bundles keep their verdict and their JCS output byte for byte, and the verifier output version (riftseal-verify/0.1.0) and the 5.1 table do not change. No new field. New negative test MIP-CONF-867 (T49), five new bundles (spec-version-*); new code E_SPEC_VERSION_UNSUPPORTED; code: src/spec-version.js, src/cose.js, src/verifier/envelope.js, inputs.js, index.js, schema21.js, src/fixtures/schemas.js, bundle-build.js, build.js, consume-vector.js, scenarios.js, python/riftseal_verifier/spec_version.py, cose.py, verifier/objects.py, core.py, schema21.py, python/tools/gen_schema21.py. |
| U-197 | decision (wording, test) | 2.1, 4.1, MIP-SEAL-24, MIP-VER-30, MIP-CONF-795 (schema-2, Peter's decision D9): the `record` of the bundle consume leaf is checked in both verifiers by the 2.1 consume record row with the store writer's rule, before the proofs: exactly the eleven fields of a jti record (the CANARY_IMPORT leaf: `id`, `state`, `list_hash`), their types, `reason` from the closed MIP-OBJ-26 enum with REJECTED and null otherwise, `wire_evidence_hash` only with `wire_mismatch` and `cas_conflict`, `outcome` from the MIP-OBJ-34 enum or null; a record outside the row is E_CONSUME_LEAF_SCHEMA (the code family of the consume leaf; the schema error code of the 2.1 payload table of the ten COSE objects is not used for it), MALFORMED. One JS source serves the store writer and the verifier (src/consume-record.js); the Python verifier generates the sets and enums from the 2.1 row and the MIP-OBJ-26 / MIP-OBJ-34 texts (python/riftseal_verifier/verifier/consume_record21.py). New negative test MIP-CONF-868 with three proof-consistent bundles (consume-leaf-record-extra-key, consume-leaf-record-missing-outcome, consume-leaf-record-reason-not-in-enum). The six 2.1 objects of 4.1 without a schema file since 1.2ai (activation-evidence, failure-report, canary-blocklist, owner-reattestation, owner-config-change, sampling-record) get the generated schema pair and a golden file: the valid signed case built from the 2.1 row, signed with the key of the code path, and the usual COSE and CBOR invalid cases (MIP-CONF-328, MIP-CONF-792, MIP-CONF-794, MIP-CONF-798); the configuration change is defined by the profile and not emitted by this implementation. The head assertion row names no CDDL file (not a 2.1 CBOR object: the two TPMS_ATTEST with the AK signature, MIP-PROTO-19, and the 2.2 `head-assertion` prefix). MIP-CONF-795 also covers an absent file; measured remainder: the golden files of the server statement, of the mandate history chain element and of the anchor named by 4.1 are still absent (the next step of the schema round). The offline verifier checks of the six objects do not change: the verifier checks the failure report (MIP-GIT-17); the activation evidence is checked by the issuer and the DB adapter, the re-attestation and the sampling records by the issuer, the canary block list and the configuration change by no verifier (the next step of the schema round). The verifier 2.1 payload tables (1.2ar), the 5.1 output and the verifier output version do not change; the earlier bundles keep their verdict and their JCS output byte for byte. The JS and Python vector tests run the same file list (twenty files) and the same 196 cases, and the Python runs the five records of conformance/vectors/consume-record.v1.leaves.json. No new 2.1 field. New code E_CONSUME_LEAF_SCHEMA; code: src/consume-record.js, src/store/soft/record.js, src/verifier/consume-leaf.js, src/fixtures/schemas.js, table41-objects.js, build.js, consume-leaf-build.js, scenarios.js, python/riftseal_verifier/verifier/consume_record.py, consume_record21.py, consume_leaf.py, python/tools/gen_schema21.py. |
| U-198 | decision (wording, test) | 2.1, MIP-OBJ-41, MIP-SEAL-24, 4.1 (schema-3, Peter's decision D8 after seven AI votes): a new 2.1 table version 1.2as; the 1.2ar table stays for the objects without a spec version and those of version 1.2ar, producers write 1.2as, and both verifiers hold both tables (U-196). Four receipt fields, each required and nullable (a missing key is a schema error, null has one meaning): `writers_outside_executor_at_consumption` (uint / null; null for an unread count, and null on a path that does not count writers), `observed_tip_oid` (bstr, 20 / null) and `observed_via` (`push`, `merge_group_destroyed`, `poll` / null), the observed transition (`new_tip_oid` keeps its meaning, null in observe), and `writer_baseline_digest` (bstr, 32 / null, the 2.2 `input` digest of the payload of the owner-signed writer baseline the issuer used). MIP-OBJ-41: `INVENTORY_CLEAN` only with a writer count of 0; `TRANSITION_OBSERVED` on a git target (a Permit `target_scope` with `ref`) only with a non-null `observed_tip_oid`, the two observed fields both null or both set and set only with `TRANSITION_OBSERVED` (E_RECEIPT_FIELD); on an enforce receipt new_tip_oid and observed_tip_oid, when both non-null, name the same tip (E_RECEIPT_FIELD); on an MCP/HTTP or DB target the basis stays the `outcome` and row (6) the MIP-DEF-18 statement (a scope reading: the observed fields are git OIDs and git signals). The optional `writer-baseline` bundle element (writer-baseline.cose) is checked with the pinned owner key (E_WRITER_BASELINE_SIGNATURE) and against the digest (E_WRITER_BASELINE_DIGEST); without it the receipt is judged as before. The bundle format version of a 1.2as bundle is 1.2as in pin.json. The hosted runtime writes the measured count (U-194), the group head the ref reached and the signal of the observer (the first readback is a poll; `merge_group.destroyed` only with reason `merged` and a moved ref), and its baseline digest; the self-hosted hook writes its observed push and null for the writer count; the broker, MCP and DB paths write null for the four fields, so they carry no `INVENTORY_CLEAN`. In the same table version the five non-mandatory failure report fields are optional (`?` in the CDDL, outside `required` in the JSON Schema; the producer writes all ten). The schema files of 4.1 follow 1.2as; the three golden files absent since 1.2ai (server-statement, mandate-history, anchor) are written, so MIP-CONF-795 has no remainder. The texts of the consume leaf record check name a bstr, an array or a map by its type, a scalar as itself, in both verifiers. The 5.1 table and the verifier output version (riftseal-verify/0.1.0) do not change; the earlier bundles keep their verdict and their JCS output byte for byte. New negative test MIP-CONF-869 with eleven bundles (receipt-1.2as-*); new code E_WRITER_BASELINE_DIGEST; code: src/spec-version.js, src/verifier/receipt.js, writer-baseline.js, bundle.js, index.js, constants.js, schema21.js, src/executor/receipt.js, github-hook/receipt.js, github-hook/observer.js, src/issuer/github/runtime.js, src/git-hook/service.js, src/consume-record.js, src/fixtures/schemas.js, build.js, generate.js, scenarios.js, python/riftseal_verifier/spec_version.py, verifier/rules.py, writer_baseline.py, bundle.py, core.py, constants.py, schema21.py, consume_record.py, python/tools/gen_schema21.py. |
| U-199 | decision (wording, test) | MIP-GIT-7 (receipt-ref-1): the jti index of the Permit chain. Measured live (#53, the serve steps): the chain search of /v1/executor/prepare took 18 s of its 22 s, four reads per element along `previous` on a chain of about a dozen elements, and every abandoned Permit lengthens it. The chain stays the append-only list bound by `previous` (its integrity is that binding); its elements' trees now also carry the jti index of the earlier elements, `index/<jti>`: the deterministic CBOR map {`element` (the 40-hex OID of the element's commit), `permit_digest` (bstr 32)}. An element commit cannot name its own OID in its own tree, so each publication indexes the element before it, built on the head's tree (the index carries over); the CAS update of the ref is unchanged (`force: false`, 422 rebuilt at most 5 times, the index entry with it). A search with the jti reads the head element, then one index path at the head (the contents of `index/<jti>` at the head's OID): no entry is not on the chain, without a walk; an entry is believed only with its element (the jti, the `permit_digest`, an ancestor of the head), otherwise a chain error and nothing is published. A chain whose head has no index (published before U-199, the live chain) is walked along `previous` as before, and its next publication indexes every earlier element once, said in its commit message; the migration indexes at most 1000 elements: on a longer chain without an index the publication rejects (“the index migration reached the 1000 element limit before the chain's start”), the ref does not move and the chain stays without an index. Measured on the P3 mock, a chain of 51 elements: a new Permit 201 reads without the index, 6 with it; an old element through the index 12. The GitHub limits (the tree listing: 100,000 entries and 7 MB with the recursive parameter; a blob up to 100 MB) bound only a recursive listing of the head tree, which the search does not make: the index holds up to 99,996 entries within the 100,000 of such a listing (the three files and the index tree besides), and the raw git tree of the index (60 bytes an entry) stays under 7 MB up to 116,666 entries; an entry is a blob of 99 bytes. The inventory measures the index on every read (one more read per walked element, the head's index once): an indexed head that lacks or changes the entry of a walked element, or of one checked on an earlier read, is an integrity error (tainted, MIP-GIT-28), since a missing entry would answer “not on the chain” and let a published Permit be published again; a head carrying the searched jti with another Permit is a chain error. The self-hosted hook keeps its walk by jti (its chain has no index). New negative test MIP-CONF-870; no new code; code: src/executor/github-hook/permit-chain.js, hosted-check.js, src/issuer/github/executor-api.js, src/selftest/selftest.js. |

## 18. Annex: error codes by area (not normative)

The error codes of the reference implementation `src/` (without `src/fixtures/`), from the generator's grep (a code is an `E_…` identifier between quotes): by area (the directory of the code's first occurrence), sorted by code, with the file of the first occurrence (in bytewise lexicographic order of the files; without a line number, so only a new or removed code, or a moved file, requires regeneration) and the number of occurrences. The “MIP” column: `normative` if the code appears in the rule or table text of the MIP, otherwise `—`. The issuer endpoint returns only the codes of the closed list of MIP-PROTO-8; the other codes are internal or detail codes (the `hint`, the `detail` of the audit record, the reason list of the verifier). The codes of the encoding layer (`src/cbor`, `src/cose`, `src/der`, `src/jcs`) are implementation internals (1.2aq U-152). In total 443 codes, 23 areas (MIP-CONF-9).

**src/adapter** (9)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_HELD_FABRICATED` | `src/adapter/mcp/outcome.js` | 2 | — |
| `E_HELD_HEADER` | `src/adapter/mcp/outcome.js` | 1 | — |
| `E_HELD_MARK` | `src/adapter/mcp/outcome.js` | 1 | — |
| `E_HELD_STATUS` | `src/adapter/mcp/outcome.js` | 1 | — |
| `E_MCP_CONTENT_TYPE` | `src/adapter/mcp/outcome.js` | 1 | — |
| `E_MCP_FRAME` | `src/adapter/mcp/frame.js` | 3 | — |
| `E_MCP_JSON` | `src/adapter/mcp/frame.js` | 1 | — |
| `E_MCP_SSE` | `src/adapter/mcp/outcome.js` | 1 | — |
| `E_SURFACE` | `src/adapter/mcp/surface.js` | 2 | — |

**src/anchor** (11)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_ANCHOR_FORK` | `src/anchor/independence.js` | 1 | — |
| `E_ANCHOR_NOT_INDEPENDENT` | `src/anchor/independence.js` | 1 | — |
| `E_ANCHOR_OUTAGE` | `src/anchor/obligation.js` | 1 | — |
| `E_BATCH_EMPTY` | `src/anchor/batch.js` | 1 | — |
| `E_BATCH_ROOT` | `src/anchor/batch.js` | 1 | — |
| `E_BATCH_WINDOW` | `src/anchor/batch.js` | 4 | — |
| `E_EXPECTED_DIGEST` | `src/anchor/interop-tsa.js` | 1 | — |
| `E_MISSING_TOKEN` | `src/anchor/interop-tsa.js` | 1 | — |
| `E_PINNED_KEY` | `src/anchor/interop-tsa.js` | 3 | — |
| `E_RESOURCE_TYPE` | `src/anchor/obligation.js` | 1 | — |
| `E_UNPINNED` | `src/anchor/interop-tsa.js` | 1 | — |

**src/anchor-tsa** (4)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_ANCHOR_FORMAT` | `src/anchor-tsa.js` | 32 | — |
| `E_ANCHOR_SIGNATURE` | `src/anchor-tsa.js` | 3 | — |
| `E_ANCHOR_SOURCE` | `src/anchor-tsa.js` | 2 | — |
| `E_TSA_IMPRINT` | `src/anchor-tsa.js` | 2 | — |

**src/approver** (14)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_APPROVAL_NONCE` | `src/approver/approval.js` | 3 | — |
| `E_APPROVER_DUPLICATE` | `src/approver/service.js` | 1 | — |
| `E_APPROVER_HOST` | `src/approver/service.js` | 1 | — |
| `E_APPROVER_INPUT` | `src/approver/approval.js` | 5 | — |
| `E_APPROVER_ISSUER` | `src/approver/service.js` | 1 | — |
| `E_APPROVER_NONCE` | `src/approver/service.js` | 1 | — |
| `E_APPROVER_ORIGIN` | `src/approver/service.js` | 1 | — |
| `E_APPROVER_REQUEST` | `src/approver/service.js` | 15 | — |
| `E_APPROVER_UNKNOWN` | `src/approver/service.js` | 2 | — |
| `E_ASSERTION_MISMATCH` | `src/approver/approval.js` | 1 | — |
| `E_NOT_APPROVABLE` | `src/approver/approval.js` | 1 | — |
| `E_REGISTRATION_DUPLICATE` | `src/approver/registration.js` | 1 | — |
| `E_REGISTRATION_INPUT` | `src/approver/registration.js` | 11 | — |
| `E_REGISTRATION_KEY` | `src/approver/registration.js` | 4 | — |

**src/broker** (40)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_ACTIVATION_EVIDENCE` | `src/broker/broker.js` | 2 | — |
| `E_CI_OIDC` | `src/broker/broker.js` | 1 | — |
| `E_CONTENT_TYPE` | `src/broker/canonical.js` | 1 | — |
| `E_HANDLE_SINK` | `src/broker/handles.js` | 2 | — |
| `E_HANDLE_UNKNOWN` | `src/broker/handles.js` | 1 | — |
| `E_HEADER_DUP` | `src/broker/wire.js` | 1 | — |
| `E_HEADER_NAME` | `src/broker/wire.js` | 1 | — |
| `E_HEADER_VALUE` | `src/broker/wire.js` | 1 | — |
| `E_HOST` | `src/broker/canonical.js` | 1 | — |
| `E_HOST_NOT_ALLOWED` | `src/broker/broker.js` | 1 | — |
| `E_IP_NOT_ALLOWED` | `src/broker/broker.js` | 1 | — |
| `E_MCP_ARGUMENTS` | `src/broker/canonical.js` | 1 | — |
| `E_MCP_METHOD` | `src/broker/canonical.js` | 1 | — |
| `E_MCP_NAME` | `src/broker/canonical.js` | 1 | — |
| `E_METHOD` | `src/broker/canonical.js` | 1 | — |
| `E_NO_OUTBOX` | `src/broker/broker.js` | 1 | — |
| `E_OUTBOX_ONCE` | `src/broker/outbox.js` | 1 | — |
| `E_OUTBOX_PATH` | `src/broker/outbox.js` | 1 | — |
| `E_OUTBOX_UNKNOWN` | `src/broker/outbox.js` | 1 | — |
| `E_PATH` | `src/broker/canonical.js` | 1 | — |
| `E_PERMIT_AUD` | `src/broker/broker.js` | 1 | — |
| `E_PERMIT_DIGEST` | `src/broker/broker.js` | 2 | — |
| `E_PERMIT_REPLAY` | `src/broker/broker.js` | 1 | — |
| `E_PERMIT_SIGNATURE` | `src/broker/broker.js` | 1 | — |
| `E_PERMIT_TIME` | `src/broker/broker.js` | 1 | — |
| `E_POLICY_TABLES` | `src/broker/broker.js` | 2 | normative |
| `E_PORT` | `src/broker/canonical.js` | 1 | — |
| `E_PROBE_CEILING` | `src/broker/probe.js` | 1 | — |
| `E_PROBE_TOKEN` | `src/broker/probe.js` | 3 | — |
| `E_PROBE_TOKEN_LIVE` | `src/broker/probe.js` | 1 | — |
| `E_QUERY` | `src/broker/canonical.js` | 1 | — |
| `E_RECONCILE_FIRST` | `src/broker/broker.js` | 1 | — |
| `E_RESPONSE` | `src/broker/wire.js` | 2 | — |
| `E_SCHEME` | `src/broker/canonical.js` | 1 | — |
| `E_SECRET_IN_RECEIPT` | `src/broker/receipt-guard.js` | 2 | — |
| `E_SUSPENDED` | `src/broker/broker.js` | 1 | — |
| `E_TRANSFORM_HOST` | `src/broker/transform.js` | 1 | — |
| `E_TRANSFORM_SHAPE` | `src/broker/transform.js` | 5 | — |
| `E_TRANSFORM_UNKNOWN` | `src/broker/transform.js` | 1 | — |
| `E_WIRE_DIGEST` | `src/broker/receipt-guard.js` | 1 | — |

**src/cbor** (16)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_DEPTH` | `src/cbor.js` | 2 | — |
| `E_DUPLICATE_KEY` | `src/cbor.js` | 2 | — |
| `E_FLOAT` | `src/cbor.js` | 1 | — |
| `E_INDEFINITE` | `src/cbor.js` | 2 | — |
| `E_INPUT` | `src/cbor.js` | 1 | — |
| `E_KEY_ORDER` | `src/cbor.js` | 1 | — |
| `E_KEY_TYPE` | `src/cbor.js` | 2 | — |
| `E_NON_PREFERRED` | `src/cbor.js` | 1 | — |
| `E_RANGE` | `src/cbor.js` | 2 | — |
| `E_RESERVED` | `src/cbor.js` | 1 | — |
| `E_SIMPLE` | `src/cbor.js` | 2 | — |
| `E_TAG` | `src/cbor.js` | 1 | — |
| `E_TRAILING` | `src/cbor.js` | 1 | — |
| `E_TRUNCATED` | `src/cbor.js` | 1 | — |
| `E_TYPE` | `src/cbor.js` | 3 | — |
| `E_UTF8` | `src/cbor.js` | 2 | — |

**src/cose** (11)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_ALG` | `src/cose.js` | 1 | — |
| `E_CBOR` | `src/cose.js` | 4 | — |
| `E_DETACHED` | `src/cose.js` | 1 | — |
| `E_KEY` | `src/cose.js` | 6 | — |
| `E_KID` | `src/cose.js` | 4 | — |
| `E_PAYLOAD` | `src/cose.js` | 3 | — |
| `E_PROTECTED` | `src/cose.js` | 7 | — |
| `E_SIGNATURE` | `src/cose.js` | 4 | — |
| `E_STRUCTURE` | `src/cose.js` | 7 | — |
| `E_TYP` | `src/cose.js` | 4 | — |
| `E_UNPROTECTED` | `src/cose.js` | 1 | — |

**src/db** (11)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_DB_B_PRIME_REJECTED` | `src/db/adapter.js` | 1 | — |
| `E_DB_MATERIAL` | `src/db/adapter.js` | 1 | — |
| `E_DB_NO_TRANSACTION` | `src/db/adapter.js` | 1 | normative |
| `E_DB_PIN_MISMATCH` | `src/db/adapter.js` | 2 | normative |
| `E_DB_TRANSPORT` | `src/db/adapter.js` | 4 | normative |
| `E_DB_UNPINNED` | `src/db/adapter.js` | 1 | normative |
| `E_EVIDENCE_CNF` | `src/db/adapter.js` | 1 | normative |
| `E_PG_AUTH` | `src/db/pg-client.js` | 4 | — |
| `E_PG_CONNECTION` | `src/db/pg-client.js` | 4 | — |
| `E_PG_PROTOCOL` | `src/db/pg-client.js` | 2 | — |
| `E_PG_RESPONSE_LOST` | `src/db/adapter.js` | 2 | — |

**src/der** (12)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_DER_BITSTRING` | `src/der.js` | 2 | — |
| `E_DER_BOOLEAN` | `src/der.js` | 1 | — |
| `E_DER_INDEFINITE` | `src/der.js` | 1 | — |
| `E_DER_INTEGER` | `src/der.js` | 2 | — |
| `E_DER_LENGTH` | `src/der.js` | 3 | — |
| `E_DER_NULL` | `src/der.js` | 1 | — |
| `E_DER_OID` | `src/der.js` | 2 | — |
| `E_DER_TAG` | `src/der.js` | 3 | — |
| `E_DER_TIME` | `src/der.js` | 2 | — |
| `E_DER_TRAILING` | `src/der.js` | 1 | — |
| `E_DER_TRUNCATED` | `src/der.js` | 6 | — |
| `E_DER_UNEXPECTED` | `src/der.js` | 4 | — |

**src/executor** (26)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_AUDIENCE_MISMATCH` | `src/executor/consumption-point.js` | 4 | normative |
| `E_CAS_CONFLICT` | `src/executor/consumption-point.js` | 3 | normative |
| `E_ENFORCEMENT` | `src/executor/github-hook/receipt.js` | 1 | — |
| `E_HARNESS_DELETION_RULE` | `src/executor/harness-log.js` | 1 | normative |
| `E_HARNESS_FIELD` | `src/executor/harness-log.js` | 5 | normative |
| `E_HARNESS_PERSONAL_DATA` | `src/executor/harness-log.js` | 1 | normative |
| `E_HARNESS_STORE` | `src/executor/harness-log.js` | 1 | normative |
| `E_HARNESS_UNENCRYPTED` | `src/executor/harness-log.js` | 1 | normative |
| `E_INVENTORY_WRITERS` | `src/executor/github-hook/hosted-check.js` | 1 | normative |
| `E_KEY_UNKNOWN` | `src/executor/consumption-point.js` | 1 | — |
| `E_MERGE_GROUP_PRS` | `src/executor/github-hook/receipt.js` | 1 | — |
| `E_NEW_TIP_OID` | `src/executor/github-hook/receipt.js` | 2 | — |
| `E_NUMBER` | `src/executor/package.js` | 3 | — |
| `E_PERMIT_FORMAT` | `src/executor/consumption-point.js` | 1 | — |
| `E_PERMIT_TIME_TRUSTED` | `src/executor/consumption-point.js` | 1 | normative |
| `E_POLL` | `src/executor/github-hook/fallback.js` | 1 | normative |
| `E_REVOKED_EPOCH` | `src/executor/consumption-point.js` | 2 | — |
| `E_REVOKED_JTI` | `src/executor/consumption-point.js` | 2 | — |
| `E_REVOKED_WRITER_EPOCH` | `src/executor/consumption-point.js` | 2 | — |
| `E_SIGNER_UNKNOWN` | `src/executor/consumption-point.js` | 3 | — |
| `E_SNAPSHOT_STALE` | `src/executor/consumption-point.js` | 2 | normative |
| `E_TARGET_SCOPE_SCHEMA` | `src/executor/consumption-point.js` | 1 | normative |
| `E_TIME` | `src/executor/consumption-point.js` | 1 | — |
| `E_TIME_ERROR_BOUND_ZERO` | `src/executor/consumption-point.js` | 1 | — |
| `E_WEBHOOK_FOREIGN` | `src/executor/github-hook/probe.js` | 1 | normative |
| `E_WEBHOOK_UNREACHABLE` | `src/executor/github-hook/probe.js` | 2 | normative |

**src/git-hook** (4)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_HOOK_CONFIG` | `src/git-hook/mode.js` | 1 | — |
| `E_MANDATE_VERSION` | `src/git-hook/service.js` | 2 | — |
| `E_POLICY_SIGNATURE` | `src/git-hook/service.js` | 1 | — |
| `E_TARGET_SCOPE` | `src/git-hook/scope.js` | 1 | — |

**src/issuer** (109)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_AAGUID` | `src/issuer/attestation.js` | 1 | — |
| `E_ACTION_DIGEST_CHANGED` | `src/issuer/caid.js` | 1 | — |
| `E_AK_ATTRIBUTES` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_BINDING` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_ECDAA` | `src/issuer/tpm-registration.js` | 1 | normative |
| `E_AK_HIERARCHY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_SCHEME` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_APPROVAL_ORIGIN` | `src/issuer/issuer.js` | 2 | normative |
| `E_ATTESTATION_ALG` | `src/issuer/attestation.js` | 1 | — |
| `E_ATTESTATION_CHAIN` | `src/issuer/attestation.js` | 2 | — |
| `E_ATTESTATION_FORMAT` | `src/issuer/attestation.js` | 2 | — |
| `E_ATTESTATION_SIGNATURE` | `src/issuer/attestation.js` | 1 | — |
| `E_ATTESTATION_TYPE` | `src/issuer/attestation.js` | 1 | — |
| `E_AUTH_DATA` | `src/issuer/attestation.js` | 4 | — |
| `E_BINDING_HELD` | `src/issuer/permit.js` | 7 | normative |
| `E_BREAK_GLASS_WINDOW` | `src/issuer/solo.js` | 1 | — |
| `E_BUDGET` | `src/issuer/permit.js` | 4 | normative |
| `E_CANARY` | `src/issuer/rejection.js` | 1 | normative |
| `E_CANARY_CONSUMED` | `src/issuer/issuer.js` | 1 | — |
| `E_CEDAR_PARSE` | `src/issuer/policy-loader.js` | 3 | — |
| `E_CERTIFY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_CONTENT_FORMAT` | `src/issuer/webauthn.js` | 1 | — |
| `E_CONTENT_SCHEMA` | `src/issuer/owner.js` | 1 | — |
| `E_CONTINUATION_PARAMETER` | `src/issuer/solo.js` | 1 | — |
| `E_CONTINUATION_SIGNATURE` | `src/issuer/solo.js` | 1 | — |
| `E_CONVEYANCE` | `src/issuer/attestation.js` | 1 | — |
| `E_CREDENTIAL` | `src/issuer/webauthn.js` | 1 | — |
| `E_CREDENTIAL_ATTESTATION` | `src/issuer/mandate.js` | 1 | normative |
| `E_DIGEST_MISMATCH` | `src/issuer/display.js` | 5 | normative |
| `E_DISPLAY_DIGEST` | `src/issuer/github/runtime.js` | 1 | — |
| `E_ECDAA` | `src/issuer/attestation.js` | 1 | — |
| `E_EK_CERT` | `src/issuer/tpm-registration.js` | 2 | — |
| `E_EK_CHAIN` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EK_KEY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EK_REVOKED` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EXECUTOR_REFUSED` | `src/issuer/github/executor-api.js` | 1 | normative |
| `E_EXPIRED` | `src/issuer/permit.js` | 4 | normative |
| `E_FIFO` | `src/issuer/lease-queue.js` | 1 | — |
| `E_GITHUB` | `src/issuer/github/integration.js` | 1 | — |
| `E_HUMAN_PENDING` | `src/issuer/permit.js` | 5 | normative |
| `E_HUMAN_REQUIRED` | `src/issuer/state-table.js` | 2 | normative |
| `E_KEY_CLASS` | `src/issuer/webauthn.js` | 1 | — |
| `E_KEY_CLOSED` | `src/issuer/key-register.js` | 1 | — |
| `E_MANDATE_SCHEMA` | `src/issuer/mandate.js` | 1 | — |
| `E_MANDATE_SCOPE` | `src/issuer/permit.js` | 3 | normative |
| `E_MANDATE_SIGNATURE` | `src/issuer/mandate.js` | 1 | — |
| `E_MANDATE_VALIDITY` | `src/issuer/mandate.js` | 4 | — |
| `E_MANDATE_WORKLOADS` | `src/issuer/mandate.js` | 2 | normative |
| `E_MATERIAL_MISMATCH` | `src/issuer/display.js` | 2 | — |
| `E_M_OF_N` | `src/issuer/mandate.js` | 1 | — |
| `E_NONCE` | `src/issuer/webauthn.js` | 1 | — |
| `E_NONCE_REUSED` | `src/issuer/owner.js` | 3 | — |
| `E_NOT_ADMIN` | `src/issuer/github/integration.js` | 1 | — |
| `E_NOT_ASSERTION_RECORD` | `src/issuer/webauthn.js` | 2 | — |
| `E_NOT_HARDWARE_KEY` | `src/issuer/attestation.js` | 1 | — |
| `E_NOT_PROJECTION` | `src/issuer/github/integration.js` | 1 | — |
| `E_NOT_REQUESTED` | `src/issuer/solo.js` | 1 | — |
| `E_NOT_SUSPENDED` | `src/issuer/github/integration.js` | 1 | — |
| `E_NO_CERTIFY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_CHALLENGE` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_CONTINUATION` | `src/issuer/solo.js` | 1 | — |
| `E_NO_LEASE` | `src/issuer/github/runtime.js` | 3 | — |
| `E_NO_PROVISIONING_EXTEND` | `src/issuer/tpm-registration.js` | 2 | — |
| `E_NO_PROVISIONING_INCREMENT` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_TRANSLATOR` | `src/issuer/display.js` | 7 | normative |
| `E_NV_CHAIN` | `src/issuer/tpm-registration.js` | 1 | normative |
| `E_NV_CHAIN_ATTRS` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NV_COUNTER` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NV_ORDERLY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_OP` | `src/issuer/key-register.js` | 2 | — |
| `E_OVER_CEILING` | `src/issuer/rejection.js` | 1 | normative |
| `E_POLICY_DENIED` | `src/issuer/permit.js` | 3 | normative |
| `E_PRECONDITION_FAILED` | `src/issuer/break-glass.js` | 9 | normative |
| `E_PROJECTION_VERSION` | `src/issuer/github/integration.js` | 1 | — |
| `E_REATTESTATION` | `src/issuer/github/integration.js` | 3 | — |
| `E_REATTESTATION_IDS` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_REATTESTATION_REQUIRED` | `src/issuer/github/runtime.js` | 5 | — |
| `E_RECEIPT` | `src/issuer/github/integration.js` | 1 | — |
| `E_RECORD_FORMAT` | `src/issuer/webauthn.js` | 2 | — |
| `E_RELEASE_IN_VETO` | `src/issuer/lease-queue.js` | 1 | — |
| `E_REPLAY` | `src/issuer/rejection.js` | 4 | normative |
| `E_REPO` | `src/issuer/github/integration.js` | 1 | — |
| `E_RETIRE_COMPROMISED` | `src/issuer/key-register.js` | 1 | — |
| `E_REVOKE_NOT_COMPROMISE` | `src/issuer/key-register.js` | 1 | — |
| `E_ROLE` | `src/issuer/webauthn.js` | 1 | — |
| `E_SAMPLING_GAP` | `src/issuer/solo.js` | 2 | — |
| `E_SAMPLING_INTERVAL` | `src/issuer/solo.js` | 1 | — |
| `E_SAMPLING_RATE` | `src/issuer/solo.js` | 3 | — |
| `E_SAMPLING_SCHEMA` | `src/issuer/solo.js` | 1 | — |
| `E_SAMPLING_SIGNATURE` | `src/issuer/solo.js` | 1 | — |
| `E_SEAL30_EXTERNAL_ENTITY` | `src/issuer/policy-loader.js` | 4 | — |
| `E_SEAL30_NONDETERMINISTIC` | `src/issuer/policy-loader.js` | 2 | — |
| `E_SEAL30_PERMIT_OVERRIDE` | `src/issuer/policy-loader.js` | 1 | — |
| `E_SEAL30_REFERENCE` | `src/issuer/policy-loader.js` | 1 | — |
| `E_SEAL_REJECTED` | `src/issuer/rejection.js` | 2 | normative |
| `E_SELF_ATTESTATION` | `src/issuer/attestation.js` | 1 | — |
| `E_STATE` | `src/issuer/state-table.js` | 3 | normative |
| `E_TARGET_ROUTING` | `src/issuer/caid.js` | 1 | — |
| `E_TARGET_SOURCE` | `src/issuer/caid.js` | 1 | — |
| `E_TIMELOCK` | `src/issuer/solo.js` | 1 | — |
| `E_TIMING` | `src/issuer/policy-loader.js` | 3 | — |
| `E_UNKNOWN_AUTHENTICATOR` | `src/issuer/attestation.js` | 1 | — |
| `E_UNKNOWN_KEY` | `src/issuer/key-register.js` | 1 | — |
| `E_UNRESOLVED` | `src/issuer/github/integration.js` | 1 | — |
| `E_UNSUPPORTED_VERSION` | `src/issuer/permit.js` | 3 | normative |
| `E_WORKLOADS` | `src/issuer/github/integration.js` | 1 | — |
| `E_WRITER_BASELINE_SCHEMA` | `src/issuer/github/writer-baseline.js` | 2 | normative |
| `E_WRITER_BASELINE_SCOPE` | `src/issuer/github/writer-baseline.js` | 1 | normative |
| `E_WRITER_BASELINE_SIGNATURE` | `src/issuer/github/writer-baseline.js` | 2 | normative |

**src/jcs** (1)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_SURROGATE` | `src/jcs.js` | 2 | — |

**src/meas** (9)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_MEAS_CONTINUITY` | `src/meas/inventory-continuity.js` | 2 | — |
| `E_MEAS_POOLED` | `src/meas/clopper-pearson.js` | 3 | — |
| `E_MEAS_REPORT_FORM` | `src/meas/clopper-pearson.js` | 1 | — |
| `E_PREREG_DENOMINATOR` | `src/meas/prereg.js` | 1 | — |
| `E_PREREG_LATE` | `src/meas/prereg.js` | 1 | — |
| `E_PREREG_METRICS` | `src/meas/prereg.js` | 1 | — |
| `E_PREREG_REPORT_FORM` | `src/meas/prereg.js` | 1 | — |
| `E_PREREG_THRESHOLD` | `src/meas/prereg.js` | 1 | — |
| `E_PREREG_UNIT` | `src/meas/prereg.js` | 1 | — |

**src/provision** (24)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_AGENT_CONFIG` | `src/provision/steps.js` | 3 | — |
| `E_AGENT_KEY_EXISTS` | `src/provision/agent-cli.js` | 1 | — |
| `E_APPROVER` | `src/provision/approver-step.js` | 2 | — |
| `E_APPROVER_HOSTS` | `src/provision/approver-step.js` | 1 | — |
| `E_APPS` | `src/provision/steps.js` | 4 | — |
| `E_AUTHENTICATOR` | `src/provision/software-authenticator.js` | 4 | — |
| `E_AUTHENTICATOR_EXISTS` | `src/provision/steps.js` | 1 | — |
| `E_CREDENTIALS` | `src/provision/objects.js` | 12 | — |
| `E_ENROLL_REQUEST` | `src/provision/agent.js` | 6 | — |
| `E_ENV` | `src/provision/steps.js` | 9 | — |
| `E_JOURNAL` | `src/provision/journal.js` | 2 | — |
| `E_KEY_PLACEMENT` | `src/provision/steps.js` | 3 | — |
| `E_MANDATE` | `src/provision/steps.js` | 1 | — |
| `E_MANDATE_SIGNED` | `src/provision/steps.js` | 2 | — |
| `E_NOT_CONFIRMED` | `src/provision/steps.js` | 1 | — |
| `E_OPERATOR_INPUT` | `src/provision/steps.js` | 3 | — |
| `E_OWNER_KEY` | `src/provision/steps.js` | 1 | — |
| `E_OWNER_KEY_EXISTS` | `src/provision/steps.js` | 1 | — |
| `E_OWNER_KEY_PRESENT` | `src/provision/steps.js` | 1 | — |
| `E_PAIRING_CODE` | `src/provision/agent.js` | 2 | — |
| `E_STEP_ORDER` | `src/provision/journal.js` | 4 | — |
| `E_STORE_EXISTS` | `src/provision/steps.js` | 1 | — |
| `E_WRITER_BASELINE` | `src/provision/steps.js` | 4 | normative |
| `E_WRITER_BASELINE_EXISTS` | `src/provision/steps.js` | 1 | normative |

**src/sealer** (3)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_PASSPORT_CONTRADICTION` | `src/sealer/passport.js` | 2 | normative |
| `E_PASSPORT_UNTESTED` | `src/sealer/passport.js` | 5 | normative |
| `E_SALT_REPEAT` | `src/sealer/structure.js` | 1 | — |

**src/spec-version** (1)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_SPEC_VERSION_UNSUPPORTED` | `src/spec-version.js` | 1 | normative |

**src/store** (21)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_CANARY_CONFIG` | `src/store/soft/config.js` | 1 | — |
| `E_EPOCH_ORDER` | `src/store/soft/store.js` | 1 | — |
| `E_EPOCH_REVOKED` | `src/store/soft/store.js` | 1 | — |
| `E_IMPORT_NOT_EMPTY` | `src/store/soft/store.js` | 1 | — |
| `E_LEASE_EXPIRED` | `src/store/soft/store.js` | 1 | — |
| `E_LEASE_HELD` | `src/store/soft/controller.js` | 1 | — |
| `E_LEASE_STATE` | `src/store/soft/controller.js` | 2 | — |
| `E_LEASE_STORE` | `src/store/soft/store.js` | 1 | — |
| `E_PROVISIONING` | `src/store/soft/store.js` | 1 | — |
| `E_RECONCILING` | `src/store/soft/file-store.js` | 4 | — |
| `E_RELEASE_MISMATCH` | `src/store/soft/store.js` | 1 | — |
| `E_REPLICA` | `src/store/soft/store.js` | 1 | — |
| `E_SCHEMA` | `src/store/soft/record.js` | 4 | — |
| `E_SEQ` | `src/store/soft/store.js` | 2 | — |
| `E_SOFT_STORE_MODE` | `src/store/soft/config.js` | 1 | — |
| `E_STALE_EPOCH` | `src/store/soft/store.js` | 1 | — |
| `E_STORE_COUNT` | `src/store/soft/config.js` | 1 | — |
| `E_STORE_FILE` | `src/store/soft/file-store.js` | 3 | — |
| `E_STORE_FILES` | `src/store/soft/file-store.js` | 1 | — |
| `E_STORE_ROLLBACK` | `src/store/soft/file-store.js` | 4 | — |
| `E_TWO_WRITABLE_STORES` | `src/store/soft/config.js` | 1 | — |

**src/time** (5)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_NTS_AUTH` | `src/time/nts.js` | 1 | — |
| `E_NTS_INDEPENDENCE` | `src/time/nts.js` | 1 | — |
| `E_NTS_SOURCES` | `src/time/nts.js` | 2 | — |
| `E_NTS_UNREACHABLE` | `src/time/nts.js` | 1 | — |
| `E_TIME_ERROR_BOUND` | `src/time/nts.js` | 1 | — |

**src/ui** (5)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_CHALLENGE` | `src/ui/test-authenticator.js` | 2 | — |
| `E_CONTENT` | `src/ui/test-authenticator.js` | 1 | — |
| `E_DISPLAY_MISMATCH` | `src/ui/test-authenticator.js` | 1 | — |
| `E_FIXED_OUTCOME` | `src/ui/interactive.js` | 1 | — |
| `E_UNSUPPORTED` | `src/ui/interactive.js` | 1 | — |

**src/verifier** (89)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_ANCHOR_PROOF` | `src/verifier/anchor.js` | 3 | — |
| `E_APPROVALS_FLAG` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVALS_THRESHOLD` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_CHALLENGE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_CREDENTIAL` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_DECISION` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_DISPLAY` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_FORMAT` | `src/verifier/approvals.js` | 3 | — |
| `E_APPROVAL_KEY_CLASS` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_PACKAGE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_ROLE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_SIGNATURE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_UNEXPECTED` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_UV` | `src/verifier/approvals.js` | 1 | — |
| `E_ASOF_ANCHOR` | `src/verifier/index.js` | 1 | — |
| `E_ASSURANCE_ABOVE_STORE` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_BASIS` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_DUPLICATE` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_ENFORCE_PAIR` | `src/verifier/receipt.js` | 1 | normative |
| `E_CLAIM_UNKNOWN` | `src/verifier/receipt.js` | 1 | — |
| `E_CNF` | `src/verifier/permit.js` | 1 | — |
| `E_CNF_SCHEMA` | `src/verifier/permit.js` | 1 | — |
| `E_CONSUME_LEAF_ANCHOR` | `src/verifier/consume-leaf.js` | 2 | normative |
| `E_CONSUME_LEAF_FORMAT` | `src/verifier/consume-leaf.js` | 2 | — |
| `E_CONSUME_LEAF_JTI` | `src/verifier/consume-leaf.js` | 1 | — |
| `E_CONSUME_LEAF_PROOF` | `src/verifier/consume-leaf.js` | 2 | — |
| `E_CONSUME_LEAF_REJECTED` | `src/verifier/consume-leaf.js` | 1 | — |
| `E_CONSUME_LEAF_SCHEMA` | `src/verifier/consume-leaf.js` | 1 | normative |
| `E_CONSUME_LEAF_STORE` | `src/verifier/consume-leaf.js` | 1 | — |
| `E_COUNTERSIGN_ANCHOR` | `src/verifier/countersign.js` | 3 | — |
| `E_COUNTERSIGN_DIGEST` | `src/verifier/countersign.js` | 1 | — |
| `E_COUNTERSIGN_INVALID` | `src/verifier/countersign.js` | 1 | — |
| `E_COUNTERSIGN_LATE` | `src/verifier/countersign.js` | 1 | — |
| `E_COUNTERSIGN_SIGNER` | `src/verifier/countersign.js` | 1 | — |
| `E_COUNTERSIGN_TIME` | `src/verifier/countersign.js` | 2 | — |
| `E_ENFORCEMENT_ABOVE_STORE` | `src/verifier/receipt.js` | 1 | — |
| `E_ENFORCEMENT_ESCALATED` | `src/verifier/receipt.js` | 1 | — |
| `E_EXECUTOR_UNKNOWN` | `src/verifier/index.js` | 1 | — |
| `E_INVENTORY_ENFORCEMENT` | `src/verifier/receipt.js` | 1 | — |
| `E_INVENTORY_IMPROVED` | `src/verifier/receipt.js` | 1 | — |
| `E_INVENTORY_ISSUANCE` | `src/verifier/receipt.js` | 1 | — |
| `E_ISSUER_UNKNOWN` | `src/verifier/index.js` | 1 | — |
| `E_ISSUER_VERIFIED_FIELD` | `src/verifier/countersign.js` | 2 | — |
| `E_LOG_CONSISTENCY` | `src/verifier/log.js` | 1 | — |
| `E_MANDATE_CREDENTIAL` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_DIGEST` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_EXPIRED` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_EXPIRED_AT_ISSUE` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_HISTORY` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_HISTORY_MISSING` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_ISSUER_SIGNED` | `src/verifier/index.js` | 2 | — |
| `E_MANDATE_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_MANDATE_M_OF_N` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_NOT_CURRENT` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_NOT_YET` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_POLICY` | `src/verifier/mandate.js` | 1 | — |
| `E_MANDATE_SIGNER` | `src/verifier/index.js` | 2 | — |
| `E_MERGE_GROUP_SIZE` | `src/verifier/receipt.js` | 1 | — |
| `E_NO_AS_OF` | `src/verifier/index.js` | 1 | — |
| `E_PERMIT_ENUM` | `src/verifier/permit.js` | 1 | — |
| `E_PERMIT_EXPIRED` | `src/verifier/permit.js` | 1 | — |
| `E_PERMIT_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_PERMIT_NOT_YET` | `src/verifier/permit.js` | 1 | — |
| `E_PERMIT_PACKAGE` | `src/verifier/permit.js` | 1 | — |
| `E_PERMIT_REF` | `src/verifier/permit.js` | 1 | — |
| `E_PERMIT_STRUCTURE` | `src/verifier/index.js` | 1 | — |
| `E_PERMIT_TTL` | `src/verifier/permit.js` | 1 | — |
| `E_PIN` | `src/verifier/index.js` | 1 | — |
| `E_PIN_UNSIGNED_KEY` | `src/verifier/index.js` | 1 | normative |
| `E_POLICY_ANCHOR_GRACE` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_BATCH_MAX` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_DIGEST` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_POLICY_SIGNER` | `src/verifier/index.js` | 1 | — |
| `E_POLICY_TIME_ERROR` | `src/verifier/permit.js` | 1 | — |
| `E_PROVES_CEILING` | `src/verifier/receipt.js` | 1 | — |
| `E_RECEIPT_CHAIN` | `src/verifier/receipt.js` | 1 | — |
| `E_RECEIPT_ENUM` | `src/verifier/receipt.js` | 4 | — |
| `E_RECEIPT_FIELD` | `src/verifier/receipt.js` | 5 | normative |
| `E_RECEIPT_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_REGISTER_KID` | `src/verifier/index.js` | 1 | — |
| `E_REVOCATION_MISSING` | `src/verifier/permit.js` | 1 | — |
| `E_SERVER_STATEMENT` | `src/verifier/index.js` | 1 | — |
| `E_SERVER_UNTRUSTED` | `src/verifier/index.js` | 1 | — |
| `E_SNAPSHOT_BEHIND` | `src/verifier/index.js` | 1 | — |
| `E_UNKNOWN_MIP_VERSION` | `src/verifier/receipt.js` | 1 | — |
| `E_UNKNOWN_PROJECTION_VERSION` | `src/verifier/receipt.js` | 1 | — |
| `E_WRITER_BASELINE_DIGEST` | `src/verifier/writer-baseline.js` | 1 | normative |
| `E_WRITER_EPOCH_UNVERIFIABLE` | `src/verifier/permit.js` | 1 | — |

**src/webauthn** (10)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_BACKUP_ELIGIBLE` | `src/webauthn/checks.js` | 1 | — |
| `E_CHALLENGE_ENCODING` | `src/webauthn/checks.js` | 1 | — |
| `E_CLIENT_DATA` | `src/webauthn/checks.js` | 1 | — |
| `E_CROSS_ORIGIN` | `src/webauthn/checks.js` | 1 | normative |
| `E_ORIGIN` | `src/webauthn/checks.js` | 1 | normative |
| `E_RP_ID` | `src/webauthn/checks.js` | 1 | normative |
| `E_SIGN_COUNT` | `src/webauthn/checks.js` | 1 | normative |
| `E_TOP_ORIGIN` | `src/webauthn/checks.js` | 1 | normative |
| `E_UP` | `src/webauthn/checks.js` | 1 | normative |
| `E_UV` | `src/webauthn/checks.js` | 1 | — |

**src/xlt** (8)

| Code | First file | Occurrences | MIP |
|---|---|---|---|
| `E_BINDING` | `src/xlt/render.js` | 1 | — |
| `E_RISK_FLAG_REMOVED` | `src/xlt/registry.js` | 1 | — |
| `E_SCHEMA_UNPINNED` | `src/xlt/registry.js` | 1 | — |
| `E_SENTENCE_HUNK` | `src/xlt/file-diff.js` | 1 | — |
| `E_TRANSLATOR_NONDETERMINISTIC` | `src/xlt/render.js` | 1 | — |
| `E_TRANSLATOR_UNMEASURED` | `src/xlt/registry.js` | 3 | normative |
| `E_TRANSLATOR_UNSIGNED` | `src/xlt/registry.js` | 1 | — |
| `E_TRANSLATOR_WASM` | `src/xlt/registry.js` | 1 | — |

