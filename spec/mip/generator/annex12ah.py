# -*- coding: utf-8 -*-
# MIP 1.2af: 2.1 mezőtábla CBOR-típussal, 2.2 prefixek, 4.1 sémák, 5.1 verifier-kimenet.
# MIP 1.2aj: a szerver-állítás, a mandátum-történet és a horgony sora; a receipt-mag VER-17/PROTO-20 mezői; az 5.1 proves-mezői.
# MIP 1.2ak: a horgony typ-ja (+cbor), a nem-receipt hiba hatása és a CLI használati hibája az 5.1-ben.
# MIP 1.2al: egész-határ (2^53 − 1), a log_checkpoints és a log-consistency sora, a verifier_version jelentése, a hiba-elsőbbség.
# MIP 1.2am: a consume-rekord és a tár-levél sora (2.1), a hálózati alak (2.3, MIP-WIRE-18) és a kibocsátói függőség megjegyzése.
# MIP 1.2an: scope.workloads, a policy időzítési mezői, a fej-benyújtás sora (2.1), a 2.3 teljes törzs-táblája, a git-nonce bájtsora (2.2).
# MIP 1.2ap: a SealRequest és a próba-token sora, a hook-config objektum (2.1), a bundle `consume-leaf` eleme, a policy elemsémái a leírásban, a `translators[].type` enumja.
# MIP 1.2ao: a policy `tpm_ek_revoked_serials`, az ellenjegyzés `issuer_verified`, a receipt `merge_group_size`, a bukás-jelentés bővítése, a TSA-pin (2.1), a webhook-aláírás és az App-JWT (2.2), a `failure_report` (5.1).
import json, os
BASE = os.path.dirname(os.path.abspath(__file__))
G = json.load(open(os.path.join(BASE, "golden12ad.json"), encoding="utf-8"))
WID = "riftseal-mip/1.0"
def typ(slug): return f"application/vnd.riftseal.{slug}.v1+cwt"

IAT = ("iat", "6", "uint", "az aláíró ideje, egész másodperc (MIP-WIRE-15)", "szabály")
# mező: (név, kulcs, CBOR-típus, leírás/forrás, típus forrása: szabály | szabvány | próza | nincs)
#  típus forrása „nincs”: a MIP prózájából a típus nem következik; a típusoszlop `any` (CDDL), a riport listázza.
OBJ = [
 ("Permit", "permit", "MIP-OBJ-3", [
  ("iss", "1", "tstr", "kibocsátó (MIP-OBJ-3)", "szabvány"),
  ("aud", "3", "tstr", "a fogyasztó; hosztolt módban „<app_id>:<installation_id>” decimális szöveg (MIP-PROTO-24)", "szabvány"),
  ("jti", "7 (`cti`)", "bstr, 16", "16 bájt kriptográfiai véletlen", "szabály"),
  ("issued_at", "6 (`iat`)", "uint", "egész másodperc", "szabály"),
  ("not_before", "5 (`nbf`)", "uint", "egész másodperc", "szabály"),
  ("not_after", "4 (`exp`)", "uint", "egész másodperc", "szabály"),
  ("cnf", "8", "map", "COSE_Key (1) vagy kid (3) (MIP-OBJ-6)", "szabály"),
  ("package_digest", "tstr", "bstr, 32", "csomag-hash (2.2 `package-hash`)", "szabály"),
  ("policy_digest", "tstr", "bstr, 32", "2.2 `policy-digest`", "szabály"),
  ("mandate_digest", "tstr", "bstr, 32", "2.2 `mandate-digest`", "szabály"),
  ("policy_epoch", "tstr", "uint", "a policy visszavonási epochja (MIP-OBJ-5)", "próza"),
  ("mandate_epoch", "tstr", "uint", "a mandátum visszavonási epochja (MIP-OBJ-5)", "próza"),
  ("secret_ref", "tstr", "map", "{`secret_id`, `secret_version`}", "próza"),
  ("secret_ref.secret_id", "tstr", "tstr", "a titok azonosítója", "próza"),
  ("secret_ref.secret_version", "tstr", "tstr", "a titok verziója", "próza"),
  ("broker_transform", "tstr", "map", "{`transform_id`, `transform_version`}: a 2.1 broker-transzformáció párjára mutat", "szabály"),
  ("broker_transform.transform_id", "tstr", "tstr", "a transzformáció azonosítója", "próza"),
  ("broker_transform.transform_version", "tstr", "tstr", "a transzformáció verziója", "próza"),
  ("attestation_profile", "tstr", "tstr", "az attesztáció értékelési profilja", "próza"),
  ("approvals", "tstr", "array (map)", "MIP-DEF-20 assertion-rekordok", "szabály"),
  ("approvals_satisfied", "tstr", "bool", "az M-of-N kielégülése", "próza"),
  ("binding_index", "tstr", "uint", "a csomag kötéslistájának 0-tól számozott indexe (MIP-PROTO-13)", "szabály"),
  ("target_scope", "tstr", "map", "MIP-OBJ-40", "szabály"),
  ("inventory_state", "tstr", "tstr", "∈ {`clean`, `unknown`, `tainted`} (MIP-OBJ-23)", "szabály"),
  ("enforcement", "tstr", "tstr", "∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} (MIP-OBJ-23)", "szabály"),
  ("mip_version", "tstr", "tstr", "0. szakasz", "próza"),
 ]),
 ("Receipt (receipt-mag)", "receipt", "MIP-OBJ-23, MIP-OBJ-21", [
  IAT,
  ("package_digest", "tstr", "bstr, 32", "csomag-hash", "szabály"),
  ("binding_index", "tstr", "uint", "MIP-PROTO-13", "szabály"),
  ("decision", "tstr", "tstr", "∈ {`approve`, `auto`, `deny`}: `approve` jóváhagyói assertionnel kiadott Permit, `auto` automatikus Permit (allowlist, assertion nélkül), `deny` observe-módban a kibocsátó elutasító döntése, Permit nélkül (`proves: decision`); a vétó nem ad receiptet (MIP-OBJ-23)", "szabály"),
  ("permit_ref", "tstr", "map", "a Permit {`jti`, `aud`, `issued_at`, `not_before`, `not_after`}, a Permit típusaival", "szabály"),
  ("key_status_snapshot_id", "tstr", "tstr", "kulcsstátusz-pillanatkép (2.1 `snapshot_id`)", "próza"),
  ("outcome", "tstr", "tstr", "a MIP-OBJ-34 `outcome`-enumjából", "szabály"),
  ("new_generation", "tstr", "uint", "új generáció", "szabály"),
  ("assurance_level", "tstr", "tstr", "MIP-OBJ-23", "próza"),
  ("isolation_profile", "tstr", "tstr", "izolációs profil", "próza"),
  ("ceiling_profile_digest", "tstr", "bstr, 32", "plafon-profil hash", "próza"),
  ("attestation_result", "tstr", "map", "{`status` tstr ∈ {`pass`, `fail`, `not_evaluated`}, `evidence_digest` bstr 32 / null}", "szabály"),
  ("attestation_profile", "tstr", "tstr", "értékelési profil", "próza"),
  ("translator_digests", "tstr", "array (bstr, 32)", "fordító-digestek", "próza"),
  ("display_digest", "tstr", "bstr, 32", "2.2 `display-digest`", "szabály"),
  ("workload_id", "tstr", "tstr", "workload-azonosító", "próza"),
  ("egress_rule_version", "tstr", "tstr", "egress-szabály-verzió", "próza"),
  ("inference_egress_summary", "tstr", "map", "{`allowed` uint, `blocked` uint, `allowlist_digest` bstr 32: a policy `inference_allowlist`-jének determinisztikus CBOR-ján számolt 2.2 `input`-digest}", "szabály"),
  ("revert_package_commitment", "tstr", "bstr, 32 / null", "a visszavonó csomag commitmentje (null, ahol nincs)", "próza"),
  ("proves", "tstr", "tstr", "a MIP-OBJ-34 `proves`-enumjából", "szabály"),
  ("enforcement", "tstr", "tstr", "MIP-OBJ-23 enum", "szabály"),
  ("inventory_state_at_issuance", "tstr", "tstr", "∈ {`clean`, `unknown`, `tainted`}", "szabály"),
  ("inventory_state_at_consumption", "tstr", "tstr", "∈ {`clean`, `unknown`, `tainted`}", "szabály"),
  ("new_tip_oid", "tstr", "bstr / null", "git-receiptben kötelező, máshol null", "szabály"),
  ("mip_version", "tstr", "tstr", "0. szakasz", "próza"),
  ("projection_version", "tstr", "tstr", "vetület-verzió", "próza"),
  ("clock_source", "tstr", "tstr", "`nts` (az `iat` forrása)", "szabály"),
  ("time_error_bound", "tstr", "uint", "az `iat` hibakorlátja ezredmásodpercben (MIP-PROTO-41)", "szabály"),
  ("claims", "tstr", "array (tstr)", "a MIP-OBJ-41 zárt enumjából", "szabály"),
  ("wire_digest", "tstr", "bstr, 32 / null", "MIP-WIRE-10 (kérés-kötésnél), máshol null", "szabály"),
  ("receipt_seq", "tstr", "uint", "a végrehajtó regisztrált kulcsának receipt-sorozatában, 0-tól", "szabály"),
  ("previous_receipt_core_digest", "tstr", "bstr, 32 / null", "az előző receipt receipt-core-digestje, az elsőnél null", "szabály"),
  ("precondition", "tstr", "tstr", "a kötés előfeltétele ∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14; MIP-VER-17)", "szabály"),
  ("propagation_modeled", "tstr", "bool", "a tovagyűrűzés az útlevél szerint modellezett (MIP-VER-17)", "szabály"),
  ("egress_closed", "tstr", "bool", "egress-zárás (MIP-VER-17)", "szabály"),
  ("merge_group_size", "tstr", "uint / null", "a hosztolt merge group PR-száma; `required_check_post` mellett 1; nem hosztolt úton null (MIP-OBJ-23, MIP-DIV-8)", "szabály"),
  ("store_id", "tstr", "tstr", "a fogyasztási rekordot író tár azonosítója (MIP-OBJ-26, MIP-PROTO-9; MIP-PROTO-20)", "szabály"),
  ("writer_epoch", "tstr", "uint", "a tár írói epochja (MIP-PROTO-9; a pillanatkép `revoked_writer_epochs`-ával egyeztetve, MIP-PROTO-20)", "szabály"),
 ]),
 ("Ellenjegyzés-objektum", "countersignature", "MIP-OBJ-21, MIP-OBJ-22", [
  ("iss", "1", "tstr", "kibocsátó", "szabvány"),
  ("iat", "6", "uint", "a kibocsátó ideje", "szabály"),
  ("countersign_time", "tstr", "tstr", "∈ {`anchored`, `self_asserted`} (MIP-OBJ-21)", "szabály"),
  ("receipt_core_digest", "tstr", "bstr, 32", "a végrehajtó által aláírt törzs hashe (2.2 `receipt-core`)", "szabály"),
  ("key_status_snapshot_id", "tstr", "tstr", "a horgonyzáskor érvényes kulcsállapot-pillanatkép azonosítója", "próza"),
  ("issuer_verified", "tstr", "array (tstr)", "a kibocsátó saját lekérésével igazolt receipt-mezők útjai; csak a receipt `projection_version`-jének vetület-mezői; üres lista: nincs jelölés (MIP-GIT-25, MIP-VER-23)", "szabály"),
 ]),
 ("Aktiválási bizonyíték", "activation-evidence", "MIP-PROTO-42", [
  ("jti", "7 (`cti`)", "bstr, 16", "", "szabály"),
  ("aud", "3", "tstr", "", "szabvány"),
  IAT,
  ("package_digest", "tstr", "bstr, 32", "", "szabály"),
  ("consumption_point_id", "tstr", "tstr", "a fogyasztási pont azonosítója", "próza"),
  ("target_scope_hash", "tstr", "bstr, 32", "2.2 `target-scope`", "szabály"),
  ("nonce", "tstr", "bstr, ≥ 16", "friss, legalább 128 bites, vagy a MIP-GIT-2 / MIP-GIT-27 szerint származtatott", "szabály"),
 ]),
 ("Hook-konfiguráció", "hook-config", "MIP-GIT-14 (aláíró: a mandátum `owner` szerepű kulcsa, MIP-DEF-21)", [
  IAT,
  ("mode", "tstr", "tstr", "∈ {`observe`, `enforce`}", "szabály"),
  ("ref", "tstr", "tstr", "a védett ref teljes alakja (`refs/heads/<név>`)", "szabály"),
  ("config_version", "tstr", "uint", "szigorúan növekvő; nem növekvő verzió elutasítás", "szabály"),
 ]),
 ("Bukás-jelentés", "failure-report", "MIP-GIT-17", [
  ("jti", "7 (`cti`)", "bstr, 16", "", "szabály"),
  ("iat", "6", "uint", "NTS-forrásból (MIP-GIT-17)", "szabály"),
  ("parent_oid", "tstr", "bstr", "git OID", "próza"),
  ("measured_head_oid", "tstr", "bstr", "a mért fej-OID", "próza"),
  ("reason", "tstr", "tstr", "ok", "próza"),
  ("package_digest", "tstr", "bstr, 32", "a Permit csomag-hashe; nem kötelező (a fenti öt mező kötelező, MIP-GIT-17)", "szabály"),
  ("parents", "tstr", "array (bstr)", "a mért merge-eredmény commit szülőlistája; nem kötelező", "szabály"),
  ("expected_tree_sha256", "tstr", "bstr, 32 / null", "a Permitben kötött fa `tree_sha256`-ja (MIP-GIT-9); nem kötelező", "szabály"),
  ("observed_tree_sha256", "tstr", "bstr, 32 / null", "a mért merge-eredmény fa `tree_sha256`-ja; nem kötelező", "szabály"),
  ("check_run_id", "tstr", "uint", "a bukott check-run azonosítója; nem kötelező", "szabály"),
 ]),
 ("Mandátum", "mandate", "MIP-DEF-21, MIP-OBJ-19", [
  IAT,
  ("valid_from", "5 (`nbf`)", "uint", "a mandátum-történet láncelemének `valid_from`-ja ezzel egyezik (MIP-DEF-21)", "szabály"),
  ("exp", "4", "uint", "a kötelező lejárat, legfeljebb `mandate_max_validity`", "szabály"),
  ("mandate_id", "tstr", "tstr", "mandátum-azonosító", "próza"),
  ("mandate_version", "tstr", "uint", "a tulajdonos minden módosításnál lépteti", "próza"),
  ("template_id", "tstr", "tstr", "sablon-azonosító", "próza"),
  ("scope", "tstr", "map", "hatókör", "próza"),
  ("scope.repo", "tstr", "tstr", "repó", "próza"),
  ("scope.branch", "tstr", "tstr", "ág", "próza"),
  ("scope.hosts", "tstr", "array (tstr)", "hosztok", "próza"),
  ("scope.budget", "tstr", "map (tstr → uint)", "keret: a nevezett keretek", "szabály"),
  ("scope.package_size_limit", "tstr", "uint", "csomag-méretplafon", "próza"),
  ("scope.resource_budget", "tstr", "map (tstr → uint)", "erőforráskeret: a nevezett keretek", "szabály"),
  ("scope.task_ttl", "tstr", "uint", "a feladat TTL-je, egész másodperc", "próza"),
  ("scope.visible_paths", "tstr", "array (tstr)", "látható útvonalak", "próza"),
  ("scope.auto_permit_allowlist", "tstr", "array (tstr)", "az automatikus Permit név szerinti allowlistje", "próza"),
  ("scope.workloads", "tstr", "array (tstr)", "a workload-identitások: SPIFFE ID-k, legalább egy elem (MIP-PROTO-7)", "szabály"),
  ("ci_execution", "tstr", "bool", "a sablon paramétere", "szabály"),
  ("credentials", "tstr", "array (map)", "a credential-lista (MIP-OBJ-19)", "szabály"),
  ("credentials[].credential_id", "tstr", "bstr", "WebAuthn credential ID", "próza"),
  ("credentials[].public_key", "tstr", "map", "COSE_Key", "szabály"),
  ("credentials[].key_class", "tstr", "tstr", "∈ {`A`, `B`}", "szabály"),
  ("credentials[].aaguid", "tstr", "bstr, 16", "AAGUID", "próza"),
  ("credentials[].attestation_format", "tstr", "tstr", "a MIP-SOLO-1 engedőlistájából", "próza"),
  ("credentials[].attestation_type", "tstr", "tstr", "a MIP-SOLO-1 engedőlistájából", "próza"),
  ("credentials[].role", "tstr", "tstr", "∈ {`approver`, `owner`}", "szabály"),
  ("credentials[].registered_at", "tstr", "uint", "a regisztráció ideje, egész másodperc", "próza"),
  ("m_of_n", "tstr", "map", "{`m` uint, `n` uint}", "próza"),
  ("translator_digests", "tstr", "array (bstr, 32)", "fordító-hashek (MIP-XLT-9)", "próza"),
  ("policy_digest", "tstr", "bstr, 32", "", "szabály"),
 ]),
 ("Kibocsátói policy (a tulajdonos aláírásával)", "policy", "MIP-VER-27, MIP-DEF-21", [
  IAT,
  ("anchor_grace", "tstr", "uint", "egész másodperc", "próza"),
  ("anchor_batch_max", "tstr", "uint", "egész másodperc", "próza"),
  ("max_time_error_bound", "tstr", "uint", "ezredmásodperc; felső határa a MAXDIST = 1 s = 1000 (MIP-PROTO-41)", "szabály"),
  ("mandate_max_validity", "tstr", "uint", "egész másodperc", "próza"),
  ("delivery_bound", "tstr", "uint", "egész másodperc (MIP-WIRE-8)", "próza"),
  ("veto_window", "tstr", "uint", "a vétóablak, egész másodperc (MIP-PROTO-1, MIP-PROTO-5)", "szabály"),
  ("lease_queue_max", "tstr", "uint", "a lease-sor felső határa, egész másodperc (MIP-PROTO-1, MIP-PROTO-2, MIP-PROTO-33)", "szabály"),
  ("margin", "tstr", "uint", "az időzítési tartalék, egész másodperc (MIP-PROTO-1, MIP-PROTO-2)", "szabály"),
  ("read_operations", "tstr", "array", "(host, metódus, útvonal-sablon) sorok (MIP-SEAL-18); elem {`host` tstr, `method` tstr, `route_template` tstr, `params` map}", "próza"),
  ("inference_egress", "tstr", "map", "{`mode` tstr ∈ {`off`, `allowlist`}}; az egyetlen lista az `inference_allowlist` (MIP-SEAL-18, MIP-MCP-20)", "szabály"),
  ("interactive_patterns", "tstr", "array", "az interaktív minták táblája (MIP-MCP-4); elem {`name`, `count_limit` uint, `task_seconds` uint}", "próza"),
  ("anchor_sources", "tstr", "array (map)", "a TSA- és naplólista: {`kind` tstr ∈ {`log`, `tsa`}, `name` tstr, `public_key` COSE_Key / null} (MIP-OBJ-21, MIP-OBJ-28, MIP-VER-10)", "szabály"),
  ("countersign_deadline", "tstr", "uint", "egész másodperc (MIP-OBJ-22)", "próza"),
  ("classification_table", "tstr", "map", "a besorolási tábla (MIP-OBJ-35)", "próza"),
  ("classification_labels", "tstr", "array (tstr)", "a címkék zárt listája (MIP-OBJ-35)", "próza"),
  ("dedup_window", "tstr", "uint", "egész másodperc (MIP-WIRE-8, MIP-MCP-3)", "próza"),
  ("tpm_vendor_roots", "tstr", "array (bstr)", "TPM-gyártói gyökértanúsítványok (MIP-PROTO-19)", "próza"),
  ("tpm_ek_revoked_serials", "tstr", "array (bstr)", "a visszavont TPM EK-tanúsítványok sorozatszámai (a DER INTEGER tartalom-bájtjai), a tulajdonos aláírásával; a kibocsátó EK-visszavonási forrása (MIP-PROTO-19)", "szabály"),
  ("retry_limit", "tstr", "uint", "az újrapróbák felső száma (MIP-PROTO-32)", "próza"),
  ("nts_sources", "tstr", "array (tstr)", "NTS-források (MIP-PROTO-41)", "próza"),
  ("anchor_mode", "tstr", "tstr", "időbélyeg vagy napló (MIP-PROTO-44)", "próza"),
  ("split_threshold_hunks", "tstr", "uint", "MIP-SEAL-21", "próza"),
  ("split_threshold_files", "tstr", "uint", "MIP-SEAL-21", "próza"),
  ("cedar_policy", "tstr", "tstr", "a Cedar szigorú részhalmazán (MIP-SEAL-30)", "próza"),
  ("inference_allowlist", "tstr", "array", "az egyetlen inference-lista (MIP-MCP-20, MIP-SEAL-18); elem {`host`, `provider`, `region`, `model`, `method`, `route_template`, `max_bytes` uint}", "próza"),
  ("trusted_servers", "tstr", "array (map)", "{`name` tstr, `endpoint` tstr, `public_key` map} (MIP-DEF-18)", "próza"),
  ("sampling_rate", "tstr", "tstr", "tizedes alakú arány (MIP-SOLO-6)", "próza"),
  ("sampling_interval", "tstr", "uint", "egész másodperc (MIP-SOLO-6)", "próza"),
  ("translator_digests", "tstr", "array (bstr, 32)", "MIP-XLT-9", "próza"),
 ]),
 ("Visszavonási pillanatkép", "revocation-snapshot", "MIP-OBJ-27", [
  ("iss", "1", "tstr", "", "szabvány"),
  ("iat", "6", "uint", "a kiadás ideje", "szabály"),
  ("policy_epoch", "tstr", "uint", "", "próza"),
  ("mandate_epoch", "tstr", "uint", "", "próza"),
  ("revoked_jtis", "tstr", "array (bstr, 16)", "a visszavont jti-k", "szabály"),
  ("revoked_writer_epochs", "tstr", "array (map)", "{`store_id` tstr, `writer_epoch` uint}", "próza"),
 ]),
 ("Kulcsregiszter", "key-register", "MIP-VER-19, MIP-PROTO-25, MIP-PROTO-26", [
  ("iss", "1", "tstr", "", "szabvány"),
  IAT,
  ("keys", "tstr", "array (map)", "a kulcsok", "próza"),
  ("keys[].kid", "tstr", "bstr, 32", "RFC 9679 thumbprint (MIP-WIRE-16)", "szabály"),
  ("keys[].public_key", "tstr", "map", "COSE_Key", "próza"),
  ("keys[].status", "tstr", "tstr", "∈ {`active`, `retired`, `revoked`}", "próza"),
  ("keys[].retired_at", "tstr", "uint / null", "MIP-PROTO-25, MIP-VER-4–6", "próza"),
  ("keys[].compromised_at", "tstr", "uint / null", "MIP-PROTO-26, MIP-VER-3", "próza"),
 ]),
 ("Kulcsállapot-pillanatkép", "key-status-snapshot", "MIP-VER-19", [
  ("iss", "1", "tstr", "", "szabvány"),
  IAT,
  ("snapshot_id", "tstr", "tstr", "a pillanatkép azonosítója", "próza"),
  ("previous_snapshot_id", "tstr", "tstr / null", "az előző láncelem azonosítója, az elsőnél null", "próza"),
  ("key_states", "tstr", "array (map)", "{`kid` bstr 32, `status` tstr, `retired_at` uint / null, `compromised_at` uint / null}", "próza"),
 ]),
 ("Kanári-blokklista", "canary-blocklist", "MIP-PROTO-15, MIP-PROTO-16", [
  ("iss", "1", "tstr", "", "szabvány"),
  IAT,
  ("entries", "tstr", "array (bstr)", "a HMAC-bejegyzések", "próza"),
 ]),
 ("Tulajdonosi újraattesztálás", "owner-reattestation", "MIP-PROTO-43, MIP-PROTO-9", [
  IAT,
  ("counter_id", "tstr", "bstr, 32", "MIP-PROTO-19", "szabály"),
  ("chain_id", "tstr", "bstr, 32", "MIP-PROTO-19", "szabály"),
  ("predecessor_chain_id", "tstr", "bstr, 32 / null", "az előd `chain_id`-ja, előd nélkül null", "szabály"),
 ]),
 ("Konfiguráció-váltás", "owner-config-change", "MIP-GIT-14, MIP-GIT-24", [
  IAT,
  ("mode", "tstr", "tstr", "∈ {`observe`, `enforce`}", "szabály"),
  ("target", "tstr", "tstr", "a cél", "próza"),
 ]),
 ("Megbízható erőforrás-szerver állítása", "server-statement", "MIP-DEF-18, MIP-VER-16", [
  ("iss", "1", "tstr", "a policy `trusted_servers` bejegyzésének `name`-je; az aláíró a bejegyzés `public_key`-e (MIP-DEF-18)", "szabvány"),
  IAT,
  ("package_digest", "tstr", "bstr, 32", "a receipt kötésének csomag-hashe", "szabály"),
  ("binding_index", "tstr", "uint", "a receipt kötésének indexe (MIP-PROTO-13)", "szabály"),
  ("transition_observed", "tstr", "bool", "a szerver a kötés átmenetét megfigyelte (MIP-VER-16 (6))", "szabály"),
 ]),
 ("Mandátum-történet lánceleme", "mandate-history", "MIP-DEF-21, MIP-VER-19", [
  IAT,
  ("mandate_version", "tstr", "uint", "a mandátum `mandate_version`-je", "szabály"),
  ("mandate_digest", "tstr", "bstr, 32", "a mandátum 2.2 `mandate-digest`-je; a láncelem azonosítója", "szabály"),
  ("valid_from", "tstr", "uint", "a mandátum `nbf`-jével egyezik (MIP-DEF-21)", "szabály"),
  ("previous_mandate_digest", "tstr", "bstr, 32 / null", "az előző láncelem `mandate_digest`-je, az elsőnél null; aláíró a tulajdonosi aláírókulcs (MIP-DEF-21)", "szabály"),
 ]),
 ("Mintavételes utóellenőrzés rekordja", "sampling-record", "MIP-SOLO-6", [
  IAT,
  ("period_start", "tstr", "uint", "a vizsgált időszak kezdete, egész másodperc", "szabály"),
  ("period_end", "tstr", "uint", "a vizsgált időszak vége, egész másodperc", "szabály"),
  ("sampling_rate", "tstr", "tstr", "a policy `sampling_rate`-je, tizedes alak", "szabály"),
  ("samples", "tstr", "array (map)", "{`package_digest` bstr 32, `receipt_core_digest` bstr 32, `result` tstr ∈ {`consistent`, `inconsistent`}}", "szabály"),
 ]),
]
PACKAGE = [
 ("EffectPackage", "MIP-OBJ-7", [
  ("bindings", "tstr", "array (map)", "ActionBindingek listája", "próza"),
  ("reads", "tstr", "map", "{`pinned` array, `observed` array}", "próza"),
  ("base_versions", "tstr", "map (tstr → tstr)", "kiinduló verziók", "szabály"),
  ("base_generations", "tstr", "map (tstr → uint)", "kiinduló generációk", "szabály"),
  ("runtime_descriptor_digest", "tstr", "bstr, 32", "futtatókörnyezet-leíró hash", "próza"),
  ("ceiling_profile_digest", "tstr", "bstr, 32", "plafon-profil hash", "próza"),
  ("translators", "tstr", "array (map)", "{`type` tstr, `version` tstr, `digest` bstr 32}; `translators[].type` ∈ {`F0`, `F1`, `F2`} (F-osztály); a fajtát, a verziót és a kódot a `digest` azonosítja", "szabály"),
  ("policy_digest", "tstr", "bstr, 32", "", "szabály"),
  ("mandate_digest", "tstr", "bstr, 32", "", "szabály"),
  ("tool_schema_digest", "tstr", "bstr, 32", "tool-séma-digest", "próza"),
  ("workload_id", "tstr", "tstr", "", "próza"),
  ("executor_id", "tstr", "tstr", "", "próza"),
  ("size", "tstr", "uint", "méret", "próza"),
  ("blast_radius", "tstr", "map (tstr → uint)", "hatássugár; kulcsai `files`, `hunks`, `tables`, `hosts`", "szabály"),
  ("test_result", "tstr", "map / null", "opcionális tesztfutás-eredmény: {`status` tstr ∈ {`pass`, `fail`}, `digest` bstr 32}", "szabály"),
  ("expires_at", "tstr", "uint", "lejárat, egész másodperc", "próza"),
  ("commitments", "tstr", "array (bstr, 32)", "a sózott mező-elkötelezések (MIP-OBJ-8)", "szabály"),
 ]),
 ("Broker-transzformáció (a broker konfigurációja, nem aláírt MIP-objektum)", "MIP-WIRE-2, MIP-WIRE-4, MIP-WIRE-11", [
  ("transform_id", "tstr", "tstr", "a transzformáció azonosítója (a Permit `broker_transform.transform_id`-je erre mutat)", "szabály"),
  ("transform_version", "tstr", "tstr", "a transzformáció verziója (a Permit `broker_transform.transform_version`-je)", "szabály"),
  ("secret_query_fields", "tstr", "array (tstr)", "a titok-query-mezők neve", "szabály"),
  ("secret_header_fields", "tstr", "array (tstr)", "a titok-fejlécek neve", "szabály"),
  ("time_query_fields", "tstr", "array (tstr)", "az idő-query-mezők neve", "szabály"),
  ("time_header_fields", "tstr", "array (tstr)", "az idő-fejlécek neve", "szabály"),
  ("hosts", "tstr", "array (tstr)", "a hosztok, amelyekre a transzformáció áll", "szabály"),
 ]),
 ("ActionBinding", "MIP-OBJ-9–16", [
  ("form", "tstr", "tstr", "∈ {`diff`, `request`, `chain`} (MIP-OBJ-10)", "szabály"),
  ("atomicity_domain", "tstr", "tstr", "az atomitási tartomány (MIP-OBJ-9)", "próza"),
  ("effect_class", "tstr", "tstr", "∈ {READ, MUTATE, EXPORT, UNKNOWN} (MIP-OBJ-11)", "szabály"),
  ("reversibility", "tstr", "tstr", "∈ {`exact`, `compensating`, `none`} (MIP-OBJ-12)", "szabály"),
  ("precondition", "tstr", "tstr", "∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14)", "szabály"),
  ("predicates", "tstr", "map", "nevezett tények a lezáráskori értékkel (MIP-OBJ-15)", "próza"),
  ("action_digest", "tstr", "bstr, 32", "lezáráskor (MIP-OBJ-13)", "szabály"),
  ("wire_digest", "tstr", "bstr, 32 / null", "küldéskor; lezáráskor null (MIP-OBJ-13)", "szabály"),
 ]),
 ("SealRequest", "MIP-SEAL-17, nem aláírt bemenet (a lezárási kérés)", [
  ("package", "tstr", "map", "a lezárandó EffectPackage mezői", "szabály"),
  ("reads", "tstr", "array (map)", "{`id`, `classification`} (MIP-OBJ-35)", "szabály"),
  ("target", "tstr", "map", "{`classification`} (MIP-OBJ-35)", "szabály"),
  ("steps", "tstr", "array (map)", "{`creates`, `id_assignment` ∈ {`server`, `client`}, `uses`} (MIP-SEAL-20)", "szabály"),
  ("diff", "tstr", "map", "{`files`: [{`path`, `hunks`, `privileged_exec_later` bool, `symlink_target`}]} (MIP-SEAL-21/22/25)", "szabály"),
  ("frames", "tstr", "array (map)", "{`kind` ∈ {`mcp`, `http`}, `raw` bstr, `binding_index`} (MIP-WIRE-3)", "szabály"),
  ("predicates", "tstr", "array (array (tstr))", "kötésenként a kért predikátumnevek (MIP-OBJ-15)", "szabály"),
  ("requested_decision", "tstr", "tstr", "∈ {`auto`, `approve`} (MIP-SEAL-16/25/29)", "szabály"),
 ]),
 ("Próba-token (a broker objektuma, nem aláírt)", "MIP-MCP-17, MIP-MCP-21", [
  ("type", "tstr", "tstr", "`riftseal-probe-token/v1`", "szabály"),
  ("instance_id", "tstr", "tstr", "a próbapéldány azonosítója", "szabály"),
  ("ceiling_profile_digest", "tstr", "bstr, 32", "a plafon-profil hashe", "szabály"),
 ]),
]

def all_fields():
    for name, slug, src, fs in OBJ:
        for f in fs: yield name, f
    for name, src, fs in PACKAGE:
        for f in fs: yield name, f

ANNEX = {}

def wire_annex():
    L = []; A = L.append
    A("### 2.1 COSE-objektumok: `typ`, fejlécek és mezőtábla (MIP-WIRE-15, MIP-WIRE-16, MIP-WIRE-17)")
    A("")
    A("A payload a MIP-WIRE-1 szerinti determinisztikus CBOR-ban kódolt CWT-claims map (RFC 8392). A protected fejléc: `alg` (1), `kid` (4; az RFC 9679 COSE Key Thumbprint, MIP-WIRE-16), `typ` (16, RFC 9596, a táblabeli media type); az unprotected fejlécben kizárólag a MIP-OBJ-28 horgony-mezői állnak; a boríték a MIP-WIRE-17 szerinti. A „Kulcs” oszlopban az egész az IANA-claim kulcsa, a `tstr` a mező nevével azonos szöveg-kulcs. A `jti` 16 bájt kriptográfiai véletlen; az idők egész másodpercek (NumericDate, tört rész nélkül). A pontozott név (`a.b`) beágyazott map mezője, a `[]` a lista elemeinek mezője. A CBOR-típus oszlopban a szám a bstr rögzített hossza bájtban, a `/ null` a null-értékű mezőt jelöli, az időkorlátok (`time_error_bound`, `max_time_error_bound`) ezredmásodpercben állnak. Minden `uint` és `int` mező (a horgony fejlécéé is) abszolút értéke legfeljebb 2^53 − 1 (9007199254740991); nagyobb érték séma-hiba.")
    A("")
    for name, slug, src, fs in OBJ:
        A(f"**{name}** — `typ` `{typ(slug)}` — {src}")
        A("")
        A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
        for n, k, t, d, s in fs:
            A(f"| `{n}` | {k if k != 'tstr' else '`' + n.split('.')[-1].replace('[]', '') + '` (tstr)'} | {t} | {d} |")
        A("")
    A(f"**Horgony (RFC 9942 Receipt_For_Inclusion)** — `typ` `application/vnd.riftseal.anchor.v1+cbor` (az 5.1 `inputs` azonosítója; a payload nem CWT-claims, ezért `+cbor`; a protected fejléc `typ`-ot nem hordoz) — MIP-OBJ-28, MIP-VER-20")
    A("")
    A("#6.18 címkés COSE_Sign1 (a MIP-WIRE-17 címke-tilalmának egyetlen kivétele), leválasztott payloaddal: a jelölt bejegyzés (levél) a receipt signature mezőjének CBOR-kódolásán számolt SHA-256, és az aláírás a levélből és az inclusion proofból számolt Merkle-gyökéren érvényes (RFC 9942 §5.2.1). A napló kulcsa a policy `anchor_sources` `kind: log` bejegyzésének `public_key`-e. Az `anchored` ellenjegyzés `vdp` (396) eleme bájtra ennek a `vdp`-je (MIP-OBJ-21).")
    A("")
    A("| Fejléc-elem | Címke | CBOR-típus | Leírás |"); A("|---|---|---|---|")
    for n, k, t, d in [
     ("alg", "1 (protected)", "int", "a napló aláíró algoritmusa: -19 vagy -9 (MIP-OBJ-1)"),
     ("kid", "4 (protected)", "bstr, 32", "a napló kulcsának RFC 9679 thumbprintje (MIP-WIRE-16)"),
     ("CWT-claims", "15 (protected)", "map", "{`iat` (6) uint: a horgony ideje, egész másodperc}"),
     ("vds", "395 (protected)", "uint", "1 (RFC9162_SHA256)"),
     ("vdp", "396 (unprotected)", "map", "{-1: [+ bstr .cbor [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]]} (MIP-OBJ-28)"),
     ("payload", "—", "nil", "leválasztott (MIP-OBJ-28)"),
    ]:
        A(f"| `{n}` | {k} | {t} | {d} |")
    A("")
    A("A két kivétel formátuma változatlan: a jóváhagyói és a tulajdonosi assertion-rekord (WebAuthn-assertion) a MIP-DEF-20 szerint, a content a MIP-OBJ-17, illetve a MIP-OBJ-27 CBOR-tömbje; a fej-assertion a MIP-PROTO-19 szerinti két TPMS_ATTEST és AK-aláírás. A kulcsváltó objektum (MIP-DEF-22) a halasztás miatt nincs a táblában.")
    A("")
    A("A csomag, a kötés és a broker-transzformáció (nem COSE-objektumok; a csomag és a kötés a `package-hash` preimage-e; mind determinisztikus CBOR map szöveg-kulcsokkal):")
    A("")
    for name, src, fs in PACKAGE:
        A(f"**{name}** — {src}"); A("")
        A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
        for n, k, t, d, s in fs:
            A(f"| `{n}` | `{n.split('.')[-1]}` (tstr) | {t} | {d} |")
        A("")
    A("A napló-teljesség (MIP-VER-20) két nem aláírt eleme: a verifier pin-anyagának `log_checkpoints` listája (JSON, a verifier saját, korábban horgonyzott gyökerei; a bemutató nem írhatja felül, MIP-VER-19 mintájára) és a bundle `log-consistency` eleme (determinisztikus CBOR map szöveg-kulcsokkal). A consistency proof csak a `log_checkpoints` listáján álló előző gyökérből bizonyít (`log_completeness: proven`), különben `unproven`.")
    A("")
    A("**Pin-anyag `log_checkpoints[]` eleme (JSON)** — MIP-VER-20")
    A("")
    A("| Mező | Kulcs | Típus | Leírás |"); A("|---|---|---|---|")
    A("| `log` | `log` (JSON-szöveg) | szöveg | a napló neve (a policy `anchor_sources` `kind: log` bejegyzésének `name`-je) |")
    A("| `tree_size` | `tree_size` (JSON-szöveg) | egész, ≤ 2^53 − 1 | a korábban horgonyzott fa mérete |")
    A("| `root` | `root` (JSON-szöveg) | szöveg, 64 hex-jegy | a fa RFC 9162 §2.1.1 gyökere |")
    A("")
    A("**TSA-pin (JSON)** — MIP-OBJ-28, MIP-DEF-23 (a verifier-conf pin-mintájára; a referencia-tesztanyagban `conformance/keys/ca/tsa.pin.json`)")
    A("")
    A("| Mező | Kulcs | Típus | Leírás |"); A("|---|---|---|---|")
    A("| `warning` | `warning` (JSON-szöveg) | szöveg | tájékoztató felirat (tesztanyagnál „test material, not a secret”); nem kötelező |")
    A("| `kid` | `kid` (JSON-szöveg) | szöveg, 64 hex-jegy | a TSA-kulcs RFC 9679 thumbprintje (MIP-WIRE-16) |")
    A("| `cose_key` | `cose_key` (JSON-szöveg) | szöveg, hex | a TSA nyilvános kulcsának COSE_Key-e, determinisztikus CBOR-ban, hexben; a policy `anchor_sources` `kind: tsa` bejegyzésének `public_key`-ével egyezik |")
    A("")
    A("**Bundle `consume-leaf` eleme (CBOR)** — MIP-VER-30 (opcionális; a receipt jti-jének horgonyzott consume-levele; az 5.1 `inputs` azonosítója `application/vnd.riftseal.consume-leaf.v1+cbor`)")
    A("")
    A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
    A("| `record` | `record` (tstr) | bstr | a tár-levél: a 2.1 Consume-rekord determinisztikus CBOR-ja (MIP-OBJ-26) |")
    A("| `store_id` | `store_id` (tstr) | tstr | a tár azonosítója (a receipt `store_id`-jével egyezik) |")
    A("| `leaf_index` | `leaf_index` (tstr) | uint | a levél indexe a tár Merkle-fájában |")
    A("| `tree_size` | `tree_size` (tstr) | uint | a horgonyzott fa mérete |")
    A("| `store_root` | `store_root` (tstr) | bstr, 32 | a horgonyzott `store_root` (MIP-PROTO-44) |")
    A("| `inclusion_path` | `inclusion_path` (tstr) | array (bstr, 32) | az RFC 6962 inclusion proof a `store_root`-ig |")
    A("| `anchor_inclusion` | `anchor_inclusion` (tstr) | array | [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]: a napló-levél (a determinisztikus CBOR-tömb [`store_id`, `tree_size`, `store_root`]) RFC 6962 inclusion proofja a bundle anchor-elemének napló-gyökeréig (MIP-VER-30, MIP-PROTO-44) |")
    A("")
    A("**Bundle `log-consistency` eleme (CBOR)** — MIP-VER-20, RFC 6962 §2.1.2, RFC 9162 §2.1.4.2")
    A("")
    A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
    A("| `log` | `log` (tstr) | tstr | a napló neve (a horgony forrásával egyezik) |")
    A("| `previous_tree_size` | `previous_tree_size` (tstr) | uint | az előző fa mérete (a `log_checkpoints` eleméé) |")
    A("| `previous_root` | `previous_root` (tstr) | bstr, 32 | az előző fa gyökere (a `log_checkpoints` eleméé) |")
    A("| `consistency_path` | `consistency_path` (tstr) | array (bstr, 32) | a consistency proof a horgony fájáig (RFC 6962 §2.1.2) |")
    A("")
    A("**Consume-rekord és tár-levél (CBOR)** — MIP-OBJ-26, MIP-PROTO-19, MIP-OBJ-34")
    A("")
    A("A tár minden mutációja egy rekord (determinisztikus CBOR map szöveg-kulcsokkal), és a rekordból egy változatlan tár-levél: levél = SHA-256(0x00 ‖ CBOR(rekord)) (MIP-PROTO-19, RFC 6962 §2.1); a `store_root` ezekből a levelekből, a mutáció-azonosító sorszáma szerinti hozzáfűzési sorrendben épül. A MIP-CONF-564 és a MIP-CONF-615 arany vektora erre a levél-képletre hivatkozik; a teljes rekordú arany levél-vektor a `conformance/vectors/consume-record.v1.leaves.json` (öt rekord, a végső `store_root` `a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171`, MIP-CONF-799).")
    A("")
    A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
    for n, k, t, d in [
     ("mutation_id", "`id` (tstr)", "array", "[jti (bstr, 16) / null, `mutation_type` tstr, sorszám (bstr, 8, big-endian)]; `mutation_type` ∈ {`ATTEMPTED`, `COMMITTED`, `REJECTED`, `RECONCILING`, `CANARY_IMPORT`}; jti nélküli mutációnál (kanári-import) az első elem null (MIP-PROTO-19)"),
     ("jti", "`jti` (tstr)", "bstr, 16", "a fogyasztott Permit jti-je (MIP-OBJ-26)"),
     ("package_digest", "`package_digest` (tstr)", "bstr, 32", "a csomag-hash; a kötés-egyszeriség kulcsának első tagja (MIP-OBJ-26)"),
     ("binding_index", "`binding_index` (tstr)", "uint", "a kötés indexe (MIP-PROTO-13)"),
     ("writer_epoch", "`writer_epoch` (tstr)", "uint", "a tár írójának epochja (MIP-PROTO-9)"),
     ("state", "`state` (tstr)", "tstr", "a MIP-OBJ-34 `state`-enumjából"),
     ("attempted_at", "`attempted_at` (tstr)", "uint", "a fogyasztó NTS-ideje a fogyasztáskor, egész másodperc (MIP-OBJ-26)"),
     ("time_error_bound", "`time_error_bound` (tstr)", "uint", "a fogyasztó időkorlátja, ezredmásodperc (MIP-OBJ-26, MIP-PROTO-41)"),
     ("reason", "`reason` (tstr)", "tstr / null", "`state: REJECTED` mellett a MIP-OBJ-26 zárt `reason`-enumjából, különben null"),
     ("wire_evidence_hash", "`wire_evidence_hash` (tstr)", "bstr, 32 / null", "a tárolt bizonyíték COSE-bájtjának 2.2 szerinti `input`-digestje a `wire_mismatch` és a `cas_conflict` felszabadító levelén (MIP-OBJ-26, MIP-WIRE-8, MIP-PROTO-14), különben null"),
     ("outcome", "`outcome` (tstr)", "tstr / null", "a MIP-OBJ-34 `outcome`-enumjából, vagy null"),
     ("list_hash", "`list_hash` (tstr)", "bstr, 32", "csak a `CANARY_IMPORT` levélen: a kanári-blokklista 2.2 szerinti `list_hash`-e (MIP-PROTO-15)"),
    ]:
        A(f"| `{n}` | {k} | {t} | {d} |")
    A("")
    A("A `CANARY_IMPORT` levél mezői: `id` (az első elem null), `state` és `list_hash`; a jti-s mutáció levelén a `list_hash` nem áll.")
    A("")
    A("**Fej-benyújtás (CBOR)** — MIP-PROTO-44, MIP-PROTO-13, MIP-WIRE-18 (a `POST /v1/anchor` `submission`-je)")
    A("")
    A("Az utolsó horgony óta minden mutáció hármasa sorrendben, a kibocsátó friss nonce-ára szóló fej, a konzisztencia-bizonyíték az utolsó horgonyzott gyökérhez, a horgony óta felvett levelek, a COMMITTED levelek receiptje és a felszabadító bizonyítékok. Nem-attesztáló (szoftveres) tárnál a fej a két TPMS_ATTEST helyett a `qualifying_data` (2.2 `head-assertion`) és a végrehajtói szoftverkulcs aláírása, `attestation: soft` (MIP-PROTO-19).")
    A("")
    A("| Mező | Kulcs | CBOR-típus | Leírás |"); A("|---|---|---|---|")
    for n, t, d in [
     ("store_id", "tstr", "a tár azonosítója"),
     ("counter_id", "bstr, 32", "MIP-PROTO-19"),
     ("chain_id", "bstr, 32", "MIP-PROTO-19"),
     ("previous", "map", "az utolsó horgonyzott fej: {`size` uint, `root` bstr 32, `counter` uint, `chain` bstr 32, `time` uint}"),
     ("triples", "array (map)", "mutációnként sorrendben: {`counter` uint, `store_root` bstr 32, `writer_epoch` uint, `chain` bstr 32 (E_k), `size` uint, `head` map (a fej, lent)}"),
     ("head", "map", "a horgonyzáskori fej: {`counter_id`, `chain_id`, `counter` uint, `chain` bstr 32, `prev_chain` bstr 32 (E_k−1), `store_root` bstr 32, `size` uint, `writer_epoch` uint, `in_flight` array / null, `nonce` bstr / null, `qualifying_data` bstr 32, `signature` bstr, `attestation` tstr}"),
     ("size", "uint", "a tár leveleinek száma"),
     ("root", "bstr, 32", "a tár `store_root`-ja"),
     ("consistency", "array (bstr, 32)", "RFC 6962 §2.1.2 bizonyíték a `previous.root`-tól a `root`-ig"),
     ("records", "array (map)", "a horgony óta felvett consume-rekordok (a fenti sor)"),
     ("receipts", "array", "[jti hex-tstr, receipt bstr] párok a COMMITTED levelekhez (MIP-PROTO-13)"),
     ("evidence", "array (bstr)", "a `wire_evidence_hash`-ek preimage-ei (MIP-OBJ-26)"),
    ]:
        A(f"| `{n}` | `{n}` (tstr) | {t} | {d} |")
    A("")
    A("### 2.2 Domén-prefixek (MIP-WIRE-13)")
    A("")
    A("A prefix bájtsora a táblabeli ASCII-karakterlánc és utána egyetlen 0x00. A hash bemenete prefix ‖ preimage; a preimage a MIP-WIRE-1 szerinti determinisztikus CBOR, ahol a tábla mást nem ír. Ahol egy szabály egy táblabeli digestfajtára `SHA-256(x)`-et vagy „SHA-256 az x-en” alakot ír, ott a hash bemenete prefix ‖ x. Az `input`-digest bármely nyers bájtsor változatlan bájtjain áll (bemeneti objektum, kérés-törzs, blob, tárolt bizonyíték).")
    A("")
    A("| Digestfajta | Prefix (ASCII, utána 0x00) | Preimage | Szabály |"); A("|---|---|---|---|")
    ROWS = [
     ("csomag-hash (`package_digest`)", "package-hash", "az EffectPackage (MIP-OBJ-7, 2.1) determinisztikus CBOR-ja", "MIP-OBJ-3, MIP-OBJ-7, MIP-PROTO-42"),
     ("Permit-digest", "permit-digest", "a Permit payloadja (a 2.1 szerinti CWT-claims map)", "MIP-WIRE-13"),
     ("receipt-core-digest", "receipt-core", "a receipt payloadja (a 2.1 szerinti receipt-mag CWT-claims map)", "MIP-OBJ-21, MIP-OBJ-23"),
     ("receipt-lánc", "receipt-chain", "a láncelem: CBOR-tömb [`previous_receipt_core_digest` (bstr vagy null), a saját receipt-core-digest bstr, `receipt_seq` uint], a receipt-mag mezőiből számolva, nem hordozott mező", "MIP-WIRE-13, MIP-OBJ-23"),
     ("sózott elkötelezés", "salted-commitment", "CBOR-tömb [só bstr, legalább 16 bájt; mezőút tstr-tömb; az érték CBOR-elemként]", "MIP-OBJ-8"),
     ("fej-assertion (`qualifyingData`)", "head-assertion", "a MIP-PROTO-19 és a MIP-PROTO-44 rögzített bájtsora: `store_root`_k (32 bájt) ‖ C_k (8 bájt, big-endian) ‖ `writer_epoch` (8 bájt, big-endian) ‖ E_k−1 (32 bájt) [‖ kibocsátói nonce]; nem CBOR", "MIP-PROTO-19, MIP-PROTO-44"),
     ("idempotencia-kulcs", "idempotency-key", "a MIP-MCP-3 rögzített bájtsora (nyers 32 bájtos `package_digest` ‖ 4 bájtos big-endian `binding_index`); nem CBOR", "MIP-MCP-3"),
     ("`mandate_digest`", "mandate-digest", "a mandátum payloadja (a 2.1 szerinti CWT-claims map)", "MIP-DEF-21"),
     ("`policy_digest`", "policy-digest", "a policy payloadja (a 2.1 szerinti CWT-claims map)", "MIP-OBJ-3, MIP-VER-27"),
     ("`target_scope_hash`", "target-scope", "a Permit `target_scope`-ja a tájékoztató mezők nélkül", "MIP-PROTO-42, MIP-OBJ-40"),
     ("`display_digest`", "display-digest", "a fordító `render` kimenete (MIP-XLT-1)", "MIP-OBJ-17, MIP-XLT-10"),
     ("`list_hash` (kanári-blokklista)", "canary-list", "a kanári-blokklista payloadja", "MIP-PROTO-15"),
     ("`action_digest`", "action-digest", "MCP-nél a MIP-WIRE-2 JCS-bájtja (a bemenet JSON); más kérésnél a MIP-WIRE-2 CBOR-tömbje", "MIP-WIRE-2"),
     ("`wire_digest`", "wire-digest", "a vezetéken lévő bájt (MIP-WIRE-4); nem CBOR", "MIP-WIRE-4"),
     ("`tree_sha256`", "tree", "a MIP-GIT-9 szerinti CBOR-tömb (nem a git tree-objektum)", "MIP-GIT-9"),
     ("`input`-digest (5.1 `inputs`, kérés-törzs, blob, `wire_evidence_hash`)", "input", "a hivatkozott bájtsor változatlanul (bemeneti COSE_Sign1, törzs-bájt, blob-bájt, a tárolt bizonyíték COSE-bájtja); nem CBOR", "MIP-VER-29, MIP-WIRE-2, MIP-GIT-9, MIP-OBJ-26, MIP-WIRE-8"),
    ]
    for kind, slug, pre, rule in ROWS:
        A(f"| {kind} | `{WID}/{slug}` | {pre} | {rule} |")
    A("")
    A("**Kivételek (prefix nélkül, a bájtsort a hivatkozott szabály vagy külső szabvány rögzíti):** a provisioning-konstans P = SHA-256(UTF-8 „MIP head-chain provisioning v1”) változatlanul (MIP-PROTO-19); az RFC 6962 levél- és belső csomópont-hash (0x00, illetve 0x01 előtaggal, MIP-PROTO-19); a fejlánc d_k és E_k értéke, a `counter_id` és a `chain_id` (MIP-PROTO-19); a WebAuthn challenge (MIP-DEF-20); a `kid` (RFC 9679 COSE Key Thumbprint, MIP-WIRE-16); a kanári-bejegyzések HMAC-je (MIP-PROTO-16); a git OID; a git-úton az aktiválási bizonyíték nonce-a, a két nyers 20 bájtos OID összefűzése (`parent_oid ‖ new_tip_oid`, hosztolt úton `parent_oid ‖ tree_oid`, MIP-GIT-2, MIP-GIT-27); a webhook-aláírás: `X-Hub-Signature-256` = ASCII `sha256=` ‖ kisbetűs hex(HMAC-SHA256(kulcs: a webhook-titok UTF-8 bájtjai, üzenet: a kérés törzsének nyers bájtjai)), állandó idejű összevetéssel, és rossz vagy hiányzó aláírásra HTTP 401 a törzs feldolgozása nélkül (MIP-GIT-28); az App-JWT: a fejléc bájtja `{\"alg\":\"RS256\",\"typ\":\"JWT\"}`, a törzsé `{\"iat\":<most−60>,\"exp\":<most+540>,\"iss\":\"<app_id>\"}` (szóköz nélküli JSON ebben a kulcssorrendben, az `iss` decimális szöveg), az aláírt bemenet ASCII `base64url(fejléc).base64url(törzs)` padding nélkül, az aláírás RSASSA-PKCS1-v1_5 SHA-256 (RFC 7518 §3.3), és `exp − iat` ≤ 600; az installation token a válasz `expires_at`-ja előtt 300 s tartalékkal cserélendő (MIP-GIT-19); az RFC 3161 és az RFC 9942 horgony saját hashei (MIP-OBJ-28); az interop-vektor `sha256(JCS(...))` digestje (12.5).")
    A("")
    A("### 2.3 Hálózati alak (MIP-WIRE-18)")
    A("")
    A("A kibocsátói végpontok HTTPS-en, mTLS-sel (MIP-PROTO-7) érhetők el; a kérés- és a válasz-törzs determinisztikus CBOR (MIP-WIRE-1), a `Content-Type` `application/cbor`. Minden válasz, az elutasítás-map is, hordozza a `mip_version`-t; a COSE-objektumot hordozó válasz map. A strukturált elutasítás HTTP 422, a hibás vagy nem-CBOR törzs, a rossz `Content-Type` és a hiányzó vagy ismeretlen mező HTTP 400 törzs nélkül (jti és lease nélkül). A `/v1` a wire-verzió, nem a MIP-revízió.")
    A("")
    A("| Végpont | Kérés-törzs | Válasz-törzs | Szabály |"); A("|---|---|---|---|")
    for e, q, v, r in [
     ("`POST /v1/permit`", "{`mip_version` tstr, `package` map (2.1 EffectPackage), `binding_index` uint, `aud` tstr, `cnf` map {3: kid}, `target_scope` map (MIP-OBJ-40), `secret_ref` map, `broker_transform` map, `approvals` array (MIP-DEF-20 rekordok), `display_digest` bstr 32, `task_id` tstr (MIP-PROTO-32), `interactive` map / null {`pattern` tstr, `kind` tstr}, `break_glass` map / null {`reason_code` tstr, `duration` uint, `assertions` array}}", "200: {`permit` bstr (a Permit COSE_Sign1), `mip_version`}; 422: a MIP-PROTO-8 map {`code`, `field_path`, `hint`, `retryable`, `next_action`, `mip_version` [, `retry_after` uint]}", "MIP-PROTO-6, MIP-PROTO-7, MIP-PROTO-8, MIP-PROTO-35"),
     ("`POST /v1/activate`", "{`mip_version`, `permit` bstr, `evidence` bstr (2.1 aktiválási bizonyíték), `package_digest` bstr 32, `store_id` tstr, `writer_epoch` uint, `check` tstr ∈ {`consume`, `read`}, `run_id` tstr / null, `git` map / null {`parent_oid`, `new_tip_oid` \\| `tree_oid`}}", "{`activated` true, `retry` `none`, `mip_version`}, vagy {`activated` false, `reason` `activation_denied`, `retry` ∈ {`allowed`, `none`}, `mip_version`}; nincs válasz (HTTP 400) jti és érvényes bizonyíték nélkül (MIP-PROTO-16); HTTP 503 döntés nélkül", "MIP-PROTO-42, MIP-PROTO-16, MIP-OBJ-42"),
     ("`POST /v1/countersign`", "{`mip_version`, `receipt` bstr (a végrehajtó COSE_Sign1-e)}", "{`countersignature` bstr (COSE_Sign1), `mip_version`}", "MIP-OBJ-21"),
     ("`POST /v1/anchor`", "{`mip_version`, `kind` ∈ {`nonce`, `submit`}, `store_id` tstr, `submission` map (csak `submit`: a 2.1 fej-benyújtás sora)}", "`nonce`: {`nonce` bstr 16, `mip_version`}; `submit`: {`accepted` bool, `compromised` bool, `reconciling` bool, [`reason` tstr], `mip_version`}", "MIP-PROTO-44"),
     ("`GET /v1/snapshots/key-status`", "—", "{`object` bstr (a legfrissebb aláírt kulcsállapot-pillanatkép, 2.1), `mip_version`}", "MIP-VER-19"),
     ("`GET /v1/snapshots/revocation`", "—", "{`object` bstr (a legfrissebb aláírt visszavonási pillanatkép, 2.1), `mip_version`}", "MIP-OBJ-27"),
     ("`GET /v1/snapshots/register`", "—", "{`object` bstr (a legfrissebb aláírt kulcsregiszter, 2.1), `mip_version`}", "MIP-VER-19, MIP-PROTO-25"),
     ("`POST /v1/owner`", "{`mip_version`, `kind` ∈ {`nonce`, `release_binding`, `delete_committed_entry`}, `record` map (MIP-DEF-20 rekord) vagy `object` bstr (a COSE_Sign1 alak, elutasítva)}", "`nonce`: {`nonce` bstr 16, `mip_version`}; különben {`applied` bool, [`reason` tstr], `mip_version`}", "MIP-OBJ-27, MIP-PROTO-43"),
    ]:
        A(f"| {e} | {q} | {v} | {r} |")
    A("")
    A("**Kibocsátói függőség (megjegyzés):** a kibocsátó a MIP-SEAL-30 betöltőjéhez és a policy kiértékeléséhez Cedar-referencia-implementációt használhat (mérve 2026-11-12: `@cedar-policy/cedar-wasm` 4.14.0, Apache-2.0, Node 20 és 24); a verifier futásidejű függősége 0 marad, és a MIP-VER-25 bájt-azonossága a verifierre szól.")
    A("")
    return L

def seal_annex():
    L = []; A = L.append
    A("### 4.1 Sémafájlok és arany fájlok (MIP-SEAL-24)")
    A("")
    A("A sémafájl helye objektumonként `schemas/<objektum>.v1.cddl` (CDDL) és `schemas/<objektum>.v1.schema.json` (JSON Schema 2020-12), ahol `<objektum>` a 2.1 `typ`-jának objektum-tagja. A CBOR-objektumra a CDDL a normatív séma, és a 2.1 mezőtáblát tükrözi; eltérésnél a 2.1 mezőtábla dönt, és az eltérő CDDL hiba. A JSON Schema a JSON-vetítést írja le: az egész map-kulcs decimális szöveg-kulcs, a bstr base64url szöveg (kitöltés nélkül), minden más azonos. A verifier-kimenet maga JSON, ezért a JSON Schema közvetlenül rá vonatkozik. Az arany fájl helye `conformance/vectors/<objektum>.v1.json`, a meglévő `canonicalization.v1.json`, `timestamp-proof.v1.json` és `wysiwys-hostile-text.v1.json` mintájára. Bájtvektor-elv: minden eset ismert bemenetből (mezőértékek, tesztkulcs, determinisztikus nonce és só) rögzített bájtot (hex) és rögzített verifier-kimenetet (5.1) ad; az eset neve a teszt azonosítója (`MIP-CONF-…`). A tartalom a P1 fixture-generátor terméke; a MIP a nevet, a formátumot és az elvet rögzíti.")
    A("")
    A("| Objektum | Sémafájlok | Arany fájl | Érvényes eset | Érvénytelen esetek (a címük szerint ezt az objektumtípust hordozó negatív tesztek) |")
    A("|---|---|---|---|---|")
    extra = [("Assertion-rekord (MIP-DEF-20)", "assertion-record"), ("Fej-assertion (MIP-PROTO-19)", "head-assertion"), ("Horgony (MIP-OBJ-28)", "anchor"), ("SealRequest (MIP-SEAL-17)", "seal-request")]
    rows = [(n, s) for n, s, *_ in OBJ] + extra
    for name, slug in rows:
        g = G.get(slug, {"pos": [], "neg": []})
        pos = ", ".join(f"MIP-CONF-{x}" for x in g["pos"]) or "a fixture-generátor érvényes esete"
        neg = ", ".join(f"MIP-CONF-{x}" for x in g["neg"]) or "—"
        A(f"| {name} | `schemas/{slug}.v1.cddl`, `schemas/{slug}.v1.schema.json` | `conformance/vectors/{slug}.v1.json` | {pos} | {neg} |")
    A("| Verifier-kimenet (MIP-VER-29) | `schemas/verifier-output.v1.cddl`, `schemas/verifier-output.v1.schema.json` | `conformance/vectors/verifier-output.v1.json` | MIP-CONF-116 | MIP-CONF-796 |")
    A("")
    return L

def ver_annex():
    L = []; A = L.append
    A("### 5.1 Verifier-kimenet (MIP-VER-29)")
    A("")
    A("| Mező | Tartalom | Forrás |"); A("|---|---|---|")
    for f, c, s in [
     ("`mip_version`", "a bírált objektumok MIP-verziója; null, ha a receipt nem olvasható", "0. szakasz, MIP-VER-21"),
     ("`verifier_version`", "a referencia-szemantika verziója, `riftseal-verify/<verzió>` alakban; minden megfelelő implementáció ugyanazt írja (nem az implementáció neve), a MIP-VER-25 bájt-azonossága erre is áll", "MIP-VER-25"),
     ("`as_of`", "{`value`, `source`}, a `source` ∈ {`nts`, `anchored`, `self_asserted`}", "MIP-VER-27"),
     ("`inputs`", "a bemeneti objektumok listája {`typ`, `digest`} elemekkel (`typ` a 2.1-ből, `digest` a 2.2 `input`-digestje), `typ` szerint, azon belül `digest` szerint bájtlexikografikusan rendezve; a horgony a 2.1 `anchor` `typ`-jával", "MIP-VER-29"),
     ("`signers`", "map, kulcsai (a JCS-sorrendben) `countersigner`, `executor`, `issuer`; értékük az aláíró verdikt-neve (a verdikt-tábla sora szerint, a 6. sorban az alábbi két név); a `countersigner` az ellenjegyzés-objektum aláírójára alkalmazott sor (MIP-VER-10), ellenjegyzés-objektum nélkül null", "MIP-VER-1–8, MIP-VER-10"),
     ("`receipt_verdict`", "a végrehajtói aláírás táblabeli verdiktje", "MIP-VER-9"),
     ("`key_status_evaluation`", "∈ {`evaluated`, `not_evaluated`}", "MIP-VER-19"),
     ("`mandate_status_evaluation`", "∈ {`evaluated`, `not_evaluated`}", "MIP-DEF-21"),
     ("`log_completeness`", "∈ {`proven`, `unproven`}; consistency proof nélkül `unproven`", "MIP-VER-20"),
     ("`countersign`", "`valid`, `pending` vagy `lapsed`", "MIP-OBJ-22, MIP-VER-10"),
     ("`proves`", "a hatályos `proves` (a MIP-OBJ-34 enumjából): a MIP-OBJ-38 minimum-összeállítás eredménye", "MIP-OBJ-38, MIP-VER-16"),
     ("`proves_ceiling`", "a hatályos `proves`-t adó plafon okkódja, az alábbi zárt listából", "MIP-OBJ-38"),
     ("`failure_report`", "opcionális, nem-verdikt mező, kizárólag bukás-jelentést (2.1) hordozó bundle-nél: {`digest` (a jelentés 2.2 `input`-digestje), `signature` ∈ {`valid`, `invalid`, `unknown_signer`, `malformed`}, `reason` tstr / null, `jti_matches_receipt` bool}; a verdiktet és a `proves`-t nem érinti", "MIP-VER-29, MIP-GIT-17"),
    ]:
        A(f"| {f} | {c} | {s} |")
    A("")
    A("**A `proves_ceiling` zárt listája** (okkód → a plafon és a szabály): `none_unjudgeable` → `none` (exit 2); `none_invalid_receipt` → `none` (a végrehajtói verdikt elutasító, MIP-OBJ-38); `none_invalid_permit` → `none` (a kibocsátói verdikt elutasító, MIP-VER-26); `decision_observe` → `decision` (MIP-VER-16 (1), MIP-VER-18); `decision_countersign` → `decision` (nincs érvényes ellenjegyzés, MIP-VER-10); `decision_policy` → `decision` (elutasított policy, MIP-VER-27); `decision_time_error_bound` → `decision` (MIP-VER-27); `decision_anchor_window` → `decision` (a horgony-feltétel, MIP-VER-27); `decision_grace` → `decision` (horgony nélkül a türelmi ágon kívül, MIP-VER-27, MIP-VER-19); `request_key_status` → `request` (`key_status_evaluation: not_evaluated`, MIP-VER-19); `request_mandate` → `request` (`mandate_status_evaluation: not_evaluated`, MIP-DEF-21); `request_row` → `request` (MIP-VER-16 (2)–(5), (7), (8), és a (6) sor horgony nélkül, 1.2ap U-117); `resource_transition_row` → `resource_transition` (MIP-VER-16 (6)); `complete_effect` → `complete_effect` (MIP-VER-16 (9), MIP-VER-17); `receipt_claim` → a receipt saját `proves`-e, ha minden plafon alatt áll. Több, a hatályos értéket adó plafon közül a lista sorrendjében első áll.")
    A("")
    A("**Nem bírálható bemenet (exit 2) kimenete:** `signers.executor` és `signers.issuer` a MALFORMED, illetve az UNKNOWN_PROFILE_VERSION, `signers.countersigner` null, a `receipt_verdict` ugyanez, a két értékelés `not_evaluated`, a `countersign` `pending`, a `proves` `none`, a `proves_ceiling` `none_unjudgeable`, a `mip_version` null, ha a receipt nem olvasható. Exit 3 mellett nincs JSON-kimenet.")
    A("")
    A("**A nem-receipt objektum hibája (MIP-VER-29)** nem MALFORMED: a Permit, a mandátum és a visszavonási pillanatkép boríték- vagy tartalmi hibája a végrehajtó és a kibocsátó 6. sorában SIGNATURE_OR_PERMIT_INVALID (a Permit érvénytelen); az ellenjegyzés-objektumé a `countersigner` 6. sorában SIGNATURE_OR_PERMIT_INVALID, és a `countersign` `pending` vagy `lapsed` (MIP-VER-10); a kulcsregiszteré: a végrehajtói kulcs nem oldható fel, 1. sor (UNKNOWN_KEY_STATUS); a kulcsállapot-pillanatképé: a hibás láncelem nem használható (MIP-VER-19); a policyé a MIP-VER-27 szerinti elutasítás (legfeljebb `proves: decision`); a horgonyé: a receipt horgonyozatlan (MIP-VER-27).")
    A("")
    A("**A receipt hibáinak elsőbbsége (MIP-VER-29):** (1) boríték- vagy séma-hiba → MALFORMED (exit 2); (2) aláírás- vagy Permit-hiba, illetve a verdikt-tábla elutasító sora → exit 1; (3) a sor-plafon fölötti saját `proves` (MIP-OBJ-38) → MALFORMED (exit 2), de csak elfogadó végrehajtói verdikt mellett.")
    A("")
    A("**Az aktív kulcs (6. sor, MIP-VER-7) két neve:** SIGNATURE_VALID (elfogadó: az aláírás és a Permit érvényes) és SIGNATURE_OR_PERMIT_INVALID (elutasító: az aláírás vagy a Permit érvénytelen).")
    A("")
    A("| Exit kód | Név | Feltétel |"); A("|---|---|---|")
    A("| 0 | VALID | sem az `executor`, sem az `issuer` verdiktje nem elutasító (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE; a `countersigner` verdiktje a `countersign`-ban és a `proves`-ban hat, MIP-VER-10); ide tartozik a `key_status_evaluation: not_evaluated` `self_asserted` `as_of` mellett, és a `countersign: lapsed` (a `proves` legfeljebb `decision`, MIP-VER-10) |")
    A("| 1 | INVALID | az `executor` vagy az `issuer` verdiktje elutasító: UNKNOWN_KEY_STATUS, REVOKED_KEY, KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID |")
    A("| 2 | nem bírálható | a bemenet nem bírálható: MALFORMED vagy UNKNOWN_PROFILE_VERSION (a MIP-VER-21 szerint ez nem MALFORMED; a 2-es kód neve „nem bírálható”); a CLI használati hibája (ismeretlen kapcsoló, olvashatatlan fájl, rossz `as_of`-alak) is 2, kimenet nélkül |")
    A("| 3 | — | kizárólag: az `as_of` hiányzik |")
    A("")
    A("A VALID, az INVALID és a „nem bírálható” az exit kód neve, nem verdikt-név (MIP-VER-8).")
    A("")
    return L

ANNEX["WIRE"] = wire_annex
ANNEX["SEAL"] = seal_annex
ANNEX["VER"] = ver_annex
