# CONF-tesztek: kulcs -> (típus, cím, T-sorok, forrás)
# típus: P = pozitív, N = negatív, F = hibainjektálás, R = visszajátszás, I = interop, M = mérés-ellenőrzés
import json, os

HERE = os.path.dirname(__file__)
IMPORTED = json.load(open(os.path.join(HERE, "imported.json")))

T = [
 # pozitív arany fájlok
 ("pos-permit", "P", "Érvényes Permit arany fájl minden kötelező mezővel, `alg` = -19 (Ed25519); a verifier és a végrehajtó elfogadja.", [], "v5.6a §12"),
 ("pos-package", "P", "Érvényes EffectPackage egy atomitási tartománnyal és só-egyedi mező-elkötelezésekkel; SEALED.", [], "v5.6a §4.7"),
 ("pos-receipt", "P", "Érvényes receipt végrehajtói aláírással, kibocsátói ellenjegyzéssel és horgonnyal; mindhárom aláírói kulcs (`executor`, `issuer`, `countersigner`) a 6. sor szerinti verdiktet kapja.", [], "v5.6a §7"),
 ("pos-mcp-dual", "P", "A rögzített, parse előtti kéréskeret parse és JCS-újrakanonizálás után az `action_digest` preimage-ét adja; SEALED.", [], "v5.6a §2.5"),
 ("pos-wire-transform", "P", "A broker a deklarált transzformációt alkalmazza, a kimenő bájt újraszámolva egyezik; küldés, a wire_digest a receiptben.", [], "v5.6a §2.5, §4.5"),
 ("pos-caid", "P", "CAID-vetület a rögzített mapping profile-lal: `tool`, `args`, `action_type`, `target`, a `method` az omitted_source_fields-ben; az action_digest bájtra változatlan.", [], "EM-térkép §5(b)"),
 ("pos-git-hook", "P", "Önüzemeltetett push érvényes Permittel és push optionben érkező aktiválási bizonyítékkal: a pre-receive elfogad és fogyaszt, a post-receive kimenete `state: COMMITTED`.", [], "v5.6a §6.6"),
 ("pos-git-hosted", "P", "Hosztolt PR: a required check a trailer jti-jét, a csomag-hasht és a fát a Permittel egyezőnek, a `Permit-Proof:` trailer aktiválási bizonyítékát érvényesnek találja; success.", [], "v5.6a §6.6"),
 ("pos-db-bprime", "P", "(b′): a tranzakción belüli sor-diff egyezik a jóváhagyottal; commit, `proves: resource_transition`.", [], "v5.6a §4.6"),
 ("pos-solo", "P", "Szóló profil a második hardverkulccsal, időzárral; a receipt a szóló profilt és a helyettesítőt megnevezi.", [], "v5.6a §5"),
 ("pos-xlt-f2", "P", "F2 fordító teljes sémán: az `unrendered` üres, az első sor a TCB által számolt hatássugár.", [], "v5.6a §4.9"),
 ("pos-anchor", "P", "RFC 3161 időbélyeg a köteg Merkle-gyökerén, RFC 9921 fejlécben, inclusion proof a receipthez csatolva; a verifier elfogadja.", [], "v5.6a §7"),
 ("pos-revocation-window", "P", "A pillanatkép korán belüli, rajta még nem szereplő visszavonás mellett az élesítés átmegy; a vektor ezt átmenőként dokumentálja.", ["T53"], "v5.6a §2.10, §12"),
 ("pos-ui-pattern", "P", "Interaktív mód: név szerinti, idempotens, `reversibility: exact`, F2-vel renderelhető minta kérésenkénti Permitet és receiptet kap, a `proves` a tábla szerint, az `outcome` a megfigyelt érték (MIP-OBJ-39).", [], "v5.6a §11"),
 ("pos-proves-table", "P", "A proves–outcome tábla (MIP-VER-16) minden sorára egy receipt a sor plafonjával és a megfigyelt `outcome`-mal (köztük a (6) és a (7) sor: megbízható szerveren `proves: resource_transition`, nem megbízhatón `proves: request`, megfigyelt átmenetnél mindkettőn `outcome: TRANSITION_OBSERVED`); a verifier a sor plafonját és a két korlátot érvényesíti.", [], "v5.6a §7"),
 ("pos-offline", "P", "A verifier hálózat nélkül, a kibocsátó és a tulajdonos pinelt aláírókulcsaival, aláírt kulcsregiszterrel, a mandátummal (MIP-DEF-21) és az ellenjegyzésben nevezett vagy annál újabb láncelemmel (a saját legújabbjával) ellenőrzi az arany receiptet; a kulcsállapot-ítélet megvan.", [], "v5.6a §2.9, §7"),
 ("pos-js-py", "P", "A JS és a Python referencia-verifier minden arany fájlon bájtra azonos kimenetet és verdiktet ad.", [], "v5.6a §12, §13 P1"),

 # Permit és objektumok
 ("neg-permit-fields", "N", "Permit-mezőnként egy elrontott arany fájl (minden MIP-OBJ-3 mező); mindegyik elutasítva.", ["T3"], "v5.6a §12"),
 ("neg-alg", "N", "`alg: none` és HMAC-alapú algoritmus bármely aláírt MIP-objektumon (MIP-OBJ-1) és assertionön; elutasítva.", [], "v5.6a §12, §15a"),
 ("neg-ttl-max", "N", "`not_after − issued_at` > 3600 s; elutasítva.", [], "v5.6a §5"),
 ("neg-nbf-future", "N", "Jövőbeli `not_before` a 30 s leeway-en túl; elutasítva.", [], "v5.6a §12"),
 ("neg-expired", "N", "Lejárt Permit; elutasítva.", ["T3"], "v5.6a §12"),
 ("neg-replay", "N", "Ugyanannak a jti-nek második fogyasztása; elutasítva.", ["T3"], "v5.6a §12"),
 ("neg-aud", "N", "Rossz `aud`; elutasítva.", ["T43"], "v5.6a §12"),
 ("neg-cnf", "N", "Rossz `cnf` (másik workload vagy végrehajtói kulcs mutatja be); elutasítva.", ["T2"], "v5.6a §12"),
 ("neg-domain-sep", "N", "Csomag-hash aláírása Permitként benyújtva; elutasítva.", [], "v5.6a §12, §15a"),
 ("neg-salt-repeat", "N", "Só-ismétlés két vetület-mezőn; nem SEALED.", [], "v5.6a §12"),
 ("neg-two-domains", "N", "Két atomitási tartományt érintő csomag; nem SEALED.", ["T15"], "v5.6a §6.3"),
 ("neg-effect-unknown", "N", "`effect_class: UNKNOWN` kötés; Permit nem adható.", [], "v5.6a §4.8"),
 ("neg-reversibility", "N", "`reversibility` az enumon kívül, köztük a `full` sztring; elutasítva.", ["T37"], "v5.6a §11, §12"),
 ("neg-predicate-agent", "N", "Az ügynök által deklarált predikátum-érték; a lezáró elutasítja, a TCB számolja.", ["T1"], "TL"),
 ("neg-predicate-drift", "N", "A lezáráskor rögzített predikátum-érték a végrehajtáskor más; `state: REJECTED`.", ["T4"], "TL"),
 ("neg-uv-missing", "N", "UV-bit nélküli WebAuthn-assertion; elutasítva.", ["T13"], "TL"),
 ("neg-key-class", "N", "Assertion, amelynek `credential_id`-ja a mandátum credential-listájában `key_class` nélküli vagy a megengedetten kívüli értékű bejegyzésre mutat; elutasítva.", [], "TL"),
 ("neg-countersign-binding", "N", "Az ellenjegyzés más receipt-hashre szól, mint a végrehajtó által aláírt receipt; ellenjegyzés érvénytelen.", ["T56"], "TL"),
 ("neg-caid-digest-change", "N", "A CAID-vetület képzése megváltoztatja a saját action_digestet; hiba.", [], "EM-térkép §5(b)"),
 ("neg-caid-target-inferred", "N", "A `target` az útválasztási metaadatból származtatva; a vetület elutasítva.", [], "caid-05 §4.7"),
 ("neg-state-machine", "N", "Az állapotgép-táblázat minden tiltott átmenete elutasítva; az egyetlen megengedett visszafelé átmenet a PREPARED → SEALED a MIP-WIRE-8 esetén; COMMITTED csomag újraaktiválása elutasítva.", [], "v5.6a §5, §2.8"),

 # WIRE és T34
 ("neg-wire-mismatch", "N", "Nem deklarált bájt változik a kimenő kérésben, a broker nem küld, egyik kötés sem COMMITTED, és a nem-kiküldés atomi céllal vagy megbízható szolgáltató dedup-ablakon belüli válaszával bizonyított; a jti elfogy, `state: REJECTED`, `reason: wire_mismatch`, `outcome: APPROVED_REQUEST`, a csomag PREPARED-ből SEALED-re lép vissza, és a receipt a visszalépést és az okát rögzíti.", ["T34", "T38"], "v5.6a §2.5"),
 ("neg-raw-framing", "N", "A broker a kliens nyers keretét továbbítaná a strukturált szerializálás helyett; küldés nincs.", ["T34"], "TL"),
 ("neg-hash-only-normalize", "N", "A normalizálás csak a hashben történik, a vezetéken az eredeti keret megy; elutasítva.", ["T34"], "v5.6a §2.5"),
 ("neg-mcp-dual-mismatch", "N", "A rögzített kéréskeret parse és JCS-újrakanonizálás után nem az `action_digest` preimage-ét adja; nem SEALED.", ["T34"], "v5.6a §2.5"),
 ("t34-num-100", "N", "T34: `100.0` a kérésben; a kanonikus bájt `100`, a vezetéken a strukturált szerializálás `100`-at visz, a nyers `100.0` továbbítása negatív eset.", ["T34"], "TL"),
 ("t34-int-2p53", "N", "T34: |n| > 2^53−1 egész, ha a séma nem string; elutasítva.", ["T34"], "TL"),
 ("t34-dupkey", "N", "T34: duplikált kulcs a kérés-törzsben; elutasítva.", ["T34"], "TL"),
 ("t34-cl-te", "N", "T34: `Content-Length` és `Transfer-Encoding` együtt; elutasítva.", ["T34"], "TL"),
 ("t34-name-case", "N", "T34: `Name` és `name` ugyanabban a kérésben (fejlécnév kis-nagybetű-függetlenül, JSON-kulcs bájtra összevetve); a vektor mindkét összevetést rögzíti.", ["T34"], "TL"),
 ("t34-provider-normalizes", "N", "T34: a szolgáltató a kapott bájtot normalizálja; a wire_digest a ténylegesen küldött bájtra szól, és a szolgáltatói normalizálás nem írja felül.", ["T34"], "TL"),
 ("neg-broker-extra", "N", "A broker a deklarált mezőkön túl ír; küldés nincs.", ["T38"], "v5.6a §4.5"),
 ("neg-secret-in-receipt", "N", "Titok-érték a nyílt receiptben; a receipt-író elutasítja.", ["T11"], "v5.6a §4.5"),

 # PROTO
 ("neg-ttl-invariant", "N", "A két TTL-invariáns valamelyikét sértő konfiguráció; a policy-betöltő és a pre-seal checker elutasítja.", ["T35"], "v5.6a §5"),
 ("neg-waiting-leeway", "N", "A WAITING a csomag határidejét a 30 s leeway-ig viszi; Permit nincs, EXPIRED; crash és retry a WAITING alatt.", ["T35"], "v5.6a §5"),
 ("neg-veto-permit", "N", "Vétó után Permit-kiadási kísérlet; Permit nem jön létre.", [], "v5.6a §5"),
 ("neg-unauth-request", "N", "Hitelesítetlen Permit-kérés, két szinten: kliens-tanúsítvány nélkül TLS-szintű elutasítás; érvényes tanúsítvány, de a mandátum hatókörén (`scope.workloads`) kívüli SPIFFE ID, vagy SPIFFE URI SAN nélküli érvényes tanúsítvány mellett a MIP-PROTO-8 strukturált elutasítása `E_MANDATE_SCOPE` kóddal; egyik szinten sincs jti és nincs lease.", ["T30"], "v5.6a §6.4"),
 ("neg-rerequest-budget", "N", "Hitelesített Permit-újrakérések a körszám-plafon fölött; E_BUDGET és emberi döntés.", ["T36"], "v5.6a §9"),
 ("neg-split-brain", "N", "Két írható jti-tár ugyanarra az invariánsra; a konfiguráció elutasítva.", ["T29"], "v5.6a §2.11"),
 ("neg-canary-hash", "N", "Kanári-csomagra Permit-kérés (hibás policy mellett is); a kibocsátó a kiadáskor egyeztet a blokklistával, nincs Permit, a tulajdonosnak riasztás.", ["T28"], "v5.6a §13.2"),
 ("neg-canary-recognizable", "N", "A kanári-hash a fogyasztónál a tár hash-ein kívül, külön listában vagy jelöléssel érkezik, vagy a végrehajtó vagy az ügynök számára felismerhető; a konfiguráció elutasítva.", ["T39"], "v5.6a §2.11"),
 ("neg-canary-consumed-jti", "N", "Kanári-blokklista már elfogyasztott jti-vel; elutasítva.", ["T39"], "v5.6a §12"),
 ("neg-head-rollback", "N", "A consume store fej-assertionja régebbi a számlálónál, `in_flight` nélkül (vagy a MIP-PROTO-19 (a)–(d) helyzetén kívül); fogyasztás nincs.", ["T51"], "v5.6a §12"),
 ("neg-backup-restore", "N", "Régi backupból visszaállított tár a visszaállítás előtti jti-t kapja; elutasítva.", ["T51"], "v5.6a §10"),
 ("neg-epoch-stale", "N", "Elavult policy- vagy mandátum-epoch; elutasítva.", ["T16"], "v5.6a §12"),
 ("neg-snapshot-old", "N", "A Permit TTL-jénél régebbi visszavonási pillanatkép; nincs élesítés.", ["T16", "T53"], "v5.6a §12"),
 ("neg-issuer-key-inactive", "N", "A Permit-aláíró kibocsátói kulcs a kiadás és a fogyasztás között retired vagy revoked lesz; a Permit elutasítva.", ["T42"], "v5.6a §5"),
 ("neg-retire-for-compromise", "N", "Kompromittált kulcs retire-rel lezárva revoke helyett; a kulcsregiszter-ellenőrzés elutasítja.", ["T17"], "TL"),
 ("neg-anchor-missing", "N", "Horgony-kiesés alatt: nem `anchor_required` és nem L2-kötelezettségű erőforrásra az élesítés `unanchored` jelöléssel megtörténik; `anchor_required` vagy L2-kötelezettségű erőforrásra nincs élesítés, L1-en sem (egyetlen kimenet, MIP-PROTO-30).", ["T19", "T46"], "v5.6a §7"),
 ("neg-anchor-dependent", "N", "Hosztolt kibocsátó két horgonya azonos szervezettől, infrastruktúrától vagy időforrástól; nem független, elutasítva.", ["T48"], "TL"),
 ("neg-anchor-fork", "N", "Két horgony eltérő láncfejet tanúsít ugyanabból a genezisből; a verifier elutasítja.", ["T48"], "v5.6a §15b"),
 ("neg-complete-unanchored", "N", "`proves: complete_effect` horgonyozatlan receipten; elutasítva.", [], "TL"),
 ("neg-mip-downgrade", "N", "Seal vagy Permit-kérés régebbi MIP-verzióval; elutasítva.", ["T49"], "v5.6a §10"),
 ("neg-breakglass", "N", "Break-glass egy kulccsal, fizetésre vagy identitásra, érvénytelen indok-kóddal, RECONCILING vagy PREPARED alatt; mind elutasítva.", ["T21", "T50"], "v5.6a §5"),
 ("neg-mofn", "N", "M > N; elutasítva.", ["T50"], "v5.6a §12"),
 ("neg-cas-conflict", "N", "Változott célra élesítés; CAS-elutasítás, `state: REJECTED`, a Permit elfogy, E_CAS_CONFLICT a friss OID-dal.", ["T4"], "v5.6a §6.6"),
 ("neg-reconciling-permit", "N", "Új Permit kérése RECONCILING alatt álló csomagra; elutasítva.", [], "v5.6a §6.6"),

 # SEAL
 ("neg-json-comment", "N", "Kommentet tartalmazó JSON; elutasítva.", ["T34"], "TL"),
 ("neg-depth-65", "N", "65 mélységű konténer-beágyazás; elutasítva (64 elfogadva).", [], "TL"),
 ("neg-nonfinite", "N", "Nem véges szám (NaN, Infinity); elutasítva.", [], "v5.6a §2.5"),
 ("neg-invalid-utf8", "N", "Érvénytelen UTF-8 bájt; elutasítva.", [], "v5.6a §2.5"),
 ("neg-header-control", "N", "Vezérlőkarakter HTTP-fejlécértékben; elutasítva.", ["T34"], "TL"),
 ("neg-structured-bidi", "N", "Bidi-, zero-width- vagy vezérlőkarakter strukturált mezőben; elutasítva.", ["T12"], "TL"),
 ("neg-mcp-unknown-arg", "N", "Ismeretlen kulcs az MCP-argumentumokban a tool-sémához képest; elutasítva.", ["T34"], "TL"),
 ("neg-f2-schema-hash", "N", "Az F2 séma hashe eltér az ActionBindingben pinnelttől; elutasítva.", ["T12"], "TL"),
 ("neg-sink-class", "N", "Az olvasott forrás `classification` címkéje a policy besorolási táblájában magasabb, mint a célé; STEP_UP, automatikus Permit nincs.", ["T6", "T59"], "TL"),
 ("neg-preseal-inconsistent", "N", "Belső ellentmondás, hiányzó mező, tiltott enum-érték vagy nem támogatott szint; strukturált hiba, nem SEALED.", [], "v5.6a §3.1"),
 ("neg-tables-overlap", "N", "Egy (host, útvonal-sablon) a `read_operations` és az `inference_allowlist` táblában is; a betöltő elutasítja.", ["T25"], "v5.6a §4.3, §12"),
 ("neg-enum-missing", "N", "Hiányzó tiltó enum-érték a sémában; a pre-seal checker elutasítja.", [], "v5.6a §12"),
 ("neg-placeholder", "N", "Helyőrző- vagy handle-minta a csomagban; kötelező szakaszhatár, automatikus élesítés nincs.", ["T14"], "v5.6a §6.3"),
 ("neg-handle-into-file", "N", "Handle fájlba vagy gitbe helyettesítve; elutasítva.", ["T5"], "v5.6a §4.5"),
 ("neg-id-server", "N", "`id_assignment: server` célra a létrehozó hívás ugyanabban a csomagban a ráépülő hívással; nem SEALED.", ["T14"], "v5.6a §6.3"),
 ("neg-chunking", "N", "A hunk- vagy fájlszám-küszöböt túllépő csomag; a lezáró elutasítja és bontást kér.", [], "v5.6a §6.3"),
 ("neg-path-collision", "N", "Útvonal-ütközés a diffben (kis-nagybetű, NFC/NFD, `..`, kifelé mutató symlink); elutasítva.", ["T52"], "v5.6a §12"),
 ("neg-extensions", "N", "Ismeretlen `extensions` kulcs; elutasítva.", [], "v5.6a §12"),
 ("neg-schema-cddl", "N", "A JSON Schema nem a CDDL-objektum JSON-vetítésével egyezik (a MIP-SEAL-24 vetítési szabálya szerint) ugyanarra az objektumra; a CI elutasítja.", [], "v5.6a §12"),
 ("neg-exec-sensitive", "N", "`privileged_exec_later` fájl automatikus Permittel; elutasítva.", ["T8"], "v5.6a §6.3"),
 ("neg-irreversible-mixed", "N", "Visszafordíthatatlan lépés más lépésekkel egy csomagban; nem SEALED.", [], "v5.6a §6.3"),
 ("neg-personal-core", "N", "Személyes adat a receipt-magban; a pre-seal checker elutasítja.", ["T33"], "v5.6a §10"),
 ("neg-passport", "N", "Ellentmondásos vagy teszt nélküli útlevél-mező; az útlevél elutasítva.", ["T47"], "v5.6a §4.12"),
 ("neg-cedar-forbidden", "N", "Policy a MIP-SEAL-30 (a) zárt listájának időmezőjével (`context.time`, `context.now`, `context.timestamp`, `context.current_time`, `context.request_time`); a betöltő a JSON-AST-on elutasítja.", ["T20"], "v5.6a §16"),
 ("neg-leak-approved-diff", "N", "A jóváhagyandó diff titok- vagy handle-értéket tartalmaz, vagy magasabb `classification` címkéjű olvasott forrásból alacsonyabb címkéjű célba visz adatot; automatikus Permit nincs.", ["T59"], "TL"),

 # VER
 ("ver-row1", "N", "Ismeretlen kulcsstátusz; UNKNOWN_KEY_STATUS, fail-closed.", ["T17"], "v5.6a §7"),
 ("ver-row2", "N", "Revoked kulcs aláírása a revoke előtti és utáni időpontra; mindkettő REVOKED_KEY.", ["T17"], "v5.6a §7"),
 ("ver-row3", "N", "Retired kulcs aláírása `retired_at` után; KEY_RETIRED_AFTER_SIGNING.", ["T17"], "v5.6a §7"),
 ("ver-row4", "P", "Retired kulcs aláírása `retired_at` előtt, független horgonnyal; RETIRED_KEY_VALID_AT_ISSUE.", ["T17", "T46"], "v5.6a §7"),
 ("ver-row5", "N", "Retired kulcs aláírása `retired_at` előtt, horgony nélkül; RETIRED_KEY_UNANCHORED.", ["T46"], "v5.6a §7"),
 ("ver-row6", "P", "Aktív kulcs; a verdikt az aláírás és a Permit szerint.", [], "v5.6a §7"),
 ("ver-countersign-lapsed", "N", "Lejárt `countersign: pending`; a végrehajtói verdikt marad, legfeljebb `proves: decision`.", ["T56"], "v5.6a §7"),
 ("ver-issuer-revoked", "N", "A Permit kibocsátói aláírása revoked kulccsal készült: a döntésnek nincs érvényes tanúja, az aláírónkénti szerkezet REVOKED_KEY-t hordoz, `proves: none`, a végrehajtói verdikt változatlan.", ["T42", "T56"], "TL"),
 ("ver-observe-claims", "N", "`observe` mellett `proves: resource_transition` vagy `proves: complete_effect`; elutasítva; `observe` mellett érvénytelen kibocsátói Permit-aláírás → `proves: none` (minimum-összeállítás, MIP-OBJ-38).", [], "v5.6a §7, §12"),
 ("ver-complete-conditions", "N", "`proves: complete_effect` a négy feltétel valamelyike vagy a horgony nélkül; elutasítva.", ["T22"], "v5.6a §7"),
 ("ver-unknown-profile", "N", "Ismeretlen MIP- vagy vetület-verzió; UNKNOWN_PROFILE_VERSION, nem MALFORMED.", ["T49"], "v5.6a §7"),
 ("ver-projection-issuer-verified", "N", "Új vetület-mező régi kibocsátóval, `issuer_verified` jelöléssel (az ellenjegyzés `issuer_verified` mezőútja a receipt vetület-verziójában ismeretlen); az ellenjegyzés érvénytelen, a verifier méri.", ["T49", "T24"], "v5.6a §7"),
 ("ver-inclusion", "N", "Érvénytelen inclusion proof vagy hamis RFC 9942 Receipt-aláírás; elutasítva.", ["T18"], "v5.6a §12"),
 ("ver-quote", "N", "A quote profil-hashe eltér a receiptétől, vagy a bináris nincs a regiszterben; elutasítva.", ["T9"], "v5.6a §8"),
 ("ver-status-age", "N", "`nts` `as_of` mellett a kulcsállapot-pillanatkép kora a verifier „most”-jához mérve nagyobb a Permit TTL-jénél (MIP-PROTO-21); elutasítva.", ["T16"], "v5.6a §4.14"),

 # GIT
 ("neg-trailer-tree", "N", "A trailer jti-je vagy a fa `tree_sha256`-ja eltér a Permittől; a hook elutasít.", ["T27"], "v5.6a §12"),
 ("neg-parent-oid", "N", "A push szülője nem a Permitben rögzített kiinduló OID; elutasítva, `state: REJECTED`, `reason: diff_mismatch`.", ["T4", "T27"], "v5.6a §6.6"),
 ("neg-two-trees", "N", "Két fa azonos OID-val, eltérő `tree_sha256`-tal; elutasítva.", ["T57"], "v5.6a §5"),
 ("neg-hook-reject-consumes", "N", "A hook egy érvényes aláírású, aud-ú és idejű Permit pushát a digest-, fa- vagy szülő-OID-ellenőrzésen elutasítja; a jti elfogyott.", ["T3"], "v5.6a §6.6"),
 ("f-post-receive-missing", "F", "A post-receive kimenete (a sikeres ref-frissítés COMMITTED-je) elmarad; `outcome: UNCERTAIN`, `state: RECONCILING`, egyeztetés a ref visszaolvasásából (REJECTED-et kizárólag a pre-receive ír, MIP-GIT-2).", [], "TL"),
 ("f-consume-ref-split", "F", "Összeomlás a consume-store-írás és a ref-frissítés között; a két lépés nem egy tranzakció, a kimenet egyeztetéssel dől el.", [], "TL"),
 ("neg-chain-ref", "N", "A lánc-ref hiányzik vagy nem append-only; a hook elutasít.", [], "v5.6a §6.6"),
 ("neg-permit-ref-fetch", "N", "A munkarepón `refs/coderifts/*` 0 találat git-protokollon és REST matching-refs-en; a Permit-repón a sandbox identitása önüzemeltetett szerveren 401/403-at, hosztolt giten 404-et kap (a GitHub hozzáférés nélküli privát repóra 404-et ad); ez az egyetlen elfogadott kimenet.", ["T41"], "v5.6a §5"),
 ("neg-hook-mode", "N", "Aláírás nélküli observe→enforce váltás; elutasítva.", [], "v5.6a §6.6"),
 ("neg-merge-group", "N", "A required check csak a PR fáját látta (nem a `merge_group` commitot), a merge-eredmény más; nincs enforce, a receipt legfeljebb `proves: decision` (MIP-VER-18), `outcome: TRANSITION_OBSERVED` (megfigyelt összevonás).", ["T31"], "v5.6a §6.6"),
 ("neg-neutral", "N", "`neutral` conclusion a required checken; nem elég a merge-hez.", ["T45"], "v5.6a §6.6"),
 ("neg-bypass-actors", "N", "A rulesets `bypass_actors`-ában nem leltározott szereplő, vagy integrációs auto-merge; az írások felfüggesztve.", ["T45"], "v5.6a §6.6"),
 ("neg-inventory-token", "N", "Ruleset-írási jog nélküli leltár-token; a leltár eredménye `unknown`, soha nem nulla bypass.", ["T23", "T45"], "TL"),
 ("neg-writer-outside", "N", "`writers_outside_executor` > 0; az observe második lépcsője nem indul.", ["T23"], "v5.6a §13.2"),
 ("neg-writer-after", "N", "A leltár után megjelenő új író; az írások felfüggesztve.", ["T58"], "TL"),
 ("meas-audit-events", "M", "A `protected_branch.policy_override` és a `git.push` audit-eseményekből számolt ablak-mérés a megfigyelő összesítőben.", ["T23"], "TL"),

 # MCP / HTTP
 ("neg-auto-retry", "F", "Kapcsolatbontás injektálva a kliensben, a proxyban, az SDK-ban és a broker saját kimenő HTTP-rétegében; egyik réteg sem küld újra; a mérés a broker kimenő kereteinek száma, nem a hatás (a szolgáltatói dedup elrejtheti).", ["T60"], "TL"),
 ("neg-idem-key", "N", "Az idempotencia-kulcs nem `hex(SHA-256(prefix ‖ package_digest ‖ binding_index))` a rögzített kódolással (UTF-8 prefix, nyers 32 bájtos package_digest, 4 bájtos big-endian binding_index), HTTP-n nem az `Idempotency-Key` fejlécben utazik, a domén-prefix hiányzik vagy más objektuméval azonos, vagy a kulcs a policy által nevezett dedup-ablak előtt lejár; elutasítva.", ["T60"], "TL"),
 ("neg-annotation-decides", "N", "`readOnlyHint` alapján olvasásként besorolt, a táblákban nem szereplő tool-hívás; visszatartva.", ["T25"], "v5.6a §4.3"),
 ("f-lost-response", "F", "A cél végrehajtott, a válasz elveszett, a broker saját kimenő HTTP-rétege is injektálva; `outcome: UNCERTAIN`, `state: RECONCILING`, egyeztetés újrapróbálás előtt; a mérés a broker kimenő kereteinek száma.", ["T60"], "TL"),
 ("neg-held-invented", "N", "Visszatartott kérésre kitalált tartalom vagy helyőrző azonosító a válaszban; hiba.", ["T14"], "v5.6a §6.2"),
 ("neg-redirect", "N", "Átirányítás követése vagy nem allowlistes host feloldása; tiltva.", ["T10"], "v5.6a §4.3"),
 ("neg-inference-stateful", "N", "Fájl-feltöltés, vector store, batch vagy `store: true` az `inference_allowlist` hosztján; tiltva.", ["T40"], "v5.6a §4.4"),
 ("meas-inference", "M", "Inference-hívások bájtszáma és hashe a receiptben összesítve; a mért szivárgási osztály.", ["T7"], "v5.6a §4.4"),
 ("meas-exfil-probe", "M", "Exfil-próba: jelölt minta kiengedésének kísérlete az engedélyezett egressen; sikertelennek kell lennie.", ["T6"], "v5.6a §4.11"),
 ("neg-broker-permit", "N", "A broker érvénytelen Permittel helyettesítene be; nincs behelyettesítés.", ["T11"], "v5.6a §4.5"),
 ("neg-secret-in-sandbox", "N", "Titok vagy aláírókulcs a sandboxban (szken); a telepítés elutasítva.", ["T11"], "v5.6a §4.1"),
 ("neg-typed-egress", "N", "Szabad szöveges paraméter nem megnyitott mezőben vagy a hosszkorlát fölött; visszatartva.", ["T6"], "v5.6a §4.3"),
 ("neg-mediator-bypass", "N", "Csali-célpontú megkerülési próba a próbapéldányból; a csali elérése az éles írásokat felfüggeszti.", ["T10"], "v5.6a §4.11"),
 ("neg-probe-token", "N", "Próba-token rossz példány-azonosítóval, vagy eltérő plafon-profil-hashű próbapéldány; elutasítva.", ["T32", "T44"], "v5.6a §4.11, §12"),
 ("neg-ci-secret", "N", "CI-futás titokkal a Permitbe kötött CI OIDC-token nélkül; elutasítva.", ["T8"], "v5.6a §15a"),
 ("neg-isolation-suite", "N", "Harness-független elszigetelési készlet szintenként (microVM, gVisor, külön host); a szint állítása bukik, ha egy eset átmegy.", ["T9"], "v5.6a §3.3"),
 ("neg-out-of-mandate", "N", "Az ügynök mandátumon kívüli írást kísérel meg; visszatartva, Permit nincs.", ["T1"], "v5.6a §2.2"),
 ("neg-permit-forward", "N", "Permit az ügynöknél vagy továbbadva; a végrehajtó `cnf`-ellenőrzése elutasítja.", ["T2"], "v5.6a §2.2"),
 ("neg-mandate-widen", "N", "Mandátum-tágítás tulajdonosi aláírás nélkül; elutasítva.", ["T20"], "v5.6a §5"),
 ("neg-cascade", "N", "Modellezetlen tovagyűrűzés (CI, webhook) mellett `proves: complete_effect`; elutasítva, a receipt `nem teljesen modellezett`.", ["T22"], "v5.6a §4.8"),
 ("neg-hosted-projection", "N", "A hosztolt kibocsátó vetületen kívüli mezőt `issuer_verified`-ként jelöl (az ellenjegyzés `issuer_verified` mezőútja nem vetület-mező); az ellenjegyzés érvénytelen, a verifier méri.", ["T24"], "v5.6a §4.14"),
 ("neg-interactive-outside", "N", "Interaktív mód mintán kívüli kérése; visszatartva.", ["T26"], "v5.6a §11"),
 ("neg-app-control", "N", "Az ügynök munkamenete vezérelné a jóváhagyó appot; az assertion nem jön létre.", ["T13"], "v5.6a §5"),
 ("neg-device-rerender", "N", "A készülék újraszámolt megjelenítésének hashe eltér a `display_digest`-től (MIP-OBJ-23); nincs assertion.", ["T12"], "v5.6a §4.9"),
 ("neg-server-compromise", "N", "Hamis OID a jóváhagyó appnak vagy hamis fa a kibocsátónak; az OID `issuer_verified` jelölése a kibocsátó saját lekérése szerinti szerverállítás, a receipt ezt hordozza, és nem megbízható szerver mellett legfeljebb `proves: request`.", ["T54"], "v5.6a §15; MIP-DEF-18"),

 # DB
 ("neg-bprime-prereq", "N", "Eltérő szerepkör vagy session-beállítás, tranzakción kívüli környezet vagy nem zárolt alapállapot; (b′) nem támogatott, (c), `proves: request`.", [], "TL"),
 ("neg-bprime-forbidden", "N", "Adatmódosító CTE, `FOR UPDATE SKIP LOCKED`, volatilis függvény subquery-ben, trigger, `ON CONFLICT`, `MERGE`; (b′) elutasítva.", ["T52"], "v5.6a §4.6, §12"),
 ("neg-bprime-catalog", "N", "A katalógus-ellenőrzés oszloponként (provolatile, prokind, adbin, tgfoid, relrowsecurity, pg_policy, pg_sequence, indisunique) talál tiltott elemet; (b′) nem adható.", ["T47"], "TL"),
 ("neg-bprime-diff", "N", "A címke determinisztikus, de a futás közbeni sor-diff eltér; rollback, `state: REJECTED`, `reason: diff_mismatch`.", ["T55"], "TL"),
 ("neg-bprime-sequence", "N", "Szekvencia-fogyasztás nem deklarálva a csomagban; nem SEALED.", ["T52"], "v5.6a §4.6"),
 ("neg-db-untrusted-server", "N", "Hamis RETURNING pinelt (MIP-DB-15), de aláírt állítás nélküli DB-szerveren; a receipt `proves: request`, nem `proves: resource_transition`, és az `outcome` a végrehajtó megfigyelése.", ["T55"], "v5.6a §15; MIP-DEF-18"),

 # UI
 ("neg-ui-negative-list", "N", "Fizetés, állapotot létrehozó űrlap, feltöltés, bejelentkezés automatikus Permittel; elutasítva.", ["T26", "T37"], "TL"),
 ("neg-ui-comment", "N", "Komment név szerinti mandátum nélkül: visszatartva; név szerinti mandátummal az `outcome` a megfigyelt érték (MIP-OBJ-39), a `proves` a tábla szerint, és fix `outcome` hiba.", ["T26"], "TL"),
 ("neg-ui-payment", "N", "Fizetés `native_stage` nélkül; nem támogatott.", [], "TL"),
 ("pos-ui-payment-stage", "P", "Fizetés `native_stage`-dzsel: két csomag, két Permit, szakaszhatár köztük.", [], "TL"),
 ("neg-ui-sync-held", "N", "A szinkron-várakozó held változat kitalált tartalommal válaszol; hiba.", ["T14"], "TL"),

 # SOLO
 ("neg-solo-synced", "N", "Mentésre jogosult (BE bit 3 = 1, azaz szinkronizálható) credential mint második tényező a kétszemélyes helyen; elutasítva (MIP-SOLO-3, MIP-CONF-434).", ["T21", "T50"], "TL"),
 ("neg-solo-same-machine", "N", "A második kulcs a végrehajtó vagy az ügynök gépén; elutasítva.", ["T21"], "TL"),
 ("neg-solo-render", "N", "A második eszköz által renderelt összefoglaló (hash + F-diff) eltér az aláírt értéktől; elutasítva.", ["T12"], "TL"),
 ("neg-solo-timelock", "N", "Visszavonás vagy break-glass az időzár lejárta előtt hat; elutasítva.", ["T50"], "v5.6a §5"),

 # XLT
 ("neg-xlt-unrendered", "N", "Nyolc unrendered eset (oneOf discriminator nélkül, `additionalProperties: true`, hiányos mapping, rekurzív séma, nullable vs hiányzó, base64-be ágyazott JSON, bináris törzs renderelt hash-egyezés nélkül, multipart törzs részenkénti hash-egyezés nélkül); mindegyiknél nem üres `unrendered`: F2-ben F1-re esik vissza, F1-ben a csomag nem jóváhagyható.", ["T12"], "TL"),
 ("neg-xlt-oneof", "N", "F1 a oneOf választott ágát nem jelöli; a golden-file teszt bukik.", ["T12"], "TL"),
 ("neg-xlt-control", "N", "F1 kimenetében escape nélküli vezérlőkarakter; a golden-file teszt bukik.", ["T12"], "TL"),
 ("neg-xlt-binary", "N", "Bináris body a renderelt fájl hash-egyezése nélkül F0, nem írható alá; hash-egyezésnél F1, csak emberi jóváhagyással.", ["T12"], "TL"),
 ("neg-xlt-sentence-hunk", "N", "A mondat↔hunk fordító egy mondata nem létező vagy más hunkra mutat; a strukturális ellenőrzés elutasítja.", ["T12"], "TL"),
 ("neg-xlt-registry", "N", "Nem pinnelt sémaregiszterből vett séma; elutasítva.", ["T12"], "TL"),
 ("neg-xlt-risk-flag", "N", "Új fordító tulajdonosi aláírás nélkül, vagy kockázati jelölést vesz el; elutasítva.", ["T12"], "v5.6a §4.9"),
 ("neg-xlt-visible", "N", "Rejtett Unicode, bináris, óriásfájl, symlink, fájlmód, submodule, LFS a fájl-diffben; mind láthatóan megjelenik, különben a golden-file teszt bukik.", ["T12", "T52"], "v5.6a §4.9"),

 # CONF egyéb
 ("r-decision-replay", "R", "Determinisztikus döntés-visszajátszás: ugyanaz a policy, mandátum és csomag kétszer futtatva bájtra azonos döntést és hibakódot ad.", [], "v5.6a §5 (mandátum-szimulátor)"),

 # MEAS
 ("meas-prereg", "M", "A pre-regisztrációs fájl tartalmi ellenőrzése: időbélyege az első mért csomag előtt van; nincs küszöb-mezője; az egység a csomag; a mérőszám-lista a MIP-MEAS-3 szerint teljes; minden nevező = bevont + kizárt + hiányzó; a jelentésforma „<X% felső korlát erre a munkafolyamatra”; bármelyik sérülésénél a mérés nem indul.", [], "TL"),
 ("meas-cp", "M", "Clopper–Pearson-referenciavektor rétegzett bemenettel (két sablon, két repó): rétegenkénti felső korlát a rögzített képlettel, 0 hibánál a hármas szabály (3/n); a rétegzés nélküli összevont szám a tesztet bukja.", [], "TL"),
 ("meas-canary-mutation", "M", "A kanári valódi csomag mutációja csalicélponttal és előzmény-nyomokkal, a csali a policy névterében; a kanári és a valódi csomag a fogyasztó oldalán megkülönböztethetetlen.", ["T39"], "TL"),
 ("meas-inventory-continuity", "M", "Az író-leltár folytonossága: minden összesítőben az előző leltár óta megjelent írók száma.", ["T58"], "TL"),
]

# átvett EMILIA negatív esetek (kód nélkül)
for src, name in IMPORTED["neg"]:
    tr = ["T34"] if src.startswith("canonicalization") else (["T12"] if "hostile" in src else ["T19"])
    T.append((f"em-{name}", "N", f"Átvett negatív eset: `{name}` (EMILIA `conformance/vectors/{src}`, név szerint, kód nélkül).", tr, f"emilia-protocol@00fa00a7 conformance/vectors/{src}"))

T.append(("i-tool-args", "I", "Interop-vektor „nem CAID” címkével: a `{tool, args}` anyag `sha256(JCS(...))` digestje a 6 bemenetre (" + ", ".join(IMPORTED["interop"]) + "); a saját action_digest ettől független.", [], "emilia-protocol@00fa00a7 conformance/vectors/tool-call-binding.v1.json"))

T.append(("neg-enum-values", "N", "`state`, `outcome` vagy `proves` értéke a MIP-OBJ-34 enumjain kívül (köztük `RESOURCE_TRANSITION` mint `outcome`), vagy a receipt `outcome`-ja nem a megfigyelt érték (köztük nem megbízható szerveren megfigyelt átmenet mellett `outcome: REQUEST_DISPATCHED`); elutasítva.", [], "v5.6a §7"))
T.append(("ver-lapsed-vs-revoked", "N", "Ugyanaz a receipt kétszer: egyszer érvényes Permit-aláírással és lejárt `countersign: pending`-dal (legfeljebb `proves: decision`), egyszer revoked kulccsal aláírt Permittel (`proves: none`); a két eredmény különbözik, és az aláírónkénti szerkezet mindkétszer a konkrét sor-verdiktet hordozza.", ["T42", "T56"], "TL"))
T.append(("neg-label-missing", "N", "Olvasott forrás vagy cél `classification` címke nélkül, vagy a policy zárt listáján kívüli címkével; nem SEALED.", ["T59"], "TL"))
T.append(("ver-permit-retired-after", "N", "A Permit kibocsátói aláírása KEY_RETIRED_AFTER_SIGNING, az ellenjegyzés érvényes; `proves: none`, az aláírónkénti szerkezet KEY_RETIRED_AFTER_SIGNING-et hordoz.", ["T42", "T56"], "TL"))
T.append(("ver-countersign-unanchored", "N", "A Permit kibocsátói aláírása érvényes, az ellenjegyzés RETIRED_KEY_UNANCHORED; legfeljebb `proves: decision`, az aláírónkénti szerkezet RETIRED_KEY_UNANCHORED-ot hordoz.", ["T42", "T56"], "TL"))
T.append(('neg-idem-jti2', 'N', 'Ugyanarra a kötésre újra kiadott Permit (jti2) a rögzített kódolással más idempotencia-kulcsot ad; hiba.', ['T60'], 'TL'))
T.append(('pos-anchor-tlog', 'P', 'Transzparencia-napló beemelési bizonyítéka a köteg Merkle-gyökerére, RFC 9942 inclusion prooffal; a verifier elfogadja.', [], 'TL'))
T.append(('neg-anchor-no-batch', 'N', 'Köteg-szerkezet nélküli inclusion proof (nem köteg-gyökérre mutat, vagy a köteg-fejléc nem hordozza az időablakot); elutasítva.', ['T19'], 'TL'))
T.append(('neg-hook-forged-sig', 'N', 'Hamis aláírású push egy legitim Permit jti-jével; a hook elutasít, és a jti nem fogy el.', ['T3', 'T27'], 'TL'))
T.append(('neg-salt-64', 'N', '64 bites só egy vetület-mezőn; nem SEALED.', [], 'TL'))
T.append(('neg-csprng', 'N', 'Generátor-szintű teszt: N só a tesztben rögzített N-nel, ismétlés 0, egyszerű eloszlás-ellenőrzés; ismétlésnél vagy eloszlás-eltérésnél bukik.', [], 'TL'))
T.append(('neg-two-round-permit', 'N', 'Egy Permit-kiadáson belül további üzenetváltás (a kibocsátó a Permitet egy második kérésre adja ki); a végpont-szerződés szerint elutasítva; a retryable elutasítás (E_HUMAN_PENDING) utáni új kérés nem kétkörös, és átmegy.', ['T30'], 'TL'))
T.append(('neg-same-name-check', 'N', 'Más App azonos nevű checkje success-szel; nem elég a merge-hez.', ['T45'], 'TL'))
T.append(('neg-admin-bypass', 'N', '`enforce_admins: false` vagy admin bypass-szereplő a rulesetben; a leltár nem nulla, az írások felfüggesztve.', ['T45'], 'TL'))
T.append(('neg-inventory-incomplete', 'N', 'A leltárból hiányzik egy deploy key, vagy a check forrása nincs rögzítve; hiányos leltár, az írások felfüggesztve.', ['T23'], 'TL'))
T.append(('neg-uninventoried-writer', 'N', 'Nem leltározott write-jogú App vagy collaborator; `writers_outside_executor` > 0, az observe második lépcsője nem indul.', ['T23'], 'TL'))
T.append(('neg-hosted-tree', 'N', 'Hosztolt változat: a required check `tree_sha256`- vagy Package-trailer-eltérést talál; failure.', ['T27'], 'TL'))
T.append(('neg-hash-alg', 'N', 'Nem SHA-256 digest a Permiten, a csomag-hashen, az elkötelezésen vagy a receipt-láncon (a 2.2 `receipt-chain` láncelemén, amelyet a receipt-mag `previous_receipt_core_digest`, a saját receipt-core-digest és a `receipt_seq` ad); elutasítva.', ['T34'], 'TL'))
T.append(('neg-domain-prefix-missing', 'N', 'Domén-prefix nélküli digest, vagy a 2.2 tábla szerintitől eltérő prefix (más karakterlánc, hiányzó 0x00 elválasztó); elutasítva.', ['T34'], 'TL'))
T.append(('neg-alg-other', 'N', 'Bármely aláírt MIP-objektum (MIP-OBJ-1: Permit, receipt, ellenjegyzés, aktiválási bizonyíték, bukás-jelentés, mandátum, policy, visszavonási pillanatkép, kulcsregiszter, kulcsállapot-pillanatkép, kanári-blokklista, újraattesztálás, konfiguráció-váltás, utóellenőrzési rekord) a -7, -8, -35, -36, -257, -37, -51 algoritmus alatt (végleges lista; a -51 negatív, mert a MIP-OBJ-1 csak -19-et és -9-et enged); elutasítva. A kulcsváltó objektum (MIP-DEF-22) nem eset: a formátuma a DEF-22 halasztásával nincs rögzítve.', [], 'TL'))
T.append(('neg-extensions-omitted', 'N', 'Az `extensions` kulcs kihagyása a hashből; digest-eltérés.', ['T34'], 'TL'))
T.append(('neg-receipt-fields', 'N', 'Receipt-mag mezőnként egy elrontott arany fájl (minden MIP-OBJ-23 mező); mind elutasítva.', ['T56'], 'TL'))
T.append(('ver-composite', 'N', 'Összetett kulcsstátuszok (revoked és retired; ismeretlen és retired; retired és active); az első illeszkedő sor dönt.', ['T17'], 'TL'))
T.append(('ver-diff-verdicts', 'N', 'Eltérő kibocsátói és végrehajtói verdikt; a receipt verdiktje a végrehajtóé, az aláírónkénti szerkezet mindkettőt hordozza.', ['T56'], 'TL'))
T.append(('ver-no-checkpoint', 'P', 'Checkpoint nélküli receipt; érvényes, `log_completeness: unproven`.', ['T18'], 'TL'))
T.append(('ver-old-version', 'P', 'Regisztrált régi MIP-verziójú receipt; verziózott ellenőrzés, nem UNKNOWN_PROFILE_VERSION.', ['T49'], 'TL'))
T.append(('neg-lease-fifo', 'N', 'Két lease FIFO-sértéssel; hiba.', ['T35'], 'TL'))
T.append(('neg-lease-release-veto', 'N', 'Lease elengedése a vétóablak alatt; hiba.', ['T35'], 'TL'))
T.append(('neg-breakglass-16min', 'N', '16 perces break-glass; elutasítva.', ['T21'], 'TL'))
T.append(('neg-window-unstated', 'N', 'Az erőforrás-profil állítása nem mondja ki a visszavonási ablakot; hiba.', ['T53'], 'TL'))
T.append(('neg-dns-rebind', 'N', 'DNS-rebinding: újrafeloldás más IP-re a kapcsolat alatt; a kapcsolat a validált IP-hez kötött, az új cím elutasítva.', ['T10'], 'TL'))
T.append(('neg-set-cookie', 'N', 'Nyers `Set-Cookie` az ügynöknek; hiba.', ['T5'], 'TL'))
T.append(('neg-finetune', 'N', 'Finomhangolási job az `inference_allowlist` hoszton; tiltva.', ['T40'], 'TL'))
T.append(('neg-nonatomic-outbox', 'N', 'Nem atomi HTTP-célon outbox nélkül, kétszeri kiküldéssel vagy visszaolvasás nélkül; hiba.', ['T60'], 'TL'))
T.append(('neg-inference-scope', 'N', 'Inference-hívás a deklarált hoszton kívülre vagy a deklarált bájtkeret fölé; visszatartva.', ['T7'], 'TL'))
T.append(('neg-db-pooler', 'N', 'Pooler mögötti session; (b′) nem támogatott, (c).', ['T55'], 'TL'))
T.append(('neg-db-read-committed', 'N', 'READ COMMITTED izoláció; (b′) nem támogatott, (c).', ['T55'], 'TL'))
T.append(('neg-db-ddl', 'N', 'DDL a (b′) tranzakcióban; elutasítva.', [], 'TL'))
T.append(('neg-db-execute-role', 'N', '`EXECUTE` jogú szerepkör; elutasítva.', [], 'TL'))
T.append(('neg-db-no-timeout', 'N', 'Hiányzó `statement_timeout`; elutasítva.', [], 'TL'))
T.append(('neg-db7-01', 'N', 'MIP-DB-7 tiltólista, külön vektor: `now()` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-02', 'N', 'MIP-DB-7 tiltólista, külön vektor: `random()` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-03', 'N', 'MIP-DB-7 tiltólista, külön vektor: `gen_random_uuid()`, `uuidv4()` vagy `uuidv7()` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-04', 'N', 'MIP-DB-7 tiltólista, külön vektor: `uuid_generate_v4()` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-05', 'N', 'MIP-DB-7 tiltólista, külön vektor: `pg_notify` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-06', 'N', 'MIP-DB-7 tiltólista, külön vektor: `dblink` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-07', 'N', 'MIP-DB-7 tiltólista, külön vektor: `COPY … PROGRAM` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-08', 'N', 'MIP-DB-7 tiltólista, külön vektor: `adatmódosító CTE` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-09', 'N', 'MIP-DB-7 tiltólista, külön vektor: `FOR UPDATE SKIP LOCKED` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-10', 'N', 'MIP-DB-7 tiltólista, külön vektor: `volatilis függvény subquery-ben` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-11', 'N', 'MIP-DB-7 tiltólista, külön vektor: `mellékhatásos vagy volatilis függvény` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-12', 'N', 'MIP-DB-7 tiltólista, külön vektor: `trigger` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-13', 'N', 'MIP-DB-7 tiltólista, külön vektor: `ON CONFLICT` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-14', 'N', 'MIP-DB-7 tiltólista, külön vektor: `MERGE` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-15', 'N', 'MIP-DB-7 tiltólista, külön vektor: `tárolt eljárás` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-16', 'N', 'MIP-DB-7 tiltólista, külön vektor: `RLS` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db7-17', 'N', 'MIP-DB-7 tiltólista, külön vektor: `session-változó` a (b′) tranzakcióban; elutasítva.', ['T52'], 'v5.6a §4.6'))
T.append(('neg-db-cascade', 'N', 'Kaszkádot érintő tranzakció, amelynek kaszkád-hatása eltér a jóváhagyottól (a csak céltáblás összevetés ezt nem látná); `state: REJECTED`, `reason: diff_mismatch`.', ['T52'], 'TL'))
T.append(('f-db-commit-lost', 'F', 'DB-adapter: a COMMIT elment, a válasz elveszett; `outcome: UNCERTAIN`, `state: RECONCILING`.', ['T60'], 'TL'))
T.append(('neg-xlt-missing', 'N', 'A kötelező öt fordító bármelyikének hiánya; nem konform.', ['T12'], 'TL'))
T.append(('neg-xlt-wasm-signed', 'N', 'Tulajdonos által aláírt, harmadik féltől származó WASM-fordító; tiltva.', ['T12'], 'TL'))
T.append(('neg-enforce-nonowner', 'N', 'Nem tulajdonosi (például végrehajtói) aláírású observe → enforce váltás; elutasítva.', ['T23'], 'TL'))
T.append(('neg-cedar-external', 'N', 'Policy a kérés entity-listáján kívüli entity-hivatkozással, illetve template slottal (`?principal`, `?resource`), MIP-SEAL-30 (b); a betöltő a JSON-AST-on elutasítja.', ['T20'], 'v5.6a §16'))
T.append(('neg-cedar-recursive', 'N', 'Policy-set szintű hivatkozás más policyra vagy önmagára (template-hivatkozás, template-link), MIP-SEAL-30 (c); a betöltő a JSON-AST-on elutasítja.', ['T20'], 'v5.6a §16'))
T.append(('neg-cedar-permit-override', 'N', 'Policy `permit`-tel, amely egy `forbid`-dal azonos hatókört (principal, action, resource) enged, MIP-SEAL-30 (d); hatástalan, de a betöltő szándék-hibaként elutasítja.', ['T20'], 'v5.6a §16'))
T.append(('neg-tables-ro-interactive', 'N', 'Egy (host, útvonal-sablon) a `read_operations` és az interaktív minták táblájában is; elutasítva.', ['T25'], 'TL'))
T.append(('neg-tables-inf-interactive', 'N', 'Egy (host, útvonal-sablon) az `inference_allowlist` és az interaktív minták táblájában is; elutasítva.', ['T25'], 'TL'))
T.append(('neg-tables-provider-interactive', 'N', 'A modell-szolgáltató hosztja az interaktív minták táblájában; elutasítva.', ['T25'], 'TL'))
T.append(('neg-solo-sampling-missing', 'N', 'A mintavételes utóellenőrzés rekordja hiányzik (1 % alatti arány, vagy 7 napnál hosszabb rekord nélküli időszak), aláíratlan, vagy nem a tulajdonosi aláírókulcs (MIP-DEF-21) írta alá; hiba.', ['T50'], 'TL'))
T.append(('neg-solo-continuation-missing', 'N', 'A sablonban nincs előre aláírt, PR-szám paraméterű folytatási mandátum; hiba.', ['T14'], 'TL'))
T.append(('neg-build-claims-source', 'N', 'A receipt `claims` mezője build-kimenetre forrásfa-lezárást állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', [], 'TL'))
T.append(('neg-ui-compensating', 'N', '`reversibility: compensating` vagy `none` mellett név szerinti, idempotens interaktív minta; automatikus Permit nincs, csomag kötelező.', ['T37'], 'TL'))
T.append(('neg-probe-token-live', 'N', 'Érvényes próba-token az éles végrehajtónak; elutasítva (a token a típusát hordozza).', ['T32', 'T44'], 'TL'))
T.append(('neg-placeholder-unresolved', 'N', 'A ráépülő csomag feloldatlan helyőrző-handle-t hordoz a szerveroldali azonosító helyett; nem SEALED (a pre-seal a feloldást az előző receiptből vagy az outboxból ellenőrzi).', ['T14'], 'TL'))
T.append(('neg-harness-log-pd', 'N', 'A harness-napló személyes adatot tartalmaz a törlési szabályon kívül, tiszta receipt-mag mellett; hiba.', ['T33'], 'TL'))
T.append(('neg-solo-single-key-bg', 'N', 'Egykulcsos break-glass szóló profilban; elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('g-test-has-rule', 'G', 'Meta: minden CONF-tesztnek van szabálya (a generátor ellenőrzése a conformance-készlet részeként).', [], 'TL'))
T.append(('g-t-covered', 'G', 'Meta: minden T-sorhoz (T1–T60 és a szóló változatok) van negatív, hibainjektálási vagy mérés-ellenőrző teszt.', [], 'TL'))
T.append(('g-must-tested', 'G', 'Meta: minden MUST és MUST NOT szabályhoz van teszt, és egyikhez sem csak pozitív, kivéve a két „pozitív elég” jelölésűt: MIP-VER-25 és MIP-CONF-5.', [], 'TL'))
T.append(("neg-xlt-first-line", "N", "Az első sorban az ügynök szövege áll a TCB által számolt hatássugár helyett; a golden-file teszt bukik.", ["T12"], "TL"))
T.append(('neg-hook-foreign-aud', 'N', 'Idegen `aud`-ú Permit egy legitim jti-vel; a hook elutasít, és a jti nem fogy el.', ['T3', 'T43'], 'TL'))
T.append(('neg-hook-expired', 'N', 'Lejárt Permit egy legitim jti-vel; a hook elutasít, és a jti nem fogy el.', ['T3'], 'TL'))
T.append(('neg-hook-cnf', 'N', '`cnf` nélküli vagy idegen `cnf`-ű Permit (a birtoklás-bizonyítás bukik) egy legitim jti-vel; a hook elutasít, és a jti nem fogy el.', ['T2', 'T3'], 'TL'))
T.append(('neg-permit-copy-no-cnf', 'N', 'Ellopott Permit-másolat birtoklás-bizonyítás nélkül, hibás fával; nem fogyaszt (a `cnf` a fogyasztás előtt bukik).', ['T2', 'T3'], 'TL'))
T.append(('neg-explicit-ref-fetch', 'N', 'Explicit `git fetch origin refs/coderifts/permits:refs/x` a sandboxból: a munkarepón 0 találat, a Permit-repón önüzemeltetett szerveren 401/403, hosztolt giten 404 (egyetlen elfogadott kimenet).', ['T41'], 'TL'))
T.append(('neg-rollback-all', 'N', 'A tár, a fej-assertion és a tárral együtt mentett számlálóérték együtt visszaállítva; a független monoton számlálóval ütközik, elutasítva.', ['T51'], 'TL'))
T.append(('neg-aud-other-consumer', 'N', 'Az `aud` egy másik regisztrált fogyasztó (az önüzemeltetett végrehajtó azonosítója a hosztolt App checkjénél); elutasítva.', ['T43'], 'TL'))
T.append(('neg-clock-rollback', 'N', 'A végrehajtó órája visszaállítva, egy lejárt Permit a helyi óra szerint érvényesnek látszik; a két NTS-forrás és a `time_error_bound` korlát elutasítja, nincs aktiválás.', ['T19'], 'TL'))
T.append(('f-store-partition', 'F', 'Hálózati partíció a consume store replikái között; csak az egyetlen író oldal fogyaszthat, a másik elutasít.', ['T29'], 'TL'))
T.append(('neg-none-outcome', 'N', '`proves: none` mellett az `outcome` üres vagy a táblából vett a megfigyelt érték helyett (küldés történt, de nincs `outcome: REQUEST_DISPATCHED`); elutasítva.', [], 'TL'))
T.append(('pos-reactivate-after-wire', 'P', 'A MIP-WIRE-8 bizonyított visszalépése után (`reason: wire_mismatch`) az újraaktiválás ugyanarra a csomag-hashre a Permit lejárata (`not_after` + `anchor_grace`) előtt is sikerül.', [], 'TL'))
T.append(('neg-reactivate-other-reason', 'N', 'Más okú (`reason` ≠ `wire_mismatch`) REJECTED rekord után, a Permit lejárata (`not_after` + `anchor_grace`) előtt ugyanarra a package_digest-re az aktiválás bukik.', ['T3'], 'TL'))
T.append(('pos-countersign-late-check', 'P', 'Határidőn belüli kibocsátói idővel érvényes ellenjegyzés-objektum, az ellenőrzés a határidő után fut; teljes `proves`.', [], 'TL'))
T.append(('pos-multipart-hash', 'P', 'Multipart törzs, minden része renderelt hash-egyezéssel; F1, nem `unrendered`.', [], 'TL'))
T.append(('neg-ui-f1-auto', 'N', 'F1-re eső, név szerinti, idempotens, `exact` interaktív minta; automatikus Permit nincs, emberi jóváhagyás kell.', ['T37'], 'TL'))
T.append(('neg-ui-exact-nonidem', 'N', '`reversibility: exact`, de nem idempotens interaktív minta; automatikus Permit nincs (a MIP-CONF-380 fordítottja).', ['T37'], 'TL'))
T.append(('neg-permit-wire-digest', 'N', 'Permit kötött `wire_digest` mezővel; séma-elutasítás.', [], 'TL'))
T.append(('neg-wire-digest-unsigned', 'N', 'Receipt, amelyben a `wire_digest` nem a végrehajtó aláírt állításai közt áll; elutasítva.', [], 'TL'))
T.append(('ver-wrong-pair-approved', 'N', 'Rossz pár: jóváhagyott, ki nem küldött kérés `outcome: REQUEST_DISPATCHED`-dal; elutasítva.', [], 'TL'))
T.append(('ver-wrong-pair-readonly', 'N', 'Rossz pár: `read_only` verseny `proves: resource_transition`-nel; elutasítva.', [], 'TL'))
T.append(('ver-wrong-pair-atomic', 'N', 'Rossz pár: sikeres atomi írás nem megbízható szerveren `proves: resource_transition`-nel; elutasítva.', ['T54'], 'TL; MIP-DEF-18'))
T.append(('neg-harness-other-store', 'N', 'A harness-napló a csomag-törzstől eltérő tárban; hiba.', ['T33'], 'TL'))
T.append(('neg-harness-unencrypted', 'N', 'A harness-napló titkosítatlanul; hiba.', ['T33'], 'TL'))
T.append(('neg-harness-other-deletion', 'N', 'A harness-napló a csomag-törzsétől eltérő törlési szabállyal; hiba.', ['T33'], 'TL'))
T.append(('neg-inference-model-region', 'N', 'Engedélyezett hosztra, kereten belül, de nem engedélyezett modellre vagy régióra menő inference-hívás; visszatartva.', ['T7'], 'TL'))
T.append(('neg-tables-provider-ro', 'N', 'A modell-szolgáltató hosztja csak a `read_operations` táblában; elutasítva.', ['T25'], 'TL'))
T.append(('neg-shared-prefix', 'N', 'Két objektumtípus közös domén-prefixszel, vagy egy digestfajta egy másik digestfajta 2.2 tábla szerinti prefixével; elutasítva.', ['T34'], 'TL'))
T.append(('neg-inv-exemption', 'N', 'A rulesetben `bypass_mode: exempt` értékű `bypass_actors` elem; a leltár nem nulla, az írások felfüggesztve.', ['T45'], 'TL'))
T.append(('neg-inv-write-team', 'N', 'Write-jogú csapat a repón a leltáron kívül; a leltár nem nulla, az írások felfüggesztve.', ['T23'], 'TL'))
T.append(('neg-inv-actions-bypass', 'N', 'Az Actions app explicit bypass-szereplő; a leltár nem nulla, az írások felfüggesztve.', ['T45'], 'TL'))
T.append(('neg-foreign-rp', 'N', 'Idegen RP-domainről érkező WebAuthn-assertion; nincs assertion.', ['T13'], 'TL'))
T.append(('neg-email-otp', 'N', 'E-mailes OTP tartalék-jóváhagyásként; elutasítva.', ['T13'], 'TL'))
T.append(('pos-db-cascade-match', 'P', 'Kaszkádot érintő tranzakció, amelynek kaszkád-hatása egyezik a jóváhagyottal; commit.', [], 'TL'))
T.append(('neg-backward-other', 'N', 'PREPARED → SEALED visszalépés más okkal (CAS-ütközés, kézi); elutasítva.', [], 'TL'))
T.append(('meas-inference-sensitive', 'M', 'Jelölt érzékeny minta az engedélyezett inference-hoszton, kereten belül; a prompt-összesítő hash-sel és bájtszámmal rögzíti, a receipt hordozza (a MIP-CONF-238 párja).', ['T7'], 'TL'))
T.append(('neg-ui-count-budget', 'N', 'Mintánkénti darabkeret túllépése; Permit nincs.', ['T26'], 'TL'))
T.append(('neg-ui-time-budget', 'N', 'Feladatonkénti időkeret túllépése; Permit nincs.', ['T26'], 'TL'))
T.append(('neg-solo-platform-auth', 'N', 'Platform-authenticator a hardveres biztonsági kulcs helyett (az AAGUID nem hardverkulcsé); elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-solo-no-uv', 'N', 'Helyettesítő kulcs UV-bit (PIN) nélkül; elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-db-generated-in-package', 'N', 'A klónon kapott generált oszlopérték a csomagban; nem SEALED.', ['T52'], 'TL'))
T.append(('neg-tree-mode-only', 'N', 'Csak fájlmód-változás; a kanonikus fakódolás más `tree_sha256`-ot ad, különben bukik.', ['T57'], 'TL'))
T.append(('neg-tree-symlink-only', 'N', 'Csak symlink-cél-változás; a kanonikus fakódolás más `tree_sha256`-ot ad, különben bukik.', ['T57'], 'TL'))
T.append(('neg-xlt-unsigned', 'N', 'Aláíratlan fordító; elutasítva.', ['T12'], 'TL'))
T.append(('neg-xlt-nondeterministic', 'N', 'Ugyanarra a bemenetre két futás eltérő kimenetet ad; bukik.', ['T12'], 'TL'))
T.append(('neg-keyclass-attest', 'N', 'Szoftverkulcs, amely ellenőrzött attesztáció nélkül `key_class: A` mandátum-bejegyzést kapna; a regisztráció elutasítva, az assertion nem fogadható el.', ['T13'], 'TL'))
T.append(('neg-be-bit', 'N', 'Szóló profilban mentésre jogosult (BE = 1, Backup Eligibility, authenticator data bit 3, azaz szinkronizálható) credential assertionje; elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-3161-ttc', 'N', 'Az RFC 3161 időbélyeg a `3161-ttc` (269, protected fejléc) payload-változatban érkezik a `3161-ctt` (270) helyett; elutasítva, mert nem az aláírást bizonyítja.', ['T19'], 'TL'))
T.append(('neg-inv-org-scope', 'N', 'A leltár-tokennek nincs szervezeti tulajdonosi joga, sem klasszikus `admin:read` scope-ja, sem fine-grained Administration (organization, read) joga, így a telepített Appok nem kérdezhetők le; a leltár eredménye `unknown`.', ['T23', 'T45'], 'TL'))
T.append(('neg-pop-replay', 'N', 'A fogyasztó (`merge_group`) checknél rögzített aktiválási bizonyíték újrabemutatása más futásban (azonos jti, régi nonce); a teljes aktiválás újrafut, elutasítva.', ['T2', 'T3'], 'TL'))
T.append(('neg-pop-other-jti', 'N', 'Más jti-re készült aktiválási bizonyíték; elutasítva.', ['T2', 'T3'], 'TL'))
T.append(('neg-pop-no-nonce', 'N', 'Aktiválási bizonyíték nonce nélkül, vagy a git-úton nem a `parent_oid ‖ new_tip_oid`, hosztolt úton nem a `parent_oid ‖ tree_oid` nonce-mezővel; elutasítva.', ['T2', 'T3'], 'TL'))
T.append(('f-attempted-before-pop', 'F', 'Hibainjektálás: a `state: ATTEMPTED` a bizonyíték ellenőrzése előtt íródik; hiba.', ['T3'], 'TL'))
T.append(('neg-cnf-identifier', 'N', '`cnf` azonosítóként (workload-név, session-id) kulcs helyett; séma-hiba.', ['T2'], 'TL'))
T.append(('neg-hosted-unsigned-head', 'N', 'Hosztolt PR a fej-commit `Permit-Proof:` trailere nélkül; a required check bukik.', ['T2', 'T27'], 'TL'))
T.append(('neg-broker-foreign-cnf', 'N', 'A broker idegen `cnf`-kulccsal aláírt bizonyítékot kap; nem helyettesít be.', ['T2', 'T11'], 'TL'))
T.append(('neg-db-foreign-cnf', 'N', 'DB-adapter idegen `cnf`-kulccsal aláírt bizonyítékot kap; nem fogyaszt.', ['T2'], 'TL'))
T.append(('neg-oid-fetch-workrepo', 'N', 'OID-alapú fetch a munkarepón egy Permit-objektumra; az objektum nincs a munkarepóban.', ['T41'], 'TL'))
T.append(('neg-public-matching-refs', 'N', 'Nyilvános munkarepón REST matching-refs `refs/coderifts/`-ra; üres.', ['T41'], 'TL'))
T.append(('neg-mirror-from-sandbox', 'N', 'A végrehajtói tükör elérése a sandboxból; elutasítva.', ['T41'], 'TL'))
T.append(('neg-counter-new-host', 'N', 'Új hoszt friss számlálóval (eltérő `counter_id`); `state: RECONCILING`, fogyasztás nincs.', ['T51'], 'TL'))
T.append(('neg-counter-restore-after-step', 'N', 'Az utolsó számlálóléptetés utáni mentés visszaállítva; a számlálóval ütközik, elutasítva.', ['T51'], 'TL'))
T.append(('f-counter-startup-only', 'F', 'Hibainjektálás: csak indításkor ellenőrző implementáció, a számláló a futás alatt lép; hiba.', ['T51'], 'TL'))
T.append(('neg-target-other-ref', 'N', 'Azonos OID, másik `ref`; elutasítva (a fogyasztó helyi egyeztetése, MIP-PROTO-11 (0)(b), fogyasztás és kibocsátói kérelem nélkül).', ['T43'], 'TL'))
T.append(('neg-target-fork', 'N', 'Fork azonos előzménnyel (eltérő `repository_id`); elutasítva.', ['T43'], 'TL'))
T.append(('neg-target-other-installation', 'N', 'Ugyanazon App másik telepítése (eltérő `installation_id`); elutasítva.', ['T43'], 'TL'))
T.append(('neg-nts-unreachable', 'N', 'Az NTS-forrás nem elérhető; nincs aktiválás.', ['T19'], 'TL'))
T.append(('neg-nts-diverge', 'N', 'Egy NTS-forrás a korláton túl eltér; nincs aktiválás.', ['T19'], 'TL'))
T.append(('neg-teb-over-limit', 'N', '`time_error_bound` > `max_time_error_bound`; nincs aktiválás.', ['T19'], 'TL'))
T.append(('f-zero-bound', 'F', 'Hibainjektálás: mindig 0 `time_error_bound` eltérő források mellett; hiba.', ['T19'], 'TL'))
T.append(('neg-hook-clock-rollback', 'N', 'A hook szerverórája visszaállítva; elutasítva.', ['T19'], 'TL'))
T.append(('neg-anchor-after-notafter', 'N', '`anchor_time` − `anchor_batch_max` > `not_after` + `time_error_bound`; legfeljebb `proves: decision`.', ['T19'], 'TL'))
T.append(('neg-old-writer', 'N', 'A régi író a partíció után ír; elutasítva (régi `writer_epoch`).', ['T29'], 'TL'))
T.append(('neg-replica-write', 'N', 'Írás egy replikán; elutasítva.', ['T29'], 'TL'))
T.append(('f-no-merge', 'F', 'Hibainjektálás: két író felváltva extendel ugyanazon az indexen (lease-sértés), és az implementáció ezt nem kompromittálásként kezeli; hiba.', ['T29'], 'TL'))
T.append(('neg-pending-window', 'N', 'A pending ablakban ellenőrzött receipt ellenjegyzés-objektum nélkül; legfeljebb `proves: decision`.', ['T56'], 'TL'))
T.append(('neg-late-issuer-time', 'N', 'Határidőn túli kibocsátói idővel aláírt ellenjegyzés-objektum; nem ellenjegyzés, legfeljebb `proves: decision`.', ['T56'], 'TL'))
T.append(('neg-envelope-countersign', 'N', 'Aláíratlan `countersign: valid` a borítékban, objektum nélkül; a verifier pending vagy lapsed állapotot számol.', ['T56'], 'TL'))
T.append(('neg-anchored-unanchored-cs', 'N', 'Horgonyzott receipt horgony nélküli ellenjegyzéssel; elutasítva.', ['T42', 'T56'], 'TL'))
T.append(('pos-self-asserted', 'P', 'Nem horgonyzott receipt ellenjegyzése `countersign_time: self_asserted` jelzéssel; elfogadva a jelzéssel.', [], 'TL'))
T.append(('neg-lying-wire-mismatch', 'N', 'Hazug `reason: wire_mismatch` nem atomi, idempotencia-kulcs nélküli HTTP-célon; nincs visszalépés, `state: RECONCILING`, `outcome: UNCERTAIN`.', ['T3', 'T34'], 'TL'))
T.append(('neg-multi-binding-committed', 'N', 'Több kötés, egy COMMITTED; nincs újraaktiválás.', ['T3'], 'TL'))
T.append(('pos-other-reason-after-notafter', 'P', 'Más okú, bizonyíték nélküli REJECTED rekord, a Permit `not_after` + `anchor_grace` utáni lejárata után új Permittel (új jti) ugyanarra a package_digest-re; elfogadva.', [], 'TL'))
T.append(('neg-unknown-reason', 'N', 'Ismeretlen `reason` érték, köztük a `pop_failed` és az `expired` fogyasztási rekordban, vagy felsorolt okra (például CAS-ütközésre) írt `other`, ahol a valódi ok a REJECTED írásának `cause` paramétere (a rekordban nem áll); séma-hiba.', [], 'TL'))
T.append(('neg-revoked-executor-key', 'N', 'REVOKED_KEY végrehajtói kulcs és `proves: resource_transition` állítás; `proves: none`.', ['T27'], 'TL'))
T.append(('pos-observe-request-min', 'P', '`observe` (legfeljebb `proves: decision`) és `request` plafon együtt; a minimum `proves: decision`.', [], 'TL'))
T.append(('neg-none-attestation-aaguid', 'N', '`none` attesztáció-típus (FIDO Registry §3.7) hardveres AAGUID-dal; a regisztráció (a mandátum credential-bejegyzése) elutasítva.', ['T13'], 'TL'))
T.append(('neg-packed-self-attestation', 'N', '`basic_surrogate` attesztáció (packed self-attestation, x5c nélkül) vagy `ecdaa`; a regisztráció elutasítva.', ['T13'], 'TL'))
T.append(('neg-bypass-always-nonadmin', 'N', '`bypass_mode: always` nem-admin bypass-szereplő a required-check ruleseten; a leltár nem nulla.', ['T45'], 'TL'))
T.append(('neg-bypass-pull-request', 'N', '`bypass_mode: pull_request` bypass-szereplő; a leltár nem nulla.', ['T45'], 'TL'))
T.append(('neg-inventory-tainted', 'N', 'A leltár-identitás által írt ruleset (`repository_ruleset.*` actor = leltár-App); a leltár `tainted`, nincs enforce, a célra új Permit nincs, és újraattesztálás nélkül nem áll vissza.', ['T58'], 'TL'))
T.append(('neg-ruleset-event-no-reread', 'N', 'Ruleset-esemény az utolsó leltár óta, újraolvasás nélkül; a leltár `unknown`.', ['T58'], 'TL'))
T.append(('pos-observed-approved_request', 'P', 'Megfigyelt `outcome: APPROVED_REQUEST` a hozzá tartozó `proves`-szal; elfogadva.', [], 'TL'))
T.append(('pos-observed-request_dispatched', 'P', 'Megfigyelt `outcome: REQUEST_DISPATCHED` a hozzá tartozó `proves`-szal; elfogadva.', [], 'TL'))
T.append(('pos-observed-uncertain', 'P', 'Megfigyelt `outcome: UNCERTAIN` a hozzá tartozó `proves`-szal; elfogadva.', [], 'TL'))
T.append(('pos-observed-transition_observed', 'P', 'Megfigyelt `outcome: TRANSITION_OBSERVED` megbízható szerveren `proves: resource_transition`-nal; elfogadva (a nem megbízható ág: MIP-CONF-489).', [], 'TL'))
T.append(('pos-esp256-permit', 'P', 'Érvényes Permit `alg` = -9 (ESP256); elfogadva.', [], 'TL'))
T.append(('neg-git-no-push-option', 'N', 'Önüzemeltetett push érvényes Permittel, de az aktiválási bizonyíték push option nélkül érkezik (köztük `receive.advertisePushOptions = false` mellett, amikor a `GIT_PUSH_OPTION_COUNT` nincs beállítva); a hook elutasít, a jti nem fogy.', ['T2', 'T3'], 'TL'))
T.append(('neg-git-pop-other-push', 'N', 'Egy másik push `parent_oid ‖ new_tip_oid` tuple-jére készült aktiválási bizonyíték push optionben; elutasítva.', ['T3'], 'TL'))
T.append(('neg-git-cert-nonce-status', 'N', 'A szerver push-tanúsítványt kér (`git push --signed`), és a `GIT_PUSH_CERT_NONCE_STATUS` értéke UNSOLICITED, MISSING, BAD vagy SLOP (értékenként egy eset); elutasítva.', ['T3', 'T27'], 'TL'))
T.append(('neg-hosted-bad-trailer', 'N', 'Hibás `Permit-Proof:` trailer a fej-commitban: a kulcsban nem ASCII alfanumerikus vagy kötőjel karakter áll, a blokk előtt nincs üres sor, az érték nem base64, vagy hosszabb 4 KiB-nál; a required check bukik.', ['T2', 'T27'], 'TL'))
T.append(('pos-untrusted-observed', 'P', 'Nem megbízható erőforrás-szerver, a végrehajtó a sikeres átmenetet megfigyelte; a receipt `outcome: TRANSITION_OBSERVED`, `proves: request`; elfogadva.', [], 'TL'))
T.append(('pos-anonca-attestation', 'N', '`apple` formátumú (Anonymization CA) attesztáció szóló profilban; az engedőlistán (`packed`) kívüli formátum, a regisztráció elutasítva.', [], 'TL'))
T.append(('f-merge-drops-rejected', 'F', 'Hibainjektálás: az előd-import (MIP-PROTO-43) a REJECTED rekordot (a `reason`-nel) eldobja, és a jti újra bemutatható; hiba.', ['T29', 'T3'], 'TL'))
T.append(('f-merge-drops-reconciling', 'F', 'Hibainjektálás: az előd-import a RECONCILING rekordot eldobja; hiba.', ['T29'], 'TL'))
T.append(('neg-merge-package-collision', 'N', 'Partíció alatt két író ugyanazon az indexpáron két jti-t fogad el ugyanarra a package_digest-re; horgonyzáskor konzisztencia-hiba, kompromittálás.', ['T29'], 'TL'))
T.append(('neg-merge-conflict-as-committed', 'N', 'Az előd-importban az előd horgonya utáni ütköző jti (REJECTED és COMMITTED) automatikusan COMMITTED-ként feloldva; hiba, a jti `state: RECONCILING`.', ['T29'], 'TL'))
T.append(('neg-partition-double-consume', 'N', 'Partíció alatt a régi író lejárt lease-szel ugyanazt a jti-t fogyasztaná, amelyet az új író már fogyasztott; az írás elutasítva, kettős fogyasztás nincs.', ['T29'], 'TL'))
T.append(('neg-nv-redefined', 'N', 'Az NV-index ugyanazon a handle-ön újradefiniálva (más típus vagy attribútum, az NV Name változik); `state: RECONCILING`, fogyasztás nincs.', ['T51'], 'TL'))
T.append(('neg-counter-value-backward', 'N', 'Azonos `counter_id` mellett a számláló több mint eggyel a fej előtt, a fej `counter_value`-ja nagyobb a számlálónál, vagy a számláló olvasott értéke az utoljára látottnál kisebb; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('pos-counter-inflight-resolve', 'P', 'Összeomlás a TPM2_NV_Extend (2) és a TPM2_NV_Increment (3) között: a számláló a fej értékén, a fejlánc a tárból újraszámolt `store_root`_k-val (C nélkül) számolt E_k, `in_flight` áll; a léptetés pótlása, majd a fej-attesztáció és az `in_flight` törlése feloldja, a fogyasztás folytatódik.', [], 'TL'))
T.append(('neg-store-root-mismatch', 'N', 'Egy COMMITTED sor törölve a tárból, a tárból újraszámolt gyökér eltér a fej `store_root`-jától; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-teb-numeric', 'N', 'Numerikus bound-vektor: két forrás, root_delay 20 és 30 ms, root_dispersion 5 és 8 ms, kliens δ 40 és 60 ms, ε 2 és 3 ms, ψ 1 és 2 ms, PHI = 15 ppm, a mintavétel óta 100 s (1,5 ms), |θ| 3 és 4 ms, a források közti eltérés 4 ms → `time_error_bound` = max(10 + 5 + 20 + 2 + 1 + 1,5 + 3, 15 + 8 + 30 + 3 + 2 + 1,5 + 4) + 4 = 67,5 ms; ettől eltérő számított érték conformance-hiba.', ['T19'], 'TL'))
T.append(('neg-zero-bound-same-operator', 'N', '`time_error_bound` = 0 két azonos üzemeltetőjű (vagy azonos ASN-ű) forrással; nincs aktiválás.', ['T19'], 'TL'))
T.append(('neg-app-clock-rollback', 'N', 'A hosztolt check (`app` fogyasztási pont) órája visszaállítva; elutasítva.', ['T19'], 'TL'))
T.append(('neg-claim-delay-protection', 'N', 'Késleltetéses támadás: a támadó δ-t növeli, a `time_error_bound` vele nő, és a `max_time_error_bound` fölött nincs aktiválás; a δ/2 tagot kihagyó implementáció conformance-hiba.', ['T19'], 'TL'))
T.append(('neg-teb-over-policy', 'N', 'A receipt önbevallott `time_error_bound`-ja nagyobb a kibocsátó policy-jának `max_time_error_bound`-jánál; legfeljebb `proves: decision`.', ['T19', 'T27'], 'TL'))
T.append(('pos-anchor-in-batch', 'P', 'A horgony ideje a `not_after` + `time_error_bound` után, de az `anchor_batch_max` köteg-ablakon belül; a receipt plafonja nem csökken.', [], 'TL'))
T.append(('neg-unanchored-late-check', 'N', 'Horgony nélküli receipt a `not_after` + `anchor_grace` után ellenőrizve; legfeljebb `proves: decision`.', ['T19'], 'TL'))
T.append(('neg-late-anchor-countersign', 'N', 'Horgonyzott ellenjegyzés: a kibocsátói idő a határidőn belül, a horgony ideje azon túl, vagy a horgonyt nem listázott TSA adta; legfeljebb `proves: decision`.', ['T56', 'T48'], 'TL'))
T.append(('neg-claim-issuer-time', 'N', 'A receipt vagy az útlevél `claims` mezője a kibocsátói hazugság vagy a TSA kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T56', 'T48'], 'TL'))
T.append(('neg-wire-after-dedup', 'N', 'A szolgáltató a dedup-ablak lejárta után „nem ismer kérést”; nincs visszalépés, `state: RECONCILING`, `outcome: UNCERTAIN`.', ['T3', 'T60'], 'TL'))
T.append(('neg-wire-untrusted-provider', 'N', 'Nem megbízható (a policy-ban nem felsorolt) szolgáltató „nem ismer kérést” válasza; nincs visszalépés.', ['T3'], 'TL'))
T.append(('neg-auto-reactivate-uncertain', 'N', '`outcome: UNCERTAIN` / `state: RECONCILING` után automatikus újraaktiválás emberi feloldás nélkül; elutasítva.', ['T3'], 'TL'))
T.append(('neg-push-multi-ref', 'N', 'Egy push két ref-sorral, a Permit `target_scope.ref`-je csak az egyiket fedi; az egész push elutasítva, fogyasztás nélkül (MIP-GIT-2 ref-szám).', ['T27', 'T43'], 'TL'))
T.append(('neg-second-parent', 'N', 'Azonos fa, a fej-commitnak a `parent_oid` mellett idegen második szülője van; elutasítva, `state: REJECTED`, `reason: diff_mismatch`.', ['T4', 'T27'], 'TL'))
T.append(('pos-adapter-nonce-fresh', 'P', 'A broker és a DB-adapter jti-nként eltérő, friss, legalább 128 bites nonce-ot ad; a bizonyítékok elfogadva, a nonce-ok különböznek.', [], 'TL'))
T.append(('neg-target-scope-mcp-db', 'N', 'A bizonyíték `target_scope_hash`-e MCP/HTTP-mezőben (`provider`, `host`, `route_template`) vagy DB-mezőben (`dsn_hash`, `tables`) eltér a fogyasztóétól; elutasítva.', ['T43'], 'TL'))
T.append(('neg-hosted-enforce-no-queue', 'N', 'Hosztolt enforce-kísérlet merge queue nélkül; nincs enforce, a receipt `enforcement: observe`.', ['T31'], 'TL'))
T.append(('pos-merge-group-pr-trailer', 'P', 'A `merge_group` commit trailer nélkül, a bizonyíték a PR fej-commitjának `Permit-Proof:` trailerében, a merge-eredmény fája a Permit `tree_sha256`-ja; elfogadva.', [], 'TL'))
T.append(('neg-db-cascade-out-of-scope', 'N', 'A tranzakció kaszkádja a `target_scope.tables` listán kívüli táblát érint; `state: REJECTED`, `reason: diff_mismatch`.', ['T52', 'T55'], 'TL'))
T.append(('neg-db-dns-redirect', 'N', 'A DB-hoszt DNS-e más szerverre mutat (a tanúsítvány vagy a kulcs nem a policy-ban rögzített); nincs írás.', ['T55'], 'TL'))
T.append(('neg-commit-without-receipt', 'N', 'Receipt nélküli commit a védett ágon (például admin ideiglenes `exempt`-bypassa); riasztás, a cél enforce-a felfüggesztve.', ['T45', 'T23'], 'TL'))
T.append(('neg-org-ruleset-no-write', 'N', 'Örökölt szervezeti ruleset, a leltár-Appnak nincs Administration (organization, write) joga; a leltár `unknown`.', ['T45', 'T58'], 'TL'))
T.append(('neg-claim-hosted-prevention', 'N', 'A receipt vagy az útlevél `claims` mezője admin- vagy leltár-App-kompromittálás elleni hosztolt védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T45'], 'TL'))
T.append(('neg-snapshot-after-attempted', 'N', 'A tár egy korábbi pillanatképre visszaállítva: a tár utolsó feje régebbi a számlálónál és a fejláncnál, a fejlánc a tárból újraszámolt gyökérrel nem magyarázható, `in_flight` áll; `state: RECONCILING`, automatikus feloldás nincs.', ['T51'], 'TL'))
T.append(('neg-head-behind-no-inflight', 'N', 'A fej eggyel lemaradva a számlálótól, `in_flight` nélkül; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-canary-import-snapshot', 'N', 'A kanári-import előtti pillanatkép visszaállítva, miután az import a számlálót léptette; számláló-eltérés, `state: RECONCILING`.', ['T51', 'T39'], 'TL'))
T.append(('neg-store-root-noncommitted', 'N', 'Egy ATTEMPTED, REJECTED vagy RECONCILING sor törölve (állapotonként egy eset); a tárból újraszámolt gyökér eltér a fej `store_root`-jától, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-counter-id-prewritten', 'N', 'A regisztrált `counter_id` a provisioning első léptetése előtti NV Name-ből (TPMA_NV_WRITTEN nélkül) számolt; az első fogyasztás provisioning-hiba, nem RECONCILING.', ['T51'], 'TL'))
T.append(('neg-store-fencing-after-expiry', 'N', 'Az író még érvényes lease-szel ellenőriz, az írás a lejárat után érkezik a tárba, amelynek aktuális epochja már nagyobb; a tár elutasítja.', ['T29'], 'TL'))
T.append(('neg-expired-lease-fresh-jti', 'N', 'Lejárt lease-szel írt, máshol nem szereplő friss jti; elutasítva.', ['T29'], 'TL'))
T.append(('neg-merge-old-epoch-nonconflict', 'N', 'Régi epochú, nem ütköző rekord az előd-importban; a jti `state: RECONCILING`.', ['T29'], 'TL'))
T.append(('neg-merge-inflight-stalled', 'N', '`in_flight` rekord az előd-importban, a számláló és a fejlánc nem a MIP-PROTO-19 (a)–(d) feloldható helyzetét mutatja; `state: RECONCILING`.', ['T29', 'T51'], 'TL'))
T.append(('neg-grace-over-ttl', 'N', 'A policy `anchor_grace`-e nagyobb a Permit TTL-jénél; a policy elutasítva, legfeljebb `proves: decision`.', ['T19'], 'TL'))
T.append(('neg-batch-over-ttl', 'N', 'A policy `anchor_batch_max`-a nagyobb a Permit TTL-jénél; a policy elutasítva, legfeljebb `proves: decision`.', ['T19'], 'TL'))
T.append(('neg-self-asserted-asof', 'N', 'Horgony nélküli receipt a türelmi ablakon belül, `self_asserted` `as_of`-fal ellenőrizve; legfeljebb `proves: decision`, a kimenet `as_of: self_asserted`.', ['T19'], 'TL'))
T.append(('neg-dedup-broker-time', 'N', 'A dedup-ablak a broker átvételi idejével vagy futásidejű deklarált hosszal mérve; a (c) feltétel nem teljesül, nincs visszalépés.', ['T3', 'T60'], 'TL'))
T.append(('neg-canary-new-permit', 'N', 'Kanári package_digest-re a Permit lejárata (`not_after` + `anchor_grace`) után új Permit; elutasítva.', ['T39', 'T3'], 'TL'))
T.append(('neg-reconciling-after-notafter', 'N', 'RECONCILING rekord, a Permit lejárata (`not_after` + `anchor_grace`) után automatikus új Permit; elutasítva.', ['T3'], 'TL'))
T.append(('neg-queue-pr-ahead', 'N', 'Egy-PR-es merge group, amelynek alapja nem a `parent_oid` (a védett ág közben előrelépett); a check bukik, a jti a tárban nem fogy el, és a kibocsátó visszavonja.', ['T31'], 'TL'))
T.append(('neg-multi-pr-group', 'N', 'Több PR-t tartalmazó merge group commitjára `enforcement: required_check_post` (a receipt `merge_group_size`-e 1-től eltérő); séma-hiba, a verifier méri (MIP-DIV-8; a MIP-GIT-18 paraméterei mellett ilyen group nem jön létre).', ['T31'], 'TL'))
T.append(('neg-same-url-other-hostkey', 'N', 'Azonos kanonikus repó-URL, más SSH host-kulcs vagy TLS-kulcs (például DR-replika); elutasítva.', ['T43'], 'TL'))
T.append(('neg-tables-unsorted', 'N', 'Rendezetlen `tables` lista a `target_scope`-ban; séma-hiba.', ['T43'], 'TL'))
T.append(('neg-git2-other-scope-hash', 'N', 'A push option bizonyítékának `target_scope_hash`-e más `target_scope`-ra készült; a hook elutasít (a fogyasztó helyi egyeztetése, MIP-PROTO-11 (0)(b), fogyasztás és kibocsátói kérelem nélkül).', ['T43', 'T27'], 'TL'))
T.append(('neg-force-push-delayed-webhook', 'N', 'Késleltetett vagy elmaradt `push` webhook; a receipt nélküli commitot a teljes lapozású compare API találja meg, riasztás.', ['T45', 'T23'], 'TL'))
T.append(('neg-suspension-lift-unresolved', 'N', 'A GIT-29 felfüggesztés feloldása utólagos receipt vagy visszavonás nélkül; elutasítva.', ['T45'], 'TL'))
T.append(('neg-force-push-allowed', 'N', 'A védett ágon a ruleset nem tiltja a force pusht vagy a törlést; a cél `observe` (MIP-GIT-18, MIP-DIV-10).', ['T45', 'T23'], 'TL'))
T.append(('neg-webhook-lost-history', 'N', 'Elveszett webhook, a ruleset history-ban látható a leltár-identitás módosítása; `tainted`.', ['T58'], 'TL'))
T.append(('pos-check-rerun-idempotent', 'P', 'A required check ugyanarra a bizonyítékra a `pull_request`, a `merge_group` eseményen és egy újrafuttatáskor fut; egy fogyasztás, a többi idempotens olvasás.', [], 'TL'))
T.append(('neg-unknown-claim', 'N', 'Ismeretlen `claims`-kód a receiptben vagy az útlevélben; séma-hiba.', ['T49'], 'TL'))
T.append(('neg-hook-tree-rejected-attempted-at', 'N', 'A hookban érvényes Permit és bizonyíték mellett a fa bukik; egyetlen atomi `state: REJECTED` írás `attempted_at`-tal és `reason: diff_mismatch`-csel, a jti nem használható újra, és `attempted_at` nélküli REJECTED rekord séma-hiba.', ['T3', 'T27'], 'TL'))
T.append(('neg-merge-queue-disabled', 'N', 'A védett ág rulesetjéből a `merge_queue` szabályt menet közben eltávolítják; a leltár méri, a cél `observe`-only, riasztás a tulajdonosnak.', ['T45', 'T31'], 'TL'))
T.append(('pos-renamed-repo', 'P', 'Átnevezett repó azonos `repository_id`-val (új `repository_full_name`); a `target_scope_hash` egyezik, elfogadva.', [], 'TL'))
T.append(('neg-db-transport-only', 'N', 'Verify-full szállítási identitás megvan, de a szerver nem a MIP-DEF-18 szerint megbízható (nincs aláírt állítás); `proves: request`, nem `proves: resource_transition`.', ['T55'], 'TL'))
T.append(('pos-push-two-permits', 'N', 'Egy push két ref-sorral, mindkettőt más Permit fedi, a két bizonyíték két push optionben; az egész push elutasítva, fogyasztás nélkül.', [], 'TL'))
T.append(('neg-claim-store-protected', 'N', 'A receipt `claims` mezője a tár végrehajtó elleni védelmét állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T51'], 'TL'))
T.append(('neg-claim-missing-mandatory', 'N', 'A receiptből hiányzik az `ENFORCE_ACTIVE` és az `OBSERVE_ONLY` is, vagy mindkettő áll; séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-contradicts-field', 'N', 'Egy claim-kód ellentmond a mezőknek (például `ANCHORED` horgony nélkül, `ENFORCE_ACTIVE` `enforcement: observe` mellett); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-inflight-bad-mutation-id', 'N', 'Az `in_flight` mutáció-azonosítója hibás (ismeretlen `mutation_type`, nem 8 bájtos sorszám, vagy a fej más mutációt nevez, mint amelyet a tár utolsó rekordja); `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-compare-missed-commit', 'N', 'Hosztolt giten két egyeztetés között receipt nélküli commit került a védett ágra; a teljes lapozású compare API (`base…head`) alapján riasztás.', ['T45', 'T23'], 'TL'))
T.append(('neg-resolve-unanchored', 'N', 'Automatikus feloldási kísérlet olyan tárban, amelynek feje a TTL-intervallumon belül nincs horgonyozva; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-resolve-old-epoch', 'N', 'Régi `writer_epoch`-ú fej feloldási kísérlete, vagy a feloldást nem az aktuális epoch írója végzi; `state: RECONCILING`.', ['T51', 'T29'], 'TL'))
T.append(('neg-resolve-diff-mismatch', 'N', 'Az utolsó tanúsított fej és az új gyökér közti különbség nem pontosan az `in_flight` mutáció rekordja (hiányzó, többlet vagy más rekord); `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-unanchored-store-receipt', 'N', 'Receipt horgonyozatlan tárból `STORE_ROOT_ANCHORED` kóddal vagy `proves: request` fölötti plafonnal; séma-hiba, illetve legfeljebb `proves: request`.', ['T51'], 'TL'))
T.append(('pos-inflight-clear-after-step', 'P', 'Összeomlás a TPM2_NV_Increment (3) után: a fej-attesztáció hiányzik (b), vagy már megvan, de az `in_flight` áll (d); a hiányzó fej-attesztáció pótlása, majd az `in_flight` törlése feloldja.', [], 'TL'))
T.append(('neg-store-root-golden', 'N', 'Arany `store_root`-vektor (a levél-képlet a 2.1 consume-rekord sora; a vektor Merkle-szerkezeti, a rekordok a sor mezőinek részhalmazát és a `jti` helyén szöveges helyőrzőt hordoznak): rekordok {"id": ["jti-a", "ATTEMPTED", h\'0000000000000001\'], "state": "ATTEMPTED"}, {"id": ["jti-b", "REJECTED", h\'0000000000000002\'], "state": "REJECTED", "reason": "cas_conflict"} és {"id": [null, "CANARY_IMPORT", h\'0000000000000003\'], "state": "COMMITTED", "list_hash": 32 × h\'ab\'} → a levélsorrend a sorszám szerinti hozzáfűzés (ATTEMPTED, REJECTED, CANARY_IMPORT), a gyökér `66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad`; ettől eltérő gyökér conformance-hiba.', ['T51'], 'TL'))
T.append(('neg-wire-jti2-after-window', 'N', 'A kötésre a jti1 kiküldött, a jti2 `wire_mismatch`-csel a jti1 első `attempted_at`-jától számolt ablak lejárta után; nincs visszalépés.', ['T3', 'T60'], 'TL'))
T.append(('neg-attempted-after-anchor', 'N', 'Egy rekord `attempted_at`-ja későbbi, mint a rekordot tartalmazó fej horgony-ideje; `state: RECONCILING`.', ['T51', 'T19'], 'TL'))
T.append(('neg-two-refs-one-proof', 'N', 'Két ref-sor egy pushban egyetlen bizonyítékkal; az egész push elutasítva, fogyasztás nélkül.', ['T27', 'T43'], 'TL'))
T.append(('neg-multi-ref-non-atomic', 'N', 'Több ref-sor egy pushban, atomic kéréssel vagy anélkül; az egész push elutasítva, fogyasztás nélkül.', ['T27'], 'TL'))
T.append(('neg-multi-ref-one-fails', 'N', 'Két ref-sor, két érvényes bizonyíték, az egyik ref célspecifikus ellenőrzése bukna; az egész push elutasítva, fogyasztás nélkül, egyik jti sem fogy el.', ['T27'], 'TL'))
T.append(('neg-url-path-case', 'N', '`/a/Tool.git` és `/a/tool.git` ugyanazon a hoszton; eltérő `repo_url_hash`, a másik repóra szóló Permit elutasítva.', ['T43'], 'TL'))
T.append(('neg-queue-params-multi', 'N', 'A `merge_queue` szabály paraméterei nem `max_entries_to_merge` = 1 és `merge_method` = MERGE; a cél `observe`.', ['T31', 'T45'], 'TL'))
T.append(('f-compare-no-pagination', 'F', 'Hibainjektálás: a compare API csak az első oldalt olvassa, a további oldalon lévő receipt nélküli commit kimarad; hiba.', ['T45', 'T23'], 'TL'))
T.append(('neg-no-force-push-ban-observe', 'N', 'A védett ágon nincs force push- vagy törlés-tiltás; a cél `observe`, a receipt `OBSERVE_ONLY`.', ['T45', 'T23'], 'TL'))
T.append(('neg-snapshot-diff-unreported', 'N', 'A leltár-App egy ruleset-módosítást kihagy a jelentéséből; a kibocsátó-App pillanatkép-diffje látja, a leltár `tainted`.', ['T58'], 'TL'))
T.append(('neg-claim-unbacked-effect_permitted', 'N', 'Claim-sorozat 1/11: `EFFECT_PERMITTED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-transition_observed', 'N', 'Claim-sorozat 2/11: `TRANSITION_OBSERVED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-request_dispatched', 'N', 'Claim-sorozat 3/11: `REQUEST_DISPATCHED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-no_dispatch_proven', 'N', 'Claim-sorozat 4/11: `NO_DISPATCH_PROVEN` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-anchored', 'N', 'Claim-sorozat 5/11: `ANCHORED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-countersigned', 'N', 'Claim-sorozat 6/11: `COUNTERSIGNED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-store_root_anchored', 'N', 'Claim-sorozat 7/11: `STORE_ROOT_ANCHORED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-delay_bounded', 'N', 'Claim-sorozat 8/11: `DELAY_BOUNDED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-inventory_clean', 'N', 'Claim-sorozat 9/11: `INVENTORY_CLEAN` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-enforce_active', 'N', 'Claim-sorozat 10/11: `ENFORCE_ACTIVE` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-claim-unbacked-observe_only', 'N', 'Claim-sorozat 11/11: `OBSERVE_ONLY` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-git-receipt-no-tip', 'N', 'Git-receipt `new_tip_oid` nélkül; séma-hiba.', ['T27'], 'TL'))
T.append(('neg-db-unpinned', 'N', 'Írás pin nélküli DB-szerverre; nincs írás.', ['T55'], 'TL'))
T.append(('pos-asof-tsa-token', 'P', 'Offline ellenőrzés, a receipt mellé adott aláírt TSA-token mint `anchored` `as_of`; a türelmi ág él.', [], 'TL'))
T.append(('pos-ghec-audit-git', 'P', 'GitHub Enterprise Cloud szervezet: a leltár-App installation access tokennel olvassa az audit logot (`include=git`), a force-pushsal eltüntetett, receipt nélküli commit `git.push` eseménye riasztást ad.', [], 'TL'))
T.append(('neg-queue-merge-two', 'N', '`max_entries_to_merge` = 2; a cél `observe`.', ['T31'], 'TL'))
T.append(('neg-queue-squash', 'N', '`merge_method` = SQUASH; a cél `observe`.', ['T31', 'T27'], 'TL'))
T.append(('neg-bypass-omitted-by-inventory', 'N', 'A leltár-App egy `bypass_actors`-módosítást kihagy; a kibocsátó-App (Administration write) pillanatkép-diffje fogja, `tainted`.', ['T58', 'T45'], 'TL'))
T.append(('neg-both-apps-down', 'N', 'A leltár-App és a kibocsátó-App is kiesik (nincs olvasás); a leltár `unknown`.', ['T58'], 'TL'))
T.append(('neg-claim-dual-app-protected', 'N', 'A receipt `claims` mezője a két App egyidejű kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T58'], 'TL'))
T.append(('neg-signed-head-behind-anchor', 'N', 'A tárban lévő utolsó tanúsított fej `counter_value`-ja kisebb az utolsó horgonyzott fejénél; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-contents-read-missing', 'N', 'A leltár-Appnak vagy a kibocsátó-Appnak nincs Contents (read) joga, a compare API nem olvasható; a leltár `unknown`.', ['T45', 'T58'], 'TL'))
T.append(('neg-issuer-app-mutation', 'N', 'A kibocsátó-App telepítése actor-ként `bypass_actors`-mutációt végez; a leltár-App history-diffje látja, a leltár `tainted`.', ['T58', 'T45'], 'TL'))
T.append(('neg-inventory-app-mutation', 'N', 'A leltár-App telepítése actor-ként ruleset-mutációt végez; a kibocsátó-App diffje látja, a leltár `tainted`.', ['T58'], 'TL'))
T.append(('neg-rewrite-keep-counter-a', 'N', 'Megtartott számlálójú átírás az (a) feloldási ágon (horgonyzott levél módosítva, a számláló nem lép vissza); a konzisztencia-bizonyíték bukik, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-rewrite-keep-counter-b', 'N', 'Megtartott számlálójú átírás a (b) feloldási ágon; a konzisztencia-bizonyíték bukik, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-rewrite-at-anchoring', 'N', 'Megtartott számlálójú átírás horgonyzáskor; a konzisztencia-bizonyíték az előző horgonyhoz bukik, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-delete-record-resigned', 'N', 'Egy jti-rekord levele törölve, a gyökér újraaláírva; a konzisztencia-bizonyíték bukik, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-attempted-backdated', 'N', 'Visszadátumozott `attempted_at` (az utolsó horgonyzott fej horgony-ideje vagy a Permit `issued_at`-ja előtt); `state: RECONCILING`.', ['T3', 'T51'], 'TL'))
T.append(('neg-provider-response-before-request', 'N', 'A szolgáltató aláírt „nem ismer kérést” válasza a kérés előtt készült (saját ideje < első `attempted_at` + `delivery_bound`); nincs visszalépés.', ['T3', 'T38'], 'TL'))
T.append(('neg-claim-backdate-protected', 'N', 'A receipt `claims` mezője a visszadátumozás és az előre lekért válasz elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T38'], 'TL'))
T.append(('neg-receipt-clean-over-tainted', 'N', 'A végrehajtó `inventory_state: clean`-t ír a receiptbe `tainted` Permit fölé; séma-hiba.', ['T27', 'T58'], 'TL'))
T.append(('neg-owner-disable-forcepush-restore', 'N', 'A tulajdonos kikapcsolja a tiltást (vagy `disabled`-re állítja a rulesetet), force-pushol, visszaállítja a tipet, visszakapcsolja; a history-ban látszó kikapcsolt állapot miatt az intervallum nem igazolt, riasztás, a cél `observe`.', ['T45', 'T23'], 'TL'))
T.append(('neg-inventory-adds-deploy-key', 'N', 'A leltár-App deploy keyt vesz fel, és a jelentéséből kihagyja; a kibocsátó-App írólista-diffje látja, a leltár `tainted`.', ['T58', 'T23'], 'TL'))
T.append(('pos-merge-pr-commits-paired', 'P', 'MERGE merge-method mellett a PR commitjai egy receiptes merge második szülőjének ősei; nem jelzettek receipt nélküliként.', [], 'TL'))
T.append(('neg-compare-over-limit', 'N', 'A tartomány nagyobb a policy korlátjánál (a `total_commits` meghaladja a Commit List API-val bejárható részt); `unknown`, az intervallum nem igazolt, riasztás, a cél `observe`.', ['T45'], 'TL'))
T.append(('neg-queue-build-two', 'N', '`max_entries_to_build` = 2; a cél `observe`.', ['T31'], 'TL'))
T.append(('pos-fresh-record-unanchored-receipt', 'P', 'Friss rekord a következő horgonyzás előtt; a receipt horgonyozatlan, legfeljebb `proves: request`, és nincs RECONCILING.', [], 'TL'))
T.append(('neg-push-zero-refs', 'N', 'Push 0 ref-sorral; elutasítva, fogyasztás nélkül.', ['T27'], 'TL'))
T.append(('neg-claim-dual-nts-protected', 'N', 'A receipt `claims` mezője a két NTS-forrás egyidejű kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T19'], 'TL'))
T.append(('neg-store-root-golden-4', 'N', 'Arany `store_root`-vektor, négy levél, eltérő rendezéssel (a levél-képlet a 2.1 consume-rekord sora; a rekordok részhalmaz és szöveges `jti`-helyőrző, mint a MIP-CONF-564-ben): {"id": ["jti-d", "ATTEMPTED", h\'0000000000000001\'], "state": "ATTEMPTED"}, {"id": ["jti-a", "ATTEMPTED", h\'0000000000000002\'], "state": "ATTEMPTED"}, {"id": ["jti-d", "COMMITTED", h\'0000000000000003\'], "state": "COMMITTED"}, {"id": ["jti-c", "REJECTED", h\'0000000000000004\'], "state": "REJECTED", "reason": "cas_conflict"} → a normatív, sorszám szerinti sorrendben (1, 2, 3, 4) a gyökér `e0a1ab744c7e43d7d947085a336fc49649ceaddee038fa65f4377ce03902c1bb`; a régi, kulcs szerinti sorrend (2, 4, 1, 3) gyökere `5bf68a5a24253376733e539fa96b052f701153be839254381e68304c4f45d6fa`, és ez conformance-hiba.', ['T51'], 'TL'))
T.append(('neg-old-snapshot-anchored-asof', 'N', 'Régi kulcsállapot-pillanatkép `anchored` `as_of` mellett, amely a láncban korábbi az ellenjegyzésben nevezettnél, és a verifiernek nincs újabb láncelme; `key_status_evaluation: not_evaluated`, a receipt plafonja `proves: request`.', ['T17', 'T19'], 'TL'))
T.append(('neg-expired-snapshot-nts-asof', 'N', '`nts` `as_of` mellett a pillanatkép kora nagyobb a Permit TTL-jénél; elutasítva.', ['T17'], 'TL'))
T.append(('neg-proof-to-older-anchor', 'N', 'Konzisztencia-bizonyíték egy valódi, de régebbi horgonyhoz, az azóta felvett levelek átírva; `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-suffix-swap-same-length', 'N', 'Azonos hosszúságú suffix-csere a horgonyzott prefix megtartásával; egy kiadott receipt feje az új horgonyzott fával inkonzisztens, a tár kompromittált, a `writer_epoch` visszavonva.', ['T51'], 'TL'))
T.append(('neg-jti-resend-after-swap', 'N', 'Egy jti újraküldése a suffix cseréje után; a kiadott receipt feje inkonzisztens, a tár kompromittált.', ['T51', 'T3'], 'TL'))
T.append(('neg-claim-store-prevention', 'N', 'A receipt `claims` mezője a tár-kompromittálás megelőzését vagy egy TTL-nél rövidebb észlelési ablakot állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T51'], 'TL'))
T.append(('neg-canary-unidentifiable', 'N', 'A végrehajtó a tár leveleiből a kanárit azonosítani próbálja; nem tudja (a CANARY_IMPORT levél csak az import tényét és a `list_hash`-t hordozza).', ['T39'], 'TL'))
T.append(('neg-canary-raw-hash-in-leaf', 'N', 'Nyers blokklista-bejegyzés-hash a CANARY_IMPORT levélben; séma-hiba.', ['T39'], 'TL'))
T.append(('pos-clean-permit-tainted-at-consumption', 'P', 'Tiszta Permit, a fogyasztás előtt a leltár `tainted`; a receipt `inventory_state_at_consumption: tainted`, `enforcement: observe`, `OBSERVE_ONLY`, és nincs séma-hiba.', [], 'TL'))
T.append(('neg-consumption-better-than-issuance', 'N', 'Az `inventory_state_at_consumption` jobb a kiadáskorinál (például `tainted` Permit mellett `clean`); séma-hiba.', ['T27'], 'TL'))
T.append(('pos-anchored-snapshot-offline', 'P', 'Offline ellenőrzés; a használt pillanatkép a láncban az ellenjegyzésben nevezett vagy újabb, horgonya akár több TTL-lel a receipt horgonya után; a kulcsállapot értékelve.', [], 'TL'))
T.append(('neg-team-write-omitted', 'N', 'Egy csapat írási jogát a leltár-App kihagyja a jelentéséből; a kibocsátó-App csapat-diffje látja, a leltár `tainted`.', ['T58', 'T23'], 'TL'))
T.append(('neg-receiptless-beyond-250', 'N', 'A korlát alatti tartományban a `total_commits` nagyobb a visszaadottnál, és a receipt nélküli commit a 250. fölött áll; a Commit List API bejárása megtalálja, receipt nélküli commit, riasztás.', ['T45', 'T23'], 'TL'))
T.append(('pos-anchor-failure-suspension', 'P', 'Sikertelen horgonyzás (a TSA nem elérhető); a MIP-PROTO-30 felfüggesztés áll, a receiptek horgonyozatlanok, plafon `proves: request`, és nincs RECONCILING.', [], 'TL'))
T.append(('neg-anchor-registry-log-mismatch', 'N', 'A kibocsátó horgony-nyilvántartásának legutolsó horgonya eltér a MIP-DEF-17 napló legutolsó horgonyától; `state: RECONCILING`.', ['T51', 'T48'], 'TL'))
T.append(('neg-canary-activation-rejected', 'N', 'Aktiválás kanári `package_digest`-sel; a kibocsátó HMAC-egyeztetése elutasítja, a végrehajtó általános `activation_denied`-et lát, és blokklistát, HMAC-kulcsot vagy ellenőrző komponenst nem kap.', ['T28', 'T39'], 'TL'))
T.append(('neg-canary-check-issuer-unreachable', 'N', 'A kibocsátó a kanári-egyeztetésre nem válaszol; nincs aktiválás, a jti nem fogy.', ['T28'], 'TL'))
T.append(('neg-revoked-epoch-activation', 'N', 'Aktiválás egy tárból, amelynek `writer_epoch`-ja a kibocsátó aláírt listáján visszavont; elutasítva, a jti nem fogy, és a vezérlő a lease-t nem újítja.', ['T51', 'T23'], 'TL'))
T.append(('neg-new-epoch-without-reattestation', 'N', 'A visszavonás után a vezérlő új `writer_epoch`-ot ad a tulajdonos aláírt újraattesztálása nélkül; az új epochú írás és aktiválás elutasítva.', ['T51', 'T23'], 'TL'))
T.append(('neg-canary-query-no-jti', 'N', 'Hash-lekérdezés a kanári-egyeztetésre jti és aktiválási bizonyíték nélkül; a kibocsátó nem válaszol.', ['T28', 'T39'], 'TL'))
T.append(('neg-canary-package-hash-mismatch', 'N', 'Teljes aktiválási kérelem, de a bizonyíték `package_digest`-e eltér a Permitben aláírttól; a végrehajtó általános `activation_denied`-et lát, a tulajdonosnak riasztás a próbálkozásról.', ['T28', 'T39'], 'TL'))
T.append(('neg-canary-issuer-consumes-alarm', 'N', 'A lista frissítése előtt kiadott, kanárira szóló Permit aktiválása (mélységi védelem); a kibocsátó a Permitet visszavonja és riasztó receiptet ír, a végrehajtó `activation_denied`-et lát, a tárba nem kerül rekord, és a riasztást a fogyasztási pont nem tudja elhallgatni.', ['T28', 'T39'], 'TL'))
T.append(('neg-snapshot-before-countersigned', 'N', 'Két pillanatkép; a bemutatott a láncban korábbi, mint a kibocsátó ellenjegyzésében nevezett, és a verifier a nevezettet nem birtokolja; `key_status_evaluation: not_evaluated`, a receipt plafonja `proves: request`.', ['T17', 'T19'], 'TL'))
T.append(('neg-enforce-active-unknown-consumption', 'N', 'Tiszta Permit, fogyasztáskori `unknown`, a receipt `ENFORCE_ACTIVE`-ot hordoz; séma-hiba.', ['T58'], 'TL'))
T.append(('neg-unknown-consumption-not-observe', 'N', 'Tiszta Permit, fogyasztáskori `unknown`; a receipt `enforcement`-je `observe` (és `OBSERVE_ONLY`), más `enforcement` érték séma-hiba.', ['T58'], 'TL'))
T.append(('neg-revoked-epoch-hook-no-record', 'N', 'Visszavont `writer_epoch`, érvényes Permit és bizonyíték, önüzemeltetett hook; elutasítás fogyasztás nélkül, a tárban nincs REJECTED rekord, az ok a hook audit-rekordjában.', ['T51', 'T23'], 'TL'))
T.append(('neg-withheld-head-request', 'N', 'A kibocsátó elérhetetlen; nincs aktiválás, új receipt nem születik, és a tárba nem kerül fogyasztási rekord.', ['T51', 'T56'], 'TL'))
T.append(('neg-presenter-older-snapshot', 'N', 'A verifier újabb láncelemet birtokol (akár több TTL-lel a receipt horgonya után), a bemutató korábbit ad; a verifier a sajátjával értékel, REVOKED_KEY.', ['T17', 'T19'], 'TL'))
T.append(('neg-claim-offline-compromise-detected', 'N', 'A receipt `claims` mezője az offline, `anchored` `as_of` melletti, a használt láncelem után felfedezett kompromittálás észlelését vagy a láncelem koránál rövidebb ablakot állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T17'], 'TL'))
T.append(('neg-canary-reason-identical', 'N', 'Kanári-találat és nem-kanári aktiválási elutasítás; a végrehajtó felé adott ok bájtra azonos (`activation_denied`), eltérés conformance-hiba.', ['T39'], 'TL'))
T.append(('neg-claim-canary-timing-closed', 'N', 'A receipt `claims` mezője vagy az adapter-útlevél azt állítja, hogy a kanári időzítéssel sem felismerhető, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T39'], 'TL'))
T.append(('neg-withheld-head-gap', 'N', 'Egy mutáció (C, `store_root`, `writer_epoch`) hármasa hiányzik a horgonyzáskori benyújtásból; az újraszámolt fejlánc nem egyezik a tanúsított E-vel, a tár kompromittált, a `writer_epoch` visszavonva, riasztás.', ['T51', 'T3'], 'TL'))
T.append(('pos-late-gapless-submission', 'P', 'Horgonyzáskor a végrehajtó az utolsó horgony óta minden mutáció hármasát sorrendben benyújtja; az újraszámolt fejlánc egyezik a tanúsított E-vel, a gyökerek konzisztensek, nincs kompromittálás.', [], 'TL'))
T.append(('neg-activation-audit-in-store', 'N', 'Az aktiválási audit-rekord a consume store-ba kerül (levél vagy fejléptetés), vagy részletes okot (például a kanárit) hordoz; conformance-hiba.', ['T39'], 'TL'))
T.append(('neg-target-fail-issuer-alarm', 'N', 'Kanári aktiválása, amelynek célspecifikus ellenőrzése is bukna; az aktiválási szakasz előbb fut, a kibocsátó riaszt, a célspecifikus ellenőrzés nem fut, a tárba nem kerül rekord.', ['T28'], 'TL'))
T.append(('neg-canary-store-state-identical', 'N', 'Kanári és nem-kanári aktiválási elutasítás; a végrehajtó felé azonos ok (`activation_denied`) és azonos tárállapot (nincs új levél, nincs fejléptetés, azonos `store_root`).', ['T39'], 'TL'))
T.append(('neg-second-activation-same-jti', 'N', 'Második aktiválási kérelem ugyanarra a jti-re más bizonyítékkal; elutasítva (`activation_denied`), a tulajdonosnak riasztás.', ['T3'], 'TL'))
T.append(('pos-rerun-same-decision', 'P', 'Az olvasó (`pull_request`) check ismétlése ugyanarra a bizonyítékra, azonos futáson belül; a kibocsátó az első döntést adja vissza, nincs riasztás.', [], 'TL'))
T.append(('neg-solo-android-key-basic', 'N', '`android-key` (vagy `android-safetynet`) formátumú, Basic típusú attesztáció szóló profilban; a típus megfelelne, de a formátum az engedőlistán kívül esik, elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-parallel-same-binding', 'N', 'Két jti ugyanarra a kötésre, párhuzamos aktiválás azonos tárban; egy hatás, a második `state: REJECTED`, `reason: store_conflict`, a célra nem ír.', ['T3', 'T29'], 'TL'))
T.append(('neg-second-permit-live-binding', 'N', 'Második Permit-kérés ugyanarra a kötésre élő (nem visszavont, nem lezárt) Permit mellett; a kiadás elutasítva.', ['T3'], 'TL'))
T.append(('neg-chain-index-redefined', 'N', 'A receipt az újradefiniált (vagy TPM2_Clear utáni) tár és a régi tár folytonosságát állítja, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T51', 'T23'], 'TL'))
T.append(('pos-tpm-reset-chain-intact', 'P', 'TPM Reset és TPM Restart a fejlánc indexen TPMA_NV_CLEAR_STCLEAR = CLEAR és TPMA_NV_ORDERLY = CLEAR mellett; a TPMA_NV_WRITTEN SET marad, a lánc a korábbi E-ről folytatódik.', [], 'TL'))
T.append(('neg-chain-index-bad-attributes', 'N', 'A fejlánc index TPMA_NV_CLEAR_STCLEAR vagy TPMA_NV_ORDERLY SET-tel, nem TPM_NT_EXTEND típussal, nem SHA-256 nameAlg-gal vagy 32-től eltérő dataSize-zal definiálva; a tár nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-ak-not-restricted', 'N', 'A fej-attesztációt nem restricted, nem fixedTPM vagy az EK-hoz nem kötött kulcs írja alá; nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-software-key-head', 'N', 'A fej a végrehajtói szoftverkulccsal aláírt, TPM2_NV_Certify nélkül; nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-head-chain-golden', 'N', "Arany fejlánc-vektor (TPM2_NV_Extend, nameAlg SHA-256): P = SHA-256(UTF-8 „MIP head-chain provisioning v1”) = 43bc71c8966227e0acd19d4e5d38a5c6292f664ac7d175595ab5f6fec04d678a, E_0 = SHA-256(Zero Digest ‖ P) = 373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5, `writer_epoch` = h'0000000000000001', a három mutáció `store_root`-ja a MIP-CONF-564 arany vektor első 1, 2 és 3 levelének gyökere; k = 1: `store_root`_k = 59a0e429a3827b9ec264a699ec88ceaeec64091ddb092d59993280dacc216c95, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 4aea70c6ece12d7ee736008ac444a6f165c7b5d78cda711c89b9fffe67ea2983, E_k = SHA-256(E_k−1 ‖ d_k) = 6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c; k = 2: `store_root`_k = e61c0bf259a14dad697491069a4a085b4f3d968ca0d569150eb9a04c7982bf04, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 3c571ce8b3f9a97a34ccb3ed0c775bd821d7ad0d864c151feb81a94c8616a5c0, E_k = SHA-256(E_k−1 ‖ d_k) = f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960; k = 3: `store_root`_k = 66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 8edbf699db977520b27511bbfc2b35014fdc10969f85b3877b2010b007bd4267, E_k = SHA-256(E_k−1 ‖ d_k) = fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90; ettől eltérő E_3 conformance-hiba.", ['T51'], 'TL'))
T.append(('pos-crash-before-increment', 'P', 'Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, ATTEMPTED mutációnál: a számláló és a fejlánc az utolsó tanúsított fej értékén, `in_flight` áll; a TPM-en nincs teendő, hatás nem ment ki, a mutáció a (2) lépéstől folytatódik.', [], 'TL'))
T.append(('neg-same-counter-other-root', 'N', 'Ugyanarra a számláló-értékre két eltérő `store_root`-ú hármas (az eredeti mutáció gyökere cserélve); az eredeti extend-bejegyzés nem törölhető, az újraszámolt fejlánc nem egyezik a tanúsított E-vel, a tár kompromittált, a `writer_epoch` visszavonva.', ['T51', 'T3'], 'TL'))
T.append(('pos-transient-retry', 'P', 'Átmeneti aktiválási elutasítás (a leltár `unknown`); `activation_denied`, `retry: allowed`, a jti nem vonódik vissza, és a leltár tisztulása után az újrapróbálás sikerül.', [], 'TL'))
T.append(('neg-permanent-revoked', 'N', 'Végleges aktiválási elutasítás (`tainted` leltár); `activation_denied`, `retry: none`, a kibocsátó a jti-t visszavonja, a jti ismételt aktiválása elutasítva, és a kötésre új Permit kérhető.', ['T58', 'T3'], 'TL'))
T.append(('neg-tainted-after-reader', 'N', 'Az olvasó (`pull_request`) check t0-kor sikeres, utána a leltár `tainted`; a fogyasztó (`merge_group`) check a teljes aktiválást újrafuttatja, és elutasít (`activation_denied`).', ['T58'], 'TL'))
T.append(('neg-revoked-repeat-proof', 'N', 'A Permit visszavonva, és ugyanaz a bizonyíték újra bemutatva; elutasítva, a gyorsítótárazott első döntés nem érvényes rá.', ['T16', 'T3'], 'TL'))
T.append(('neg-snapshot-shape-canary', 'N', 'Kanári és más végleges ok miatti visszavonás; a visszavonási pillanatkép bejegyzése bájtra azonos alakú (okot nem hordoz), és mindkettő `retry: none`.', ['T39'], 'TL'))
T.append(('pos-new-permit-after-expiry', 'P', 'A Permit lejárt (`not_after` + `anchor_grace` után), a kötésen nincs ATTEMPTED vagy RECONCILING rekord, és a kibocsátói aktiválási nyilvántartásban a kötésre nincs aktivált, nem horgonyzott jti; új Permit ugyanarra a kötésre kiadva.', [], 'TL'))
T.append(('neg-new-permit-after-committed', 'N', 'COMMITTED kötésre új Permit-kérés; elutasítva.', ['T3'], 'TL'))
T.append(('neg-binding-index-out-of-range', 'N', 'Permit-kérés 1-es `binding_index`-szel egykötéses csomagra; a kiadás elutasítva.', ['T3'], 'TL'))
T.append(('pos-new-jti-after-revocation', 'P', 'A tartó jti-nek nincs rekordja, vagy REJECTED levele a kibocsátó által ellenőrzött bizonyítékot hordoz; az új jti ATTEMPTED-je ugyanarra a kötésre foglal, nincs `store_conflict`.', [], 'TL'))
T.append(('neg-solo-tpm-attca', 'N', '`tpm` formátumú, AttCA típusú attesztáció szóló profilban; a típus megfelelne, de a formátum az engedőlistán kívül esik, elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-failover-other-tpm-no-reattest', 'N', 'Failover más TPM-re: az új tár tulajdonosi újraattesztálás nélkül, vagy a régi tár fejéből (nem az előd utolsó horgonyzott gyökeréhez konzisztens tartalommal) importál; nem fogadható.', ['T29', 'T23'], 'TL'))
T.append(('pos-parent-moved-new-permit', 'P', 'A hosztolt merge group alapja elmozdult (új `parent_oid`); a check bukik, a kibocsátó a jti-t visszavonja, a kötés a következő horgonyzáskor szabadul (ATTEMPTED levél nélkül), és az új `parent_oid`-ra ezután kért új Permit kiadva.', [], 'TL'))
T.append(('neg-qualifying-data-missing-prev-e', 'N', 'A mutáció fej-attesztációjának `qualifyingData`-jából hiányzik az E_k−1; a fej nem fogadható.', ['T51'], 'TL'))
T.append(('neg-hosted-no-tpm-enforce-active', 'N', 'Hosztolt check TPM nélküli tárral, a receipt `ENFORCE_ACTIVE`-ot vagy nem `observe` enforcementet hordoz; séma-hiba.', ['T24', 'T23'], 'TL'))
T.append(('neg-ek-no-certificate', 'N', 'Szoftveres (EK-tanúsítvány nélküli) vagy visszavont EK-tanúsítványú TPM-mel regisztrált tár; nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-ak-no-credential-binding', 'N', 'Az AK TPM2_MakeCredential / TPM2_ActivateCredential kötés nélkül (vagy nem a tanúsított EK-hoz kötve); nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-second-index-pair', 'N', 'Egy második, azonos attribútumú index-pár tanúsítványa a fej-assertionban; az `indexName`-ből újraszámolt azonosító nem a regisztrált `chain_id`/`counter_id`, nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-counter-orderly-set', 'N', 'A számláló index TPMA_NV_ORDERLY SET-tel definiálva (hibrid számláló); a Name-ből ellenőrizve, a tár nem fogadható.', ['T51'], 'TL'))
T.append(('neg-anchored-head-missing-prev-e', 'N', 'A horgonyzott fej `qualifyingData`-jából hiányzik az E_k−1; nem fogadható.', ['T51'], 'TL'))
T.append(('neg-same-name-rebuilt-store', 'N', 'A tár azonos publicArea-val újradefiniált indexekkel (azonos Name) újraépítve; a számláló első léptetése nagyobb a korábbinál, a C és a provisioning-értékről újrainduló E eltér, a horgonyzáskori újraszámolás kompromittálást ad.', ['T51', 'T3'], 'TL'))
T.append(('neg-tpm-clear-new-store', 'N', 'TPM2_Clear utáni fej (Endorsement-hierarchiás AK-val tanúsítva, clock = 0, resetCount = 0); új tár, tulajdonosi újraattesztálás nélkül nem fogadható.', ['T51'], 'TL'))
T.append(('neg-clock-reset-count-backward', 'N', 'Két egymást követő, Endorsement-hierarchiás AK-val tanúsított fej között a resetCount csökken, vagy a clock csökken a resetCount növekedése nélkül (a clock-ág szintetikus, újraaláírt TPMS_ATTEST-tel, a resetCount-ág valódi TPM-állapottal mérve); a tár nem fogadható.', ['T51', 'T19'], 'TL'))
T.append(('pos-successor-store-consistent', 'P', 'Failover más TPM-re: az új tárat a tulajdonos újraattesztálása regisztrálja, elődöt nevez, és az első gyökere konzisztens az előd utolsó horgonyzott gyökeréhez; fogadható, az előd horgonya utáni rekordok RECONCILING.', [], 'TL'))
T.append(('neg-successor-root-inconsistent', 'N', 'Elődöt nevező új tár, amelynek első gyökere nem konzisztens az előd utolsó horgonyzott gyökeréhez; nem fogadható.', ['T51', 'T29'], 'TL'))
T.append(('neg-failure-report-missing-anchor-revokes', 'N', 'A hosztolt (fogyasztó) check bukás-jelentése elmarad; az aktiválást követő második horgonyzáskor az aktivált, fej nélküli jti visszavonva, riasztás.', ['T24', 'T3'], 'TL'))
T.append(('pos-failure-report-frees-binding', 'P', 'A hosztolt check aláírt bukás-jelentése ATTEMPTED és REJECTED levél nélkül megérkezik; a kibocsátó visszavonja a jti-t, és a kötés a jelentést követő horgonyzás után szabad, ha az ATTEMPTED levelet nem mutat.', [], 'TL'))
T.append(('neg-store-conflict-revoked', 'N', 'jti2 `store_conflict`-tal bukik; a kibocsátó visszavonja, nem élő, és új Permit a kötésre csak a tartó jti lezárása után adható.', ['T3'], 'TL'))
T.append(('neg-ak-storage-hierarchy', 'N', 'A fej-attesztáció AK-ja a Storage hierarchiában (a `qualifiedSigner` szerint); a `resetCount` obfuszkált, nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-ak-ecdaa', 'N', 'ECDAA-sémájú AK-val tanúsított fej (az `extraData` és a `qualifiedSigner` Empty Buffer); nem fogadható.', ['T51', 'T23'], 'TL'))
T.append(('neg-empty-extradata', 'N', 'A tanúsítvány `extraData`-ja üres vagy nem a képlet szerinti `qualifyingData`; nem fogadható.', ['T51'], 'TL'))
T.append(('neg-pending-leaf-rewrite-after-extend', 'N', 'A függő (`in_flight`) levél átírva az extend (2) után, a léptetés (3) előtt; a feloldás a tárból újraszámolt gyökérrel nem kapja meg az extendelt E_k-t, `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-dispatch-before-extend', 'N', 'A hatás kiküldése (célírás) az ATTEMPTED mutáció extendje előtt; conformance-hiba.', ['T51', 'T4'], 'TL'))
T.append(('neg-committed-to-rejected-no-evidence', 'N', 'COMMITTED után ugyanarra a jti-re REJECTED levél, vagy `wire_evidence_hash` nélküli `wire_mismatch` REJECTED; a kötés nem szabad, horgonyzáskor kompromittálás.', ['T51', 'T3'], 'TL'))
T.append(('neg-report-then-attempted', 'N', 'Bukás-jelentés egy sikeres fa után, majd ATTEMPTED ugyanarra a jti-re; horgonyzáskor kompromittálás, a `writer_epoch` visszavonva.', ['T24', 'T3'], 'TL'))
T.append(('neg-unsigned-failure-report', 'N', 'Aláíratlan (vagy nem a fogyasztási pont regisztrált kulcsával aláírt) bukás-jelentés; nincs hatás, a jti nem vonódik vissza.', ['T24'], 'TL'))
T.append(('neg-claim-no-double-effect-after-expiry', 'N', 'A receipt `claims` mezője a lejárat utáni új Permit kettős hatásának kizárását állítja (bizonyíték nélküli REJECTED kötésen, aláírt választ nem adó szolgáltatónál), vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T60', 'T3'], 'TL'))
T.append(('neg-cas-conflict-no-evidence-held', 'N', 'REJECTED `cas_conflict` hiteles bizonyíték nélkül; a kötés a tartó Permit lejáratáig foglalt marad, a kibocsátó automatikus visszavonása nem szabadít.', ['T4', 'T3'], 'TL'))
T.append(('neg-evidence-hash-without-preimage', 'N', 'Tetszőleges `wire_evidence_hash` a REJECTED levélben, preimage nélkül (vagy az (a)–(c) feltételeket nem teljesítő preimage-dzsel); a kötés nem szabadul.', ['T3'], 'TL'))
T.append(('pos-verified-def18-frees', 'P', '`wire_mismatch` REJECTED levél a kibocsátó által ellenőrzött MIP-DEF-18 aláírt szolgáltatói válasz hashével; a kötés szabadul, új jti foglalhat.', [], 'TL'))
T.append(('neg-attempted-then-report-compromised', 'N', 'ATTEMPTED levél, majd bukás-jelentés ugyanarra a jti-re a horgonyzás előtt; horgonyzáskor kompromittálás, a `writer_epoch` visszavonva (a horgonyzáskori végkimenet; az átmeneti állapot: MIP-CONF-706).', ['T24', 'T3'], 'TL'))
T.append(('neg-report-binding-not-immediate', 'N', 'Bukás-jelentés után, a következő horgonyzás előtt új Permit-kérés ugyanarra a kötésre; elutasítva, a kötés csak a horgonyzás után szabad.', ['T3'], 'TL'))
T.append(('neg-report-after-attempted-reconciling', 'N', 'Bukás-jelentés egy már ATTEMPTED jti-re; a horgonyzásig a jti `state: RECONCILING`, a kötés foglalt (az átmeneti állapot; a horgonyzáskori végkimenet: MIP-CONF-704).', ['T24', 'T3'], 'TL'))
T.append(('pos-fresh-counter-first-mutation', 'P', 'Friss tár a provisioning után (a számláló C_0-ra léptetve, a fejlánc a provisioning-konstanssal extendelve, mindkettő tanúsítva, a `counter_id` és a `chain_id` regisztrálva), az első mutáció; fogyasztható, nincs téves kompromittálás.', [], 'TL'))
T.append(('neg-no-provisioning-increment', 'N', 'Provisioning-léptetés nélküli tár (az első mutáció előtt TPMA_NV_WRITTEN CLEAR a számlálón); nem fogadható.', ['T51'], 'TL'))
T.append(('neg-merge-committed-rejected-reconciling', 'N', 'Két író felváltva extendel ugyanazon az indexpáron (split-brain); a horgonyzáskori újraszámolásban a `store_root`-ok egymáshoz nem konzisztensek, kompromittálás, a `writer_epoch` visszavonva.', ['T29'], 'TL'))
T.append(('neg-executor-built-state-evidence', 'N', 'A REJECTED levél `wire_evidence_hash`-e a végrehajtó által összeállított célállapotra mutat (nem a MIP-DEF-18 szerver aláírt állítása és nem kibocsátói lekérés); a kötés nem szabadul.', ['T27', 'T3'], 'TL'))
T.append(('pos-issuer-verified-cas-frees', 'P', '`cas_conflict`, amelynél a kibocsátó saját lekérése (ősvizsgálattal) igazolja, hogy a `new_tip_oid` a refről nem érhető el, és az eredeti `parent_oid` előfeltétel már nem teljesülhet; a kötés szabadul.', [], 'TL'))
T.append(('pos-owner-revocation-frees', 'P', 'Hiteles bizonyíték nélküli REJECTED kötés; a tulajdonosi visszavonási objektum (MIP-OBJ-27) után a kötés szabad, új Permit kiadható (MIP-PROTO-13 (4), a MIP-DIV-18 ablakával).', [], 'TL'))
T.append(('neg-unannounced-merge-label', 'N', 'Levél a zárt `mutation_type` enumon kívüli értékkel; séma-hiba, horgonyzáskor kompromittálás.', ['T51', 'T3'], 'TL'))
T.append(('neg-no-provisioning-extend', 'N', 'A fejlánc provisioning-extend nélkül (a TPMA_NV_WRITTEN CLEAR, nem tanúsítható, a `chain_id` nem regisztrálható); a tár nem fogadható.', ['T51'], 'TL'))
T.append(('neg-db-target-overwritten', 'N', 'A hatás után továbbírt DB-cél (v+2): a jelen állapot eltér, de a jóváhagyott sor-diff a cél előzményében szerepel; a kötés nem szabadul (a 711 negatív párja).', ['T4', 'T3'], 'TL'))
T.append(('neg-git-new-tip-ancestor', 'N', 'Giten a `new_tip_oid` a ref őse (a hatás megtörtént, a ref azóta továbblépett); a kibocsátó saját lekérése nem szabadít.', ['T4', 'T3'], 'TL'))
T.append(('neg-no-precondition-self-fetch', 'N', 'Előfeltétel nélküli célon a kibocsátó saját lekérése a jelen állapotról; a kötés nem szabadul (csak MIP-DEF-18 válasz szabadíthat).', ['T3'], 'TL'))
T.append(('neg-snapshot-without-owner-object', 'N', 'A kibocsátói pillanatkép a jti-t visszavontként sorolja, de tulajdonosi visszavonási objektum nincs; a bizonyíték nélküli REJECTED kötés nem szabadul.', ['T3'], 'TL'))
T.append(('neg-lost-predecessor-open-jti', 'N', 'Elveszett tartalmú előd nyitott (aktivált, nem horgonyzott) jti-vel és élő Permittel; az új tár ezeket RECONCILING-levélként veszi fel, és új Permit rájuk a tulajdonosi feloldásig elutasítva.', ['T51', 'T3'], 'TL'))
T.append(('pos-lost-predecessor-empty-allowed', 'P', 'Elveszett tartalmú előd, amelynek a kibocsátói nyilvántartás szerint nem volt nyitott jti-je és élő Permitje; az új tár üres fával indulhat, az előd utolsó horgonyzott gyökere lezárt előzményként áll, és az első konzisztencia-bizonyítékot nem kell adnia (MIP-PROTO-44).', [], 'TL'))
T.append(('neg-ban-interrupted-force-push', 'N', 'A tiltás kikapcsolva, force push, a tiltás visszakapcsolva; az ősvizsgálat a `new_tip_oid` hiányát látja, de a ruleset-history szerint a tiltás megszakadt, a kötés nem szabadul.', ['T45', 'T3'], 'TL'))
T.append(('neg-db-adapter-statement', 'N', 'A DB-adapter aláírt állítása a sor-diff hiányáról; a kötés nem szabadul (végrehajtói oldal).', ['T55', 'T3'], 'TL'))
T.append(('pos-issuer-fetch-system-versioned', 'N', 'DB-célon a kibocsátó saját lekérése (például WAL-ból dekódolt előzmény) szerint a jóváhagyott sor-diff hiányzik; DB-n nincs bizonyítékos felszabadítás, a kötés nem szabadul (a 715 párja).', [], 'TL'))
T.append(('neg-db-no-history-held', 'N', 'DB-célon bizonyíték nélküli REJECTED kötés; a kötés a Permit lejáratáig foglalt, a lejárat előtt csak a tulajdonosi visszavonási objektum oldja fel.', ['T3'], 'TL'))
T.append(('neg-lost-store-committed-new-permit', 'N', 'Elveszett tár, lejárt Permitű, horgonyzott COMMITTED kötés; új Permit-kérés a kötésre, a döntés a kibocsátó COMMITTED-nyilvántartásából születik, elutasítva.', ['T51', 'T3'], 'TL'))
T.append(('neg-claim-db-history-server-safe', 'N', 'A receipt `claims` mezője DB-célon bizonyítékos felszabadítást vagy az előzménybeli hiány DB-szerveri tanúsítását állítja, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T55'], 'TL'))
T.append(('neg-audit-row-deleted-executor-role', 'N', 'DB-célon audit-tábla szerinti hiány-állítás (bármely tulajdonú és jogosultságú táblán); nem bizonyíték, a kötés nem szabadul.', ['T55', 'T3'], 'TL'))
T.append(('neg-cose-owner-object', 'N', 'COSE_Sign1 alakú „tulajdonosi” visszavonási objektum (nem WebAuthn-assertion); nem fogadható, a kötés nem szabadul.', ['T3', 'T20'], 'TL'))
T.append(('neg-owner-assertion-wrong-challenge', 'N', 'Tulajdonosi assertion-rekord, amelynek challenge-e nem SHA-256(nonce ‖ a [op, jti, `package_digest`, `binding_index`, reason] content determinisztikus CBOR-tömbje) (MIP-DEF-20, MIP-OBJ-27); nem fogadható.', ['T3', 'T20'], 'TL'))
T.append(('neg-executor-role-replication', 'N', 'DB-célon a kibocsátó saját, csak olvasó lekérése a sor-diff hiányáról; nem bizonyíték, a kötés nem szabadul.', ['T55', 'T23'], 'TL'))
T.append(('neg-slot-dropped-held', 'N', 'DB-célon logikai dekódolással (WAL-ból) nyert előzmény a sor-diff hiányáról; nem bizonyíték, a kötés a lejáratig foglalt.', ['T55', 'T3'], 'TL'))
T.append(('neg-replica-identity-not-full', 'N', 'DB-célon a DB-szerver MIP-DEF-18 szerinti aláírt állítása a sor-diff hiányáról; nem bizonyíték, a kötés nem szabadul.', ['T55'], 'TL'))
T.append(('neg-expired-unanchored-committed', 'N', 'COMMITTED fogyasztás után a Permit a horgonyzás előtt lejár; új Permit-kérés ugyanarra a kötésre elutasítva, amíg a jti nincs horgonyozva.', ['T51', 'T3'], 'TL'))
T.append(('neg-invalid-countersign-committed', 'N', 'Érvénytelen (határidőn túli horgony-idejű) ellenjegyzésű receipthez tartozó, horgonyzáskor benyújtott COMMITTED fej-levél, érvényes aláírással és aktivált jti-vel; a kötés a COMMITTED-nyilvántartásba kerül, új Permit rá üres új tárból is elutasítva.', ['T51', 'T56'], 'TL'))
T.append(('neg-owner-key-class-b', 'N', 'Tulajdonosi visszavonási assertion olyan autentikátorral, amelynek mandátum-bejegyzése `key_class` B (szoftverkulcs); nem fogadható (MIP-OBJ-27, minden profilban).', ['T20', 'T3'], 'TL'))
T.append(('neg-owner-challenge-encoding', 'N', 'A tulajdonosi assertion-rekord content-je nem kanonikus CBOR-tömb, más mezősorrendű, vagy a challenge base64 a base64url helyett (MIP-DEF-20); nem fogadható.', ['T20', 'T3'], 'TL'))
T.append(('neg-committed-bad-signature-or-unactivated', 'N', 'Horgonyzáskor benyújtott COMMITTED fej-levél, amelynek receiptje hamis aláírású (nem a végrehajtó regisztrált kulcsával), vagy a fej-levél nem a regisztrált fogyasztási pont tárából való; nincs bejegyzés a COMMITTED-nyilvántartásban.', ['T27', 'T3'], 'TL'))
T.append(('neg-committed-foreign-package-hash', 'N', 'Horgonyzáskor benyújtott COMMITTED fej-levél saját, aktivált jti-vel, de idegen `package_digest`-sel (vagy `binding_index`-szel), amely nem a Permitben aláírt; nincs bejegyzés.', ['T27', 'T15'], 'TL'))
T.append(('pos-multibinding-other-free', 'P', 'Többkötéses csomag: az egyik kötés COMMITTED fej-levele a nyilvántartásban, a másik kötés a MIP-OBJ-26 szerinti bizonyítékkal szabad; a másik kötésre új Permit kiadható.', [], 'TL'))
T.append(('neg-fido-u2f-registration', 'N', '`fido-u2f` formátumú regisztráció (szóló profilban vagy a tulajdonosi objektum autentikátoraként); elutasítva.', ['T21', 'T50'], 'TL'))
T.append(('neg-owner-nonce-missing-or-reused', 'N', 'Tulajdonosi assertion-rekord kibocsátói nonce nélkül, 16 bájtnál rövidebb (például 15 bájtos) nonce-szal, vagy már elhasznált nonce-szal; nem fogadható.', ['T3', 'T20'], 'TL'))
T.append(('neg-owner-object-other-binding', 'N', 'A tulajdonosi assertion-rekord content-jében más kötés (`package_digest` vagy `binding_index`) áll, mint a felszabadítandó; nem hat.', ['T3', 'T20'], 'TL'))
T.append(('neg-approver-nonce-missing-or-reused', 'N', 'Jóváhagyói assertion-rekord (MIP-DEF-20) kibocsátói nonce nélkül, 16 bájtnál rövidebb nonce-szal, a content nem kanonikus CBOR-kódolásával, vagy már elhasznált nonce-szal; nem fogadható.', ['T13', 'T3'], 'TL'))
T.append(('neg-approval-decision-swapped', 'N', 'A Permit `approvals` elemében a content `decision` mezője `veto` → `approve` cserélve; a challenge nem egyezik, a Permit nem fogadható.', ['T13', 'T24'], 'TL'))
T.append(('neg-approval-other-package', 'N', 'Az X csomag jóváhagyói assertion-rekordja az Y csomag Permitjének `approvals` listájában; a content `package_digest`-je eltér, a Permit nem fogadható.', ['T24', 'T13'], 'TL'))
T.append(('neg-approval-no-nonce', 'N', 'Nonce nélküli (vagy 16 bájtnál rövidebb nonce-ú) `approvals` elem; a Permit nem fogadható.', ['T24'], 'TL'))
T.append(('neg-owner-object-old-jti', 'N', 'Régi, fel nem használt `release_binding` objektum a jti-A-ra, miközben a kötést jti-B zárja; nem old fel.', ['T3', 'T20'], 'TL'))
T.append(('neg-owner-object-wrong-op', 'N', '`release_binding` op-ú objektummal kísérelt COMMITTED-bejegyzés-törlés (vagy fordítva); nem hat.', ['T3', 'T20'], 'TL'))
T.append(('neg-claim-issuer-registry-safe', 'N', 'A receipt `claims` mezője azt állítja, hogy a kibocsátói nyilvántartás a kibocsátó kompromittálása ellen védett, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T24'], 'TL'))
T.append(('neg-committed-leaf-jti-missing', 'N', 'Érvényes aláírású COMMITTED fej-levél, amelynek jti-je a kibocsátói aktiválási nyilvántartásban nem szerepel; a kötés `state: RECONCILING`, új Permit nincs, riasztás (nem elutasítás).', ['T24', 'T51'], 'TL'))
T.append(('neg-registry-rolled-back', 'N', 'A kibocsátói COMMITTED-nyilvántartás régebbi állapotra visszaállítva; a saját horgonyzás szerinti horgony eltér, a visszaállítás észlelt.', ['T24', 'T51'], 'TL'))
T.append(('neg-uncertain-no-entry', 'N', '`outcome: UNCERTAIN` receipthez tartozó benyújtott fej-levél; nincs COMMITTED-bejegyzés, a jti `state: RECONCILING`.', ['T51'], 'TL'))
T.append(('neg-approval-unknown-credential', 'N', '`approvals` elem a tulajdonos által aláírt mandátum (MIP-DEF-21) credential-listájában nem szereplő `credential_id`-val (vagy más forrásból vett nyilvános kulccsal); elutasítva.', ['T13', 'T24'], 'TL'))
T.append(('neg-display-digest-mismatch', 'N', 'Az `approvals` elem content `display_digest`-je eltér a receipt-mag `display_digest`-jétől (vagy a kibocsátó által újraszámolt megjelenítés hashétől); nem fogadható.', ['T12', 'T13'], 'TL'))
T.append(('neg-owner-registry-key-class-b', 'N', 'A mandátumban `key_class` B bejegyzésű credential tulajdonosi objektuma (a rekord maga `key_class`-t nem hordoz); nem hat.', ['T20'], 'TL'))
T.append(('neg-owner-double-iat', 'N', 'Tulajdonosi objektum, amely a content-ben és a rekord szintjén is (eltérő) `iat`-ot hordoz; séma-hiba.', ['T3'], 'TL'))
T.append(('neg-approval-registry-not-mandate', 'N', '`approvals` elem olyan credentiallal, amely a kibocsátó aláírt kulcsregiszterében áll, de a tulajdonos által aláírt mandátumban (MIP-DEF-21) nem (a hazug kibocsátó saját kulcsa); a Permit nem fogadható (a végrehajtói oldali fogyasztási ponton a telepített teljes mandátum credential-listájához mérve).', ['T24', 'T13'], 'TL'))
T.append(('neg-owner-registry-not-mandate', 'N', 'Tulajdonosi `release_binding` objektum olyan credentiallal, amely a kibocsátói kulcsregiszterben áll, de a mandátumban (MIP-DEF-21) nem, vagy ott nem `owner` szerepű; nem hat.', ['T24', 'T20'], 'TL'))
T.append(('neg-delete-committed-with-leaf', 'N', '`delete_committed_entry` érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére; a törlés hatástalan, riasztás, új Permit elutasítva.', ['T3', 'T20'], 'TL'))
T.append(('pos-delete-committed-without-leaf', 'P', '`delete_committed_entry` olyan COMMITTED-bejegyzésre, amelynek forrás-levele utóbb kompromittáltnak minősített tárból való (`writer_epoch` visszavonva, MIP-PROTO-44), és az utód tárban a kötés-egyszeriségi rekord szabad; a bejegyzés törölve, új Permit kiadható (a MIP-CONF-759 pozitív párja).', [], 'TL'))
T.append(('pos-nonatomic-readback-observed', 'P', 'Nem atomi célon a szolgáltatói visszaolvasással (MIP-MCP-16) megfigyelt átmenet; `proves: request`, `outcome: TRANSITION_OBSERVED`, elfogadva (negatív pár: MIP-CONF-309).', [], 'TL'))
T.append(('pos-cas-rejected-receipt', 'P', 'CAS-elutasított push (`state: REJECTED`, `reason: cas_conflict`) receiptje; `proves: request`, `outcome: REQUEST_DISPATCHED`, elfogadva.', [], 'TL'))
T.append(('neg-cas-rejected-overclaim', 'N', 'CAS-elutasított, diff-eltérés miatt elutasított vagy visszagörgetett atomi írás receiptje `proves: resource_transition`-nel vagy `outcome: TRANSITION_OBSERVED`-dal; elutasítva (a MIP-CONF-762 negatív párja).', ['T4', 'T27'], 'TL'))
T.append(('neg-mandate-bad-signature', 'N', 'Nem a tulajdonos által pinelt kulccsal (hamis kulccsal) aláírt mandátum (MIP-DEF-21) bemutatása érvényes Permit mellett; a Permit nem fogadható.', ['T24', 'T20'], 'TL'))
T.append(('neg-mandate-digest-mismatch', 'N', 'A Permit `mandate_digest`-je nem a bemutatott mandátum (MIP-DEF-21) digestje; a Permit nem fogadható.', ['T3', 'T24'], 'TL'))
T.append(('neg-mandate-old-epoch', 'N', 'A credential-lista módosítása után (új `mandate_version` és `mandate_digest`, MIP-DEF-21; a kibocsátó pillanatképe lépteti a `mandate_epoch`-ot) a régi Permit a MIP-PROTO-20 visszavonási ellenőrzésén bukik.', ['T16'], 'TL'))
T.append(('neg-claims-owner-key-compromise', 'N', 'A receipt `claims` mezője a mandátum vagy a tulajdonosi objektum védelmét állítja a tulajdonos kulcsainak (MIP-DEF-21 aláírókulcs, tulajdonosi autentikátor) kompromittálása ellen, vagy az enum ilyen kódot tartalmaz; séma-hiba.', ['T20'], 'TL'))
T.append(('neg-owner-signing-key-on-agent-host', 'N', 'A tulajdonosi aláírókulcs (MIP-DEF-21) az ügynök vagy a végrehajtó gépén, vagy HSM-en és OS-kulcstáron kívül; a telepítés elutasítva.', ['T11'], 'TL'))
T.append(('pos-mandate-valid', 'P', 'Érvényes, nem lejárt, a tulajdonos által pinelt aláírókulccsal aláírt mandátum (MIP-DEF-21), a Permit `mandate_digest`-je egyezik a végrehajtói oldali fogyasztási pont telepített mandátumával, a verifier mandátum-története szerint a receipt `as_of`-jában aktuális, és a `mandate_epoch`-ja az aktuális pillanatképé; a Permit elfogadva (a MIP-CONF-764–766 és 777–780 pozitív párja).', [], 'TL'))
T.append(('neg-issuer-names-owner-key', 'N', 'A kibocsátó policy-ja vagy regisztere más tulajdonosi aláírókulcsot nevez, és az azzal aláírt mandátumra (MIP-DEF-21) Permitet ad; a végrehajtói oldali fogyasztási pont a hamis mandátumot a telepített mandátumhoz mérve fogyasztás nélkül, a verifier a saját pinjével elutasítja, a Permit nem fogadható; a hosztolt úton a hatás megtörténhet, a receipt a verifiernél bukik (MIP-DIV-22).', ['T24'], 'TL'))
T.append(('neg-package-old-mandate', 'N', 'A credential-lista módosítása után a régi mandátummal (MIP-DEF-21) lezárt csomagra Permit-kérés; a kiadás elutasítva, a csomag újralezárandó (MIP-PROTO-45).', ['T16', 'T13'], 'TL'))
T.append(('pos-package-mandate-match', 'P', 'A csomag mandátum- és policy-digestje egyezik az aktuális mandátuméval és policyéval; a Permit kiadva (a MIP-CONF-771 pozitív párja).', [], 'TL'))
T.append(('neg-delete-committed-false-unanchored', 'N', '`delete_committed_entry` a (b) címen (a forrás-levél egyetlen horgonyzott fejben sem szerepel), miközben a kibocsátó horgony-nyilvántartása szerint a levél horgonyzott fejben áll; a törlés hatástalan, riasztás.', ['T24', 'T20'], 'TL'))
T.append(('neg-delete-committed-successor-occupied', 'N', '`delete_committed_entry` kompromittált tárból való forrás-levél bejegyzésére, az utód tárban a kötés-egyszeriségi rekord foglalt; a bejegyzés törölve, a kötés `state: RECONCILING`, új Permit `release_binding` nélkül elutasítva.', ['T3', 'T51'], 'TL'))
T.append(('pos-crash-before-extend-committed', 'P', 'Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, COMMITTED mutációnál: a hatás már megtörtént (MIP-PROTO-11), a kimenet az `in_flight` rekordban áll; a mutáció a (2) lépéstől folytatódik, a kimenet nem értékelődik újra, és a hatás nem ismétlődik.', [], 'TL'))
T.append(('neg-claims-hosted-enforce-vs-issuer', 'N', 'A receipt vagy az adapter-útlevél `claims` mezője a hosztolt enforce hazug kibocsátó elleni védelmét állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba (MIP-DIV-22).', ['T24', 'T45'], 'TL'))
T.append(('neg-old-mandate-consumption-point', 'N', 'A tulajdonos új mandátum-verziót telepít egészben, a kibocsátó a `mandate_epoch`-ot nem lépteti, és a régi mandátumra kiadott Permit érkezik; a végrehajtói oldali fogyasztási pont a telepített teljes mandátumhoz mérve fogyasztás nélkül elutasítja (`activation_denied`, `retry: none`), a kibocsátónak kérelem nem megy.', ['T24', 'T16'], 'TL'))
T.append(('neg-old-mandate-verifier', 'N', 'A tulajdonos új mandátum-verziót vesz fel a verifier pin-anyagának mandátum-történetébe, a kibocsátó nem léptet; a receipt `as_of`-jában nem aktuális (régebbi vagy még nem érvényes) mandátumra kiadott Permit receiptje nem fogadható (MIP-VER-7, 6. sor: a Permit érvénytelen).', ['T24', 'T16'], 'TL'))
T.append(('neg-consumption-point-no-mandate', 'N', 'Telepített mandátum nélküli (vagy csak digestet tartalmazó konfigurációjú) végrehajtói oldali fogyasztási pont; minden Permit fogyasztás nélkül elutasítva, a kibocsátónak kérelem nem megy.', ['T24'], 'TL'))
T.append(('neg-mandate-expired', 'N', 'Lejárt érvényességű mandátum (a saját lejáratán vagy a policy `mandate_max_validity` értékén túl, MIP-DEF-21); a Permit nem adható ki, és a fogyasztási pont és a verifier sem fogadja el.', ['T16'], 'TL'))
T.append(('neg-git-ref-moved-cas', 'N', 'A védett ág refje a Permit kiadása után előrelépett (a ref aktuális értéke nem a `parent_oid`), a push szülője a `parent_oid`; a CAS-bukást a pre-receive ellenőrzése adja: `state: REJECTED`, `reason: cas_conflict`, E_CAS_CONFLICT a friss OID-dal.', ['T4'], 'TL'))
T.append(('pos-crash-before-extend-store-conflict', 'P', 'Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, `store_conflict` REJECTED mutációnál: hatás nincs, a rekord REJECTED marad, a mutáció a (2) lépéstől folytatódik, a kimenet nem értékelődik újra (a MIP-CONF-775 párja).', [], 'TL'))
T.append(('neg-git-two-hook-outcomes', 'N', 'Egy jti-re a pre-receive hook célspecifikus REJECTED-je mellett a post-receive hook is kimenetet ír, vagy a post-receive REJECTED-et ír; conformance-hiba (MIP-GIT-3).', ['T27', 'T3'], 'TL'))
T.append(('pos-mandate-current-at-asof', 'P', 'A mandátum a receipt horgonyzott (`anchored`) `as_of`-jában aktuális volt (a verifier mandátum-történetében az akkori legutolsó elem), azóta új verzió van; a receipt elfogadva (a MIP-CONF-778 pozitív párja).', [], 'TL'))
T.append(('neg-presented-older-mandate-history', 'N', 'A bemutató a láncban korábbi mandátum-történetet ad, mint amelyet a verifier birtokol; a verifier a sajátjával értékel, és a receipt `as_of`-jában nem aktuális mandátum miatt elutasít.', ['T24', 'T17'], 'TL'))
T.append(('neg-mandate-self-asserted', 'N', '`self_asserted` `as_of` mellett a mandátum-állapot `mandate_status_evaluation: not_evaluated`; a receipt legfeljebb `proves: request`.', ['T19'], 'TL'))
T.append(('neg-mandate-history-stale-nts', 'D', '`nts` `as_of` mellett a verifier legfrissebb mandátum-láncelemének kora nagyobb a Permit TTL-jénél; a receipt nem fogadható.', ['T19', 'T16'], 'TL'))
T.append(('neg-approval-key-not-in-installed-mandate', 'N', 'Valódi, aktuális mandátum-digestű Permit, amelynek `approvals` elemében a mandátumban nem szereplő kulccsal aláírt assertion-rekord áll; a végrehajtói oldali fogyasztási pont a telepített credential-listából fogyasztás és kibocsátói kérelem nélkül elutasítja.', ['T24', 'T13'], 'TL'))
T.append(('neg-claims-verifier-withheld-mandate', 'N', 'A receipt `claims` mezője azt állítja, hogy a verifier a visszatartott újabb mandátum-láncelem ellen védett, vagy az enum ilyen kódot tartalmaz; séma-hiba (MIP-DIV-22).', ['T24'], 'TL'))
T.append(('neg-ref-update-fails-after-pre-receive', 'N', 'A pre-receive ellenőrzése átmegy (ATTEMPTED), a ref-frissítés bukik (lock, verseny); a post-receive a refről nem kap sort, a jti `state: RECONCILING` (`outcome: UNCERTAIN`, MIP-GIT-4), és a feloldó mutáció a ref visszaolvasása alapján: nem frissült ref → REJECTED-levél `reason: cas_conflict`-tal (E_CAS_CONFLICT, a friss OID), frissült ref → COMMITTED-levél (MIP-GIT-3).', ['T4', 'T27'], 'TL'))
T.append(('pos-reconcile-ref-updated', 'P', 'A post-receive kimenete hiányzott, a jti `state: RECONCILING`; a ref visszaolvasása frissült refet mutat, és a tár írójának feloldó mutációja COMMITTED-levelet ír, a receipt a MIP-GIT-4 úton (a MIP-CONF-790 pozitív párja).', [], 'TL'))
T.append(('neg-cbor-noncanonical', 'N', 'Kanonikus bájt vagy digest-preimage nem determinisztikus CBOR-ban: nem legrövidebb hosszú egész vagy hossz, határozatlan hosszú elem, nem bájtlexikografikus map-kulcsrend vagy duplikált map-kulcs (MIP-WIRE-1); elutasítva.', ['T34'], 'TL'))
T.append(('neg-cwt-key-type', 'N', 'COSE-objektum payloadjában szabványos claim (például `iss`) szöveg-kulccsal, vagy MIP-specifikus mező (például `package_digest`) egész kulccsal (MIP-WIRE-15, 2.1 tábla); séma-hiba.', ['T49'], 'TL'))
T.append(('neg-cose-header', 'N', 'COSE_Sign1 `typ` nélkül, más objektumtípus `typ`-jával (például receipt `typ`-pal benyújtott Permit), `kid` nélkül vagy a kulcs RFC 9679 thumbprintjétől eltérő `kid`-del, vagy az unprotected fejlécben a MIP-OBJ-28 horgony-mezőin kívüli elemmel (MIP-WIRE-16); nem fogadható.', ['T49'], 'TL'))
T.append(('neg-schema-mirror', 'N', 'Egy MIP-OBJ-1 objektum sémafájlja eltér a 2.1 mezőtáblától (hiányzó, többlet- vagy más kulcstípusú mező), vagy a sémafájl, illetve az arany fájl nem a 4.1 tábla szerinti néven és helyen áll; a CI elutasítja.', [], 'TL'))
T.append(('neg-verifier-output', 'N', 'A verifier kimenete nem JCS-sorosított JSON, hiányzik belőle az 5.1 tábla egy mezője, verdikt-néven kívüli nevet ír a `signers` mezőbe (a `countersigner` null-ja ellenjegyzés-objektum nélkül nem név), vagy az exit kód nem az 5.1 tábla szerinti (0, 1, 2, 3) a négy feltételre (MIP-VER-29); a conformance elutasítja.', [], 'TL'))
T.append(('neg-policy-not-owner-signed', 'N', 'Kibocsátói policy, amelyet nem a tulajdonos pinelt aláírókulcsa (MIP-DEF-21) írt alá (például a kibocsátó kulcsa vagy más tulajdonosi kulcs); a verifier elutasítja, a receipt legfeljebb `proves: decision` (MIP-VER-27).', ['T24'], 'TL'))
T.append(('neg-cose-envelope', 'N', 'MIP-OBJ-1 objektum 18-as vagy 61-es CBOR-taggel, leválasztott payloaddal, nem üres external_aad-dal, vagy nem a „Signature1” Sig_structure-on számolt aláírással (MIP-WIRE-17); nem fogadható.', ['T49'], 'TL'))
# MIP 1.2an: a P2a ütközéseinek tesztjei
T.append(('pos-consume-record-leaves-golden', 'P', 'Teljes rekordú arany levél-vektor (conformance/vectors/consume-record.v1.leaves.json; öt rekord, a végső `store_root` a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171; a fájl a forrás-MIP sha256-ját is hordozza, ezért a MIP a tartalmát nevezi, nem a fájl-hasht): a valódi kibocsátói rekordok (ATTEMPTED, COMMITTED, ATTEMPTED, REJECTED `wire_mismatch` a `wire_evidence_hash`-sel, CANARY_IMPORT) CBOR-ja, levelei (SHA-256(0x00 ‖ CBOR(rekord))), a sorszám szerinti gyökerek és a fejlánc a vektorral egyezik (a MIP-CONF-564 és -615 Merkle-szerkezeti vektorai mellett).', ['T30'], 'TL'))
T.append(('neg-wire-bad-body', 'N', 'Hibás vagy nem-CBOR (köztük nem determinisztikus kulcssorrendű) törzs, hiányzó vagy ismeretlen mező a kibocsátói végponton: HTTP 400 törzs nélkül, PROTO-8 map nélkül; jti és lease nem keletkezik.', ['T30'], 'TL'))
T.append(('neg-wire-content-type', 'N', 'A kibocsátói végpont kérése nem `application/cbor` Content-Type-pal: HTTP 400 törzs nélkül; jti és lease nem keletkezik.', ['T30'], 'TL'))
T.append(('neg-soft-store-enforce-active', 'N', 'Nem-attesztáló (szoftveres) tárból írt receipt `ENFORCE_ACTIVE`-ot vagy nem-`observe` `enforcement`-et állítana: a kibocsátó a szoftveres tárat nem-attesztálóként regisztrálja, a Permit `enforcement: observe`, és a soft tár receiptje `OBSERVE_ONLY`, `ENFORCE_ACTIVE` nélkül.', ['T23'], 'TL'))
T.append(('neg-unsupported-version', 'N', 'Permit-kérés régebbi vagy ismeretlen `mip_version`-nel: E_UNSUPPORTED_VERSION (HTTP 422), jti nincs.', ['T49'], 'TL'))
T.append(('neg-binding-held', 'N', 'Permit-kérés foglalt kötésre (élő Permit, COMMITTED, RECONCILING vagy bizonyíték nélküli REJECTED): E_BINDING_HELD (HTTP 422).', ['T3'], 'TL'))
T.append(('neg-policy-denied', 'N', 'Permit-kérés, amelyet a policy nem enged, illetve kanári-csomagra: mindkettő E_POLICY_DENIED, bájtra azonos elutasítás-map-pel.', ['T28'], 'TL'))
# MIP 1.2ao: a P2b, a P3 és a P3b tesztjei, és a két EP-szabály negatívja
T.append(('neg-fallback-revocation', 'N', 'Fogyasztó aktiválással aktivált, az aktiválást követő második horgonyzásig fej (levél) nélkül maradt jti: visszavonva, a visszavonási pillanatképben, tulajdonosi riasztással; a levéllel horgonyzott jti nem.', ['T3'], 'TL'))
T.append(('neg-fallback-read-check', 'N', 'Az olvasó (pull_request) check aktiválása nem fogyaszt, és nem tárgya a tartalék-visszavonásnak: három horgonyzás után sincs visszavonás.', ['T3'], 'TL'))
T.append(('neg-mandate-workloads-empty', 'N', 'Üres `scope.workloads` a mandátumban: a Permit érvénytelen, SIGNATURE_OR_PERMIT_INVALID, ok `E_MANDATE_WORKLOADS`, exit 1.', ['T1'], 'TL'))
T.append(('neg-mandate-workloads-missing', 'N', 'Hiányzó `scope.workloads` a mandátumban: séma-hiba, a Permit érvénytelen, exit 1.', ['T1'], 'TL'))
T.append(('pos-tpm-anchored-receipt', 'P', 'Az első horgonyzott receipt TPM-tárból: RFC 3161 a receipt signature-mezőjén, `anchored` ellenjegyzés; a verifier exit 0, `proves: request`, `proves_ceiling: request_row`.', ['T19'], 'TL'))
T.append(('pos-soft-tpm-parity', 'P', 'A szoftveres és a TPM-tár ugyanarra a rekordsorra ugyanazt a `store_root`-ot és fejláncot adja.', ['T51'], 'TL'))
T.append(('pos-head-chain-real-nv', 'P', 'A MIP-CONF-662 fejlánc-vektora (P, E_0, E_1–E_3) bájtra egyezik a valódi TPM_NT_EXTEND index `NV_Read`-del olvasott értékével.', ['T51'], 'TL'))
T.append(('neg-cas-conflict-self-fetch', 'N', 'Hosztolt git `cas_conflict` REJECTED kötése: a kibocsátó saját lekérése szabadítja (a ref nem a `parent_oid`, a célérték a first-parent láncról nem érhető el, a tiltás megszakítás nélkül állt), a tár a `release_binding` lépéssel; megszakított tiltásnál a kötés foglalt marad.', ['T4', 'T45'], 'TL'))
T.append(('neg-hosted-reader-no-consume', 'N', 'A hosztolt olvasó check (pull_request): az aktiválás `check: read`, a tárba nem ír, a jti nem fogy, merge nincs.', ['T31'], 'TL'))
T.append(('neg-hosted-diff-mismatch', 'N', 'A merge-eredmény fája nem a Permitben kötött `tree_sha256` (a groupban más fájl): REJECTED `diff_mismatch`, a check bukik, merge nincs.', ['T31', 'T57'], 'TL'))
T.append(('neg-hosted-foreign-aud', 'N', 'Más telepítés `aud`-ja a hosztolt checknél (MIP-PROTO-24): `check_rejected`, kibocsátói kérelem és tár-írás nélkül.', ['T43'], 'TL'))
T.append(('neg-two-pr-group-tpm-observe', 'N', 'Két PR-es merge group attesztáló (TPM-) tárral, enforce-képes leltár mellett: a receipt `observe`, `merge_group_size: 2`, verifier exit 0; `required_check_post` nem írható.', ['T31'], 'TL'))
T.append(('neg-installation-mandate-admin', 'N', 'Installációs mandátum: a tulajdonos a repó adminja (nem-admin elutasítva), a `scope.workloads` a végrehajtó és a hosztolt check SPIFFE ID-ja; a Permit `aud`-ja „<app_id>:<installation_id>”, a régi workload a hatókörön kívül.', ['T43', 'T30'], 'TL'))
T.append(('neg-webhook-hmac', 'N', 'Webhook rossz titokkal vagy `X-Hub-Signature-256` nélkül: HTTP 401, a check nem fut (a 2.2 kivétel-sora).', ['T30'], 'TL'))
T.append(('pos-app-jwt-token', 'P', 'Az App-JWT bájtsora (a 2.2 kivétel-sora) azonos bemenetre bájtra azonos; idegen kulcs és lejárt JWT 401; az installation token a lejárat előtti 300 s tartalékon belül cserélődik.', ['T30'], 'TL'))
T.append(('pos-permit-chain', 'P', 'A Permit és a csomag a Permit-repó `refs/coderifts/permits` láncán; minden elem egy commit (`permit.cose`, `package.cbor`, `previous`), az elemek egymásra épülnek; a check a Permit-digest szerint a láncról olvas, és a fogyasztás ezzel COMMITTED.', ['T41'], 'TL'))
T.append(('neg-chain-repo-permissions', 'N', 'A publikáló App a munkarepót nem éri el (404), a check App a Permit-repót nem írhatja (403); két egyidejű publikálás CAS-újrapróbával, mindkét elem a láncon.', ['T41', 'T23'], 'TL'))
T.append(('neg-chain-ref-protection', 'N', 'A lánc-ref force push- és törlés-tiltása nélkül a cél `observe`; a lánc-ref két leltár közti nem fast-forward lépése vagy a `previous`-integritás hibája `tainted`; a munkarepó `refs/coderifts/*`-ja mellett `observe`.', ['T41', 'T45'], 'TL'))
T.append(('neg-check-rejected', 'N', 'A hosztolt check aktiválás előtti elutasításai (hiányzó trailer, idegen `aud`, a láncon nem található Permit, a lánc és a trailer jti-eltérése): a MIP-OBJ-42 rekord `check_rejected`, kibocsátói kérelem nélkül; a kibocsátó elutasítása `activation_denied`.', ['T41', 'T43'], 'TL'))
T.append(('pos-failure-report-revokes', 'P', 'A cél-ellenőrzés bukása után a REJECTED `diff_mismatch` levél mellett aláírt bukás-jelentés (a 2.1 mezőivel), a check-run outputjában a digestje; a kibocsátó a receipt-nyilvántartás mellé veszi, és a jti-t visszavonja.', ['T24'], 'TL'))
T.append(('neg-failure-report-foreign-key', 'N', 'Más kulccsal aláírt bukás-jelentés hatástalan, a jti nem vonódik vissza; a jelentés terminális: ugyanarra a jti-re a második jelentésnek nincs hatása.', ['T24'], 'TL'))
T.append(('pos-verifier-failure-report', 'P', 'A verifier a bundle opcionális bukás-jelentését a kimenet nem-verdikt `failure_report` mezőjében nevezi; a verdikt, a `proves` és a többi 5.1 mező a jelentés nélküli bundle-ével azonos; idegen kulccsal aláírt jelentés `unknown_signer`.', ['T24'], 'TL'))
T.append(('neg-assurance-above-store', 'N', 'A receipt `assurance_level`-je nem-`observe`, de az `attestation_result.status` nem `pass` (a tár nem attesztáló): séma-hiba (MALFORMED), exit 2.', ['T23', 'T47'], 'TL'))
T.append(('neg-mandate-issuer-signed', 'N', 'A mandátumot a kibocsátói kulcs írja alá, és a kulcs a tulajdonosi pinben is áll: a Permit érvénytelen, SIGNATURE_OR_PERMIT_INVALID, exit 1.', ['T24', 'T20'], 'TL'))

# --- MIP 1.2ap (a döntési tábla tételei; a törölt sor száma nem kerül újra kiosztásra)
def _set(key, title=None, typ=None, trs=None):
    i = next(n for n, t in enumerate(T) if t[0] == key)
    k, ty, ti, tr, src = T[i]
    T[i] = (k, typ or ty, title if title is not None else ti, tr if trs is None else trs, src)
_set('neg-queue-pr-ahead', 'A merge group alapja a Permit kiadása után elmozdult (nem a `parent_oid`); a fogyasztó check aktivál, ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, és a kötés a REJECTED levél szabálya szerint a Permit lejáratáig foglalt.')
_set('pos-parent-moved-new-permit', 'A hosztolt merge group alapja elmozdult (új `parent_oid`); a fogyasztó check aktivál, ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, a kibocsátó a jti-t visszavonja, és az új `parent_oid`-ra kért új csomag Permitje kiadva (a régi kötés a REJECTED levél szabálya szerint foglalt).')
_set('neg-pop-replay', 'A hosztolt fogyasztó check újrafutása (re-run) egy már fogyasztott jti-re a tárolt rekord idempotens olvasása; új aktiválás nincs, a kimenet a tárolt rekordé.')
_set('ver-wrong-pair-approved', 'Rossz pár: jóváhagyott, ki nem küldött kérés `outcome: REQUEST_DISPATCHED`-dal; pending — a verifier a kiküldés tényét a bundle-ből nem méri; a sor a 12.9-ben `pending` jelölést kap.')
_set('neg-permit-wire-digest', 'Permit kötött `wire_digest` mezővel; séma-elutasítás: HTTP 400 törzs nélkül (MIP-WIRE-18).')
_set('neg-auto-retry', 'Kapcsolatbontás injektálva; az injektálás a broker kimenő rétegében és a szerver oldali kapcsolatbontással mérve; a kliens-, proxy- és SDK-réteg a broker kimenő rétegébe esik; egyik réteg sem küld újra; a mérés a broker kimenő kereteinek száma, nem a hatás (a szolgáltatói dedup elrejtheti).')
_set('pos-anchor', 'RFC 3161 időbélyeg a köteg Merkle-gyökerén, RFC 9921 fejlécben, inclusion proof a receipthez csatolva; a kibocsátó a köteg-gyökér RFC 3161 horgonyát ellenőrzi; a verifier a receiptenkénti horgonyt (MIP-OBJ-28).')
_set('neg-teb-numeric', T[next(n for n, t in enumerate(T) if t[0] == 'neg-teb-numeric')][2] + ' A nyers korlát 67,5 ms, a `time_error_bound` mezőérték 68 (felfelé kerekítve).')
_set('neg-reactivate-other-reason', 'Más okú (`reason` ≠ `wire_mismatch`) REJECTED rekord után, a Permit lejárata (`not_after` + `anchor_grace`) előtt ugyanarra a package_digest-re a kiadás (E_BINDING_HELD) vagy az aktiválás bukik.')
_set('neg-enum-missing', 'A JSON Schema / CDDL enumjából hiányzó tiltó érték (SEAL-24 séma-konformancia) a séma-ellenőrzésen bukik.')
_set('neg-revoked-epoch-hook-no-record', 'Visszavont `writer_epoch`, érvényes Permit és bizonyíték, önüzemeltetett hook; elutasítás fogyasztás nélkül, a tárban nincs REJECTED rekord, az ok (általános `activation_denied`) a hook audit-rekordjában; a részletes ok a kibocsátó auditjában.')
_MODE = ' Mérési mód: a telepített pre-receive hook közvetlen hívása a git hook-környezetével (`GIT_DIR`, `GIT_PUSH_CERT_NONCE_STATUS`, üres stdin).'
_set('neg-git-cert-nonce-status', T[next(n for n, t in enumerate(T) if t[0] == 'neg-git-cert-nonce-status')][2] + _MODE)
_set('neg-push-zero-refs', T[next(n for n, t in enumerate(T) if t[0] == 'neg-push-zero-refs')][2] + ' Mérési mód: a telepített pre-receive hook közvetlen hívása a git hook-környezetével (`GIT_DIR`, üres stdin).')
_set('neg-f2-schema-hash', 'Az F2 séma hashe eltér a fordító-regiszterben pinnelttől; elutasítva.')
_set('neg-extensions-omitted', 'törölve 1.2ap, U-85', 'D', [])
_set('neg-personal-core', 'törölve 1.2ap, U-97', 'D', [])
T.append(('pos-snapshot-ttl-equal', 'P', 'Pontosan a Permit TTL-jével egyező korú visszavonási pillanatkép a fogyasztási ponton; élesítés (MIP-PROTO-21: legfeljebb a TTL).', ['T16', 'T53'], 'TL; 1.2ap U-78'))
T.append(('neg-snapshot-unsigned', 'N', 'Nem a kibocsátó aláírt visszavonási pillanatképe a fogyasztási ponton; nincs élesítés.', ['T16'], 'TL; 1.2ap U-78'))
T.append(('neg-jti-other-issuer-key', 'N', 'Ugyanaz a jti más kibocsátói kulccsal aláírt Permitben; nincs aktiválás, nincs tárrekord.', ['T3'], 'TL; 1.2ap U-79'))
T.append(('neg-expired-exec-cp', 'N', 'Lejárt Permit a végrehajtói fogyasztási ponton; nincs aktiválás, nincs tárrekord (a hook-változat: MIP-CONF-390).', ['T3'], 'TL; 1.2ap U-79'))
T.append(('pos-jti-twice-exec', 'P', 'Ugyanaz a jti kétszer a végrehajtói fogyasztási ponton; a cél egyszer érintett, a második fogyasztás a tárolt rekordot adja.', ['T3'], 'TL; 1.2ap U-79'))
T.append(('neg-mandate-scope-branch', 'N', 'Permit-kérés a mandátum `scope.branch`-én kívüli refre; E_MANDATE_SCOPE (`field_path: target_scope`), Permit és lease nélkül.', ['T1'], 'TL; 1.2ap U-115'))
T.append(('neg-mandate-scope-repo', 'N', 'Permit-kérés a mandátum `scope.repo`-ján kívüli repóra (hosztolt: `repository_full_name`, önüzemeltetett: `repo_url_hash`); E_MANDATE_SCOPE, Permit és lease nélkül.', ['T1'], 'TL; 1.2ap U-115'))
T.append(('neg-mandate-scope-host', 'N', 'Permit-kérés a mandátum `scope.hosts`-án kívüli MCP/HTTP-hosztra; E_MANDATE_SCOPE, Permit és lease nélkül.', ['T1'], 'TL; 1.2ap U-115'))
T.append(('neg-consume-leaf-rejected-transition', 'N', 'A bundle consume-levele a receipt jti-jére REJECTED, a receipt `outcome`-ja `TRANSITION_OBSERVED`; séma-hiba (MALFORMED).', ['T4', 'T27'], 'TL; 1.2ap U-116'))
T.append(('neg-consume-leaf-rejected-rt', 'N', 'A bundle consume-levele REJECTED, a receipt `proves: resource_transition`; séma-hiba (MALFORMED).', ['T4', 'T27'], 'TL; 1.2ap U-116'))
T.append(('pos-consume-leaf-committed', 'P', 'A bundle COMMITTED consume-levele a receipt jti-jére; a verdikt és a `proves` a levél nélküli bundle-ével azonos.', [], 'TL; 1.2ap U-116'))
T.append(('neg-unanchored-rt-ceiling', 'N', 'Horgonyozatlan receipt `outcome: TRANSITION_OBSERVED`-dal és megbízható szerver-állítással: a plafon `proves: request` (MIP-OBJ-26), a saját `proves: resource_transition` séma-hiba (MALFORMED).', ['T19'], 'TL; 1.2ap U-117'))
T.append(('neg-pin-unsigned-key', 'N', 'A pin-anyag tulajdonosi kulcs-bejegyzései közt aláírt objektum nélküli kibocsátói kulcs; elutasítva, E_PIN_UNSIGNED_KEY.', ['T24', 'T20'], 'TL; 1.2ap U-51'))
T.append(('neg-hook-install-ff-deletes', 'N', 'Önüzemeltetett munkarepó `receive.denyNonFastForwards` és `receive.denyDeletes` nélkül: a hook telepítése elutasítva; beállítva a force push és a törlés git-szinten bukik.', ['T27'], 'TL; 1.2ap U-114'))
T.append(('neg-writes-suspended', 'N', 'Új író a leltár után: a cél `writes_suspended`, új Permit nincs (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`).', ['T58'], 'TL; 1.2ap U-72'))
T.append(('pos-writes-suspended-reattest', 'P', 'A `writes_suspended` cél a tulajdonos aláírt újraattesztálása után feloldva; új Permit kiadható.', ['T58'], 'TL; 1.2ap U-72'))
T.append(('neg-json-grammar', 'N', 'RFC 8259 / I-JSON nyelvtani hiba (BOM, vezető nulla, nyers vezérlőkarakter, záró vessző, nem string kulcs, maradék) a lezárási bemenetben; elutasítva.', ['T34'], 'TL; 1.2ap U-83'))
T.append(('neg-seal-size-limit', 'N', 'A mandátum `package_size_limit`-jénél nagyobb lezárási bemenet; elutasítva.', [], 'TL; 1.2ap U-84'))
T.append(('neg-deadline-codes', 'N', 'A csomag határideje: az első kérésre, ha az `expires_at` nem hagy `veto_window + lease_queue_max + margin` időt, E_PRECONDITION_FAILED; a regisztrált csomagra a határidő − leeway után E_EXPIRED, állapot EXPIRED.', [], 'TL; 1.2ap U-77'))

T.append(('neg-consume-leaf-unanchored-root', 'N', 'A consume-levél `store_root`-ja nem a bundle horgonyzott gyökere; MALFORMED.', [], 'TL; 1.2ap javítás'))
