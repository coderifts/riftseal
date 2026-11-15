# Hatásengedélyező Minimális Integrációs Profil (MIP)

## Mit kérünk a bírálótól

Három osztályban kérünk találatot, és osztályonként pontozunk:

- **A) RÉS:** olyan támadás vagy állapot, amelyet a szabályok együttese nem zár; a támadó lépéseivel, és annak a szabálynak a megnevezésével, amelynek fognia kellene, és annak indoklásával, miért nem fogja.
- **B) ELLENTMONDÁS:** két szabály, definíció vagy teszt, amely egymásnak ellentmond; vagy egy MUST vagy MUST NOT szabály, amelynek a 12.9 táblában megadott tesztje a szabály teljesülését és sérülését nem választja el; vagy egy 12.8 T-sor, amelyhez nincs a támadást kiváltó negatív teszt.
- **C) HIBÁS HIVATKOZÁS:** egy hivatkozás-oszlopban álló szabvány-, RFC-, API- vagy dokumentációs állítás, amely az élő elsődleges forrásban nem úgy áll; az URL-lel, a szakasszal és a forrás pontos mondatával.

Minden találathoz kérjük: a szabály- vagy teszt-azonosítót (`MIP-…`), a forrás URL-jét és a forrás dátumát. Kitalált számot (méretet, arányt, verziót, dátumot) ne írjon; ahol szám kell, a mért forrással együtt.

Ez az 1.2aq kiadás az 1.2ap-ból: a döntési tábla 44 tétele; tételenként a 17. Változásnapló.

**MIP-verzió: 1.2aq** · azonosító-karakterlánc a receiptben és a végpont-szerződésben: `effect-permit-mip/1.0` · kelt: 2026-11-15 · bírálati másolat

Az 1.2aq kiadás az 1.2ap-ból: a döntési tábla 44 tétele (U-123…U-166; döntés: a tábla javaslata, kivéve U-123 (b), U-131 (a), U-135 (c), U-161 (a)): a DB-adapter, a szállítási identitás, a policy-táblák, a harness-napló, a mérési terv és a szóló profil szövegezése, három új opcionális mező (a policy `db_servers` és `model_provider_hosts`, a receipt `solo`), az adapter-útlevél objektum, a zárt enumok enum-vetítése, négy új szabály (MIP-DB-16, MIP-PROTO-47, MIP-SOLO-11, MIP-CONF-9), hét új conformance-teszt (MIP-CONF-850…856), három törölt (MIP-CONF-338, MIP-CONF-267, MIP-CONF-252), és a nem normatív 18. melléklet (hibakódok területenként); tételenként: 17. Változásnapló.

## 0. Hatókör, verzió, kulcsszavak, azonosítók, hivatkozások

- **Hatókör.** A MIP a hatásengedélyező normatív része: objektumok, bájtok, protokoll, pre-seal szabályok, verifier, adapterek (git, MCP/HTTP, adatbázis, interaktív), szóló profil, fordítók, conformance, mérési terv. Az indoklás a tervben él; a MIP csak szabályt és tesztet tartalmaz.
- **Verzió.** Ez a fájl a MIP 1.2aq; a dokumentum-revízió nem a wire-verzió, ezért az `effect-permit-mip/1.0` azonosító-karakterlánc változatlan. A receipt és minden végpont-üzenet hordozza a `mip_version` mezőt; ismeretlen verzióra a verifier UNKNOWN_PROFILE_VERSION-t ad (MIP-VER-21).
- **Kulcsszavak.** MUST, MUST NOT, SHOULD, MAY az RFC 2119 szerint. Minden MUST és MUST NOT sorhoz legalább egy conformance-teszt tartozik (12.9).
- **Azonosítók.** `MIP-<TERÜLET>-<szám>`, területek: OBJ, WIRE, PROTO, SEAL, VER, GIT, MCP, DB, UI, SOLO, XLT, CONF, MEAS, DIV, DEF. Az azonosítók stabilak: törölt szabály száma nem kerül újra kiosztásra, új szabály a terület végére kerül. A conformance-tesztek a CONF területen a 100-as sávtól számozódnak (MIP-CONF-100 …), a CONF-szabályok 1-től.
- **Verdikt-nevek** kizárólag a terv 7. státusz-táblájából és a 7. pont UNKNOWN_PROFILE_VERSION státuszából, és a MIP 5.1 táblájának két aktív-kulcs nevéből (SIGNATURE_VALID, SIGNATURE_OR_PERMIT_INVALID); az aláírónkénti státusz szerkezet, nem új verdikt.
- **Hivatkozások.** `a terv §x` = a terv adott szakasza (ott él az indoklás); `TL` = a 2026-11-07-i bírálati tétellista (ahol ütközik, az újabb); `EM-térkép §x` = a 2026-11-07-i EMILIA-térkép szakasza; `receipts-13`, `caid-05`, `munoz-01` = a megnevezett Internet-Draft revízió.
- **Rövidítések a nyomkövetési táblában.** Fogyasztási pont: `hook` (önüzemeltetett git pre-receive tára), `app` (hosztolt git App tára), `exec` (a végrehajtó attested consume store-ja), `adapter` (az útlevél szerinti, adapterenként egy), `—` (nem fogyasztási szabály). Előfeltétel: `atomic_on_write`, `read_only`, `none`, `bármely`, `—`.

## 1. OBJ — objektumok

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-OBJ-1 | MUST | Minden aláírt MIP-objektum (Permit, receipt, ellenjegyzés-objektum, aktiválási bizonyíték, bukás-jelentés, mandátum és a mandátum-történet lánceleme, MIP-DEF-21, a megbízható erőforrás-szerver állítása, MIP-DEF-18, a kibocsátói policy (a tulajdonos aláírásával, MIP-DEF-21), MIP-VER-27, visszavonási pillanatkép, MIP-OBJ-27, kulcsregiszter és kulcsállapot-pillanatkép, MIP-VER-19, kanári-blokklista, MIP-PROTO-15, tulajdonosi újraattesztálás és konfiguráció-váltás, MIP-PROTO-9, MIP-PROTO-43, a mintavételes utóellenőrzés rekordja, MIP-SOLO-6, kulcsváltó objektum, MIP-DEF-22) COSE_Sign1 objektum (kivétel a WebAuthn-assertionök, azaz a jóváhagyói és a tulajdonosi assertion-rekord, MIP-DEF-20, MIP-OBJ-27, és a fej-assertion, a MIP-PROTO-19 TPM-attesztációja: TPMS_ATTEST és AK-aláírás) a teljesen specifikált Ed25519 (-19) vagy ESP256 (-9) algoritmussal, a polymorphic, Deprecated -7 (ES256) és -8 (EdDSA) elutasítva, és a külső horgonyok a saját profiljuk szerint ellenőrzöttek. | a terv §5 (Permit), §15a; RFC 9864; IANA COSE Algorithms 2026-08-25 (-35/-36 Deprecated; -19, -9, -51, -52, -53 Recommended: Yes); implementációs nyilatkozat: a mért könyvtárak (pycose 1.0.1, go-cose 1.3.0, cose-js 0.9.0, ldclabs/cose 1.3.5) egyike sem hirdeti a -19/-9 azonosítót, a referencia-implementáció saját vékony COSE_Sign1-réteget ad az algoritmus-címkéhez, a kriptó Ed25519 / P-256 (mérve 2026-11-08) |
| MIP-OBJ-2 | MUST NOT | Aláírt MIP-objektum (MIP-OBJ-1) és assertion `alg: none` vagy bármely HMAC-alapú algoritmus alatt nem fogadható el. | a terv §15a |
| MIP-OBJ-3 | MUST | A Permit mezői: `iss`, `aud`, `jti`, `issued_at`, `not_before`, `not_after`, `package_digest`, `policy_digest`, `mandate_digest` (a MIP-DEF-21 mandátum digestje), `policy_epoch`, `mandate_epoch`, `secret_ref` (azonosító és verzió), `broker_transform` (azonosító és verzió), `attestation_profile`, `approvals` (a MIP-DEF-20 szerinti teljes assertion-rekordok listája és az M-of-N kielégülése), `binding_index` (MIP-PROTO-13), `cnf`, `target_scope` (MIP-OBJ-40), `inventory_state` és az enforcement-jogosultság (`enforcement`, a kibocsátó a leltár-eredményből írja alá), `mip_version`. | a terv §5 (Permit) |
| MIP-OBJ-4 | MUST | A `not_after − issued_at` legfeljebb 3600 s, az órák közti leeway 30 s; a verifier a leeway-t a receipt `iat`-jához méri (`not_before` − 30 s ≤ `iat` ≤ `not_after` + 30 s). | a terv §5 (Permit) |
| MIP-OBJ-5 | MUST | A Permit a policy és a mandátum visszavonási epochját két külön mezőben hordozza. | a terv §5 (Permit), §2.10 |
| MIP-OBJ-6 | MUST | A `cnf` kizárólag RFC 8747 szerinti COSE_Key (1) vagy kid (3) a `cnf` claimben (claim key 8), a kid regisztrált kulcsra mutat, és azonosító, workload-név vagy session-id `cnf`-ként séma-hiba. | a terv §4.7, §5 (Permit); RFC 8747 (mérve 2026-11-08) |
| MIP-OBJ-7 | MUST | Az EffectPackage mezői: ActionBindingek listája, olvasott erőforrások `pinned` és `observed` osztályban, kiinduló verziók és generációk, futtatókörnyezet-leíró hash, plafon-profil hash, `translators: [{type, version, digest}]`, policy-, mandátum- és tool-séma-digest, workload-azonosító, végrehajtó-azonosító, méret, hatássugár, opcionális tesztfutás-eredmény, lejárat és a sózott mező-elkötelezések listája. A `tool_schema_digest` a tools/list leíróinak név szerint rendezett tömbjén számolt JCS (teljes RFC 8785 számalak) 2.2 `input`-digestje. | a terv §4.7 |
| MIP-OBJ-8 | MUST | Minden vetület-mező elkötelezése mezőnként egyedi, legalább 128 bites (16 bájt) sóval készül, és só-ütközésnél a csomag nem SEALED; az elkötelezés = SHA-256(a 2.2 `salted-commitment` prefixe ‖ determinisztikus CBOR-tömb [só bstr, legalább 16 bájt; mezőút tstr-tömb; az érték CBOR-elemként]). | a terv §4.7, §15a |
| MIP-OBJ-9 | MUST NOT | Egy csomag nem tartalmazhat egynél több atomitási tartományba tartozó kötést. | a terv §4.7, §6.3 |
| MIP-OBJ-10 | MUST | Az ActionBinding pontosan egy alakot vesz fel: diff-kötés, kérés-kötés vagy lánc-kötés. | a terv §4.8 |
| MIP-OBJ-11 | MUST | Minden kötés `effect_class` mezője READ, MUTATE, EXPORT vagy UNKNOWN, és UNKNOWN kötésre Permit nem adható. Az elutasítás E_POLICY_DENIED, a Cedar-döntéstől függetlenül és előtte. | a terv §4.8; 1.2aq U-144 |
| MIP-OBJ-12 | MUST | A `reversibility` értéke `exact`, `compensating` vagy `none`, és minden más érték elutasítás. | a terv §4.8, §11 |
| MIP-OBJ-13 | MUST | A kérés-kötés az `action_digest`-et lezáráskor, a `wire_digest`-et küldéskor hordozza (MIP-WIRE). | a terv §2.5 |
| MIP-OBJ-14 | MUST | A kötés `precondition` mezője `atomic_on_write`, `read_only` vagy `none`, az adapter-útlevél deklarációja szerint. | a terv §4.8 |
| MIP-OBJ-15 | MUST | A kötés `predicates` mezője nevezett tények listája, mindegyik a lezáráskor rögzített értékkel, és a végrehajtó a végrehajtás pillanatában újraértékeli őket, eltérésnél `state: REJECTED`. | TL |
| MIP-OBJ-16 | MUST NOT | Predikátum értéke nem származhat az ügynöktől; a TCB számolja. | TL; a terv §2.2 |
| MIP-OBJ-17 | MUST | A jóváhagyói assertion WebAuthn passkey-assertion, a MIP-DEF-20 szerinti assertion-rekord, amelynek content-je [decision (`approve` \| `veto`), `package_digest`, `display_digest`] (a csomag-hash, illetve a készülék által a kanonikus bájtból renderelt megjelenítés hashe (MIP-XLT-10), amelyet a receipt-mag `display_digest`-je (MIP-OBJ-23) tükröz), és a nonce-t a kibocsátó egyszer használja el. | a terv §5 (Jóváhagyás); https://www.w3.org/TR/webauthn-3/ §13.4.3 Cryptographic Challenges (mérve 2026-11-09): „the values of both PublicKeyCredentialCreationOptions.challenge and PublicKeyCredentialRequestOptions.challenge MUST be randomly generated by Relying Parties in an environment they trust (e.g., on the server-side), and the returned challenge value in the client’s response MUST match what was generated.”, „In order to prevent replay attacks, the challenges MUST contain enough entropy to make guessing them infeasible. Challenges SHOULD therefore be at least 16 bytes long.” |
| MIP-OBJ-18 | MUST | Minden assertion (köztük a MIP-DEF-20 szerinti jóváhagyói és tulajdonosi assertion-rekord) UV-bitje be van állítva, különben az assertion elutasítva (a U2F-formátumú autentikátor assertionjében az UV-bit mindig 0, WebAuthn L3 §6.1.2). | TL; EM-térkép §5(a) |
| MIP-OBJ-19 | MUST | A jóváhagyói és a tulajdonosi credential-bejegyzés a tulajdonos által aláírt mandátum (MIP-DEF-21) része, mezői: `credential_id`, nyilvános kulcs (COSE_Key), `key_class` (`A`: eszközhöz kötött kulcs, `B`: szoftverkulcs), AAGUID, attesztáció-formátum és -típus (a MIP-SOLO-1 engedőlistája szerint), szerep (`approver` \| `owner`) és a regisztráció ideje; kiállító: a tulajdonos, a mandátum aláírásával (a MIP-DEF-21 tulajdonosi aláírókulcsával), a regisztrációkor ellenőrzött attesztáció alapján; tároló: a mandátum (a Permit `mandate_digest`-je köti; a végrehajtói oldali fogyasztási ponton a tulajdonos által egészben, a credential-listával telepített aktuális mandátum, MIP-DEF-21) és a kibocsátó kulcsregisztere mint a mandátum vetülete (nem forrás); ellenőrző: a kibocsátó a kiadáskor, a fogyasztási pont és a verifier a Permitnél és a tulajdonosi objektumnál, amely az `approvals` elem és a tulajdonosi objektum `credential_id`-ját a mandátum credential-listájával egyezteti, a nyilvános kulcsot és a `key_class`-t onnan olvassa (az assertion-rekord `key_class`-t nem hordoz), és a kibocsátói kulcsregiszterben álló, de a mandátumban nem szereplő, vagy a szerepével nem egyező credential mellett elutasít. A kibocsátó a mandátum telepítésekor is ellenőrzi a credential-bejegyzések attesztációját a MIP-SOLO-1 engedőlistájához: az `owner` szerepű bejegyzését profiltól függetlenül, szóló profilban mindegyikét (E_CREDENTIAL_ATTESTATION). | TL; EM-térkép §4; 1.2aq U-148 |
| MIP-OBJ-20 | MUST | A vétó a MIP-DEF-20 szerinti, `decision: veto` content-ű, saját nonce-szal kiadott és ezért eltérő challenge-ű assertion-rekord, nem a jóváhagyó assertion fordítottja. | a terv §5 (Jóváhagyás) |
| MIP-OBJ-21 | MUST | A receiptet a végrehajtó aláírja, a kibocsátó, ha elérhető, a MIP-OBJ-22 határidején belül külön ellenjegyzés-objektummal ellenjegyzi, amely a kibocsátó idejét hordozza, a végrehajtó által aláírt törzs hashét köti, horgonyzott receiptnél OBJ-28 szerinti horgonyt hordoz, amelyet a policy listáján álló TSA vagy napló ad, és ekkor a határidőt a horgony ideje méri, nem a kibocsátói idő, a határidőn túli horgony-idejű ellenjegyzés nem érvényes ellenjegyzés (MIP-VER-10: legfeljebb `proves: decision`), horgonyozatlan receipt ellenjegyzése `countersign_time: self_asserted` értéket hordoz (ez csak horgonyozatlan receipt mellett számít), és a `countersign` állapot nem része a végrehajtó által aláírt törzsnek; a `countersign_time` értéke `anchored` vagy `self_asserted`, `anchored` mellett az ellenjegyzés unprotected fejlécében a MIP-OBJ-28 horgony kötelező, és a `vdp` (396) eleme bájtra a receipt horgonyának (2.1 `anchor`) `vdp`-je, `self_asserted` mellett tilos; az ellenjegyzés `issuer_verified` mezője a kibocsátó saját lekérésével igazolt receipt-mezők útjainak tömbje (üres: nincs jelölés; MIP-GIT-25, MIP-VER-23). | a terv §7; TL |
| MIP-OBJ-22 | MUST | Ha a kibocsátó az élesítés után nem érhető el, a receipt ellenjegyzés-objektum nélkül marad, és a verifier a policyban rögzített határidőig (a receipt `iat`-ja + a policy `countersign_deadline`-ja, MIP-VER-27) `countersign: pending`, utána `countersign: lapsed` állapotot számol; a kibocsátó horgony-ellenjegyzése megnevezi a horgonyzáskor érvényes kulcsállapot-pillanatkép azonosítóját (MIP-VER-19); a kibocsátó elérhetetlensége alatt új aktiválás nincs (MIP-PROTO-42), így új receipt sem születik; az élesítés után kiadott receiptek fejét is a következő horgonyzáskor nyújtja be a végrehajtó (MIP-PROTO-44), és más benyújtási ág nincs. | a terv §7 |
| MIP-OBJ-23 | MUST | A receipt-mag mezői: csomag-hash, `binding_index` (MIP-PROTO-13), döntés (`decision` ∈ {`approve`: jóváhagyói assertionnel kiadott Permit; `auto`: automatikus Permit, allowlist alapján, assertion nélkül; `deny`: observe-módban a kibocsátó elutasító döntése, Permit nélkül, `proves: decision`}), Permit (jti, aud, idők), kulcsstátusz-pillanatkép, `outcome`, új generáció, `assurance_level`, izolációs profil, plafon-profil hash, attesztációs eredmény értékelési profillal, fordító-digestek, `display_digest` (a megjelenítés hashe), workload-azonosító, egress-szabály-verzió, inference-egress összesítés, a visszavonó csomag commitmentje, `proves`, `enforcement` ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`}, `inventory_state_at_issuance` (a Permitben a kibocsátó által aláírt `inventory_state` tükrözése, eltérés séma-hiba) és `inventory_state_at_consumption` (a MIP-GIT-28 fogyasztáskori újraolvasása), mindkettő ∈ {`clean`, `unknown`, `tainted`}, ahol az utóbbi csak romolhat (`clean` → `unknown` → `tainted`; a kiadáskorinál jobb érték séma-hiba), és az `enforcement` legfeljebb a Permitben aláírt érték, és minden nem-`clean` `inventory_state_at_consumption` mellett `enforcement: observe`, git-receiptben kötelezően a `new_tip_oid`, hosztolt úton a merge group PR-száma (`merge_group_size`, uint; `required_check_post` mellett 1; nem hosztolt úton null, MIP-DIV-8), `mip_version`, vetület-verzió, `clock_source` (`nts`), `time_error_bound` (aláírt), `claims` (a MIP-OBJ-41 zárt enumjából), a kötés előfeltétele (`precondition`, a MIP-OBJ-14 értéke), a tovagyűrűzés útlevél szerinti modellezettsége (`propagation_modeled`, bool) és az egress-zárás (`egress_closed`, bool) a MIP-VER-17 feltételeiként, és a fogyasztási rekordot író tár azonosítója és írói epochja (`store_id`, `writer_epoch`, a MIP-OBJ-26 és a MIP-PROTO-9 rekordjáé); a receipt-mag CWT-claimje az `iat` (6), a végrehajtó NTS-ideje, amelyhez a `clock_source` és a `time_error_bound` tartozik, és két láncmezője a `receipt_seq` (uint, 0-tól, a végrehajtó regisztrált kulcsának receipt-sorozatában) és a `previous_receipt_core_digest` (bstr, az elsőnél null). | a terv §7 |
| MIP-OBJ-24 | MUST | A `proves` értéke a MIP-OBJ-34 `proves`-enumjából való. | a terv §7 |
| MIP-OBJ-25 | MUST | A receipt aláírónkénti státusz-szerkezetet hordoz a végrehajtóra és a kibocsátóra, mindkettőnél a MIP-VER verdikt-táblájának egy sorával és a `countersign` állapotával, amelyet a verifier kizárólag az ellenjegyzés-objektumból számol, és a borítékban hozott `countersign` mezőt figyelmen kívül hagyja. | TL; a terv §7 |
| MIP-OBJ-26 | MUST | A fogyasztási rekord tartalma: jti, csomag-hash, `writer_epoch`, a `state` (MIP-OBJ-34), az `attempted_at` (a fogyasztó NTS-ideje a fogyasztáskor, minden rekordon, a közvetlenül írt REJECTED-en is) és mellette a fogyasztó `time_error_bound`-ja, ahol az `attempted_at` legalább az utolsó horgonyzott fej horgony-ideje és a Permit `issued_at`-ja, és legfeljebb a rekordot tartalmazó fej horgony-ideje, a felső korlátot horgonyzáskor értékeli a tár az előző horgony óta felvett rekordokra (a friss rekordról kiadott receipt horgonyozatlan, legfeljebb `proves: request`), és a `state: RECONCILING`-et a MIP-PROTO-19, a MIP-PROTO-43 és a MIP-PROTO-44 szabályai állítják be, és a tár kötésenként rögzíti az idempotencia-kulcs első használatának `attempted_at`-ját, a tár kötésenként (`package_digest`, `binding_index`) egyszeriségi rekordot vezet, amelyet az első ATTEMPTED CAS-sal foglal le, és ugyanarra a kötésre más jti-vel érkező ATTEMPTED `state: REJECTED`, `reason: store_conflict` (a célra írás és hatás nélkül; a `store_conflict` ebből áll elő, és végleges elutasítás: a vesztes jti-t a kibocsátó automatikusan visszavonja, MIP-OBJ-27, és az nem élő Permit, MIP-PROTO-13), a rekordot a tartó jti REJECTED levele kizárólag két, a kibocsátó által ellenőrzött alakban szabadítja fel, a MIP-WIRE-8 bájt-eltérés (`wire_mismatch`) és a MIP-PROTO-14 CAS-ütközés (`cas_conflict`) alakjában, és a bizonyítéknak a Permit célértékének hiányát kell igazolnia a cél előzményében, nem a jelen állapotot: giten a `new_tip_oid` nem érhető el a refről (a kibocsátó saját lekérése, ősvizsgálattal, és csak ha a ruleset-history szerint az `attempted_at` és az ellenőrzés között a `non_fast_forward` és a `deletion` tiltás megszakítás nélkül állt, MIP-GIT-29; megszakított tiltás nem igazolt intervallum, és a kötés a lejáratig foglalt), DB-célon (a DB-cél PostgreSQL, MIP-DB-1) bizonyítékos felszabadítás nincs: minden DB-célú REJECTED bizonyíték nélküli, a kötés a Permit lejáratáig foglalt, és a lejárat előtt kizárólag a tulajdonosi visszavonási objektum (MIP-OBJ-27) oldja fel (MIP-DIV-19), szolgáltatónál a MIP-DEF-18 szerinti aláírt válasz az idempotencia-kulcs ismeretlenségéről; a kibocsátó saját lekérése (a MIP-GIT-25 `issuer_verified` mintájára) kizárólag előfeltételt kötő célon szabadít (atomi vagy CAS, DB-célon nem), és csak ha az eredeti Permit előfeltétele (`parent_oid`, CAS-verzió) a felszabadítás után már nem teljesülhet, előfeltétel nélküli célon kizárólag MIP-DEF-18 válasz szabadít, a végrehajtó vagy a végrehajtói oldali fogyasztási pont (MIP-DEF-19) által összeállított állapot nem bizonyíték, és ha az előzmény nem lekérdezhető, a kötés a lejáratig foglalt; a levél a tárolt bizonyíték (szerver-állítás vagy kibocsátói válasz) változatlan COSE-bájtjának 2.2 szerinti `input`-digestjét (`wire_evidence_hash`) hordozza, és a kibocsátó a preimage-et a hashhez és a MIP-WIRE-8 (a)–(c), illetve a MIP-PROTO-14 feltételeihez ellenőrzi; minden más REJECTED mellett (köztük a `predicate_mismatch`, a `diff_mismatch`, az `other`, és a bizonyíték nélküli vagy preimage nélküli hash-sel álló levél) a kötés a tartó Permit lejáratáig (`not_after` + a policy `anchor_grace`-e) foglalt, és csak utána szabadul (az aktivált, nem horgonyzott jti kötésére a lejárat sem szabadít, MIP-PROTO-13), vagy a tulajdonosi visszavonási objektum (MIP-OBJ-27) oldja fel (MIP-DIV-18), a kibocsátó automatikus visszavonása ezt nem rövidíti; ATTEMPTED vagy RECONCILING tartó mellett nincs felszabadulás (befejezetlen vagy bizonytalan hatás), COMMITTED soha nem szabadít, a felszabadulás után új jti CAS-sal foglalhat, és a `binding_index` jelentése a MIP-PROTO-13-é, és `state: REJECTED` esetén (kizárólag a fogyasztási pont aktiválás utáni elutasításaira, MIP-PROTO-11) a `reason` a zárt {`wire_mismatch`, `predicate_mismatch`, `diff_mismatch`, `store_conflict`, `cas_conflict`, `other`} enumból (a `diff_mismatch` a jóváhagyott hatás és a végrehajtás előtt vagy közben mért tényleges diff eltérése: MIP-DB-4 sor-diff, MIP-DB-11 kaszkád, MIP-OBJ-40 listán kívüli tábla, giten a MIP-GIT-2 fa-, digest- vagy szülőlista-eltérése; a `predicate_mismatch` a predikátum-értékekre marad, MIP-OBJ-15; a `cas_conflict` a MIP-PROTO-14 CAS-ütközése: a cél előfeltétele nem teljesül, giten a ref aktuális értéke nem a `parent_oid`, MIP-GIT-13; a fej-commit szülőlistájának eltérése `diff_mismatch`, MIP-GIT-2) (a kanári oka a tárban nem áll, csak a kibocsátó audit-rekordjában, MIP-PROTO-17), ahol az `other` csak a felsoroltakon kívüli, naplózott okra áll (a valódi okot a fogyasztási pont a REJECTED írásának `cause` paramétereként adja a tárnak, a rekordban nem áll, és felsorolt `cause` mellett az `other` séma-hiba; ismeretlen érték séma-hiba; az aktiválási szakasz elutasításai, köztük a sikertelen aktiválási bizonyíték és a lejárt Permit, nem fogyasztanak, ezeket a MIP-OBJ-42 aktiválási audit-rekord rögzíti, nem fogyasztási rekord), az adapter egyetlen consume store-jában; a rekord és a tár-levél bájtalakja a 2.1 consume-rekord sora (MIP-PROTO-19). | a terv §2.8, §6.6 |
| MIP-OBJ-27 | MUST | A visszavonási pillanatkép a kibocsátó aláírt objektuma, amely a policy- és mandátum-epochokat, a visszavont jti-ket (köztük a végleges aktiválási elutasítás, a hosztolt célellenőrzés bukása (bukás-jelentés), a fej nélkül maradt aktiválás és a `store_conflict` miatt automatikusan visszavontakat, MIP-PROTO-42, MIP-PROTO-11, MIP-OBJ-26; a bejegyzés okot nem hordoz, MIP-PROTO-16), a visszavont `writer_epoch`-okat (tár-azonosító és epoch, MIP-PROTO-9; a receipt `store_id`–`writer_epoch` párjával egyeztetve, MIP-PROTO-20) és a kiadás idejét tartalmazza; a tulajdonosi visszavonási objektum a MIP-DEF-20 szerinti assertion-rekord, WebAuthn-assertion a tulajdonos regisztrált autentikátorával, amelynek a mandátum (MIP-DEF-21) credential-listájában álló, `owner` szerepű bejegyzése (MIP-OBJ-19) minden profilban `key_class` A (eszközhöz kötött), amelynek regisztrációjára a MIP-SOLO-1 engedőlistája (`packed`, `basic_full` vagy `attca`) profiltól függetlenül áll; a content [op (`release_binding` \| `delete_committed_entry`), jti, `package_digest`, `binding_index`, reason] (`iat` nélkül), az objektum csak a saját op-jára érvényes, a nonce-t a kibocsátó egyszer használja el, a `clientDataJSON` a challenge-et base64url-ben hordozza, és a kibocsátó `release_binding`-nél a content jti-jét a kötést jelenleg zároló jti-vel, a (`package_digest`, `binding_index`) párt a felszabadítandó kötéssel, `delete_committed_entry`-nél a kötést a törlendő COMMITTED-bejegyzéssel egyezteti (eltérés mellett az objektum nem hat), és a MIP-DEF-20 rekord-szintű `iat`-ja, az egyetlen `iat`, NTS-forrásból származik (content-beli `iat` séma-hiba; COSE_Sign1 „tulajdonosi” objektum nem fogadható); a kibocsátói pillanatkép nem helyettesíti, a kibocsátó az objektumot (az assertiont és a tartalmát) egészben őrzi, a pillanatkép-bejegyzés erre hivatkozik, és az ok a tárolt objektumban él, és a bizonyíték nélküli REJECTED kötést a lejárat előtt kizárólag ez oldja fel (MIP-OBJ-26, MIP-PROTO-13 (4)), és a COMMITTED-nyilvántartás tévesen bekerült bejegyzését is egyedül ez (`delete_committed_entry`) törölheti, naplózva; a `delete_committed_entry` alapját a content `reason`-je nevezi, a zárt {`compromised_store` (a), `not_anchored` (b)} listából, a `delete_committed_entry` a kibocsátói nyilvántartást javítja, a tár kötés-egyszeriségi rekordját (MIP-OBJ-26) nem szabadítja, és csak olyan bejegyzésre hat, amelynek forrás-levele (a) utóbb kompromittáltnak minősített tárból való (a `writer_epoch` visszavonva, MIP-PROTO-44), vagy (b) egyetlen horgonyzott fejben sem szerepel (nyilvántartási hiba, MIP-DIV-20), és a kibocsátó mindkettőt a horgony-nyilvántartásából ellenőrzi; érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére a törlés hatástalan, és a tulajdonosnak riasztás megy; a törölt bejegyzés után a kötés a MIP-PROTO-13 (4) szerint akkor adható ki újra, ha az aktuális (utód-) tárban a kötés-egyszeriségi rekord szabad (MIP-OBJ-26; foglalt rekord mellett a tulajdonos `release_binding`-gel szabadít), különben a kötés `state: RECONCILING`. | a terv §2.10; WebAuthn L3 §13.4.3 (MIP-OBJ-17 hivatkozása) |
| MIP-OBJ-28 | MUST | A horgony vagy RFC 3161 időbélyeg a receipt COSE_Sign1 CBOR-kódolt signature mezőjének hashére a védetlen `3161-ctt` (270) fejlécben (RFC 9921), vagy RFC 9942 Receipt_For_Inclusion = #6.18(Signed_Inclusion_Proof) `vds` (395) = 1 (RFC9162_SHA256) értékkel, a bizonyíték a védetlen `vdp` (396) fejléc inclusion-proof (-1) elemében legalább egyelemű tömb, [+ bstr .cbor [`tree_size`, `leaf_index`, `inclusion_path`]], amelynek minden eleme a wire-en pozicionális tömb (mezőnevek nélkül; a MIP az RFC 9942 §4.3 neveit használja, a §5.2 kötőjeles alakja ugyanez a tömb), és a payload leválasztott (MUST), a gyökerét a verifier számolja; a horgony protected fejléce {`alg` (1), `kid` (4: a napló kulcsának RFC 9679 thumbprintje), CWT-claims (15) {`iat` (6): a horgony ideje}, `vds` (395) = 1}, a jelölt bejegyzés (a levél) a receipt signature mezőjének CBOR-kódolásán számolt SHA-256, a leválasztott payload helyén a verifier a levélből és az inclusion proofból számolt Merkle-gyökeret ellenőrzi az aláírással (RFC 9942 §5.2.1), a napló kulcsa a policy `anchor_sources` `kind: log` bejegyzésének `public_key`-e, és a horgony formátuma a 2.1 `anchor` sora; ha egy receipt két horgonyt hordoz (RFC 3161 és RFC 9942), a bírálat horgonya `anchored` `as_of` mellett az `as_of` idejű, különben a korábbi; az RFC 3161 TSA-tanúsítványlánc ellenőrzése elhalasztott (MIP-DEF-23), a TSA kulcsa a policy `anchor_sources` `kind: tsa` bejegyzéséé. | a terv §7; RFC 9921 §3.1; RFC 9942 §2, §4.3 Figure 1 (`tree_size` alak, a Receipt COSE_Sign1-ben), §5.2 (`tree-size` alak) (mérve 2026-11-08); RFC 9942 §4.3 („RFC9162_SHA256_Inclusion_Proofs = [ + RFC9162_SHA256_Inclusion_Proof ]”), §5.2 („inclusion-proofs = [ + inclusion-proof ]”) (mérve 2026-11-08); RFC 9921 §3.1 („the hash of the CBOR-encoded signature field of the COSE_Sign1 message”, mérve 2026-11-08); RFC 9942 §5.2.1 („In a signed proof, the payload is the Merkle Tree root that corresponds to the log at size tree-size.”, „If it succeeds, the resulting Merkle Tree root becomes the COSE_Sign1 payload.”, https://www.rfc-editor.org/rfc/rfc9942.txt, mérve 2026-11-12) |
| MIP-OBJ-29 | MAY | Az implementáció CAID-vetületet képezhet a kérés-kötésről `tool.call.1` típussal. | EM-térkép §5(b) |
| MIP-OBJ-30 | MUST | A CAID-vetület CAID-MAPPING-PROFILE-v1 szerint készül: `/name → tool` és `/arguments → args` copy-szabállyal, a `method` az `omitted_source_fields`-ben indokkal, az `action_type` és a `target` hozzáadva. | EM-térkép §5(b); caid-05 §4.7, §8.2 |
| MIP-OBJ-31 | MUST NOT | A CAID-vetület `target` mezője nem származtatható útválasztási metaadatból; a kormányzó profil adja. | caid-05 §4.7 |
| MIP-OBJ-32 | MUST NOT | A CAID-vetület nem változtatja meg a saját `action_digest`-et. | EM-térkép §5(b) |
| MIP-OBJ-33 | MUST | A csomag állapotgépe: SEALED → APPROVAL_DECIDED → WAITING → Permit kiadva → PREPARED → COMMITTED; végállapotok COMMITTED, REJECTED, VETOED, EXPIRED, REVERTED, ABANDONED_UNKNOWN; a REJECTED az aktiválás (jti) végállapota, és a package_digest a Permit lejárata (`not_after` + a policy `anchor_grace`-e, MIP-OBJ-26) után új Permittel újra jóváhagyható (MIP-PROTO-13); függő állapotok RECONCILING és REVERT_PENDING_HUMAN, a RECONCILING a Permit lejárata után is emberi feloldásig zár (MIP-PROTO-13); az egyetlen visszafelé átmenet a PREPARED → SEALED, kizárólag a MIP-WIRE-8 esetén, és a receipt a visszalépést és az okát rögzíti; a COMMITTED állapotot kötésenként a kibocsátó tártól független COMMITTED-nyilvántartása rögzíti, a horgonyzáskor benyújtott fej COMMITTED leveléből (MIP-PROTO-13, MIP-PROTO-44), COMMITTED kötés nem aktiválható újra, kivéve a MIP-OBJ-27 szerinti téves bejegyzés (kompromittált tárból való, vagy horgonyzott fejben nem szereplő forrás-levél) törlése után, és a csomag akkor COMMITTED, ha minden kötése az; COMMITTED csomag nem aktiválható újra. | a terv §5 (Csomag), §2.8 |
| MIP-OBJ-34 | MUST | Három zárt enum: a tár-állapot `state` ∈ {`ATTEMPTED` (a terv: „megkísérelt”), `COMMITTED`, `REJECTED`, `RECONCILING`}, a receipt `outcome` ∈ {`APPROVED_REQUEST`, `REQUEST_DISPATCHED`, `UNCERTAIN`, `TRANSITION_OBSERVED`}, a `proves` ∈ {`none`, `decision`, `request`, `resource_transition`, `complete_effect`}, ahol a `proves: none` jelentése „a receipt aláírt, engedélyezést nem bizonyít”, a „legfeljebb” a `none` < `decision` < `request` < `resource_transition` < `complete_effect` sorrendre vonatkozik, a MIP mindhármat `state: X`, `outcome: X`, `proves: x` alakban írja, és az `outcome` jelentését a MIP-OBJ-39 adja; `outcome: UNCERTAIN` mellett a COMMITTED-nyilvántartásba nincs bejegyzés (MIP-PROTO-13). | a terv §2.8, §6.6, §7 |
| MIP-OBJ-35 | MUST | Az EffectPackage minden olvasott forrása és a cél `classification` címkét hordoz a policy besorolási táblájából, amely a policyban zárt lista, és hiányzó vagy a listán kívüli címke mellett a csomag nem SEALED. A policy `classification_labels` listája zárt, és a lista sorrendje a besorolás: az első elem a legalacsonyabb; a „magasabb besorolás” a listában későbbi elem. | TL; a terv §4.10 |
| MIP-OBJ-36 | SHOULD | A `not_after − issued_at` alapértéke 300 s. | a terv §5 (Permit) |
| MIP-OBJ-37 | MUST | A sót CSPRNG állítja elő. | a terv §4.7, §15a; implementációs nyilatkozat + generátor-teszt: a P1 referencia-implementáció a platform CSPRNG-jét nevezi (Node `crypto.randomBytes`, Python `secrets`), a generátor-szintű teszt csak a durva hibát fogja meg |
| MIP-OBJ-38 | MUST | Több `proves`-plafon minimummal áll össze minden plafon-párra, érvénytelen vagy visszavont végrehajtói aláírás mellett a receipt `proves: none` (a MIP-VER-26 kibocsátói párja), a MIP-VER-26 minden más `proves`-szabály előtt áll, és a proves–outcome tábla (MIP-VER-16) érvényes Permitet feltételez. A receipt saját `proves`-e a MIP-VER-16 sor-plafonja fölött (vagy a tábla két korlátját sértve) séma-hiba: a receipt nem bírálható (MALFORMED, exit 2), ha a végrehajtói verdikt elfogadó; elutasító végrehajtói verdikt (hamis aláírás, érvénytelen Permit, elutasító kulcsállapot) mellett az exit 1 áll (MIP-VER-29 elsőbbsége). A verifier-oldali plafonok (ellenjegyzés, policy, `as_of`, kulcsállapot, mandátum) a hatályos `proves`-t csökkentik (5.1 `proves`, `proves_ceiling`), és nem hibák. | TL; a terv §7 |
| MIP-OBJ-39 | MUST | Az `outcome` minden receiptben a végrehajtó megfigyelése: `APPROVED_REQUEST` (nem küldött; kísérlet utáni nem-küldésnél csak a MIP-WIRE-8 szerint bizonyítva), `REQUEST_DISPATCHED` (kiküldve, átmenet nem igazolt), `UNCERTAIN` (a kimenet nem ismert, köztük a nem bizonyítható nem-küldés), `TRANSITION_OBSERVED` (sikeres, megfigyelt erőforrás-átmenet), nem megbízható erőforrás-szerveren is `TRANSITION_OBSERVED`, ha a végrehajtó átmenetet látott, a `proves` a bizonyítási plafon, a bizalmat a `proves` hordozza, és a kettő független, `proves: none` mellett is. | TL; a terv §7 |
| MIP-OBJ-40 | MUST | A Permit `target_scope` mezője git-célnál hosztolt giten {`repository_id` (a GitHub „Get a repository” válasz `id` mezője, int64 egész), `installation_id` (a webhook `installation.id`-ja, amely nem az `app_id`), `ref`}, önüzemeltetett szerveren {`repo_url_hash` (SHA-256 a repó-URL kanonikus alakjának UTF-8 bájtjain: séma, kisbetűs hoszt, betűhű útvonal, `.git` utótag és záró `/` nélkül), `server_identity_hash` (SHA-256 a szerver ed25519 SSH host-kulcsán, ha van, különben a host-kulcsok algoritmusnév szerint rendezett összefűzésén, illetve a pinelt TLS-kulcson; a DR-replika más identitás), `ref`}, a `repository_full_name` mindkét esetben tájékoztató, egyezése nem feltétel, és nem része a `target_scope_hash`-nek (a hash bemenete git-célnál hosztolt giten `repository_id`, `installation_id`, `ref`, önüzemeltetett szerveren `repo_url_hash`, `server_identity_hash`, `ref`); MCP/HTTP-célnál {`provider`, `host`, `route_template`}; DB-célnál {`dsn_hash` (a 2.2 `dsn` digestje a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjain, hitelesítő adat nélkül), `tables`}, ahol a `tables` a jóváhagyott `schema.table` lista a kaszkád-célokkal együtt, a hash előtt bájtlexikografikusan rendezve (rendezetlen lista séma-hiba), és a listán kívüli tábla érintése a tranzakcióban `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-26). CI-célnál a `target_scope` `ci_oidc_digest` (bstr 32) mezője a Permitbe kötött OIDC-token digestje, és része a `target_scope_hash`-nek. A repó-URL kanonikus alakja `<séma>://<kisbetűs hoszt[:port]><útvonal>`: a WHATWG URL szerializált útvonala százalék-dekódolás nélkül, a záró `/` és a `.git` utótag nélkül; a userinfo nem része; a nem alapértelmezett port része; az scp-szerű (`user@host:path`) alak nem kanonizálható. A `tables` lista bájtlexikografikusan rendezett és ismétlődés nélküli; más lista séma-hiba (kibocsátón HTTP 400, fogyasztási ponton elutasítás kibocsátói kérelem nélkül). | TL; a terv §4.7; docs.github.com REST repos és webhook installation (mérve 2026-11-08); 1.2aq U-123 |
| MIP-OBJ-41 | MUST | A receipt biztosítási állításai kizárólag a zárt `claims` enum kódjai, és mindegyik csak a megfelelő mező vagy bizonyíték mellett állhat: `EFFECT_PERMITTED` ↔ érvényes Permit-hivatkozás; `TRANSITION_OBSERVED` és `REQUEST_DISPATCHED` ↔ az azonos értékű `outcome`; `NO_DISPATCH_PROVEN` ↔ MIP-WIRE-8 (b) bizonyíték; `ANCHORED` ↔ MIP-OBJ-28 horgony; `COUNTERSIGNED` ↔ ellenjegyzés-objektum; `STORE_ROOT_ANCHORED` ↔ a MIP-PROTO-44 szerint horgonyzott fej; `DELAY_BOUNDED` ↔ `time_error_bound` ≤ a policy `max_time_error_bound`-ja (ezredmásodpercben; bírálható policy nélkül MIP-VER-27); `INVENTORY_CLEAN` ↔ `inventory_state_at_issuance: clean` és `inventory_state_at_consumption: clean` (csak ha mindkettő clean); `ENFORCE_ACTIVE` ↔ `enforcement` ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`}, kizárólag `inventory_state_at_issuance: clean` és `inventory_state_at_consumption: clean` mellett, és csak hardveres TPM-mel tanúsított tár mellett (MIP-PROTO-19; a TPM nélküli hosztolt út `observe`, MIP-GIT-17); `OBSERVE_ONLY` ↔ `enforcement: observe`; szabad szöveges állítás-mező nincs, ismeretlen kód és alap nélküli kód séma-hiba, a receipt pontosan egyet hordoz az `ENFORCE_ACTIVE` és az `OBSERVE_ONLY` közül, és a MIP-DIV tiltott állításainak nincs kódja; az adapter-útlevél képesség-mezői tipizált mezők, nem claims, és az útlevélnek nincs olyan mezője, amely a MIP-DIV tiltott állításait hordozhatná. | TL |
| MIP-OBJ-42 | MUST | Az aktiválási audit-rekord a fogyasztási pont saját, a consume store-tól külön naplójának bejegyzése: jti, csomag-hash, a kérelem NTS-ideje, az ok a zárt {`activation_denied`, `issuer_unreachable`, `check_rejected`, `request_rejected`} enumból (a `request_rejected` a kibocsátó törzs nélküli HTTP 400 válasza, MIP-WIRE-18) (az `activation_denied` kizárólag a kibocsátó elutasítása; a `check_rejected` a hosztolt check minden saját, aktiválás előtti elutasítása: hiányzó vagy hibás trailer, idegen `aud`, a láncon nem található Permit, a lánc hibája, a bizonyíték és a PR-fej szülőlistájának alakja, MIP-GIT-7, MIP-GIT-27; a kibocsátó válaszának hiánya, köztük a kanári-egyeztetés kiesése, HTTP 503, `issuer_unreachable`, `retry: allowed`), és a `retry` ∈ {`allowed`, `none`} (MIP-PROTO-42); nem tár-mutáció (nem levél, a `store_root`-ra és a számlálóra nem hat, MIP-PROTO-19), részletes okot (köztük a kanárit) az ok-enumban nem hordoz; az opcionális `detail` mező a fogyasztási pont saját, helyi ellenőrzésének részlet-kódját hordozhatja (például E_SNAPSHOT_STALE, E_PERMIT_TIME_TRUSTED, E_TARGET_SCOPE_SCHEMA; 18. melléklet), a kanárit soha, és az aktiválási szakasz minden elutasítását (MIP-PROTO-42, MIP-PROTO-9, MIP-GIT-2) ez rögzíti, nem a MIP-OBJ-26 fogyasztási rekord. A hook saját, aktiválás előtti elutasításai (trailer, lánc, ref-szám, törlés, push-tanúsítvány, `refs/effect-permit/*`) `check_rejected`, a hosztolt check mintájára. | TL; MIP-PROTO-42; 1.2aq U-150 |
| MIP-OBJ-43 | MUST NOT | A receipt és a végrehajtó minden kifelé tett állítása (köztük a hosztolt check-run outputja) nem állíthat erősebb `assurance_level`-t vagy `enforcement`-et, mint a regisztrált tár és a leltár mért szintje: nem-`observe` `assurance_level` csak `attestation_result.status: pass` (a kibocsátónál attesztálóként regisztrált, a MIP-PROTO-19 szerint tanúsított tár) mellett, nem-`observe` `enforcement` csak ennek és a clean/clean leltárnak (MIP-OBJ-23) a mellett állhat; a verifier a plafonnal méri: az eltérés séma-hiba (MALFORMED), és az `observe` sor plafonja a MIP-VER-16 (1) szerinti. | TL; draft-schrock-ep-authorization-receipts-13 §11 (saját szöveggel); MIP-VER-16, MIP-OBJ-41 |
| MIP-OBJ-44 | MUST NOT | A tulajdonosi mandátumot, a mandátum-történet láncelemét és a tulajdonosi kulcs-pin bejegyzését nem írhatja alá a kibocsátó-operátor kulcsa (a pinelt kibocsátói kulcs vagy a kulcsregiszter kibocsátói bejegyzése): a verifier a kibocsátói kulccsal aláírt mandátumot akkor is elutasítja (a Permit érvénytelen, SIGNATURE_OR_PERMIT_INVALID), ha a kulcs a tulajdonosi pinben is áll; a kulcsregiszter a kibocsátó saját aláírt objektuma (2.1), a tilalom a tulajdonosi objektumokra szól (MIP-DEF-21). A pin-anyag tulajdonosi kulcs-bejegyzése mellett aláírt objektum nélküli kibocsátói kulcs-bejegyzés nem fogadható; a verifier E_PIN_UNSIGNED_KEY indokkal elutasítja. | TL; draft-schrock-ep-authorization-receipts-13 §5.2 (saját szöveggel); MIP-DEF-21, MIP-VER-19 |
| MIP-OBJ-45 | MUST | Normatív átmenet–kód tábla: az első kérésre, ha az `expires_at` nem hagy `veto_window + lease_queue_max + margin` időt: E_PRECONDITION_FAILED; a regisztrált csomagra a határidő − leeway után: E_EXPIRED, állapot EXPIRED; a teljes tábla (24 átmenet: állapot → állapot, feltétel, kód; a MIP-OBJ-33 csomag-állapotgépe, a MIP-PROTO-13 kötés-szabályai és a MIP-OBJ-26 rekord-állapotai) az OBJ szakasz végén, a MIP-OBJ-45 átmenet–kód táblájában. | TL; 1.2ap U-77 (a MIP-OBJ-33 kiegészítése, a döntési táblában „OBJ-33a”); MIP-PROTO-8 |

**MIP-OBJ-45 átmenet–kód tábla** (normatív; 24 átmenet: állapot → állapot, feltétel, kód; a kibocsátó állapottáblájából generálva, a kód tesztje ehhez a táblához mér)

| Azonosító | Gép | Állapot | Feltétel (esemény) | Új állapot | Megengedett | Kód | Szabályok |
|---|---|---|---|---|---|---|---|
| P1 | csomag (MIP-OBJ-33) | SEALED | a jóváhagyások teljesek, a vétóablak lejárt, a lease a sor élén | ISSUED | igen | — | MIP-OBJ-33, MIP-PROTO-5, MIP-PROTO-33 |
| P2 | csomag (MIP-OBJ-33) | ISSUED | a Permit aktiválása | PREPARED | igen | — | MIP-OBJ-33, MIP-PROTO-42 |
| P3 | csomag (MIP-OBJ-33) | PREPARED | a COMMITTED levél horgonyozva | COMMITTED | igen | — | MIP-OBJ-33, MIP-PROTO-13, MIP-PROTO-44 |
| P4 | csomag (MIP-OBJ-33) | COMMITTED | új Permit a véglegesített kötésre | — | nem | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| P5 | csomag (MIP-OBJ-33) | SEALED | vétó-assertion | VETOED | igen | — | MIP-OBJ-20, MIP-PROTO-5 |
| P6 | csomag (MIP-OBJ-33) | VETOED | Permit-kérés | — | nem | `E_PRECONDITION_FAILED` | MIP-OBJ-33, MIP-PROTO-5 |
| P7 | csomag (MIP-OBJ-33) | SEALED | az első Permit-kérés, ha az `expires_at` kevesebb időt hagy, mint `veto_window + lease_queue_max + margin` | — | nem | `E_PRECONDITION_FAILED` | MIP-PROTO-1, MIP-PROTO-8 |
| P10 | csomag (MIP-OBJ-33) | SEALED | Permit-kérés a csomag határideje − leeway után | EXPIRED | nem | `E_EXPIRED` | MIP-OBJ-33, MIP-PROTO-4 |
| P8 | csomag (MIP-OBJ-33) | PREPARED | bizonyított `wire_mismatch` (MIP-WIRE-8 bizonyíték), új Permit a `not_after + anchor_grace` előtt | SEALED | igen | — | MIP-OBJ-33, MIP-PROTO-13, MIP-WIRE-8 |
| P9 | csomag (MIP-OBJ-33) | PREPARED | visszagörgetés más okból (`cas_conflict`, kézi), új Permit a `not_after + anchor_grace` előtt | — | nem | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| B1 | kötés (MIP-PROTO-13) | REJECTED (más ok, bizonyíték nélkül) | új Permit a `not_after + anchor_grace` előtt | — | nem | `E_BINDING_HELD` | MIP-OBJ-26, MIP-PROTO-13 |
| B2 | kötés (MIP-PROTO-13) | REJECTED (más ok, bizonyíték nélkül) | új Permit a `not_after + anchor_grace` után | ISSUED | igen | — | MIP-OBJ-26, MIP-PROTO-13 |
| B3 | kötés (MIP-PROTO-13) | RECONCILING | új Permit emberi feloldás nélkül, a `not_after + anchor_grace` után is | — | nem | `E_BINDING_HELD` | MIP-OBJ-33, MIP-PROTO-13 |
| B4 | kötés (MIP-PROTO-13) | a jti1 tartja | a jti2 kísérlete a tartott kötésre | REJECTED store_conflict | nem | `store_conflict` | MIP-OBJ-26, MIP-PROTO-13 |
| B5 | kötés (MIP-PROTO-13) | REJECTED store_conflict (jti2) | horgonyzás | jti2 revoked | igen | — | MIP-PROTO-13, MIP-PROTO-44 |
| B6 | kötés (MIP-PROTO-13) | COMMITTED (nyilvántartás), a tár elveszett, a Permit lejárt | új Permit üres utód-tárból | — | nem | `E_BINDING_HELD` | MIP-PROTO-13, MIP-PROTO-43 |
| R1 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | a hatás megfigyelve | COMMITTED | igen | — | MIP-OBJ-34, MIP-PROTO-11 |
| R2 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | a célellenőrzés bukott | REJECTED | igen | — | MIP-OBJ-34, MIP-OBJ-26 |
| R3 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | ATTEMPTED | a kimenet ismeretlen | RECONCILING | igen | — | MIP-OBJ-34, MIP-PROTO-12 |
| R4 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | COMMITTED | elutasítás | — | nem | `E_STATE` | MIP-OBJ-26 |
| R5 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | REJECTED | véglegesítés | — | nem | `E_STATE` | MIP-OBJ-26 |
| R6 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | RECONCILING | feloldás ember nélkül | — | nem | `E_HUMAN_REQUIRED` | MIP-PROTO-13, MIP-GIT-3 |
| R7 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | RECONCILING | emberi feloldás | COMMITTED | igen | — | MIP-PROTO-13, MIP-GIT-3 |
| R8 | fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34) | a jti bármely állapota | ugyanazon jti második ATTEMPTED-je | — | nem | `E_REPLAY` | MIP-OBJ-26, MIP-PROTO-11 |

## 2. WIRE — bájtok és digestek

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-WIRE-1 | MUST | Minden kanonikus bájt és minden digest-preimage determinisztikus CBOR (RFC 8949 §4.2.1): preferred serialization a legrövidebb hosszal, határozatlan hosszú (indefinite-length) kódolás tilos, a map-kulcsok a kódolt kulcsbájtok bájtlexikografikus sorrendjében, duplikált map-kulcs tilos, és a dekódoló az ettől eltérő bájtot elutasítja; JCS (RFC 8785) kizárólag ott áll, ahol a bemenet maga JSON (a MIP-WIRE-2 MCP `action_digest`-je és a MIP-WIRE-3 újrakanonizálása); a saját bájtsort rögzítő szerkezeteket a 2.2 tábla kivételei sorolják; a 2.1 EffectPackage `extensions` mezőt nem hordoz, és az `extensions` kulcs elutasítás (MIP-SEAL-23). | a terv §2.5 |
| MIP-WIRE-2 | MUST | Az `action_digest` preimage-e a titok- és időmezők nélküli kanonikus kérés, MCP-nél `JCS({method, name, arguments})`, más kérésnél a determinisztikus CBOR-tömb [a scheme kisbetűs tstr, a host kisbetűs tstr (a porttal, `host:port` alakban, ha a port nem a scheme alapértéke), a metódus nagybetűs tstr, a path tstr, a query [name, value] tstr-párok tömbje a párok bájtlexikografikus sorrendjében, a Permit `broker_transform`-ja által hivatkozott broker-transzformációban (2.1) deklarált titok- és időmezők (`secret_query_fields`, `time_query_fields`, query-név szerint) nélkül, a content-type tstr vagy null, a transzformáció előtti kanonikus törzs (MIP-WIRE-11) bájtjainak 2.2 szerinti `input`-digestje bstr], amelyben más fejléc nem szerepel, és lezáráskor (SEALED előtt) számolódik; hosztolt git-célon a kötés `action_digest`-je a determinisztikus CBOR-tömb [`git`, `repository_id` uint, `ref` tstr, `parent_oid` bstr 20, `tree_sha256` bstr 32] 2.2 `action-digest`-je (MIP-GIT-9, MIP-GIT-11), és a csomag a Permit-láncon utazik (MIP-GIT-7). Az `action_digest` preimage-e csak egész számot hordoz (nem egész szám a lezárási bemenetben MIP-SEAL-7 (E_SEAL_REJECTED, `rule: MIP-SEAL-7`)); a tools/list pin és az interop-vektorok a teljes RFC 8785 számalakot használják. Diff-, függőség- és SQL-kötésnél az `action_digest` preimage-e [fajta tstr, CBOR(anyag)] a 2.2 `action-digest` prefixével. A git-kötés preimage-e ['git', `repository_id`, `ref`, `parent_oid`, `tree_sha256`]; önüzemeltetett célon a `repository_id` helyén a `repo_url_hash` 64 kisbetűs hex alakja. | a terv §2.5 |
| MIP-WIRE-3 | MUST | A közvetítő a parse előtti kéréskeretet rögzíti, és ha a keret parse és JCS-újrakanonizálás után nem az `action_digest` preimage-ét adja, a csomag nem SEALED. | a terv §2.5 |
| MIP-WIRE-4 | MUST | A `wire_digest` a küldéskor, SEALED után a vezetéken lévő bájt SHA-256-ja, amely a preimage plusz kizárólag a megnevezett, verziózott broker-transzformáció (2.1; `transform_id`, `transform_version`) deklarált titok- és időmezői (`secret_query_fields`, `secret_header_fields`, `time_query_fields`, `time_header_fields`). A preimage-en és a deklarált transzformációs mezőkön kívül a vezeték-bájt csak a HTTP-keretezés determinisztikus fejléceit (`host`, `content-length`, `connection`), az `Idempotency-Key`-t (MIP-MCP-3), a streamable HTTP `accept` és `mcp-protocol-version` fejlécét és a JSON-RPC `jsonrpc` és `id` mezőjét hordozhatja, mindet a preimage-ből és a Permit kötéséből számolva. | a terv §2.5, §4.5 |
| MIP-WIRE-5 | MUST | A broker a transzformációt a kanonikus kérésre alkalmazva újraszámolja a kimenő bájtot, és csak egyezéskor küld. | a terv §2.5 |
| MIP-WIRE-6 | MUST | A broker a kimenő kérést strukturált mezőkből szerializálja. | TL |
| MIP-WIRE-7 | MUST NOT | A broker a kliens nyers keretét (framing, fejléc-sorrend, szám- és escape-alak) nem továbbítja. | TL |
| MIP-WIRE-8 | MUST | Ha a kimenő bájt nem egyezik, a broker nem küld, a jti elfogy, és ha (a) a csomag egyetlen kötése sem COMMITTED, (b) a nem-kiküldés atomi céllal (a bizonyíték a Permit célértékének hiányát igazolja a cél előzményében, nem a jelen állapotot: a MIP-DEF-18 szerinti megbízható szerver aláírt állítása vagy, kizárólag előfeltételt kötő célon, a kibocsátó saját lekérése; a végrehajtó által összeállított állapot nem bizonyíték, MIP-OBJ-26) vagy a MIP-DEF-18 szerinti megbízható szolgáltató aláírt, a kulcsra kérést nem ismerő válaszával bizonyított, és (c) a szolgáltatói ágon (atomi célnál a (c) nem alkalmazandó, és a bizonyíték a MIP-OBJ-26 szerinti előzmény-hiány) ez a válasz a szolgáltató dokumentált dedup-ablakán belül született (MIP-MCP-3), ahol az ablak kezdete a kötés ELSŐ `attempted_at`-ja (a tár kötésenként rögzíti az idempotencia-kulcs első használatát, MIP-OBJ-26), a hossza a policy által nevezett, verziószámmal vagy dátummal azonosított dokumentált szolgáltatói érték, nem futásidejű deklaráció, és a szolgáltató aláírt válaszának saját ideje legalább a kötés első `attempted_at`-ja + a policy kézbesítési korlátja (`delivery_bound`), és ha a kötésre egyetlen korábbi Permit sem érte el a kiküldést, akkor `state: REJECTED`, `reason: wire_mismatch`, `outcome: APPROVED_REQUEST`, és a REJECTED levél a fenti bizonyíték változatlan COSE-bájtjának 2.2 szerinti `input`-digestjét (`wire_evidence_hash`) hordozza, amelynek preimage-ét a kibocsátó a hashhez és az (a)–(c) feltételekhez ellenőrzi (MIP-OBJ-26), és a csomag PREPARED-ből SEALED-re lép vissza (a receipt a visszalépést és az okát rögzíti), és a kötés-egyszeriségi rekord felszabadul (MIP-OBJ-26); különben `state: RECONCILING`, `outcome: UNCERTAIN`, visszalépés nincs, és új Permit csak emberi feloldás után adható (MIP-PROTO-13). A visszalépést és az okát a tár REJECTED levele rögzíti (`reason: wire_mismatch`, `wire_evidence_hash`); a receipt-mag nem hordozza. A broker a szolgáltató állítását a cél dokumentált állítás-végpontjáról kéri; az állítás `iat`-ja legalább az első `attempted_at` + `delivery_bound`, legfeljebb + `dedup_window`. | a terv §2.5; MIP-DEF-18; MIP-MCP-3 |
| MIP-WIRE-9 | MUST NOT | A normalizálás nem történhet csak a hashben; a vezetéken a hash-elt bájt megy. | a terv §2.5 |
| MIP-WIRE-10 | MUST | A `wire_digest` a receiptben a végrehajtó állításaként áll, nem az engedély tárgyaként. | a terv §4.5 |
| MIP-WIRE-11 | MUST | A broker csak a transzformációban (2.1 broker-transzformáció) deklarált mezőket tölti ki. | a terv §4.5 |
| MIP-WIRE-12 | MUST NOT | Titok-érték nem kerül nyílt receiptbe. | a terv §4.5 |
| MIP-WIRE-13 | MUST | A csomag-hash, a Permit-digest, a receipt-lánc, a sózott elkötelezések, a consume store fej-assertionja és az idempotencia-kulcs külön domén-prefixet kap, és minden más digestfajta is a 2.2 tábla szerinti prefixet kapja: a prefix bájtsora a `<wire-id>/<digestfajta>` ASCII-karakterlánc és utána egyetlen 0x00, a hash bemenete prefix ‖ preimage, a preimage a MIP-WIRE-1 szerinti determinisztikus CBOR (ahol a 2.2 tábla mást nem ír); a 2.2 tábla kivétel-sorai prefix nélküliek, köztük a MIP-PROTO-19 provisioning-konstansa változatlanul; a receipt-lánc láncelemét a receipt-mag `previous_receipt_core_digest` és `receipt_seq` mezőjéből és a receipt saját receipt-core-digestjéből számolják, a láncelem nem hordozott mező. | a terv §15a |
| MIP-WIRE-14 | MUST | Minden hash SHA-256, és a git OID csak külső lokátor. | a terv §15a |
| MIP-WIRE-15 | MUST | Minden MIP-OBJ-1 szerinti COSE_Sign1 objektum payloadja determinisztikus CBOR-ban (MIP-WIRE-1) kódolt CWT-claims map (RFC 8392): a szabványos claimek az IANA egész kulcsukkal (`iss` 1, `sub` 2, `aud` 3, `exp` 4, `nbf` 5, `iat` 6, `cti` 7, `cnf` 8), minden MIP-specifikus mező szöveg-kulccsal, a MIP-ben használt mezőnévvel; objektumonként a mezőlista és a kulcstípus a 2.1 tábla; szabványos claim szöveg-kulccsal vagy MIP-specifikus mező egész kulccsal séma-hiba; minden MIP-OBJ-1 szerinti COSE-objektum hordozza az `iat` (6) claimet (egész másodperc, az aláíró ideje: a fogyasztási pontokon és a kibocsátónál NTS, MIP-PROTO-41, a tulajdonos objektumain a tulajdonos órája (NTS nem követelmény); a mandátum `valid_from`-ját a verifier a MIP-DEF-21 szerint időpontként méri), a MIP-DEF-20 rekord-szintű `iat`-ja ettől változatlan. | TL; RFC 8392 §3.1, §4; MIP-OBJ-1 |
| MIP-WIRE-16 | MUST | A MIP-OBJ-1 szerinti COSE_Sign1 protected fejlécében az `alg` (1), a `kid` (4) és a `typ` (16, RFC 9596) kötelező; a `kid` az aláírókulcs RFC 9679 szerinti COSE Key Thumbprintje (SHA-256 a kulcs csak a kötelező paramétereket tartalmazó COSE_Key-alakjának determinisztikus CBOR-ján; OKP: `kty`, `crv`, `x`; EC2: `kty`, `crv`, `x`, `y`), és a kulcsregiszter (MIP-VER-19) és a tulajdonosi pin (MIP-DEF-21) ugyanezt az azonosítót használja, a `typ` értéke objektumtípusonként a 2.1 táblában rögzített media type, és `typ` nélkül vagy más objektumtípus `typ`-jával érkező objektum nem fogadható; az unprotected fejlécben kizárólag a MIP-OBJ-28 horgony-mezői állhatnak, minden más unprotected elem séma-hiba. | TL; RFC 9596 §2; RFC 9052 §3; MIP-OBJ-1; MIP-OBJ-28 |
| MIP-WIRE-17 | MUST | Minden MIP-OBJ-1 szerinti COSE_Sign1 címkézetlen (sem a 18-as COSE_Sign1-, sem a 61-es CWT-tag nem áll előtte), a payload beágyazott (nem leválasztott), az external_aad üres bstr, és az aláírás bemenete a Sig_structure ["Signature1", body_protected, external_aad, payload] az RFC 9052 §4.4 szerint; leválasztott payload kizárólag a MIP-OBJ-28 RFC 9942 horgonyánál áll, és a 18-as címke tilalma alól is ez az egyetlen kivétel: a horgony (2.1 `anchor`) #6.18 címkés COSE_Sign1 (RFC 9942 §5.2.1). | TL; RFC 9052 §4.2, §4.4; RFC 8392 §6 |
| MIP-WIRE-18 | MUST | A kibocsátói végpontok HTTPS-en, mTLS-sel (MIP-PROTO-7) érhetők el; a kérés- és a válasz-törzs determinisztikus CBOR (MIP-WIRE-1), a `Content-Type` `application/cbor`; a végpontok a 2.3 táblája: `POST /v1/permit` (Permit-kérés → {`permit` bstr: a Permit COSE_Sign1, `mip_version`, szóló profilban az opcionális, informatív `solo` map (MIP-SOLO-8)}, vagy a MIP-PROTO-8 strukturált elutasítása CBOR-mapként, HTTP 422), `POST /v1/activate` (aktiválási kérelem → {`activated` bool, `retry` tstr, `mip_version`}, elutasításnál `reason: activation_denied` is), `POST /v1/countersign`, `POST /v1/anchor` (fej-benyújtás), `GET /v1/snapshots/key-status`, `GET /v1/snapshots/revocation` és `GET /v1/snapshots/register` (a legfrissebb aláírt objektum, {`object` bstr, `mip_version`}), `POST /v1/owner` (tulajdonosi objektumok); a COSE-objektumot hordozó válasz {`permit` \| `object` \| `countersignature`: bstr, `mip_version`} map, minden válasz (az elutasítás-map is) hordozza a `mip_version`-t, a törzsek alakja a 2.3 táblája, a hibás vagy nem-CBOR törzs, a rossz `Content-Type` és a hiányzó vagy ismeretlen mező HTTP 400 törzs nélkül, és ekkor jti és lease nem keletkezik; a `/v1` a wire-verzió, nem a MIP-revízió. | TL; RFC 9110 (HTTP-szemantika); RFC 8949 §4.2.1; 1.2aq U-164 |

### 2.1 COSE-objektumok: `typ`, fejlécek és mezőtábla (MIP-WIRE-15, MIP-WIRE-16, MIP-WIRE-17)

A payload a MIP-WIRE-1 szerinti determinisztikus CBOR-ban kódolt CWT-claims map (RFC 8392). A protected fejléc: `alg` (1), `kid` (4; az RFC 9679 COSE Key Thumbprint, MIP-WIRE-16), `typ` (16, RFC 9596, a táblabeli media type); az unprotected fejlécben kizárólag a MIP-OBJ-28 horgony-mezői állnak; a boríték a MIP-WIRE-17 szerinti. A „Kulcs” oszlopban az egész az IANA-claim kulcsa, a `tstr` a mező nevével azonos szöveg-kulcs. A `jti` 16 bájt kriptográfiai véletlen; az idők egész másodpercek (NumericDate, tört rész nélkül). A pontozott név (`a.b`) beágyazott map mezője, a `[]` a lista elemeinek mezője. A CBOR-típus oszlopban a szám a bstr rögzített hossza bájtban, a `/ null` a null-értékű mezőt jelöli, az időkorlátok (`time_error_bound`, `max_time_error_bound`) ezredmásodpercben állnak. Minden `uint` és `int` mező (a horgony fejlécéé is) abszolút értéke legfeljebb 2^53 − 1 (9007199254740991); nagyobb érték séma-hiba.

**Permit** — `typ` `application/vnd.effect-permit.permit.v1+cwt` — MIP-OBJ-3

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr | kibocsátó (MIP-OBJ-3) |
| `aud` | 3 | tstr | a fogyasztó; hosztolt módban „<app_id>:<installation_id>” decimális szöveg (MIP-PROTO-24) |
| `jti` | 7 (`cti`) | bstr, 16 | 16 bájt kriptográfiai véletlen |
| `issued_at` | 6 (`iat`) | uint | egész másodperc |
| `not_before` | 5 (`nbf`) | uint | egész másodperc |
| `not_after` | 4 (`exp`) | uint | egész másodperc |
| `cnf` | 8 | map | COSE_Key (1) vagy kid (3) (MIP-OBJ-6) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | csomag-hash (2.2 `package-hash`) |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 | 2.2 `policy-digest` |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 | 2.2 `mandate-digest` |
| `policy_epoch` | `policy_epoch` (tstr) | uint | a policy visszavonási epochja (MIP-OBJ-5) |
| `mandate_epoch` | `mandate_epoch` (tstr) | uint | a mandátum visszavonási epochja (MIP-OBJ-5) |
| `secret_ref` | `secret_ref` (tstr) | map | {`secret_id`, `secret_version`} |
| `secret_ref.secret_id` | `secret_id` (tstr) | tstr | a titok azonosítója |
| `secret_ref.secret_version` | `secret_version` (tstr) | tstr | a titok verziója |
| `broker_transform` | `broker_transform` (tstr) | map | {`transform_id`, `transform_version`}: a 2.1 broker-transzformáció párjára mutat |
| `broker_transform.transform_id` | `transform_id` (tstr) | tstr | a transzformáció azonosítója |
| `broker_transform.transform_version` | `transform_version` (tstr) | tstr | a transzformáció verziója |
| `attestation_profile` | `attestation_profile` (tstr) | tstr | az attesztáció értékelési profilja |
| `approvals` | `approvals` (tstr) | array (map) | MIP-DEF-20 assertion-rekordok |
| `approvals_satisfied` | `approvals_satisfied` (tstr) | bool | az M-of-N kielégülése |
| `binding_index` | `binding_index` (tstr) | uint | a csomag kötéslistájának 0-tól számozott indexe (MIP-PROTO-13) |
| `target_scope` | `target_scope` (tstr) | map | MIP-OBJ-40 |
| `inventory_state` | `inventory_state` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} (MIP-OBJ-23) |
| `enforcement` | `enforcement` (tstr) | tstr ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} | ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} (MIP-OBJ-23) |
| `mip_version` | `mip_version` (tstr) | tstr | 0. szakasz |

**Receipt (receipt-mag)** — `typ` `application/vnd.effect-permit.receipt.v1+cwt` — MIP-OBJ-23, MIP-OBJ-21

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | csomag-hash |
| `binding_index` | `binding_index` (tstr) | uint | MIP-PROTO-13 |
| `decision` | `decision` (tstr) | tstr ∈ {`approve`, `auto`, `deny`} | ∈ {`approve`, `auto`, `deny`}: `approve` jóváhagyói assertionnel kiadott Permit, `auto` automatikus Permit (allowlist, assertion nélkül), `deny` observe-módban a kibocsátó elutasító döntése, Permit nélkül (`proves: decision`); a vétó nem ad receiptet (MIP-OBJ-23) |
| `permit_ref` | `permit_ref` (tstr) | map | a Permit {`jti`, `aud`, `issued_at`, `not_before`, `not_after`}, a Permit típusaival |
| `key_status_snapshot_id` | `key_status_snapshot_id` (tstr) | tstr | kulcsstátusz-pillanatkép (2.1 `snapshot_id`) |
| `outcome` | `outcome` (tstr) | tstr ∈ {`APPROVED_REQUEST`, `REQUEST_DISPATCHED`, `UNCERTAIN`, `TRANSITION_OBSERVED`} | a MIP-OBJ-34 `outcome`-enumjából |
| `new_generation` | `new_generation` (tstr) | uint | új generáció |
| `assurance_level` | `assurance_level` (tstr) | tstr | MIP-OBJ-23 |
| `isolation_profile` | `isolation_profile` (tstr) | tstr | izolációs profil |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | plafon-profil hash |
| `attestation_result` | `attestation_result` (tstr) | map | {`status` tstr ∈ {`pass`, `fail`, `not_evaluated`}, `evidence_digest` bstr 32 / null} |
| `attestation_profile` | `attestation_profile` (tstr) | tstr | értékelési profil |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | fordító-digestek |
| `display_digest` | `display_digest` (tstr) | bstr, 32 | 2.2 `display-digest` |
| `workload_id` | `workload_id` (tstr) | tstr | workload-azonosító |
| `egress_rule_version` | `egress_rule_version` (tstr) | tstr | egress-szabály-verzió |
| `inference_egress_summary` | `inference_egress_summary` (tstr) | map | {`allowed` uint, `blocked` uint, `allowlist_digest` bstr 32: a policy `inference_allowlist`-jének determinisztikus CBOR-ján számolt 2.2 `input`-digest} |
| `revert_package_commitment` | `revert_package_commitment` (tstr) | bstr, 32 / null | a visszavonó csomag commitmentje (null, ahol nincs) |
| `proves` | `proves` (tstr) | tstr ∈ {`none`, `decision`, `request`, `resource_transition`, `complete_effect`} | a MIP-OBJ-34 `proves`-enumjából |
| `enforcement` | `enforcement` (tstr) | tstr ∈ {`server_hook`, `required_check_post`, `broker`, `db_adapter`, `observe`} | MIP-OBJ-23 enum |
| `inventory_state_at_issuance` | `inventory_state_at_issuance` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} |
| `inventory_state_at_consumption` | `inventory_state_at_consumption` (tstr) | tstr ∈ {`clean`, `unknown`, `tainted`} | ∈ {`clean`, `unknown`, `tainted`} |
| `new_tip_oid` | `new_tip_oid` (tstr) | bstr / null | git-receiptben kötelező, máshol null |
| `mip_version` | `mip_version` (tstr) | tstr | 0. szakasz |
| `projection_version` | `projection_version` (tstr) | tstr | vetület-verzió |
| `clock_source` | `clock_source` (tstr) | tstr | `nts` (az `iat` forrása) |
| `time_error_bound` | `time_error_bound` (tstr) | uint | az `iat` hibakorlátja ezredmásodpercben (MIP-PROTO-41) |
| `claims` | `claims` (tstr) | array (tstr ∈ {`EFFECT_PERMITTED`, `TRANSITION_OBSERVED`, `REQUEST_DISPATCHED`, `NO_DISPATCH_PROVEN`, `ANCHORED`, `COUNTERSIGNED`, `STORE_ROOT_ANCHORED`, `DELAY_BOUNDED`, `INVENTORY_CLEAN`, `ENFORCE_ACTIVE`, `OBSERVE_ONLY`}) | a MIP-OBJ-41 zárt enumjából |
| `wire_digest` | `wire_digest` (tstr) | bstr, 32 / null | MIP-WIRE-10 (kérés-kötésnél), máshol null |
| `receipt_seq` | `receipt_seq` (tstr) | uint | a végrehajtó regisztrált kulcsának receipt-sorozatában, 0-tól |
| `previous_receipt_core_digest` | `previous_receipt_core_digest` (tstr) | bstr, 32 / null | az előző receipt receipt-core-digestje, az elsőnél null |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | a kötés előfeltétele ∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14; MIP-VER-17) |
| `propagation_modeled` | `propagation_modeled` (tstr) | bool | a tovagyűrűzés az útlevél szerint modellezett (MIP-VER-17) |
| `egress_closed` | `egress_closed` (tstr) | bool | egress-zárás (MIP-VER-17) |
| `merge_group_size` | `merge_group_size` (tstr) | uint / null | a hosztolt merge group PR-száma; `required_check_post` mellett 1; nem hosztolt úton null (MIP-OBJ-23, MIP-DIV-8) |
| `store_id` | `store_id` (tstr) | tstr | a fogyasztási rekordot író tár azonosítója (MIP-OBJ-26, MIP-PROTO-9; MIP-PROTO-20) |
| `writer_epoch` | `writer_epoch` (tstr) | uint | a tár írói epochja (MIP-PROTO-9; a pillanatkép `revoked_writer_epochs`-ával egyeztetve, MIP-PROTO-20) |
| `solo` | `solo` (tstr) | map, opcionális | kizárólag szóló profilban: a szóló profil és a használt helyettesítő (MIP-SOLO-8, 1.2aq U-164) |
| `solo.profile` | `profile` (tstr) | tstr ∈ {`solo`} | a profil |
| `solo.substitutes` | `substitutes` (tstr) | array (tstr ∈ {`second_hardware_key`, `timelock`, `sampling`}) | a használt helyettesítők |
| `solo.credential_id` | `credential_id` (tstr) | bstr / null | a második hardverkulcs `credential_id`-je, ha a helyettesítő az; különben null |

**Ellenjegyzés-objektum** — `typ` `application/vnd.effect-permit.countersignature.v1+cwt` — MIP-OBJ-21, MIP-OBJ-22

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr | kibocsátó |
| `iat` | 6 | uint | a kibocsátó ideje |
| `countersign_time` | `countersign_time` (tstr) | tstr ∈ {`anchored`, `self_asserted`} | ∈ {`anchored`, `self_asserted`} (MIP-OBJ-21) |
| `receipt_core_digest` | `receipt_core_digest` (tstr) | bstr, 32 | a végrehajtó által aláírt törzs hashe (2.2 `receipt-core`) |
| `key_status_snapshot_id` | `key_status_snapshot_id` (tstr) | tstr | a horgonyzáskor érvényes kulcsállapot-pillanatkép azonosítója |
| `issuer_verified` | `issuer_verified` (tstr) | array (tstr) | a kibocsátó saját lekérésével igazolt receipt-mezők útjai; csak a receipt `projection_version`-jének vetület-mezői; üres lista: nincs jelölés (MIP-GIT-25, MIP-VER-23) |

**Aktiválási bizonyíték** — `typ` `application/vnd.effect-permit.activation-evidence.v1+cwt` — MIP-PROTO-42

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `jti` | 7 (`cti`) | bstr, 16 |  |
| `aud` | 3 | tstr |  |
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 |  |
| `consumption_point_id` | `consumption_point_id` (tstr) | tstr | a fogyasztási pont azonosítója |
| `target_scope_hash` | `target_scope_hash` (tstr) | bstr, 32 | 2.2 `target-scope` |
| `nonce` | `nonce` (tstr) | bstr, ≥ 16 | friss, legalább 128 bites, vagy a MIP-GIT-2 / MIP-GIT-27 szerint származtatott |

**Hook-konfiguráció** — `typ` `application/vnd.effect-permit.hook-config.v1+cwt` — MIP-GIT-14 (aláíró: a mandátum `owner` szerepű kulcsa, MIP-DEF-21)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `mode` | `mode` (tstr) | tstr ∈ {`observe`, `enforce`} | ∈ {`observe`, `enforce`} |
| `ref` | `ref` (tstr) | tstr | a védett ref teljes alakja (`refs/heads/<név>`) |
| `config_version` | `config_version` (tstr) | uint | szigorúan növekvő; nem növekvő verzió elutasítás |

**Bukás-jelentés** — `typ` `application/vnd.effect-permit.failure-report.v1+cwt` — MIP-GIT-17

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `jti` | 7 (`cti`) | bstr, 16 |  |
| `iat` | 6 | uint | NTS-forrásból (MIP-GIT-17) |
| `parent_oid` | `parent_oid` (tstr) | bstr | git OID |
| `measured_head_oid` | `measured_head_oid` (tstr) | bstr | a mért fej-OID |
| `reason` | `reason` (tstr) | tstr | ok |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | a Permit csomag-hashe; nem kötelező (a fenti öt mező kötelező, MIP-GIT-17) |
| `parents` | `parents` (tstr) | array (bstr) | a mért merge-eredmény commit szülőlistája; nem kötelező |
| `expected_tree_sha256` | `expected_tree_sha256` (tstr) | bstr, 32 / null | a Permitben kötött fa `tree_sha256`-ja (MIP-GIT-9); nem kötelező |
| `observed_tree_sha256` | `observed_tree_sha256` (tstr) | bstr, 32 / null | a mért merge-eredmény fa `tree_sha256`-ja; nem kötelező |
| `check_run_id` | `check_run_id` (tstr) | uint | a bukott check-run azonosítója; nem kötelező |

**Mandátum** — `typ` `application/vnd.effect-permit.mandate.v1+cwt` — MIP-DEF-21, MIP-OBJ-19

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `valid_from` | 5 (`nbf`) | uint | a mandátum-történet láncelemének `valid_from`-ja ezzel egyezik (MIP-DEF-21) |
| `exp` | 4 | uint | a kötelező lejárat, legfeljebb `mandate_max_validity` |
| `mandate_id` | `mandate_id` (tstr) | tstr | mandátum-azonosító |
| `mandate_version` | `mandate_version` (tstr) | uint | a tulajdonos minden módosításnál lépteti |
| `template_id` | `template_id` (tstr) | tstr | sablon-azonosító |
| `scope` | `scope` (tstr) | map | hatókör |
| `scope.repo` | `repo` (tstr) | tstr | repó |
| `scope.branch` | `branch` (tstr) | tstr | ág |
| `scope.hosts` | `hosts` (tstr) | array (tstr) | hosztok |
| `scope.budget` | `budget` (tstr) | map (tstr → uint) | keret: a nevezett keretek |
| `scope.package_size_limit` | `package_size_limit` (tstr) | uint | csomag-méretplafon |
| `scope.resource_budget` | `resource_budget` (tstr) | map (tstr → uint) | erőforráskeret: a nevezett keretek |
| `scope.task_ttl` | `task_ttl` (tstr) | uint | a feladat TTL-je, egész másodperc |
| `scope.visible_paths` | `visible_paths` (tstr) | array (tstr) | látható útvonalak |
| `scope.auto_permit_allowlist` | `auto_permit_allowlist` (tstr) | array (tstr) | az automatikus Permit név szerinti allowlistje |
| `scope.workloads` | `workloads` (tstr) | array (tstr) | a workload-identitások: SPIFFE ID-k, legalább egy elem (MIP-PROTO-7) |
| `ci_execution` | `ci_execution` (tstr) | bool | a sablon paramétere |
| `credentials` | `credentials` (tstr) | array (map) | a credential-lista (MIP-OBJ-19) |
| `credentials[].credential_id` | `credential_id` (tstr) | bstr | WebAuthn credential ID |
| `credentials[].public_key` | `public_key` (tstr) | map | COSE_Key |
| `credentials[].key_class` | `key_class` (tstr) | tstr ∈ {`A`, `B`} | ∈ {`A`, `B`} |
| `credentials[].aaguid` | `aaguid` (tstr) | bstr, 16 | AAGUID |
| `credentials[].attestation_format` | `attestation_format` (tstr) | tstr | a MIP-SOLO-1 engedőlistájából |
| `credentials[].attestation_type` | `attestation_type` (tstr) | tstr | a MIP-SOLO-1 engedőlistájából |
| `credentials[].role` | `role` (tstr) | tstr ∈ {`approver`, `owner`} | ∈ {`approver`, `owner`} |
| `credentials[].registered_at` | `registered_at` (tstr) | uint | a regisztráció ideje, egész másodperc |
| `m_of_n` | `m_of_n` (tstr) | map | {`m` uint, `n` uint} |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | fordító-hashek (MIP-XLT-9) |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 |  |

**Kibocsátói policy (a tulajdonos aláírásával)** — `typ` `application/vnd.effect-permit.policy.v1+cwt` — MIP-VER-27, MIP-DEF-21

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `anchor_grace` | `anchor_grace` (tstr) | uint | egész másodperc |
| `anchor_batch_max` | `anchor_batch_max` (tstr) | uint | egész másodperc |
| `max_time_error_bound` | `max_time_error_bound` (tstr) | uint | ezredmásodperc; felső határa a MAXDIST = 1 s = 1000 (MIP-PROTO-41) |
| `mandate_max_validity` | `mandate_max_validity` (tstr) | uint | egész másodperc |
| `delivery_bound` | `delivery_bound` (tstr) | uint | egész másodperc (MIP-WIRE-8) |
| `veto_window` | `veto_window` (tstr) | uint | a vétóablak, egész másodperc (MIP-PROTO-1, MIP-PROTO-5) |
| `lease_queue_max` | `lease_queue_max` (tstr) | uint | a lease-sor felső határa, egész másodperc (MIP-PROTO-1, MIP-PROTO-2, MIP-PROTO-33) |
| `margin` | `margin` (tstr) | uint | az időzítési tartalék, egész másodperc (MIP-PROTO-1, MIP-PROTO-2) |
| `read_operations` | `read_operations` (tstr) | array | (host, metódus, útvonal-sablon) sorok (MIP-SEAL-18); elem {`host` tstr, `method` tstr, `route_template` tstr, `params` map} |
| `inference_egress` | `inference_egress` (tstr) | map | {`mode` tstr ∈ {`off`, `allowlist`}}; az egyetlen lista az `inference_allowlist` (MIP-SEAL-18, MIP-MCP-20) |
| `interactive_patterns` | `interactive_patterns` (tstr) | array | az interaktív minták táblája (MIP-MCP-4); elem {`name`, `count_limit` uint, `task_seconds` uint, `host` tstr, `method` tstr, `route_template` tstr}; a broker besorolása és a MIP-SEAL-18 diszjunkciója a `host` / `route_template` párból (1.2aq U-142) |
| `anchor_sources` | `anchor_sources` (tstr) | array (map) | a TSA- és naplólista: {`kind` tstr ∈ {`log`, `tsa`}, `name` tstr, `public_key` COSE_Key / null} (MIP-OBJ-21, MIP-OBJ-28, MIP-VER-10) |
| `countersign_deadline` | `countersign_deadline` (tstr) | uint | egész másodperc (MIP-OBJ-22) |
| `classification_table` | `classification_table` (tstr) | map | a besorolási tábla (MIP-OBJ-35) |
| `classification_labels` | `classification_labels` (tstr) | array (tstr) | a címkék zárt listája (MIP-OBJ-35) |
| `dedup_window` | `dedup_window` (tstr) | uint | egész másodperc (MIP-WIRE-8, MIP-MCP-3) |
| `tpm_vendor_roots` | `tpm_vendor_roots` (tstr) | array (bstr) | TPM-gyártói gyökértanúsítványok (MIP-PROTO-19) |
| `tpm_ek_revoked_serials` | `tpm_ek_revoked_serials` (tstr) | array (bstr) | a visszavont TPM EK-tanúsítványok sorozatszámai (a DER INTEGER tartalom-bájtjai), a tulajdonos aláírásával; a kibocsátó EK-visszavonási forrása (MIP-PROTO-19) |
| `retry_limit` | `retry_limit` (tstr) | uint | az újrapróbák felső száma (MIP-PROTO-32) |
| `nts_sources` | `nts_sources` (tstr) | array (tstr) | NTS-források (MIP-PROTO-41) |
| `anchor_mode` | `anchor_mode` (tstr) | tstr | időbélyeg vagy napló (MIP-PROTO-44) |
| `split_threshold_hunks` | `split_threshold_hunks` (tstr) | uint | MIP-SEAL-21 |
| `split_threshold_files` | `split_threshold_files` (tstr) | uint | MIP-SEAL-21 |
| `cedar_policy` | `cedar_policy` (tstr) | tstr | a Cedar szigorú részhalmazán (MIP-SEAL-30) |
| `inference_allowlist` | `inference_allowlist` (tstr) | array | az egyetlen inference-lista (MIP-MCP-20, MIP-SEAL-18); elem {`host`, `provider`, `region`, `model`, `method`, `route_template`, `max_bytes` uint} |
| `trusted_servers` | `trusted_servers` (tstr) | array (map) | {`name` tstr, `endpoint` tstr, `public_key` map} (MIP-DEF-18) |
| `sampling_rate` | `sampling_rate` (tstr) | tstr | tizedes alakú arány (MIP-SOLO-6) |
| `sampling_interval` | `sampling_interval` (tstr) | uint | egész másodperc (MIP-SOLO-6) |
| `translator_digests` | `translator_digests` (tstr) | array (bstr, 32) | MIP-XLT-9 |
| `db_servers` | `db_servers` (tstr) | array (map), opcionális | a DB-szerverek pinjei (MIP-DB-15, 1.2aq U-135) |
| `db_servers[].dsn_hash` | `dsn_hash` (tstr) | bstr, 32 | a DB-cél `dsn_hash`-e (MIP-OBJ-40) |
| `db_servers[].spki_sha256` | `spki_sha256` (tstr) | bstr, 32 | a szerver SubjectPublicKeyInfo-jának SHA-256-ja |
| `db_servers[].ca_digest` | `ca_digest` (tstr) | bstr, 32, opcionális | a telepítési CA-tanúsítvány DER-jének 2.2 `input`-digestje |
| `model_provider_hosts` | `model_provider_hosts` (tstr) | array (tstr), opcionális | a modell-szolgáltatók hosztjai (MIP-SEAL-18, 1.2aq U-159); kisbetűs hosztnév |

**Visszavonási pillanatkép** — `typ` `application/vnd.effect-permit.revocation-snapshot.v1+cwt` — MIP-OBJ-27

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | a kiadás ideje |
| `policy_epoch` | `policy_epoch` (tstr) | uint |  |
| `mandate_epoch` | `mandate_epoch` (tstr) | uint |  |
| `revoked_jtis` | `revoked_jtis` (tstr) | array (bstr, 16) | a visszavont jti-k |
| `revoked_writer_epochs` | `revoked_writer_epochs` (tstr) | array (map) | {`store_id` tstr, `writer_epoch` uint} |

**Kulcsregiszter** — `typ` `application/vnd.effect-permit.key-register.v1+cwt` — MIP-VER-19, MIP-PROTO-25, MIP-PROTO-26

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `keys` | `keys` (tstr) | array (map) | a kulcsok |
| `keys[].kid` | `kid` (tstr) | bstr, 32 | RFC 9679 thumbprint (MIP-WIRE-16) |
| `keys[].public_key` | `public_key` (tstr) | map | COSE_Key |
| `keys[].status` | `status` (tstr) | tstr ∈ {`active`, `retired`, `revoked`} | ∈ {`active`, `retired`, `revoked`} |
| `keys[].retired_at` | `retired_at` (tstr) | uint / null | MIP-PROTO-25, MIP-VER-4–6 |
| `keys[].compromised_at` | `compromised_at` (tstr) | uint / null | MIP-PROTO-26, MIP-VER-3 |

**Kulcsállapot-pillanatkép** — `typ` `application/vnd.effect-permit.key-status-snapshot.v1+cwt` — MIP-VER-19

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `snapshot_id` | `snapshot_id` (tstr) | tstr | a pillanatkép azonosítója |
| `previous_snapshot_id` | `previous_snapshot_id` (tstr) | tstr / null | az előző láncelem azonosítója, az elsőnél null |
| `key_states` | `key_states` (tstr) | array (map) | {`kid` bstr 32, `status` tstr, `retired_at` uint / null, `compromised_at` uint / null} |

**Kanári-blokklista** — `typ` `application/vnd.effect-permit.canary-blocklist.v1+cwt` — MIP-PROTO-15, MIP-PROTO-16

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr |  |
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `entries` | `entries` (tstr) | array (bstr) | a HMAC-bejegyzések |

**Tulajdonosi újraattesztálás** — `typ` `application/vnd.effect-permit.owner-reattestation.v1+cwt` — MIP-PROTO-43, MIP-PROTO-9

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `counter_id` | `counter_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `chain_id` | `chain_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `predecessor_chain_id` | `predecessor_chain_id` (tstr) | bstr, 32 / null | az előd `chain_id`-ja, előd nélkül null |

**Konfiguráció-váltás** — `typ` `application/vnd.effect-permit.owner-config-change.v1+cwt` — MIP-GIT-14, MIP-GIT-24

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `mode` | `mode` (tstr) | tstr ∈ {`observe`, `enforce`} | ∈ {`observe`, `enforce`} |
| `target` | `target` (tstr) | tstr | a cél |

**Megbízható erőforrás-szerver állítása** — `typ` `application/vnd.effect-permit.server-statement.v1+cwt` — MIP-DEF-18, MIP-VER-16

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iss` | 1 | tstr | a policy `trusted_servers` bejegyzésének `name`-je; az aláíró a bejegyzés `public_key`-e (MIP-DEF-18) |
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | a receipt kötésének csomag-hashe |
| `binding_index` | `binding_index` (tstr) | uint | a receipt kötésének indexe (MIP-PROTO-13) |
| `transition_observed` | `transition_observed` (tstr) | bool | a szerver a kötés átmenetét megfigyelte (MIP-VER-16 (6)) |

**Mandátum-történet lánceleme** — `typ` `application/vnd.effect-permit.mandate-history.v1+cwt` — MIP-DEF-21, MIP-VER-19

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `mandate_version` | `mandate_version` (tstr) | uint | a mandátum `mandate_version`-je |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 | a mandátum 2.2 `mandate-digest`-je; a láncelem azonosítója |
| `valid_from` | `valid_from` (tstr) | uint | a mandátum `nbf`-jével egyezik (MIP-DEF-21) |
| `previous_mandate_digest` | `previous_mandate_digest` (tstr) | bstr, 32 / null | az előző láncelem `mandate_digest`-je, az elsőnél null; aláíró a tulajdonosi aláírókulcs (MIP-DEF-21) |

**Mintavételes utóellenőrzés rekordja** — `typ` `application/vnd.effect-permit.sampling-record.v1+cwt` — MIP-SOLO-6

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `iat` | 6 | uint | az aláíró ideje, egész másodperc (MIP-WIRE-15) |
| `period_start` | `period_start` (tstr) | uint | a vizsgált időszak kezdete, egész másodperc |
| `period_end` | `period_end` (tstr) | uint | a vizsgált időszak vége, egész másodperc |
| `sampling_rate` | `sampling_rate` (tstr) | tstr | a policy `sampling_rate`-je, tizedes alak |
| `samples` | `samples` (tstr) | array (map) | {`package_digest` bstr 32, `receipt_core_digest` bstr 32, `result` tstr ∈ {`consistent`, `inconsistent`}} |

**Horgony (RFC 9942 Receipt_For_Inclusion)** — `typ` `application/vnd.effect-permit.anchor.v1+cbor` (az 5.1 `inputs` azonosítója; a payload nem CWT-claims, ezért `+cbor`; a protected fejléc `typ`-ot nem hordoz) — MIP-OBJ-28, MIP-VER-20

#6.18 címkés COSE_Sign1 (a MIP-WIRE-17 címke-tilalmának egyetlen kivétele), leválasztott payloaddal: a jelölt bejegyzés (levél) a receipt signature mezőjének CBOR-kódolásán számolt SHA-256, és az aláírás a levélből és az inclusion proofból számolt Merkle-gyökéren érvényes (RFC 9942 §5.2.1). A napló kulcsa a policy `anchor_sources` `kind: log` bejegyzésének `public_key`-e. Az `anchored` ellenjegyzés `vdp` (396) eleme bájtra ennek a `vdp`-je (MIP-OBJ-21).

| Fejléc-elem | Címke | CBOR-típus | Leírás |
|---|---|---|---|
| `alg` | 1 (protected) | int | a napló aláíró algoritmusa: -19 vagy -9 (MIP-OBJ-1) |
| `kid` | 4 (protected) | bstr, 32 | a napló kulcsának RFC 9679 thumbprintje (MIP-WIRE-16) |
| `CWT-claims` | 15 (protected) | map | {`iat` (6) uint: a horgony ideje, egész másodperc} |
| `vds` | 395 (protected) | uint | 1 (RFC9162_SHA256) |
| `vdp` | 396 (unprotected) | map | {-1: [+ bstr .cbor [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]]} (MIP-OBJ-28) |
| `payload` | — | nil | leválasztott (MIP-OBJ-28) |

A két kivétel formátuma változatlan: a jóváhagyói és a tulajdonosi assertion-rekord (WebAuthn-assertion) a MIP-DEF-20 szerint, a content a MIP-OBJ-17, illetve a MIP-OBJ-27 CBOR-tömbje; a fej-assertion a MIP-PROTO-19 szerinti két TPMS_ATTEST és AK-aláírás. A kulcsváltó objektum (MIP-DEF-22) a halasztás miatt nincs a táblában.

A csomag, a kötés és a broker-transzformáció (nem COSE-objektumok; a csomag és a kötés a `package-hash` preimage-e; mind determinisztikus CBOR map szöveg-kulcsokkal):

**EffectPackage** — MIP-OBJ-7

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `bindings` | `bindings` (tstr) | array (map) | ActionBindingek listája |
| `reads` | `reads` (tstr) | map | {`pinned` array, `observed` array} |
| `base_versions` | `base_versions` (tstr) | map (tstr → tstr) | kiinduló verziók |
| `base_generations` | `base_generations` (tstr) | map (tstr → uint) | kiinduló generációk |
| `runtime_descriptor_digest` | `runtime_descriptor_digest` (tstr) | bstr, 32 | futtatókörnyezet-leíró hash |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | plafon-profil hash |
| `translators` | `translators` (tstr) | array (map) | {`type` tstr, `version` tstr, `digest` bstr 32}; `translators[].type` ∈ {`F0`, `F1`, `F2`} (F-osztály); a fajtát, a verziót és a kódot a `digest` azonosítja |
| `policy_digest` | `policy_digest` (tstr) | bstr, 32 |  |
| `mandate_digest` | `mandate_digest` (tstr) | bstr, 32 |  |
| `tool_schema_digest` | `tool_schema_digest` (tstr) | bstr, 32 | tool-séma-digest |
| `workload_id` | `workload_id` (tstr) | tstr |  |
| `executor_id` | `executor_id` (tstr) | tstr |  |
| `size` | `size` (tstr) | uint | méret |
| `blast_radius` | `blast_radius` (tstr) | map (tstr → uint) | hatássugár; kulcsai `files`, `hunks`, `tables`, `hosts` |
| `test_result` | `test_result` (tstr) | map / null | opcionális tesztfutás-eredmény: {`status` tstr ∈ {`pass`, `fail`}, `digest` bstr 32} |
| `expires_at` | `expires_at` (tstr) | uint | lejárat, egész másodperc |
| `commitments` | `commitments` (tstr) | array (bstr, 32) | a sózott mező-elkötelezések (MIP-OBJ-8) |

**Broker-transzformáció (a broker konfigurációja, nem aláírt MIP-objektum)** — MIP-WIRE-2, MIP-WIRE-4, MIP-WIRE-11

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `transform_id` | `transform_id` (tstr) | tstr | a transzformáció azonosítója (a Permit `broker_transform.transform_id`-je erre mutat) |
| `transform_version` | `transform_version` (tstr) | tstr | a transzformáció verziója (a Permit `broker_transform.transform_version`-je) |
| `secret_query_fields` | `secret_query_fields` (tstr) | array (tstr) | a titok-query-mezők neve |
| `secret_header_fields` | `secret_header_fields` (tstr) | array (tstr) | a titok-fejlécek neve |
| `time_query_fields` | `time_query_fields` (tstr) | array (tstr) | az idő-query-mezők neve |
| `time_header_fields` | `time_header_fields` (tstr) | array (tstr) | az idő-fejlécek neve |
| `hosts` | `hosts` (tstr) | array (tstr) | a hosztok, amelyekre a transzformáció áll |

**ActionBinding** — MIP-OBJ-9–16

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `form` | `form` (tstr) | tstr ∈ {`diff`, `request`, `chain`} | ∈ {`diff`, `request`, `chain`} (MIP-OBJ-10) |
| `atomicity_domain` | `atomicity_domain` (tstr) | tstr | az atomitási tartomány (MIP-OBJ-9) |
| `effect_class` | `effect_class` (tstr) | tstr ∈ {`READ`, `MUTATE`, `EXPORT`, `UNKNOWN`} | ∈ {READ, MUTATE, EXPORT, UNKNOWN} (MIP-OBJ-11) |
| `reversibility` | `reversibility` (tstr) | tstr ∈ {`exact`, `compensating`, `none`} | ∈ {`exact`, `compensating`, `none`} (MIP-OBJ-12) |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | ∈ {`atomic_on_write`, `read_only`, `none`} (MIP-OBJ-14) |
| `predicates` | `predicates` (tstr) | map | nevezett tények a lezáráskori értékkel (MIP-OBJ-15) |
| `action_digest` | `action_digest` (tstr) | bstr, 32 | lezáráskor (MIP-OBJ-13) |
| `wire_digest` | `wire_digest` (tstr) | bstr, 32 / null | küldéskor; lezáráskor null (MIP-OBJ-13) |

**SealRequest** — MIP-SEAL-17, nem aláírt bemenet (a lezárási kérés)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `package` | `package` (tstr) | map | a lezárandó EffectPackage mezői |
| `reads` | `reads` (tstr) | array (map) | {`id`, `classification`} (MIP-OBJ-35) |
| `target` | `target` (tstr) | map | {`classification`} (MIP-OBJ-35) |
| `steps` | `steps` (tstr) | array (map) | {`creates`, `id_assignment` ∈ {`server`, `client`}, `uses`} (MIP-SEAL-20) |
| `diff` | `diff` (tstr) | map | {`files`: [{`path`, `hunks`, `privileged_exec_later` bool, `symlink_target`}]} (MIP-SEAL-21/22/25) |
| `frames` | `frames` (tstr) | array (map) | {`kind` ∈ {`mcp`, `http`}, `raw` bstr, `binding_index`} (MIP-WIRE-3) |
| `predicates` | `predicates` (tstr) | array (array (tstr)) | kötésenként a kért predikátumnevek (MIP-OBJ-15) |
| `requested_decision` | `requested_decision` (tstr) | tstr ∈ {`auto`, `approve`} | ∈ {`auto`, `approve`} (MIP-SEAL-16/25/29) |

**Próba-token (a broker objektuma, nem aláírt)** — MIP-MCP-17, MIP-MCP-21

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `type` | `type` (tstr) | tstr | `effect-permit-probe-token/v1` |
| `instance_id` | `instance_id` (tstr) | tstr | a próbapéldány azonosítója |
| `ceiling_profile_digest` | `ceiling_profile_digest` (tstr) | bstr, 32 | a plafon-profil hashe |

**Adapter-útlevél (az adapter deklarációja, nem aláírt)** — MIP-SEAL-28, MIP-OBJ-14, MIP-PROTO-9, MIP-DB-9 (1.2aq U-162)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `adapter_id` | `adapter_id` (tstr) | tstr | az adapter azonosítója |
| `consume_store` | `consume_store` (tstr) | tstr | az adapter egyetlen consume store-ja (MIP-PROTO-9) |
| `precondition` | `precondition` (tstr) | tstr ∈ {`atomic_on_write`, `read_only`, `none`} | a kötések előfeltétele (MIP-OBJ-14) |
| `deterministic` | `deterministic` (tstr) | bool | a „determinisztikus” címke (ígéret, MIP-DB-9) |
| `fields` | `fields` (tstr) | array (map) | a deklarált mezők |
| `fields[].name` | `name` (tstr) | tstr | a mező neve |
| `fields[].value` | `value` (tstr) | tstr | a deklarált érték szöveges alakja |
| `fields[].test` | `test` (tstr) | tstr | a mezőt mérő CONF-teszt azonosítója (`MIP-CONF-<szám>`) |

**Kibocsátó telepítési adatai (nem aláírt)** — MIP-SOLO-8, MIP-SOLO-9 (1.2aq U-147, U-164)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `profile` | `profile` (tstr) | tstr ∈ {`team`, `solo`} | a kibocsátó profilja; a `solo` leíró forrása (MIP-SOLO-8) |
| `approval_origin` | `approval_origin` (tstr) | tstr / null | a jóváhagyó app `https://` originje; szóló profilban kötelező, hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN); csapat-profilban SHOULD (MIP-SOLO-9) |
| `rp_id` | `rp_id` (tstr) | tstr | a jóváhagyó app WebAuthn RP-azonosítója (az `rpIdHash` mérőpontja, MIP-SOLO-9) |

**Harness-napló tár-leírója (telepítési adat, nem aláírt)** — MIP-PROTO-40 (1.2aq U-145)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `id` | `id` (tstr) | tstr | a tár azonosítója; a csomag-törzs tárával azonos |
| `encrypted` | `encrypted` (tstr) | bool | titkosított tár |
| `deletion_rule` | `deletion_rule` (tstr) | map | a törlési szabály; a csomag-törzsével azonos |
| `deletion_rule.id` | `id` (tstr) | tstr | a szabály azonosítója |
| `deletion_rule.retention_seconds` | `retention_seconds` (tstr) | uint | a megőrzési idő, egész másodperc |

A napló-teljesség (MIP-VER-20) két nem aláírt eleme: a verifier pin-anyagának `log_checkpoints` listája (JSON, a verifier saját, korábban horgonyzott gyökerei; a bemutató nem írhatja felül, MIP-VER-19 mintájára) és a bundle `log-consistency` eleme (determinisztikus CBOR map szöveg-kulcsokkal). A consistency proof csak a `log_checkpoints` listáján álló előző gyökérből bizonyít (`log_completeness: proven`), különben `unproven`.

**Pin-anyag `log_checkpoints[]` eleme (JSON)** — MIP-VER-20

| Mező | Kulcs | Típus | Leírás |
|---|---|---|---|
| `log` | `log` (JSON-szöveg) | szöveg | a napló neve (a policy `anchor_sources` `kind: log` bejegyzésének `name`-je) |
| `tree_size` | `tree_size` (JSON-szöveg) | egész, ≤ 2^53 − 1 | a korábban horgonyzott fa mérete |
| `root` | `root` (JSON-szöveg) | szöveg, 64 hex-jegy | a fa RFC 9162 §2.1.1 gyökere |

**TSA-pin (JSON)** — MIP-OBJ-28, MIP-DEF-23 (a verifier-conf pin-mintájára; a referencia-tesztanyagban `conformance/keys/ca/tsa.pin.json`)

| Mező | Kulcs | Típus | Leírás |
|---|---|---|---|
| `warning` | `warning` (JSON-szöveg) | szöveg | tájékoztató felirat (tesztanyagnál „test material, not a secret”); nem kötelező |
| `kid` | `kid` (JSON-szöveg) | szöveg, 64 hex-jegy | a TSA-kulcs RFC 9679 thumbprintje (MIP-WIRE-16) |
| `cose_key` | `cose_key` (JSON-szöveg) | szöveg, hex | a TSA nyilvános kulcsának COSE_Key-e, determinisztikus CBOR-ban, hexben; a policy `anchor_sources` `kind: tsa` bejegyzésének `public_key`-ével egyezik |

**Bundle `consume-leaf` eleme (CBOR)** — MIP-VER-30 (opcionális; a receipt jti-jének horgonyzott consume-levele; az 5.1 `inputs` azonosítója `application/vnd.effect-permit.consume-leaf.v1+cbor`)

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `record` | `record` (tstr) | bstr | a tár-levél: a 2.1 Consume-rekord determinisztikus CBOR-ja (MIP-OBJ-26) |
| `store_id` | `store_id` (tstr) | tstr | a tár azonosítója (a receipt `store_id`-jével egyezik) |
| `leaf_index` | `leaf_index` (tstr) | uint | a levél indexe a tár Merkle-fájában |
| `tree_size` | `tree_size` (tstr) | uint | a horgonyzott fa mérete |
| `store_root` | `store_root` (tstr) | bstr, 32 | a horgonyzott `store_root` (MIP-PROTO-44) |
| `inclusion_path` | `inclusion_path` (tstr) | array (bstr, 32) | az RFC 6962 inclusion proof a `store_root`-ig |
| `anchor_inclusion` | `anchor_inclusion` (tstr) | array | [`tree_size` uint, `leaf_index` uint, `inclusion_path` [* bstr, 32]]: a napló-levél (a determinisztikus CBOR-tömb [`store_id`, `tree_size`, `store_root`]) RFC 6962 inclusion proofja a bundle anchor-elemének napló-gyökeréig (MIP-VER-30, MIP-PROTO-44) |

**Bundle `log-consistency` eleme (CBOR)** — MIP-VER-20, RFC 6962 §2.1.2, RFC 9162 §2.1.4.2

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `log` | `log` (tstr) | tstr | a napló neve (a horgony forrásával egyezik) |
| `previous_tree_size` | `previous_tree_size` (tstr) | uint | az előző fa mérete (a `log_checkpoints` eleméé) |
| `previous_root` | `previous_root` (tstr) | bstr, 32 | az előző fa gyökere (a `log_checkpoints` eleméé) |
| `consistency_path` | `consistency_path` (tstr) | array (bstr, 32) | a consistency proof a horgony fájáig (RFC 6962 §2.1.2) |

**Consume-rekord és tár-levél (CBOR)** — MIP-OBJ-26, MIP-PROTO-19, MIP-OBJ-34

A tár minden mutációja egy rekord (determinisztikus CBOR map szöveg-kulcsokkal), és a rekordból egy változatlan tár-levél: levél = SHA-256(0x00 ‖ CBOR(rekord)) (MIP-PROTO-19, RFC 6962 §2.1); a `store_root` ezekből a levelekből, a mutáció-azonosító sorszáma szerinti hozzáfűzési sorrendben épül. A MIP-CONF-564 és a MIP-CONF-615 arany vektora erre a levél-képletre hivatkozik; a teljes rekordú arany levél-vektor a `conformance/vectors/consume-record.v1.leaves.json` (öt rekord, a végső `store_root` `a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171`, MIP-CONF-799).

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `mutation_id` | `id` (tstr) | array | [jti (bstr, 16) / null, `mutation_type` tstr, sorszám (bstr, 8, big-endian)]; `mutation_type` ∈ {`ATTEMPTED`, `COMMITTED`, `REJECTED`, `RECONCILING`, `CANARY_IMPORT`}; jti nélküli mutációnál (kanári-import) az első elem null (MIP-PROTO-19) |
| `jti` | `jti` (tstr) | bstr, 16 | a fogyasztott Permit jti-je (MIP-OBJ-26) |
| `package_digest` | `package_digest` (tstr) | bstr, 32 | a csomag-hash; a kötés-egyszeriség kulcsának első tagja (MIP-OBJ-26) |
| `binding_index` | `binding_index` (tstr) | uint | a kötés indexe (MIP-PROTO-13) |
| `writer_epoch` | `writer_epoch` (tstr) | uint | a tár írójának epochja (MIP-PROTO-9) |
| `state` | `state` (tstr) | tstr | a MIP-OBJ-34 `state`-enumjából |
| `attempted_at` | `attempted_at` (tstr) | uint | a fogyasztó NTS-ideje a fogyasztáskor, egész másodperc (MIP-OBJ-26) |
| `time_error_bound` | `time_error_bound` (tstr) | uint | a fogyasztó időkorlátja, ezredmásodperc (MIP-OBJ-26, MIP-PROTO-41) |
| `reason` | `reason` (tstr) | tstr / null | `state: REJECTED` mellett a MIP-OBJ-26 zárt `reason`-enumjából, különben null |
| `wire_evidence_hash` | `wire_evidence_hash` (tstr) | bstr, 32 / null | a tárolt bizonyíték COSE-bájtjának 2.2 szerinti `input`-digestje a `wire_mismatch` és a `cas_conflict` felszabadító levelén (MIP-OBJ-26, MIP-WIRE-8, MIP-PROTO-14), különben null |
| `outcome` | `outcome` (tstr) | tstr / null | a MIP-OBJ-34 `outcome`-enumjából, vagy null |
| `list_hash` | `list_hash` (tstr) | bstr, 32 | csak a `CANARY_IMPORT` levélen: a kanári-blokklista 2.2 szerinti `list_hash`-e (MIP-PROTO-15) |

A `CANARY_IMPORT` levél mezői: `id` (az első elem null), `state` és `list_hash`; a jti-s mutáció levelén a `list_hash` nem áll.

**Fej-benyújtás (CBOR)** — MIP-PROTO-44, MIP-PROTO-13, MIP-WIRE-18 (a `POST /v1/anchor` `submission`-je)

Az utolsó horgony óta minden mutáció hármasa sorrendben, a kibocsátó friss nonce-ára szóló fej, a konzisztencia-bizonyíték az utolsó horgonyzott gyökérhez, a horgony óta felvett levelek, a COMMITTED levelek receiptje és a felszabadító bizonyítékok. Nem-attesztáló (szoftveres) tárnál a fej a két TPMS_ATTEST helyett a `qualifying_data` (2.2 `head-assertion`) és a végrehajtói szoftverkulcs aláírása, `attestation: soft` (MIP-PROTO-19).

| Mező | Kulcs | CBOR-típus | Leírás |
|---|---|---|---|
| `store_id` | `store_id` (tstr) | tstr | a tár azonosítója |
| `counter_id` | `counter_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `chain_id` | `chain_id` (tstr) | bstr, 32 | MIP-PROTO-19 |
| `previous` | `previous` (tstr) | map | az utolsó horgonyzott fej: {`size` uint, `root` bstr 32, `counter` uint, `chain` bstr 32, `time` uint} |
| `triples` | `triples` (tstr) | array (map) | mutációnként sorrendben: {`counter` uint, `store_root` bstr 32, `writer_epoch` uint, `chain` bstr 32 (E_k), `size` uint, `head` map (a fej, lent)} |
| `head` | `head` (tstr) | map | a horgonyzáskori fej: {`counter_id`, `chain_id`, `counter` uint, `chain` bstr 32, `prev_chain` bstr 32 (E_k−1), `store_root` bstr 32, `size` uint, `writer_epoch` uint, `in_flight` array / null, `nonce` bstr / null, `qualifying_data` bstr 32, `signature` bstr, `attestation` tstr} |
| `size` | `size` (tstr) | uint | a tár leveleinek száma |
| `root` | `root` (tstr) | bstr, 32 | a tár `store_root`-ja |
| `consistency` | `consistency` (tstr) | array (bstr, 32) | RFC 6962 §2.1.2 bizonyíték a `previous.root`-tól a `root`-ig |
| `records` | `records` (tstr) | array (map) | a horgony óta felvett consume-rekordok (a fenti sor) |
| `receipts` | `receipts` (tstr) | array | [jti hex-tstr, receipt bstr] párok a COMMITTED levelekhez (MIP-PROTO-13) |
| `evidence` | `evidence` (tstr) | array (bstr) | a `wire_evidence_hash`-ek preimage-ei (MIP-OBJ-26) |

### 2.2 Domén-prefixek (MIP-WIRE-13)

A prefix bájtsora a táblabeli ASCII-karakterlánc és utána egyetlen 0x00. A hash bemenete prefix ‖ preimage; a preimage a MIP-WIRE-1 szerinti determinisztikus CBOR, ahol a tábla mást nem ír. Ahol egy szabály egy táblabeli digestfajtára `SHA-256(x)`-et vagy „SHA-256 az x-en” alakot ír, ott a hash bemenete prefix ‖ x. Az `input`-digest bármely nyers bájtsor változatlan bájtjain áll (bemeneti objektum, kérés-törzs, blob, tárolt bizonyíték).

| Digestfajta | Prefix (ASCII, utána 0x00) | Preimage | Szabály |
|---|---|---|---|
| csomag-hash (`package_digest`) | `effect-permit-mip/1.0/package-hash` | az EffectPackage (MIP-OBJ-7, 2.1) determinisztikus CBOR-ja | MIP-OBJ-3, MIP-OBJ-7, MIP-PROTO-42 |
| Permit-digest | `effect-permit-mip/1.0/permit-digest` | a Permit payloadja (a 2.1 szerinti CWT-claims map) | MIP-WIRE-13 |
| receipt-core-digest | `effect-permit-mip/1.0/receipt-core` | a receipt payloadja (a 2.1 szerinti receipt-mag CWT-claims map) | MIP-OBJ-21, MIP-OBJ-23 |
| receipt-lánc | `effect-permit-mip/1.0/receipt-chain` | a láncelem: CBOR-tömb [`previous_receipt_core_digest` (bstr vagy null), a saját receipt-core-digest bstr, `receipt_seq` uint], a receipt-mag mezőiből számolva, nem hordozott mező | MIP-WIRE-13, MIP-OBJ-23 |
| sózott elkötelezés | `effect-permit-mip/1.0/salted-commitment` | CBOR-tömb [só bstr, legalább 16 bájt; mezőút tstr-tömb; az érték CBOR-elemként] | MIP-OBJ-8 |
| fej-assertion (`qualifyingData`) | `effect-permit-mip/1.0/head-assertion` | a MIP-PROTO-19 és a MIP-PROTO-44 rögzített bájtsora: `store_root`_k (32 bájt) ‖ C_k (8 bájt, big-endian) ‖ `writer_epoch` (8 bájt, big-endian) ‖ E_k−1 (32 bájt) [‖ kibocsátói nonce]; nem CBOR | MIP-PROTO-19, MIP-PROTO-44 |
| idempotencia-kulcs | `effect-permit-mip/1.0/idempotency-key` | a MIP-MCP-3 rögzített bájtsora (nyers 32 bájtos `package_digest` ‖ 4 bájtos big-endian `binding_index`); nem CBOR | MIP-MCP-3 |
| `mandate_digest` | `effect-permit-mip/1.0/mandate-digest` | a mandátum payloadja (a 2.1 szerinti CWT-claims map) | MIP-DEF-21 |
| `policy_digest` | `effect-permit-mip/1.0/policy-digest` | a policy payloadja (a 2.1 szerinti CWT-claims map) | MIP-OBJ-3, MIP-VER-27 |
| `target_scope_hash` | `effect-permit-mip/1.0/target-scope` | a Permit `target_scope`-ja a tájékoztató mezők nélkül | MIP-PROTO-42, MIP-OBJ-40 |
| `display_digest` | `effect-permit-mip/1.0/display-digest` | a fordító `render` kimenete (MIP-XLT-1) | MIP-OBJ-17, MIP-XLT-10 |
| `list_hash` (kanári-blokklista) | `effect-permit-mip/1.0/canary-list` | a kanári-blokklista payloadja | MIP-PROTO-15 |
| `action_digest` | `effect-permit-mip/1.0/action-digest` | MCP-nél a MIP-WIRE-2 JCS-bájtja (a bemenet JSON); más kérésnél a MIP-WIRE-2 CBOR-tömbje | MIP-WIRE-2 |
| `wire_digest` | `effect-permit-mip/1.0/wire-digest` | a vezetéken lévő bájt (MIP-WIRE-4); nem CBOR | MIP-WIRE-4 |
| `tree_sha256` | `effect-permit-mip/1.0/tree` | a MIP-GIT-9 szerinti CBOR-tömb (nem a git tree-objektum) | MIP-GIT-9 |
| `input`-digest (5.1 `inputs`, kérés-törzs, blob, `wire_evidence_hash`) | `effect-permit-mip/1.0/input` | a hivatkozott bájtsor változatlanul (bemeneti COSE_Sign1, törzs-bájt, blob-bájt, a tárolt bizonyíték COSE-bájtja); nem CBOR | MIP-VER-29, MIP-WIRE-2, MIP-GIT-9, MIP-OBJ-26, MIP-WIRE-8 |
| `dsn_hash` (MIP-OBJ-40) | `effect-permit-mip/1.0/dsn` | a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjai (a hitelesítő adat nem része) | MIP-OBJ-40, MIP-DB-15 |

**Kivételek (prefix nélkül, a bájtsort a hivatkozott szabály vagy külső szabvány rögzíti):** a provisioning-konstans P = SHA-256(UTF-8 „MIP head-chain provisioning v1”) változatlanul (MIP-PROTO-19); az RFC 6962 levél- és belső csomópont-hash (0x00, illetve 0x01 előtaggal, MIP-PROTO-19); a fejlánc d_k és E_k értéke, a `counter_id` és a `chain_id` (MIP-PROTO-19); a WebAuthn challenge (MIP-DEF-20); a `kid` (RFC 9679 COSE Key Thumbprint, MIP-WIRE-16); a kanári-bejegyzések HMAC-je (MIP-PROTO-16); a git OID; a git-úton az aktiválási bizonyíték nonce-a, a két nyers 20 bájtos OID összefűzése (`parent_oid ‖ new_tip_oid`, hosztolt úton `parent_oid ‖ tree_oid`, MIP-GIT-2, MIP-GIT-27); a webhook-aláírás: `X-Hub-Signature-256` = ASCII `sha256=` ‖ kisbetűs hex(HMAC-SHA256(kulcs: a webhook-titok UTF-8 bájtjai, üzenet: a kérés törzsének nyers bájtjai)), állandó idejű összevetéssel, és rossz vagy hiányzó aláírásra HTTP 401 a törzs feldolgozása nélkül (MIP-GIT-28); az App-JWT: a fejléc bájtja `{"alg":"RS256","typ":"JWT"}`, a törzsé `{"iat":<most−60>,"exp":<most+540>,"iss":"<app_id>"}` (szóköz nélküli JSON ebben a kulcssorrendben, az `iss` decimális szöveg), az aláírt bemenet ASCII `base64url(fejléc).base64url(törzs)` padding nélkül, az aláírás RSASSA-PKCS1-v1_5 SHA-256 (RFC 7518 §3.3), és `exp − iat` ≤ 600; az installation token a válasz `expires_at`-ja előtt 300 s tartalékkal cserélendő (MIP-GIT-19); az RFC 3161 és az RFC 9942 horgony saját hashei (MIP-OBJ-28); az interop-vektor `sha256(JCS(...))` digestje (12.5).

### 2.3 Hálózati alak (MIP-WIRE-18)

A kibocsátói végpontok HTTPS-en, mTLS-sel (MIP-PROTO-7) érhetők el; a kérés- és a válasz-törzs determinisztikus CBOR (MIP-WIRE-1), a `Content-Type` `application/cbor`. Minden válasz, az elutasítás-map is, hordozza a `mip_version`-t; a COSE-objektumot hordozó válasz map. A strukturált elutasítás HTTP 422, a hibás vagy nem-CBOR törzs, a rossz `Content-Type` és a hiányzó vagy ismeretlen mező HTTP 400 törzs nélkül (jti és lease nélkül). A `/v1` a wire-verzió, nem a MIP-revízió.

| Végpont | Kérés-törzs | Válasz-törzs | Szabály |
|---|---|---|---|
| `POST /v1/permit` | {`mip_version` tstr, `package` map (2.1 EffectPackage), `binding_index` uint, `aud` tstr, `cnf` map {3: kid}, `target_scope` map (MIP-OBJ-40), `secret_ref` map, `broker_transform` map, `approvals` array (MIP-DEF-20 rekordok), `display_digest` bstr 32, `task_id` tstr (MIP-PROTO-32), `interactive` map / null {`pattern` tstr, `kind` tstr}, `break_glass` map / null {`reason_code` tstr, `duration` uint, `assertions` array}} | 200: {`permit` bstr (a Permit COSE_Sign1), `mip_version` [, `solo` map: szóló profilban, az aláírt Permiten kívül, informatív, MIP-SOLO-8]}; 422: a MIP-PROTO-8 map {`code`, `field_path`, `hint`, `retryable`, `next_action`, `mip_version` [, `retry_after` uint]} | MIP-PROTO-6, MIP-PROTO-7, MIP-PROTO-8, MIP-PROTO-35 |
| `POST /v1/activate` | {`mip_version`, `permit` bstr, `evidence` bstr (2.1 aktiválási bizonyíték), `package_digest` bstr 32, `store_id` tstr, `writer_epoch` uint, `check` tstr ∈ {`consume`, `read`}, `run_id` tstr / null, `git` map / null {`parent_oid`, `new_tip_oid` \| `tree_oid`}} | {`activated` true, `retry` `none`, `mip_version`}, vagy {`activated` false, `reason` `activation_denied`, `retry` ∈ {`allowed`, `none`}, `mip_version`}; nincs válasz (HTTP 400) jti és érvényes bizonyíték nélkül (MIP-PROTO-16); HTTP 503 döntés nélkül | MIP-PROTO-42, MIP-PROTO-16, MIP-OBJ-42 |
| `POST /v1/countersign` | {`mip_version`, `receipt` bstr (a végrehajtó COSE_Sign1-e)} | {`countersignature` bstr (COSE_Sign1), `mip_version`} | MIP-OBJ-21 |
| `POST /v1/anchor` | {`mip_version`, `kind` ∈ {`nonce`, `submit`}, `store_id` tstr, `submission` map (csak `submit`: a 2.1 fej-benyújtás sora)} | `nonce`: {`nonce` bstr 16, `mip_version`}; `submit`: {`accepted` bool, `compromised` bool, `reconciling` bool, [`reason` tstr], `mip_version`} | MIP-PROTO-44 |
| `GET /v1/snapshots/key-status` | — | {`object` bstr (a legfrissebb aláírt kulcsállapot-pillanatkép, 2.1), `mip_version`} | MIP-VER-19 |
| `GET /v1/snapshots/revocation` | — | {`object` bstr (a legfrissebb aláírt visszavonási pillanatkép, 2.1), `mip_version`} | MIP-OBJ-27 |
| `GET /v1/snapshots/register` | — | {`object` bstr (a legfrissebb aláírt kulcsregiszter, 2.1), `mip_version`} | MIP-VER-19, MIP-PROTO-25 |
| `POST /v1/owner` | {`mip_version`, `kind` ∈ {`nonce`, `release_binding`, `delete_committed_entry`}, `record` map (MIP-DEF-20 rekord) vagy `object` bstr (a COSE_Sign1 alak, elutasítva)} | `nonce`: {`nonce` bstr 16, `mip_version`}; különben {`applied` bool, [`reason` tstr], `mip_version`} | MIP-OBJ-27, MIP-PROTO-43 |

**Kibocsátói függőség (megjegyzés):** a kibocsátó a MIP-SEAL-30 betöltőjéhez és a policy kiértékeléséhez Cedar-referencia-implementációt használhat (mérve 2026-11-12: `@cedar-policy/cedar-wasm` 4.14.0, Apache-2.0, Node 20 és 24); a verifier futásidejű függősége 0 marad, és a MIP-VER-25 bájt-azonossága a verifierre szól.

## 3. PROTO — protokoll és időzítés

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-PROTO-1 | MUST | A csomag határideje az APPROVAL_DECIDED-től számít, és teljesül: `veto_window + lease_queue_max + margin < package_deadline − decision_at`, ahol a `veto_window`, a `lease_queue_max` és a `margin` a tulajdonos által aláírt policy mezői (2.1, egész másodperc). | a terv §5 (Permit) |
| MIP-PROTO-2 | MUST | A Permit TTL-je az `issued_at`-tól számít, és teljesül: `lease_queue_max + margin < not_after − issued_at` (a `lease_queue_max` és a `margin` a policy mezői, 2.1). | a terv §5 (Permit) |
| MIP-PROTO-3 | MUST | A policy-betöltő (a policy `veto_window`, `lease_queue_max` és `margin` mezőin és a kibocsátó Permit-TTL-jén) és a pre-seal checker (a csomag határidején) a két invariánssal ütköző konfigurációt elutasítja. | a terv §5 (Permit) |
| MIP-PROTO-4 | MUST | Ha a WAITING a csomag határidejét a 30 s leeway-ig viszi, Permit nem születik, és a csomag EXPIRED. | a terv §5 (Permit) |
| MIP-PROTO-5 | MUST | A Permit a vétóablak után adható ki, és vétónál Permit nem jön létre. | a terv §5 (Permit) |
| MIP-PROTO-6 | MUST | A Permit-kör egyetlen kérés-válasz, amelynek válasza Permit vagy strukturált elutasítás. | TL; a terv §3.1 |
| MIP-PROTO-7 | MUST | A Permit-kérés workload-identitással és mTLS-sel (MIP-WIRE-18) hitelesített: a workload-identitás a kliens-tanúsítvány SPIFFE ID-t hordozó URI SAN-ja, és a `workload_id` ez a SPIFFE ID; kliens-tanúsítvány nélküli kérést a kibocsátó TLS-szinten utasít el, és jti és lease nem keletkezik; érvényes kliens-tanúsítvány mellett a mandátum hatókörén (`scope.workloads`, MIP-DEF-21) kívüli SPIFFE ID-ra, és SPIFFE URI SAN nélküli érvényes kliens-tanúsítványra (hatókörön kívüliként) a válasz a MIP-PROTO-8 strukturált elutasítása `E_MANDATE_SCOPE` kóddal, és jti és lease ekkor sem keletkezik. | a terv §6.4; SPIFFE ID mint X.509 URI SAN (mérve 2026-11-12: Node 20 és 24 `https` szerver `requestCert` és `rejectUnauthorized` mellett, kliens-tanúsítvánnyal `subjectaltname: URI:spiffe://…`, nélküle ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED) |
| MIP-PROTO-8 | MUST | A strukturált elutasítás mezői `{code, field_path, hint, retryable, next_action}`, a kódok E_MANDATE_SCOPE, E_BUDGET, E_NO_TRANSLATOR, E_HUMAN_PENDING, E_CAS_CONFLICT, E_CANARY, E_EXPIRED, E_AUDIENCE_MISMATCH, E_DIGEST_MISMATCH, E_REPLAY, E_PRECONDITION_FAILED, E_OVER_CEILING, E_UNSUPPORTED_VERSION (régebbi vagy ismeretlen `mip_version`, MIP-PROTO-34), E_BINDING_HELD (a kötés foglalt, MIP-PROTO-13), E_POLICY_DENIED (policy- és kanári-elutasítás, azonos alakban, MIP-PROTO-13, MIP-PROTO-16) és `E_SEAL_REJECTED` (a lezáró pre-seal elutasítása, MIP-SEAL-17; a `field_path` mellett a `rule` mező a megsértett MIP-szabály azonosítója, például `MIP-SEAL-1`), ahol az E_PRECONDITION_FAILED a kérés többi előfeltételéé (nem létező kötés-index, a csomag határideje, vétó, break-glass), a strukturált elutasítás HTTP-státusza 422, a hibás vagy nem-CBOR törzsé 400 törzs nélkül (MIP-WIRE-18), és E_CAS_CONFLICT mellett a válasz a friss kiinduló OID-t és a `retry: allowed \| human` jelzést is hordozza (MIP-PROTO-14). | a terv §6.4 (a kisbetűs kódok E_ alakra hozva) |
| MIP-PROTO-9 | MUST | Adapterenként pontosan egy consume store őrzi a jti egyszeriségét, az adapter-útlevél nevezi meg, minden fogyasztási rekord `writer_epoch`-ot hordoz, az író epochját a tár vezérlője adja és váltáskor monoton növeli, az író minden írás előtt a vezérlőtől kapott, lejáratot hordozó epoch-lease-szel igazolja az epochját, a lease lejáratát `time_error_bound` tartalékkal korábbra veszi, a tár maga őrzi az aktuális epochot (fencing token), minden írás az epochra feltételes (CAS), és a tár elutasítja az aktuálisnál kisebb epochú írást, a vezérlő a lease lejárta előtt új epochot nem ad ki, és lease nélkül, lejárt lease-szel (partíció alatt is), régi epochhal vagy replikán kísérelt írás elutasítva; a kibocsátó a visszavont `writer_epoch`-okat (tár-azonosító és epoch) aláírt listaként vezeti a visszavonási pillanatkép részeként (MIP-OBJ-27, MIP-PROTO-20), visszavont epochú tárba semmilyen rekord nem írható, és belőle aktiválás nem fogadható: a kibocsátó az aktiválási szakaszban elutasítja (MIP-PROTO-42), a fogyasztási pont (az önüzemeltetett hook is, MIP-GIT-2) fogyasztás nélkül utasít el, a jti nem fogy, és az ok a fogyasztási pont aktiválási audit-rekordjában áll `activation_denied`-del (MIP-OBJ-42), a vezérlő a visszavont epoch lease-ét nem újítja, és visszavonás után a tárra új epoch kizárólag a tulajdonos aláírt újraattesztálásával adható; a tár identitása a (`counter_id`, `chain_id`) pár és a regisztrált fejlánc (MIP-PROTO-19); új pár (más TPM, MIP-PROTO-43) vagy TPM2_Clear (MIP-DIV-17) új tár, csak tulajdonosi újraattesztálással. | a terv §2.11 |
| MIP-PROTO-10 | MUST NOT | Két írható tár ugyanarra az invariánsra nem konfigurálható. | a terv §2.11 |
| MIP-PROTO-11 | MUST | Az élesítés sorrendje: (0) a fogyasztó helyi egyeztetése a kibocsátói kérelem előtt: (a) a végrehajtói oldali fogyasztási ponton (a hosztolt check kivételével, MIP-DIV-22) a Permit `mandate_digest`-jének egyeztetése a tulajdonos által egészben telepített aktuális mandátummal, és az `approvals` elemek kulcsának egyeztetése a telepített mandátum credential-listájával (MIP-DEF-21, MIP-VER-28), és (b) minden fogyasztási ponton a bizonyíték `target_scope_hash`-ének egyeztetése a fogyasztó saját, konfigurált `target_scope`-jából számolt hashsel (MIP-OBJ-40, MIP-PROTO-42); bármelyik eltérésénél, vagy telepített mandátum nélkül, elutasítás fogyasztás nélkül (MIP-OBJ-42 audit-rekord, `activation_denied`, `retry: none`), és a kibocsátónak kérelem nem megy; (1) az aktiválási szakasz a kibocsátónál (MIP-PROTO-42), amely megelőz minden fogyasztást és célspecifikus ellenőrzést a fogyasztási ponton: a Permit aláírásának, aud-jának és idejének, az aktiválási bizonyítéknak, a kanári-blokklistának (MIP-PROTO-16), a policy- és mandátum-epochnak (MIP-OBJ-5), a tár `writer_epoch`-jának (MIP-PROTO-9), a leltárnak (MIP-GIT-28) és a `target_scope_hash`-nek az ellenőrzése, és ennek bukása a fogyasztási tárba nem ír, a jti nem fogy (MIP-OBJ-42); (2) csak sikeres aktiválás után a fogyasztási ponton a digest- és célspecifikus ellenőrzés (giten fa és szülőlista; a `target_scope`-ot a (0)(b) helyi egyeztetés és az aktiválási szakasz ellenőrzi, és egyik sem fogyasztás; hosztolt úton a `merge_group` alapja = `parent_oid`), a jti `state: ATTEMPTED` a consume store-ban (a hatás kiküldése csak az ATTEMPTED mutáció extendje után, MIP-PROTO-19), PREPARED, írás a célon CAS-sal vagy preconditionnel, a kimenet a consume store-ba, keretlevonás, generáció-léptetés, receipt; a célspecifikus ellenőrzés hosztolt úton bukva a tárban nem fogyaszt jti-t, és végleges aktiválási elutasításnak számít (MIP-PROTO-42): a kibocsátó a jti-t automatikusan visszavonja (MIP-OBJ-27), a kötés a következő horgonyzáskor szabadul, ha az a jti-re ATTEMPTED levelet nem mutat (MIP-GIT-17), és ezután új Permit az új `parent_oid`-ra kérhető, önüzemeltetett hookban a MIP-GIT-2 szerint fogyaszt, egyetlen atomi `state: REJECTED` írással, `attempted_at`-tal; a sorrend: a fogyasztó helyi egyeztetése (telepített mandátum és `target_scope_hash`, tárírás nélkül) → aktiválás a kibocsátónál (tárírás nélkül) → célspecifikus ellenőrzés a fogyasztási ponton (hosztolt úton tárírás nélkül, bukáskor aláírt bukás-jelentés és a jti visszavonása, MIP-GIT-17) → ATTEMPTED levél (extend, MIP-PROTO-19) → hatás → COMMITTED vagy REJECTED. A már fogyasztott jti-re az ismétlés a rekord idempotens olvasása, aktiválási kérelem nélkül. A (0) lépésben a végrehajtói oldali fogyasztási pont a tulajdonos által telepített teljes mandátumot és a hozzá tartozó aláírt policyt tartja, és a mandátumot a policy `mandate_max_validity`-jéhez is méri. A sorrend megsértését a fogyasztási pont lépésnaplójának megfelelőség-ellenőrzése jelzi (conformance-teszt). | a terv §6.6 |
| MIP-PROTO-12 | MUST | Összeomlás a `state: ATTEMPTED` és a kimenet között `state: RECONCILING`-ot ad, és `state: RECONCILING` alatt ugyanarra a csomagra új Permit nem adható; a zár csomagszintű (a szigorúbb olvasat): a csomag bármely kötésének RECONCILING rekordja mellett a csomag egyik kötésére sem adható új Permit (MIP-PROTO-13). | a terv §6.6 |
| MIP-PROTO-13 | MUST | Ugyanarra a package_digest-re új Permit (új jti) akkor kérhető, ha (1) a csomag még nem lépte át a PREPARED-et, (2) a MIP-WIRE-8 szerinti bizonyított PREPARED → SEALED visszalépés után (`reason: wire_mismatch`, a lejárat-zár alóli kivétel), (3) egy más okú REJECTED rekord Permitjének lejárata (`not_after` + a policy `anchor_grace`-e, MIP-OBJ-26) után, vagy (4) a tulajdonosi visszavonási objektum (MIP-OBJ-27; `release_binding`, illetve a COMMITTED-bejegyzés `delete_committed_entry` törlése) után, a (3) lejárat-zárja alóli kivételként (a MIP-DIV-18 ablakával); a kibocsátó a Permit kiadásakor is egyeztet a kanári-blokklistával, és kanári package_digest-ére Permit nem adható (a kérelmező felé az elutasítás a többi policy-elutasítással azonos, a tulajdonosnak riasztás; az aktiváláskori egyeztetés, MIP-PROTO-16, a lista frissítése előtt kiadott Permitre mélységi védelem, MIP-PROTO-17), RECONCILING rekord (köztük a MIP-WIRE-8 nem bizonyítható ága) mellett új Permit a Permit lejárata (`not_after` + a policy `anchor_grace`-e, MIP-OBJ-26) után is csak emberi feloldás után adható, COMMITTED kötésre soha (a kibocsátó tártól független COMMITTED-nyilvántartásának kulcsa a (`package_digest`, `binding_index`) kötés; a bejegyzés forrása a horgonyzáskor benyújtott fej COMMITTED állapotú levele (a nem-attesztáló, szoftveres tár, MIP-PROTO-19, fejéből is: ez a szigorúbb oldal, a kötésre új Permit nem adható, és enforce nincs) a hozzá tartozó receipttel (kiállító: a fogyasztási pont TPM-tanúsított feje, MIP-PROTO-19; tároló: a kibocsátó nyilvántartása; ellenőrző: a kibocsátó a benyújtáskor, MIP-PROTO-44), és bejegyzés csak akkor születik, ha a levél COMMITTED, a receipt aláírása a végrehajtó regisztrált kulcsával (MIP-OBJ-21) érvényes, és a COMMITTED fej-levél a regisztrált fogyasztási pont (MIP-DEF-19) tárának (`counter_id`, `chain_id`, MIP-PROTO-19) TPM-tanúsított fejéből való, a jti a kibocsátói aktiválási nyilvántartásban aktivált, és a `package_digest` és a `binding_index` a Permitben aláírttal egyezik; `outcome: UNCERTAIN` mellett nincs bejegyzés, és a jti `state: RECONCILING`; ha az érvényes aláírású COMMITTED levél jti-je az aktiválási nyilvántartásban nem szerepel, a kötés `state: RECONCILING` (új Permit nincs, a tulajdonosnak riasztás), nem elutasítás; és ehhez kizárólag az ellenjegyzés, azaz a horgonyzási határidő érvényessége közömbös; a kibocsátói nyilvántartások (aktiválási, COMMITTED, horgony, tulajdonosi objektumok, kulcsregiszter) csak hozzáfűzhetők (append-only), saját horgonyzással (MIP-OBJ-28 vagy MIP-DEF-17), és egy régebbi állapotra visszaállított nyilvántartást a horgony eltérése mutat (MIP-DIV-20); tévesen bekerült bejegyzést (kompromittált tárból való, vagy horgonyzott fejben nem szereplő forrás-levéllel, MIP-OBJ-27) egyedül a tulajdonosi visszavonási objektum törölhet, naplózva; a döntés ebből születik, nem a tárból); a kibocsátó kötésenként (`package_digest`, `binding_index`) egy élő Permitet ad (a `store_conflict`-tal vesztes jti visszavont, ezért nem élő, MIP-OBJ-26), ahol élő az a Permit, amely nem lejárt (`not_after` + a policy `anchor_grace`-e előtt), nem visszavont (MIP-OBJ-27), és a kötése nem lezárt; az aktivált, de még nem horgonyzott jti kötésére a lejárat sem szabadít: új Permit csak a jti horgonyzása vagy a MIP-PROTO-42 szerinti feloldás (visszavonás, a bukás-jelentést követő horgonyzás) után adható, és a kibocsátó ezt az aktiválási nyilvántartásából dönti; ugyanarra a kötésre új Permit, az (1)–(4) feltételek mellett is, csak akkor adható, ha a kötésen nincs élő Permit, és a kötés-egyszeriségi rekord szabad (MIP-OBJ-26), és élő Permit mellett a kiadás elutasítva; a `binding_index` a csomag saját, a `package_digest` által rögzített kötéslistájának 0-tól számozott indexe, a kibocsátó csak a csomagban létező indexre ad Permitet, a kérelmező által adott index csak egyezés esetén számít, és nem létező index mellett a kiadás elutasítva. | a terv §2.8 |
| MIP-PROTO-14 | MUST | CAS-ütközésnél `state: REJECTED`, `reason: cas_conflict`, a Permit elfogy, és a válasz E_CAS_CONFLICT-ot, a friss kiinduló OID-t és a `retry: allowed \| human` jelzést hordozza; a `cas_conflict` REJECTED a kötés-egyszeriségi rekordot a célérték hiányát az előzményben igazoló bizonyítékkal szabadítja fel (giten a `new_tip_oid` a refről nem érhető el, a kibocsátó saját lekérése ősvizsgálattal, a ruleset-history szerint megszakítás nélküli `non_fast_forward` és `deletion` tiltás mellett, MIP-GIT-29, és az eredeti `parent_oid`, illetve CAS-verzió előfeltétel már nem teljesülhet; DB-célon bizonyítékos felszabadítás nincs, MIP-OBJ-26; `wire_evidence_hash`, MIP-OBJ-26), a végrehajtó által összeállított állapottal nem, bizonyíték nélkül a Permit lejárata után (MIP-OBJ-26), és a `retry: allowed` ezután, a MIP-PROTO-13 feltételei szerint új Permittel teljesíthető; a fogyasztási pont által közvetlenül megfigyelt CAS-bukás azonnali REJECTED, a kizárólag visszaolvasással megállapítható (ref-frissítéskori) bukás a MIP-GIT-4 feloldásában kapja ugyanezt a `reason`-t és választ (MIP-GIT-3); giten a `cas_conflict` (és a `wire_mismatch`) REJECTED kötését a kibocsátó saját lekérése szabadítja (a ref nem a `parent_oid`, a Permit célértéke a ref first-parent láncáról nem érhető el, és a ruleset-history szerint a tiltás megszakítás nélkül állt), és ekkor a tár írója a saját kötés-egyszeriségi rekordját a tár kötés-felszabadító lépésével (`release_binding`, a kibocsátó ellenőrzése után) szabadítja; megszakított tiltásnál a kötés a lejáratig foglalt. A válasz {`code`: E_CAS_CONFLICT, `field_path`: `target`, `hint`, `retryable`, `next_action`, `mip_version`, `fresh_base`, `retry`}, ahol `retry: allowed` → `next_action: retry`, `retry: human` → `next_action: human`. | a terv §6.6 |
| MIP-PROTO-15 | MUST | A kanári-blokklista a kibocsátó külön aláírt objektuma, amely a kibocsátónál marad (a végrehajtó oldalára a lista nem kerül, MIP-PROTO-16); az adapter fogyasztási pontjának egyetlen írója csak a lista hashét importálja, és az import a tárba egyetlen CANARY_IMPORT levélként ([null, CANARY_IMPORT, sorszám]) kerül, amely az import tényét és a lista hashét (`list_hash`) rögzíti, felismerhető bejegyzés-értéket nem (nyers bejegyzés-hash a levélben séma-hiba); az import tár-mutáció, és a MIP-PROTO-19 sorrendjében léptet és új fejet ír; az import a lista frissítésekor fut, és az aktiválási szakasz (MIP-PROTO-42) tár-mutációt nem végez. | a terv §2.11, §13.2 |
| MIP-PROTO-16 | MUST NOT | A kanári a végrehajtói oldalon nem felismerhető, és a végrehajtó a kanári tényét nem tudja meg: sem a végrehajtónak adott ok, sem a fogyasztási tár levélszáma nem különbözteti meg; a blokklista bejegyzései a kibocsátó kulcsával képzett HMAC-ek, a HMAC-kulcs a kibocsátónál marad, az egyeztetést kizárólag a kibocsátó végzi, a Permit kiadásakor (MIP-PROTO-13) és az aktiválási szakaszban kizárólag teljes aktiválási kérelemre (jti és érvényes MIP-PROTO-42 bizonyíték, amelynek `package_digest`-e a Permitben aláírttal egyezik), a bizonyíték `package_digest`-éből számolt HMAC-kel; jti nélküli vagy érvénytelen bizonyítékú lekérdezésre nincs válasz, a Permitben aláírttól eltérő `package_digest` mellett a tulajdonosnak riasztás megy a próbálkozásról; a kibocsátó az aktiválási szakasz minden elutasítására (köztük a kanári-találatra és az eltérő `package_digest`-re) egyetlen általános okot ad a végrehajtónak (`activation_denied`, MIP-PROTO-42), a részletes ok kizárólag a kibocsátó audit-rekordjában és a tulajdonosi riasztásban áll, és az aktiválási szakasz a fogyasztási tárba nem ír (MIP-OBJ-42), ezért a kanári-elutasítás és a többi aktiválási elutasítás a végrehajtó felé azonos okot és azonos tárállapotot ad; a kanári végleges elutasítás (MIP-PROTO-42), ezért a többi végleges elutasítással azonos `retry: none`-t és azonos visszavonási bejegyzést kap, a visszavonási pillanatkép bejegyzése okot nem hordoz (MIP-OBJ-27), így a pillanatkép a kanárit nem különbözteti meg; az időzítési oldalcsatorna nem zárt (MIP-DIV-16); a végrehajtó oldalán ellenőrző komponens, blokklista vagy HMAC-kulcs nincs, a tár leveleiből a kanári nem azonosítható, és külön lista vagy jelölés a végrehajtó futó konfigurációjában nincs. | a terv §2.11, §13.2 |
| MIP-PROTO-17 | MUST | Kanárira a kibocsátó Permitet nem ad (MIP-PROTO-13); a lista frissítése előtt kiadott, kanárira szóló Permit aktiválási kérelmére (MIP-PROTO-16, mélységi védelem) a kibocsátó a Permitet visszavonja (a jti a visszavonási pillanatképbe kerül, MIP-OBJ-27; a jti egyszeriségét továbbra is a tár őrzi, MIP-PROTO-9), riasztó receiptet ír, és a tulajdonosnak riaszt; a riasztás nem a fogyasztási pont kezében van, a végrehajtó általános `activation_denied`-et kap (MIP-PROTO-42), a fogyasztási tárba rekord nem kerül, és a kanári oka kizárólag a kibocsátó audit-rekordjában és a tulajdonosi riasztásban áll. | a terv §13.2 |
| MIP-PROTO-18 | MUST | A kanári-blokklistát kizárólag a kibocsátó írja alá, és a tárba csak a lista hashét (`list_hash`, MIP-PROTO-15) importálja a tár egyetlen írója (MIP-PROTO-9). | a terv §2.11 |
| MIP-PROTO-19 | MUST | A tár a végrehajtó (a tár írójának) TPM-jében két NV indexhez kötött: a számlálóhoz (TPM_NT_COUNTER, 8 oktett, csak TPM2_NV_Increment módosítja, TPMA_NV_ORDERLY = CLEAR; SET mellett a számláló hibrid, és rendezett leállás nélkül előreugrik (MAX_ORDERLY_COUNT); CLEAR mellett a léptetés az NV-változaton történik) és a fejlánchoz (TPM_NT_EXTEND, nameAlg SHA-256, dataSize 32, csak TPM2_NV_Extend módosítja, a TPM2_NV_Write rá TPM_RC_ATTRIBUTES-t ad); a fejlánc indexen TPMA_NV_CLEAR_STCLEAR = CLEAR és TPMA_NV_ORDERLY = CLEAR kötelező (SET mellett a TPM Reset, illetve a TPM Restart a TPMA_NV_WRITTEN-t törli, és a lánc Zero Digestről indulna újra), az indexek típusát és attribútumait a kibocsátó a publicArea-ból (az NV Name-ből) ellenőrzi, és eltérő típusú vagy attribútumú index mellett (köztük a TPMA_NV_ORDERLY SET számláló) a tár nem fogadható (ez a kibocsátó saját elutasítása a regisztrációban, a publicArea-ból, provisioning előtt: a fejlánc-index hibás típusa vagy attribútuma `E_NV_CHAIN`, akkor is, ha a TPM a hibás indexet maga is elutasítaná, tehát nem csak TPM-hiba); provisioningkor a tár írója az első mutáció előtt egy TPM2_NV_Increment-et végez a számlálón (így C_0 ismert) és egy TPM2_NV_Extend-et a fejláncon a rögzített provisioning-konstanssal (P = SHA-256(UTF-8 „MIP head-chain provisioning v1”)), így mindkét indexen a TPMA_NV_WRITTEN SET, a kibocsátó mindkettőt tanúsítással rögzíti (a TPMA_NV_WRITTEN CLEAR index nem tanúsítható), a `counter_id`-t és a `chain_id`-t a WRITTEN SET Name-ekből regisztrálja, és provisioning-léptetés vagy provisioning-extend nélküli tár nem fogadható, és az EK gyártói EK-tanúsítványlánca a policyban rögzített TPM-gyártói gyökerekig kötelező, az AK az EK-hoz TPM2_MakeCredential / TPM2_ActivateCredential úton kötött, a credential provider a kibocsátó, és „EK”-ként kizárólag a tanúsított EK fogadható el (a policy dönt), a kibocsátó a láncot tárolja és a tanúsítvány visszavonását figyeli (a forrás a tulajdonos által aláírt policy `tpm_ek_revoked_serials` mezője, 2.1: a visszavont EK-tanúsítványok sorozatszámai; a gyártói CRL opcionális, kiegészítő forrás), és EK-tanúsítvány nélküli, visszavont tanúsítványú vagy credential-kötés nélküli AK-jú TPM mellett a tár nem fogadható; a `counter_id` = SHA-256(a számláló NV Name-je ‖ EK-pub), a `chain_id` = SHA-256(a fejlánc NV Name-je ‖ EK-pub), ahol az EK-pub a tanúsított EK TPMT_PUBLIC-bájtsora, és a kibocsátó minden TPM2_NV_Certify `attested.nv.indexName` mezőjéből újraszámolja a SHA-256(indexName ‖ EK-pub)-ot, amelynek egyeznie kell a regisztrált `chain_id`-val, illetve `counter_id`-val (a fej-assertion melletti, aláíratlan azonosítók csak hivatkozások), ahol az NV Name = nameAlg ‖ H(nvPublicArea), az index attribútumait és típusát is köti, és az index első írása (léptetés, illetve extend) után számolódik, mert a TPMA_NV_WRITTEN beállása a Name-et megváltoztatja; a fej-assertion két TPM2_NV_Certify eredménye (a TPMS_ATTEST `type`-ja TPM_ST_ATTEST_NV; TPM2_Quote-ot a fej nem használ) azonos `qualifyingData`-val (= SHA-256(a fej-assertion MIP-WIRE-13 szerinti domén-prefixe ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1), a horgonyzáskori tanúsításban a `qualifyingData` = SHA-256(a fej-assertion prefixe ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1 ‖ kibocsátói nonce), a mutációs fejnél nonce nélkül (MIP-PROTO-44), és E_k−1 nélküli `qualifyingData` mellett a fej nem fogadható; a d_k fejlánc-bemenet prefix nélküli): a fejlánc indexen size 32, offset 0 (a TPMS_NV_CERTIFY_INFO `nvContents`-e = E_k), a számláló indexen size 8, offset 0 (`nvContents` = C_k, a `counter_value`), az aláíró egy restricted, fixedTPM attesztációs kulcs (AK) az Endorsement hierarchiában (a `qualifiedSigner`-ből igazolva; Storage-hierarchiás kulcsnál a `clockInfo.resetCount`, a `clockInfo.restartCount` és a `firmwareVersion` obfuszkált, MIP-DIV-17), amelynek nyilvános része az EK-hoz kötött, az aláírási sémája kizárólag RSASSA (PKCS#1 v1.5), RSAPSS vagy ECDSA (az ECDAA tilos, mert mellette az `extraData` és a `qualifiedSigner` Empty Buffer; az ECDAA-sémájú AK-t a kibocsátó a regisztrációban `E_AK_ECDAA`-val utasítja el, nem csak a TPM tanúsítási hibája), a tanúsítvány-ellenőrzés megköveteli, hogy az `extraData` a képlet szerinti `qualifyingData`, a `qualifiedSigner` pedig a regisztrált AK Qualified Name-je legyen, és eltérés (köztük az üres `extraData`) mellett a fej nem fogadható, és a végrehajtói szoftverkulcs a fejet nem hitelesíti; a fej-assertion mezői a két TPMS_ATTEST (magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, attested.nv, ahol az attested.nv a TPMS_NV_CERTIFY_INFO: indexName, offset, nvContents) az AK-aláírásokkal, és mellettük a `counter_id`, a `chain_id`, a `writer_epoch`, az `in_flight` (a függő mutáció mutáció-azonosítója, különben üres) és a `store_root`, ahol a mutáció-azonosító a determinisztikus CBOR-tömb [jti vagy null, `mutation_type`, 8 bájtos big-endian sorszám], `mutation_type` ∈ {ATTEMPTED, COMMITTED, REJECTED, RECONCILING, CANARY_IMPORT}, és jti nélküli mutációnál (kanári-import) az első elem null; a kötés-egyszeriség (MIP-OBJ-26) foglalása az ATTEMPTED mutáció (1) lépésében, ugyanabban a CAS-ban történik, és a `store_conflict` REJECTED saját mutáció-levél; minden tár-mutáció ebben a sorrendben fut: (1) a tár megkapja a rekordot, beállítja az `in_flight`-ot, és kiszámolja a `store_root`_k-t, (2) TPM2_NV_Extend a fejláncon a d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) értékkel, a számláló nélkül (a `writer_epoch` 8 bájtos big-endian, a `store_root`_k 32 bájt; a számláló–gyökér kötést a két TPM2_NV_Certify azonos `qualifyingData`-ja adja, amelybe a C_k a léptetés utáni értékből kerül, a folytonosságot a tanúsítványsor), így E_k = SHA-256(E_k−1 ‖ d_k), E_0 = a provisioning-extend utáni érték, SHA-256(Zero Digest ‖ P), (3) TPM2_NV_Increment a számlálón (C_k), (4) fej-attesztáció (a két TPM2_NV_Certify), (5) az `in_flight` törlése; az extend a számláló léptetése előtt köti a gyökeret (write-ahead), és az ATTEMPTED mutáció után a hatás kiküldése (a célírás, MIP-PROTO-11) csak e mutáció extendje (2) után történhet; a fogyasztó minden fogyasztás előtt újraolvassa a számlálót és a fejláncot, és az utolsó tanúsított fejjel (C_k−1, E_k−1) összeveti, és automatikusan feloldható kizárólag: (a) a (2) és a (3) közti összeomlás (a számláló C_k−1, a fejlánc az extendhez képest a tárból újraszámolt `store_root`_k-val számolt E_k, `in_flight` áll): a léptetés pótlása, majd a (4) és az (5), a MIP-PROTO-44 feltételeivel, és ha a tárból újraszámolt gyökér az extendelt értéket nem adja (a függő levél az extend után átírva), `state: RECONCILING`; (b) a (3) és a (4) közti összeomlás (a számláló C_k−1 + 1, a fejlánc E_k, `in_flight` áll): a fej-attesztáció pótlása, majd az (5); (c) a (2) előtti összeomlás (a számláló C_k−1, a fejlánc E_k−1, `in_flight` áll): a TPM-en nincs teendő, a gyökér még nincs kötve; ATTEMPTED mutációnál hatás sem ment ki (a kiküldés csak az extend után, MIP-PROTO-11), és a mutáció a (2) lépéstől folytatódik; COMMITTED mutációnál a hatás már megtörtént (MIP-PROTO-11), a kimenet az `in_flight` rekordban áll, a mutáció a (2) lépéstől folytatódik, és a kimenet nem értékelődik újra; REJECTED mutációnál a hatás kimenetele (megtörtént, a cél elutasította, vagy nem ment ki, köztük a `store_conflict`) az `in_flight` rekord `reason`-jében és kimenetében áll, a mutáció a (2) lépéstől folytatódik, és a kimenet nem értékelődik újra; RECONCILING és CANARY_IMPORT mutációnál hatás nincs, és a mutáció a (2) lépéstől folytatódik; és (d) a (4) utáni összeomlás (az utolsó tanúsított fej már a k-adik mutációé, `in_flight` áll): az (5); minden más viszony (a számláló több mint eggyel a fej előtt vagy a fej mögött, a fej és a tárból újraszámolt gyökér által nem magyarázható fejlánc-érték, `in_flight` nélküli eltérés), eltérő `counter_id` vagy `chain_id`, az utoljára látottnál kisebb számlálóérték vagy a tárból újraszámolt gyökértől eltérő `store_root` mellett `state: RECONCILING`, fogyasztás nincs, emberi feloldásig; a `store_root` a tár minden rekordjából (bármely állapot; a kanári-import egyetlen CANARY_IMPORT levél a `list_hash`-sel, MIP-PROTO-15) épített SHA-256 bináris Merkle-fa gyökere az RFC 6962 §2.1 szerkezetével: levél = SHA-256(0x00 ‖ CBOR(rekord)), a levelek mutáció-azonosító kulcsúak és változatlanok (állapotváltás új mutáció-levél, meglévő levél nem módosul és nem törlődik), a mutáció-azonosító sorszáma szerinti hozzáfűzési sorrendben, n > 1 levélre a gyökér SHA-256(0x01 ‖ MTH(az első k levél) ‖ MTH(a maradék)), ahol k a legnagyobb n-nél kisebb kettőhatvány, egy levélre a levél-hash, üres fára SHA-256(""); minden fejváltásnál (az (a)–(d) feloldási ágon is) és horgonyzáskor a tár RFC 6962 §2.1.2 konzisztencia-bizonyítékot ad az utolsó horgonyzott `store_root`-hoz, és ennek hiánya vagy sikertelensége `state: RECONCILING`; ha a regisztrált `counter_id` vagy `chain_id` az index első írása előtti NV Name-ből számolt, az első fogyasztás provisioning-hiba (a fogyasztási pont nem fogyaszt), nem RECONCILING; és minden léptetett számláló-értékhez pontosan egy fejlánc-bejegyzés tartozik, amelyet a MIP-PROTO-44 horgonyzáskori újraszámolása ellenőriz; szoftveres (nem TPM-tanúsított) tár kizárólag nevesített megfigyelő módban állhat: a kibocsátó nem-attesztáló tárként regisztrálja, a belőle írt receipt `assurance_level: observe` és `enforcement: observe`, az `ENFORCE_ACTIVE` állítás tilos (MIP-OBJ-41), és a végrehajtói szoftverkulcs a fejet ekkor sem hitelesíti; a szoftveres tár fejének COMMITTED levele a kibocsátó COMMITTED-nyilvántartásába kerül (MIP-PROTO-13, a szigorúbb oldal: új Permit tilos, enforce nincs). | TL; a terv §10; TCG TPM 2.0 Library v185 (2026-03-12) Part 1 Table 9 (NV Name), §34.2.6.3 („may not go backward”, a számlálóérték 8 oktett), Part 2 Table 246 (a 32 bites NV handle), Table 247 (TPM_NT, TPM_NT_COUNTER), TPMA_NV_WRITTEN (mérve 2026-11-08); RFC 6962 §2.1 (Merkle Tree Hash), §2.1.2 (Merkle Consistency Proofs); a MIP-DEF-1 nem-bennfoglalási proofja továbbra is elhalasztott; TCG TPM 2.0 Library v185 (2026-03-12), Part 2 Structures és Part 3 Commands (mérve 2026-11-08, HTTP 200 PDF a medias.cdn.trustedcomputinggroup.org címről): Part 2 „TPM_NT_EXTEND 0x4 Extend - contains a digest-sized value used like a PCR. The Index can only be modified using TPM2_NV_Extend(). The extend will use the nameAlg of the Index.”, „TPM_NT_COUNTER 0x1 Counter - contains an 8-octet value that is to be used as a counter and can only be modified with TPM2_NV_Increment()”, Table 249 (210. oldal) bit 26 TPMA_NV_ORDERLY: „SET (1): NV Index state is only saved to NV when the TPM performs an orderly shutdown (TPM2_Shutdown()). See also MAX_ORDERLY_COUNT.”, „CLEAR (0): NV Index state is required to be persistent after the command to update the Index completes successfully (that is, the NV update is synchronous with the update command).”, bit 27 TPMA_NV_CLEAR_STCLEAR: „SET (1): TPMA_NV_WRITTEN for the Index is CLEAR by TPM Reset or TPM Restart.”, „CLEAR (0): TPMA_NV_WRITTEN is not changed by TPM Restart.”, „This attribute can only be SET if TPM_NT is not TPM_NT_COUNTER.”, Table 150 TPMS_NV_CERTIFY_INFO (indexName, offset, nvContents), TPMS_ATTEST (magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, [type]attested); Part 3 §9.3 TPM2_Startup, 43. oldal, „On TPM Reset:” alatt: „For each NV Index with TPMA_NV_ORDERLY SET, TPMA_NV_WRITTEN shall be CLEAR unless the type is TPM_NT_COUNTER,”, „On a disorderly reset, advance the orderly counters,”; Part 3 „If nvIndexType is TPM_NT_EXTEND, then publicInfo→dataSize shall match the digest size of the publicInfo.nameAlg or the TPM shall return TPM_RC_SIZE.”, TPM2_NV_Write: „If nvIndexType is TPM_NT_COUNTER, TPM_NT_BITS or TPM_NT_EXTEND, then the TPM shall return TPM_RC_ATTRIBUTES.”, TPM2_NV_Extend: „nvIndex→datanew ≔HnameAlg (nvIndex→dataold ∥ data.buffer)”, „If TPMA_NV_WRITTEN is CLEAR, then nvIndex→dataold is a Zero Digest.”, TPM2_NV_Certify: „If size and offset are both zero (0), then certifyInfo in the response will contain a TPMS_NV_DIGEST_CERTIFY_INFO, otherwise, it will contain a TPMS_NV_CERTIFY_INFO.”, §18.1: „Attestation commands typically use a restricted, sensitiveDataOrigin signing key. A key that is not restricted can sign any digest and would permit a forged attestation. It is common to use a fixedTPM key.” (a restricted AK a MIP saját követelménye; a TPM normatívan csak a sign attribútumot kéri, TPM_RC_KEY); EK és AK: Part 1 §11.2 Rationale, 81. oldal: „Keys (EKs) and EK certificates.”, §11.3, 82. oldal: „The EK public key has to be known at manufacturing time in order to issue the EK certificate.”, §21.2 Protocol, 184. oldal: „“EK” is used to indicate that an EK is typically used for this process, but any storage key can be used. It is up to the credential provider to decide what is acceptable for an “EK.””; Part 3 §12.5 TPM2_ActivateCredential, 76. oldal: „This command enables the association of a credential with an object in a way that ensures that the TPM has validated the parameters of the credentialed object.”, §12.6 TPM2_MakeCredential, 78. oldal: „This command allows the TPM to perform the actions required of a Certificate Authority (CA) in creating a TPM2B_ID_OBJECT containing an activation credential.” (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf, https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf, mérve 2026-11-08); AK-hierarchia és séma (mérve 2026-11-08): Part 2 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf) §10.11.12 TPMS_ATTEST, 162. oldal: „When the structure is signed by a key in the Storage hierarchy, the values of clockInfo.resetCount, clockInfo.restartCount, and firmwareVersion are obfuscated with a per-key obfuscation value.”, Table 154, 163. oldal: „qualifiedSigner … Qualified Name of the signing key”; Part 1 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) §10.5, 78. oldal: „This data is obfuscated unless the certifying key is in the Endorsement hierarchy.”; Part 1 §44.3.3.3 ECDAA Sign Operation, 299. oldal: „For an attestation command using the ECDAA scheme, both the qualifiedSigner and extraData fields in the attestation block (a TPMS_ATTEST) are set to be the Empty Buffer before the data is hashed.”; provisioning: Part 3 §31.16 TPM2_NV_Certify, 371. oldal (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf): „If the NV Index has been defined but the TPMA_NV_WRITTEN attribute is CLEAR, then this command shall return TPM_RC_NV_UNINITIALIZED even if size is zero.” (mérve 2026-11-08); ORDERLY: Part 1 §34.2.6.3 NV Counter Index, 249. oldal (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf): „If the TPMA_NV_ORDERLY attribute is CLEAR, the increment will occur on the NV version of the counter (no RAM version exists).”, „If the TPMA_NV_ORDERLY attribute is SET, the increment will occur on the RAM version of the counter, and if this causes a rollover, the NV version of the counter is updated.” (mérve 2026-11-09) |
| MIP-PROTO-20 | MUST | A jti- és az epoch-visszavonás egyetlen ellenőrzése a kibocsátó aláírt pillanatképe az epoch vagy a jti alapján, külön visszavonási lista nélkül; a mandátum aktuális verziójának forrása a tulajdonos (MIP-DEF-21: a végrehajtói oldali fogyasztási pont telepített mandátuma és a verifier pin-anyagának mandátum-története), nem a pillanatkép, és a `mandate_epoch` ehhez második, nem egyetlen ellenőrzés; a verifier és a fogyasztási pont a receipt (`store_id`, `writer_epoch`) párját a pillanatkép `revoked_writer_epochs` listájával egyezteti, és egyezésnél a receipt nem fogadható (MIP-VER-7, 6. sor: SIGNATURE_OR_PERMIT_INVALID). | a terv §2.10 |
| MIP-PROTO-21 | MUST | A pillanatkép megengedett kora legfeljebb a Permit TTL-je, és ennél régebbi pillanatképpel nincs élesítés. A fogyasztási pont a kibocsátó aláírt visszavonási és kulcsállapot-pillanatképét a `GET /v1/snapshots/revocation` és `GET /v1/snapshots/key-status` végpontról veszi; a pillanatkép legfeljebb a Permit TTL-jével egyező korú (az egyenlő elfogadva). | a terv §2.10 |
| MIP-PROTO-22 | MUST | A MIP kimondott ablaka: a fogyasztási pont pillanatképes ellenőrzésénél (MIP-PROTO-21) a pillanatkép korán belüli, rajta még nem szereplő visszavonás mellett az élesítés átmegy; a visszavonási ablak a Permit TTL-je (`not_after − not_before`), és a kibocsátó online aktiválása (MIP-PROTO-42) ennél szigorúbb lehet (a már visszavont jti-t elutasítja). | a terv §2.10, §14; 1.2aq U-151, U-161 |
| MIP-PROTO-23 | MUST | A Permit fogyasztásakor a fogyasztási pont ellenőrzi, hogy a Permit-aláíró kibocsátói kulcs a fogyasztás pillanatában aktív, és retired vagy revoked kulcs Permitjét a fogyasztáskor elutasítja; a receipt utólagos ellenőrzését a MIP-VER-5 szabályozza. A Permit-aláíró kid a kibocsátó aláírt kulcsállapot-pillanatképében (`GET /v1/snapshots/key-status`) `active`. | a terv §5 (Permit) |
| MIP-PROTO-24 | MUST | Az `aud` a fogyasztó, a fogyasztó az `aud`-ot a saját azonosítójával bájtra egyezteti, nem egy regisztrált fogyasztó-halmazzal, és hosztolt módban `aud` = „<app_id>:<installation_id>”, a két azonosító decimális szövege kettősponttal elválasztva (tstr, RFC 8392). | a terv §5 (Permit) |
| MIP-PROTO-25 | MUST | Kulcsot nem-kompromittálási cserére `retire` zár `retired_at` dátummal. | TL; a terv §7 |
| MIP-PROTO-26 | MUST | `revoke` csak kompromittálásra használható, és a `compromised_at` a regiszterbe kerül. | TL; a terv §7 |
| MIP-PROTO-27 | MUST | Minden receipt legkésőbb a következő horgonyzási kötegben, a policy `anchor_batch_max`-án belül horgonyt kap; a kiadás és a horgonyzás között horgonyozatlan, és a plafonja `proves: request` (MIP-OBJ-26, MIP-PROTO-44); a MIP-PROTO-30 szerinti dokumentált felfüggesztés alatt `unanchored` jelölést kap. | a terv §7 (a P2 fázistól) |
| MIP-PROTO-28 | MUST | Az inclusion proof egy köteg Merkle-gyökerére mutat, és a köteg-fejléc a köteg időablakát hordozza, amelynek hossza legfeljebb a policy `anchor_batch_max`-a. | a terv §7 |
| MIP-PROTO-29 | MUST | Hosztolt kibocsátónál két független horgony kell (RFC 3161 és transzparencia-napló, vagy két független TSA), ahol a függetlenség eltérő szervezetet, infrastruktúrát és időforrást jelent. A horgony-források függetlensége (szervezet, infrastruktúra, időforrás) a telepítési leírás része; a kibocsátó a fej-horgonyokat veti össze. | a terv §7; TL |
| MIP-PROTO-30 | MUST | Horgony-kiesésnél a kötelezettség dokumentált felfüggesztése lép életbe: a receiptek `unanchored` jelölést kapnak, és az L2-kötelezettségű és `anchor_required` erőforrástípusú élesítések L1-en is állnak. Az `anchor_required` erőforrástípusok listája a telepítési leírás része (nem 2.1 mező); a horgonyozatlan receipt jelölése az ANCHORED claim hiánya. | a terv §7 |
| MIP-PROTO-31 | MUST NOT | `proves: complete_effect` horgonyozatlan receipten nem állhat. | TL |
| MIP-PROTO-32 | MUST | A policy feladatonként rögzíti az újrapróbák felső számát, a hitelesített Permit-újrakérés is beleszámít, és túllépésnél E_BUDGET és emberi döntés jön. | a terv §9 |
| MIP-PROTO-33 | MUST | Az erőforrás-lease az APPROVAL_DECIDED-tól az élesítésig tart, FIFO sorrendben, a vétóablak alatt is; hosztolt giten a lease-domén a PR (az atomitási tartomány a repó és a PR száma), így a második PR Permitje nem vár az első aktiválására. | a terv §6.6 |
| MIP-PROTO-34 | MUST | Az új seal és Permit-kérés csak az aktuális vagy újabb MIP-verziót fogadja el; a kibocsátó a régebbi vagy ismeretlen `mip_version`-ű Permit-kérést E_UNSUPPORTED_VERSION-nel utasítja el (MIP-PROTO-8). | a terv §10 |
| MIP-PROTO-35 | MUST | A break-glass két tulajdonosi kulcs (két `owner` szerepű credential, MIP-OBJ-19, nem a MIP-DEF-21 aláírókulcs), egy csomag, legfeljebb 15 perc, fizetésre és identitásra tilos (a besorolás forrása a policy `classification_table`-je: a kötés atomitási tartományának `payment` vagy `identity` címkéje), kötelező indok-kóddal a zárt {`incident`, `outage`, `security_fix`} listából, csak SEALED és WAITING állapotban; a két assertion content-je [`break_glass`, `package_digest`, `reason_code`], a kért időtartam (`duration`) pozitív egész másodperc, a 0 vagy negatív érték elutasítva, és a kiadott Permit érvényessége (`not_after − issued_at`) legfeljebb min(a kibocsátó Permit-TTL-je, `duration`, 900 s), profiltól függetlenül. | a terv §5 (Break-glass) |
| MIP-PROTO-36 | MUST | A mandátum-tágítás a sablon eddigi legszélesebb aláírt változatához képest csak új tulajdonosi aláírással (a MIP-DEF-21 aláírókulccsal, új `mandate_version`-nel és `mandate_digest`-tel; a kibocsátó az elfogadáskor a `mandate_epoch`-ot lépteti (MIP-DEF-21, MIP-PROTO-20)) érvényes. | a terv §5 (Mandátum) |
| MIP-PROTO-37 | MUST NOT | Az ügynök nem tart credentialt, tokent, Permitet vagy aláírást. | a terv §2.2 |
| MIP-PROTO-38 | SHOULD | A horgonyozás kadenciája láncenként óránkénti köteg, kötegenként horgonyonként egy beemeléssel. | a terv §7 |
| MIP-PROTO-39 | SHOULD | Egy implementáció egyetlen binárisban adja a kibocsátót és a végrehajtó stubot. | TL; a terv §3.1 |
| MIP-PROTO-40 | MUST | A harness-napló a csomag-törzzsel azonos titkosított, törölhető tárban, ugyanazzal a törlési szabállyal él, és személyes adat a törlési szabályon kívül nem maradhat benne. A tár-leíró telepítési adat ({`id`, `encrypted`, `deletion_rule`: {`id`, `retention_seconds`}}, 2.1); a napló elemei csak digestet és rövid azonosítót hordoznak (a kérés- és a válasz-törzs, a titok és a szabad szöveg nem), és a kódok E_HARNESS_STORE, E_HARNESS_UNENCRYPTED, E_HARNESS_DELETION_RULE, E_HARNESS_FIELD, E_HARNESS_PERSONAL_DATA. | a terv §6.2, §10; 1.2aq U-145 |
| MIP-PROTO-41 | MUST | Minden fogyasztási pont (végrehajtó, hook, broker, DB-adapter és a hosztolt check, `app`), és a kibocsátó a Permit-idők és az ellenjegyzés ideje miatt, az időt legalább két független, NTS-hitelesített forrásból veszi (RFC 8915; NTS-KE TCP 4460; az NTP-válaszcsomagban a 0x0404 (NTS Authenticator and Encrypted Extension Fields) kiterjesztés jelen van), ahol a függetlenség eltérő üzemeltetőt és eltérő hálózati utat (ASN) jelent, és a forrásokat a policy nevezi; `time_error_bound` = max_forrás(root_delay/2 + root_dispersion + δ/2 + ε + ψ + PHI · (most − mintavétel) + \|θ\|) + a források közti legnagyobb eltérés, ahol δ a kliens által mért út-késleltetés (RTT), ε a mintavétel diszperziója, ψ a jitter, PHI a frekvencia-tűrés (RFC 5905: tipikusan 15 ppm), θ a mért eltolás, a korlát a mintavétel óta eltelt idővel nő, és az érték legalább δ/2 (nulla nem lehet); a `time_error_bound` és a policy `max_time_error_bound`-ja uint ezredmásodperc (a `time_error_bound` felfelé kerekítve), és a `max_time_error_bound` felső határa a MAXDIST = 1 s = 1000 ezredmásodperc (RFC 5905 §7.2); `time_error_bound` > a policy `max_time_error_bound`-ja, illetve elérhetetlen vagy nem független NTS-forrás mellett nincs aktiválás. Az NTS-források üzemeltetője és ASN-je a telepítési leírásban áll {`name`, `operator`, `asn`}; a policy `nts_sources` a nevek listája. | a terv §7 (NTS a Permit TTL-hez); a képlet: RFC 5905 §11.2.3 („The dispersion increment (p.epsilon + p.psi + PHI * (s.t - p.t) + \|THETA\|) is bounded from below by MINDISP.”), §4 („The dispersion (epsilon) represents the maximum error inherent in the measurement. It increases at a rate equal to the maximum disciplined system clock frequency tolerance (PHI), typically 15 ppm.”; „The delta and epsilon statistics are accumulated at each stratum level from the reference clock to produce the root delay (DELTA) and root dispersion (EPSILON) statistics.”), MAXDIST = 1 s: RFC 5905 §7.2; az RFC 8915 csak a hitelesítésre (NTS-KE, 0x0404), §8.5 felsoroláspont („Use multiple time sources”; a szakasz címe Initial Verification of Server Certificates) (mérve 2026-11-08); a `skew_estimate` törölve; RFC 8915 §5.6 („Its Field Type is 0x0404.”), §5.7 („the server SHALL include the following extension fields in its response: … Exactly one NTS Authenticator and Encrypted Extension Fields extension field”, mérve 2026-11-08) |
| MIP-PROTO-42 | MUST | A végrehajtó a `cnf`-kulccsal COSE_Sign1-ben, determinisztikus CBOR-kódolással (RFC 8949 §4.2.1: preferred serialization a legrövidebb hosszal, indefinite-length kódolás tilos, a map-kulcsok bájtlexikografikus sorrendben) aláírja a (jti, aud, package_digest, consumption_point_id, target_scope_hash, nonce) tuple-t, ahol a `target_scope_hash` = SHA-256 a Permit `target_scope`-jának determinisztikus CBOR-kódolásán, a tájékoztató mezők (`repository_full_name`) nélkül (MIP-OBJ-40), a nonce a fogyasztótól kapott friss, legalább 128 bites érték, vagy a fogyasztási pont által rögzített módon származtatott (git: MIP-GIT-2, hosztolt: MIP-GIT-27), a származtatott nonce nem kísérletenként egyedi, ezért a visszajátszást a MIP-PROTO-9 jti-egyszerisége és a `target_scope_hash` zárja, a fogyasztó a bizonyítékot és a saját `target_scope`-jából számolt hasht a kibocsátói kérelem előtt ellenőrzi (MIP-PROTO-11 (0)(b); eltérésnél fogyasztás és kérelem nélkül elutasít), a kibocsátó az aktiválási szakaszban a bizonyíték hashét a Permit `target_scope`-jához méri, a bizonyítékot jti-nként egyszer fogyasztja, és a fogyasztás az ATTEMPTED levél (MIP-PROTO-19), nem az aktiválás, a required check ismételt ellenőrzése (`pull_request`, `merge_group`, újrafuttatás) ugyanarra a bizonyítékra idempotens olvasás, nem fogyasztás, és csak a sikeres ellenőrzés után ír `state: ATTEMPTED`-et; az aktiválási szakasz a kibocsátónál fut, és megelőz minden fogyasztást és célspecifikus ellenőrzést a fogyasztási ponton (MIP-PROTO-11): a fogyasztó a teljes aktiválási kérelmet (jti, a bizonyíték és a Permitben aláírt `package_digest`) a kibocsátónak adja, a kibocsátó ellenőrzi a Permit aláírását, aud-ját és idejét, a bizonyítékot, a kanári-blokklistát (MIP-PROTO-16), a policy- és mandátum-epochot (MIP-OBJ-5), a tár `writer_epoch`-ját (MIP-PROTO-9), a leltárt (MIP-GIT-28) és a `target_scope_hash`-t, és jti-nként egy fogyasztó aktiválást enged: ugyanarra a jti-re adott második fogyasztó kérelem elutasítva, és a tulajdonosnak riasztás megy; az első döntés visszaadása kizárólag a nem fogyasztó, olvasó checknek (`pull_request`) szól, ugyanarra a bizonyítékra, azonos futáson belül, a fogyasztó (`merge_group`) checknél a teljes aktiválási ellenőrzés (a leltár, az epoch, a lejárat, a visszavonás és a kanári) újrafut (MIP-GIT-17), és a már fogyasztott jti-re a fogyasztó check ismétlése a tár rekordjának idempotens olvasása, nem aktiválás; az aktiválási elutasításnak két osztálya van: átmeneti (a leltár `unknown`, időkorlát, NTS-hiba, kibocsátó-oldali hiba), amelynél a jti nem vonódik vissza, a döntés nem tárolódik, és `retry: allowed`, valamint végleges (kanári, visszavont epoch, `tainted` leltár, scope-eltérés, policy-elutasítás, lejárt Permit, valamint a hosztolt célellenőrzés bukása a check aláírt bukás-jelentése alapján, MIP-PROTO-11, MIP-GIT-17), amelynél a kibocsátó a jti-t automatikusan visszavonja (MIP-OBJ-27), a kötés a következő horgonyzáskor szabadul, ha az a jti-re ATTEMPTED levelet nem mutat (MIP-PROTO-13, MIP-OBJ-26), és `retry: none`; az aktiválási szakasz minden elutasítására a végrehajtó egyetlen általános okot kap (`activation_denied`), amely mellett csak a `retry` mező tér el, a részletes ok kizárólag a kibocsátó audit-rekordjában és a tulajdonosi riasztásban áll, a fogyasztási tárba rekord nem kerül, a jti nem fogy, és a fogyasztási pont a MIP-OBJ-42 aktiválási audit-rekordot írja; a kibocsátó válasza nélkül nincs aktiválás; tartalékként a fogyasztó aktiválással aktivált, de az aktiválást követő második horgonyzásig fej (mutáció-hármas, MIP-PROTO-44) nélkül maradt jti-t a kibocsátó visszavonja (az olvasó check aktiválása nem fogyaszt, és nem tárgya; a második horgonyzás az aktiválás és a horgonyzás közti versenyt zárja ki), és a tulajdonosnak riasztás megy; amíg az aktivált jti nincs horgonyozva, kötésére a lejárat sem szabadít (MIP-PROTO-13). | TL; RFC 8747; RFC 8949 §4.2.1 (mérve 2026-11-08) |
| MIP-PROTO-43 | MUST | A tár egyetlen számláló- és fejlánc-indexpárhoz és egyetlen íróhoz kötött (MIP-PROTO-9, MIP-PROTO-19); azonos indexen két író felváltott extendje a következő horgonyzáskor konzisztencia-hiba, azaz kompromittálás (a MIP-PROTO-9 lease-sértése), és ez a tervezett viselkedés: azonos TPM-en belüli failover-egyesítés nincs; failover kizárólag előd-importtal áll: a más TPM-re váltó új tár (új `counter_id` és `chain_id`, MIP-PROTO-19), amelyet a tulajdonos aláírt újraattesztálása regisztrál, elődöt nevez (az előd `chain_id`-ja), a tartalmat a régi tárból minden állapotban (ATTEMPTED, COMMITTED, REJECTED a `reason`-nel együtt, RECONCILING) veszi át, rekordot nem dob el, és az első gyökere az előd utolsó horgonyzott gyökeréhez RFC 6962 §2.1.2 szerint konzisztens (MIP-PROTO-44); az előd utolsó horgonya utáni rekordok `state: RECONCILING`, azonosításukra a kibocsátó aktiválási audit-rekordjai (MIP-PROTO-42) szolgálnak, az ütköző jti nem oldható fel automatikusan COMMITTED-ként, a lejárt lease után írt (régi epochú) rekordok érvénytelenek, és a jti-jük ütközés nélkül is `state: RECONCILING`, és `in_flight` rekord az importban csak a MIP-PROTO-19 feloldási szabálya szerint oldható fel, különben `state: RECONCILING`; ha az előd tartalma nem érhető el, az új tár nem üres fával indul, hanem a kibocsátói nyilvántartásból: az előd minden aktivált, de nem horgonyzott jti-je és minden élő Permittel bíró kötése RECONCILING-levélként kerül be, és ezekre új Permit a tulajdonosi feloldásig (MIP-OBJ-27 objektum) nem adható, az előd utolsó horgonyzott gyökere a nyilvántartásból lezárt előzményként, tartalom nélkül áll (a konzisztencia-bizonyíték helyett), és üres fával ilyen új tár csak akkor indulhat, ha az elődnek a nyilvántartás szerint nem volt nyitott jti-je és élő Permitje; előd nélküli (első) tár csak tulajdonosi újraattesztálással, nulláról (üres fával) indul; elődöt nevező vagy üres fával induló új tár a kibocsátó COMMITTED-nyilvántartásának kötéseit (`package_digest`, `binding_index`) lezártként örökli (MIP-PROTO-13). | TL; a terv §2.11 |
| MIP-PROTO-44 | MUST | A tár írója a fej-assertiont a policy szerint MIP-OBJ-28 időbélyeggel vagy MIP-DEF-17 naplóba horgonyozza, legalább a Permit TTL-jénél nem ritkábban, és horgonyzáskor a végrehajtó a kibocsátó friss nonce-ával új fej-attesztációt ad (a két TPM2_NV_Certify, `qualifyingData` = SHA-256(a fej-assertion prefixe ‖ `store_root`_k ‖ C_k ‖ `writer_epoch` ‖ E_k−1 ‖ kibocsátói nonce), a MIP-PROTO-19 alakjával; E_k−1 nélkül a horgonyzott fej nem fogadható), és ez a horgonyzott fej; a MIP-PROTO-19 (a)–(d) automatikus feloldásának feltétele, hogy (i) a TPM-ből olvasott számláló és fejlánc a MIP-PROTO-19 (a)–(d) valamelyik helyzetét mutatja, és `in_flight` áll, (ii) a fej `writer_epoch`-ja az aktuális epoch, (iii) az utolsó tanúsított fej és az `in_flight` mutáció utáni, a tárból újraszámolt `store_root`_k közti különbség pontosan az `in_flight` mutáció levelei, és a két gyökér között a RFC 6962 §2.1.2 konzisztencia-bizonyíték érvényes, (iv) a mutáció-azonosító egyezik a rekorddal, és (v) az utolsó tanúsított fej `counter_value`-ja legalább az utolsó horgonyzott fejé, ahol az utolsó horgonyzott fej a referencia-horgony: a kibocsátó minden horgonyt a saját, a tártól független, táranként (`counter_id`, `chain_id`) vezetett, csak hozzáfűzhető horgony-nyilvántartásába felvesz (a benyújtott fejek COMMITTED leveleiből a COMMITTED-nyilvántartás bejegyzéseit is ekkor veszi fel, MIP-PROTO-13) (elődöt nevező új tárnál az első konzisztencia-bizonyíték az előd utolsó horgonyzott gyökeréhez szól, elveszett tartalmú elődnél ez a követelmény nem áll, a lezárt előzmény váltja ki, MIP-PROTO-43), és a referencia e nyilvántartás legutolsó horgonya, ahol pedig MIP-DEF-17 napló működik, a referencia a napló legutolsó horgonya, és a nyilvántartásnak egyeznie kell vele (eltérés `state: RECONCILING`), és a konzisztencia-bizonyíték erre a horgonyra szól (régebbi horgonyhoz adott bizonyíték `state: RECONCILING`), bármelyik hiánya mellett `state: RECONCILING`; a számláló léptetését, az extendet és a feloldást csak az aktuális epoch írója végezheti; minden mutáció kötelezettség: horgonyzáskor a végrehajtó az utolsó horgonyzott fej óta minden mutáció (C, `store_root`, `writer_epoch`) hármasát és fej-tanúsítványát sorrendben benyújtja, és a kibocsátó az utolsó horgonyzott E_anchor értéktől a jelenlegi E_k-ig a (`store_root`, `writer_epoch`) párokból újraszámolja a fejláncot (MIP-PROTO-19), és minden hármas C-jét a mutáció fej-tanúsítványa igazolja (a számláló `nvContents`-e, azonos `qualifyingData`); a feltétel: számláló-értékenként pontosan egy hármas, a számláló folytonos, az újraszámolt E egyezik a tanúsított `nvContents`-szel, és a `store_root`-ok egymás közt és az új horgonyzott fával RFC 6962 §2.1.2 szerint konzisztensek; bármely eltérés (hiányzó, többlet vagy eltérő gyökerű hármas, más E) esetén a `writer_epoch` visszavonva (MIP-PROTO-9), a tár kompromittált, minden érintett Permitre riasztás megy, és új Permit nem adható; ugyanarra a számláló-értékre második gyökér csak új extend-bejegyzésként létezhet, és az eredeti bejegyzés nem törölhető; a horgonyzáskori ellenőrzés a kibocsátó által ellenőrzött bizonyíték nélküli REJECTED mellett (bármely okkal) a kötést nem tekinti felszabadultnak (MIP-OBJ-26), és COMMITTED utáni REJECTED levél, valamint ugyanarra a jti-re ATTEMPTED levél és bukás-jelentés (MIP-GIT-17) együtt, sorrendtől függetlenül, kompromittálás (a `writer_epoch` visszavonva), és ugyanez áll két író felváltott extendjére ugyanazon az indexen (MIP-PROTO-43); horgonyzáskor a tár az előző horgony óta felvett rekordok `attempted_at`-ját a horgony-időhöz méri (MIP-OBJ-26), a sikertelen horgonyzás a MIP-PROTO-30 dokumentált felfüggesztése (horgonyozatlan receiptek, plafon `proves: request`), és a `state: RECONCILING`-et a MIP-PROTO-19, a MIP-PROTO-43 és a MIP-OBJ-26 szabályai, valamint e szabály konzisztencia- és `attempted_at`-feltételei állítják be; horgonyozatlan tárból (a fej a horgony-intervallumon belül nincs horgonyozva, köztük a MIP-PROTO-30 horgony-kiesés) származó receipt nem hordoz `STORE_ROOT_ANCHORED` kódot, és legfeljebb `proves: request`; a benyújtás alakja a 2.1 fej-benyújtás sora (a `POST /v1/anchor` törzse, 2.3); nem-attesztáló (szoftveres) tárnál a fej a `qualifying_data` és a végrehajtói szoftverkulcs aláírása (`attestation: soft`, MIP-PROTO-19), a horgony a kibocsátó önhorgonyzó horgony-nyilvántartása (MIP-DIV-20), a tár receiptje horgonyozatlan, és `observe` mellett legfeljebb `proves: decision` (5.1, MIP-VER-16 (1)); attesztáló (TPM-) tárnál a horgonyzott fej RFC 3161 horgonyának imprintje a fej-assertion bájtsorának SHA-256-ja: a fej `qualifying_data`-jának (a 2.2 `head-assertion` digest) CBOR-bstr kódolásán számolt SHA-256, a receipt signature-mezőjének horgonyával azonos levél-kódolással (MIP-OBJ-28), és a horgonyzott TPM-tárból írt receipt plafonja `proves: request`, `proves_ceiling: request_row` (5.1; `committed` érték nincs). | TL; MIP-OBJ-28; MIP-DEF-17 |
| MIP-PROTO-45 | MUST | A kibocsátó a Permit kiadásakor a Permit `mandate_digest`-jét és `policy_digest`-jét a csomag (MIP-OBJ-7) mandátum- és policy-digestjével egyezteti; eltérés mellett a kiadás elutasítva, és a csomag az aktuális mandátummal (MIP-DEF-21) és policyval újralezárandó. | TL; MIP-OBJ-3; MIP-OBJ-7; MIP-DEF-21 |
| MIP-PROTO-46 | MUST | A kibocsátó a Permit-kérés `target_scope`-ját a mandátum hatóköréhez méri: hosztolt és önüzemeltetett git-célnál a `ref` = `refs/heads/<scope.branch>`, a repó a `scope.repo` (hosztolt: `repository_full_name`, önüzemeltetett: a `repo_url_hash` a `scope.repo` kanonikus alakjáé), MCP/HTTP-célnál a `host` ∈ `scope.hosts` (kisbetűs, pontos egyezés); eltérésnél E_MANDATE_SCOPE (`field_path: target_scope`), Permit és lease nélkül. | TL; 1.2ap U-115 (a MIP-PROTO-7 kiegészítése, a döntési táblában „PROTO-7a”); MIP-DEF-21 |
| MIP-PROTO-47 | MUST | A harness-napló személyes adatának felismerési módja (a minták és a DPIA szerinti adatkörök) telepítési kötelezettség; a MIP-PROTO-40 feltételeit a fogyasztási pont a telepítési felismerővel méri. | TL; telepítési kötelezettség (1.2aq U-145) |

## 4. SEAL — pre-seal szabályok

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-SEAL-1 | MUST | A parser a duplikált kulcsot (escape-dekódolás után összevetve) elutasítja. | a terv §2.5 |
| MIP-SEAL-2 | MUST | A parser a párosítatlan surrogate-ot elutasítja. | a terv §2.5 |
| MIP-SEAL-3 | MUST | A parser az érvénytelen UTF-8-at elutasítja. | a terv §2.5 |
| MIP-SEAL-4 | MUST | A parser a kommentet tartalmazó JSON-t elutasítja. | TL |
| MIP-SEAL-5 | MUST | A parser a 2^53−1-nél nagyobb abszolút értékű egészet elutasítja, ha a séma a mezőre nem stringet ír elő. | TL |
| MIP-SEAL-6 | MUST | A parser az egész értékű, de a biztonságos egész tartományon kívüli nagy exponensű számot elutasítja. | TL |
| MIP-SEAL-7 | MUST | Nem egész valós szám (a literál alakja szerint: törtrész vagy exponens, amelynek értéke nem egész, vagy nem nulla mantisszával 0-ra alulcsordul) elutasítás. | TL |
| MIP-SEAL-8 | MUST | A parser a nem véges számot elutasítja. | a terv §2.5 |
| MIP-SEAL-9 | MUST | A parser a 64-nél mélyebb konténer-beágyazást elutasítja. | TL; 64: interop-illesztés az EMILIA canonicalization.v1 vektorához, nem saját mérés |
| MIP-SEAL-10 | MUST | `Content-Length` és `Transfer-Encoding` együttes jelenléte elutasítás. | TL |
| MIP-SEAL-11 | MUST | Vezérlőkarakter (C0 a vízszintes tab kivételével, és DEL) HTTP-fejlécértékben elutasítás. | TL |
| MIP-SEAL-12 | MUST | Bidi- (U+202A–202E, U+2066–2069, U+200E/F, U+061C), zero-width- (U+200B–200D, U+2060, U+FEFF) vagy vezérlőkarakter (C0 a tab, az LF és a CR kivételével; DEL; C1) bármely strukturált mezőben és kulcsban elutasítás, a renderelés hatókörétől függetlenül. | TL |
| MIP-SEAL-13 | MUST | A tool-séma `properties`-ében név szerint nem szereplő kulcs az MCP-argumentumokban elutasítás, az `additionalProperties` értékétől függetlenül; beágyazott objektumra és tömbelemre (`items`, tuple-alakban is) rekurzívan. | TL |
| MIP-SEAL-14 | MUST | Az F2 fordító sémája hash-sel pinnelt a fordító-regiszterben (MIP-XLT-8), és a regiszter digestje a csomag `translators[]` elemében áll. | TL; a terv §4.9 |
| MIP-SEAL-15 | MUST | Ha a MIP-OBJ-35 címkéi szerint egy olvasott forrás besorolása magasabb a célénál (nyelő-osztály), a döntés STEP_UP. | TL; a terv §4.10 |
| MIP-SEAL-16 | MUST NOT | Nyelő-osztály (MIP-SEAL-15) sértésére automatikus Permit (`decision: auto`) nem adható. | TL |
| MIP-SEAL-17 | MUST | A pre-seal consistency checker belső ellentmondásnál, hiányzó mezőnél, tiltott enum-értéknél és nem támogatott predikátumnál (a TCB-ben nincs hozzá függvény) strukturált hibát ad, és a csomag nem SEALED. Belső ellentmondás: a `base_versions` és a `base_generations` ref-készlete eltér; a `wire_digest` lezáráskor nem null. | a terv §3.1 |
| MIP-SEAL-18 | MUST | A `read_operations`, az `inference_allowlist` és az interaktív minták táblája diszjunkt: ugyanaz a (kisbetűs hoszt, útvonal-sablon) pár nem állhat két táblában; a modell-szolgáltató hosztja (az `inference_allowlist` bejegyzéseinek és a policy opcionális `model_provider_hosts` listájának hosztja) csak az `inference_allowlist` bejegyzéseiben állhat; sértésnél a policy betöltése elutasítva (E_POLICY_TABLES), és a broker sem fogad el ilyen policyt. | a terv §4.3; 1.2aq U-143, U-159 |
| MIP-SEAL-19 | MUST | Helyőrző- vagy handle-minta a csomagban kötelező szakaszhatárt ír elő. Helyőrző- vagy handle-minta: `rsh_[A-Za-z0-9_-]+`, `{{…}}`, `${…}` (zárt lista). | a terv §6.3 |
| MIP-SEAL-20 | MUST | `id_assignment: server` célra a létrehozó hívás külön csomag, kötelező szakaszhatárral. | a terv §6.3, §4.12 |
| MIP-SEAL-21 | MUST | A policy hunk- vagy fájlszám-küszöbét túllépő csomagot a lezáró elutasítja, és lánc-kötésű részcsomagokat kér. | a terv §6.3 |
| MIP-SEAL-22 | MUST | Útvonal-ütközés a diffben (kis-nagybetű, NFC/NFD, `..`, kifelé mutató symlink) elutasítás. | a terv §12 |
| MIP-SEAL-23 | MUST | Ismeretlen `extensions` kulcs elutasítás. | a terv §12 |
| MIP-SEAL-24 | MUST | A CBOR-objektumra a CDDL a normatív séma, és a 2.1 mezőtáblát tükrözi; a JSON Schema 2020-12 a JSON-vetítést írja le (az egész map-kulcs decimális szöveg-kulcs, a bstr base64url szöveg kitöltés nélkül, minden más azonos), és a CDDL-objektum vetítésével egyezik; a sémafájlok és az arany fájlok neve és helye a 4.1 tábla (`schemas/<objektum>.v1.cddl`, `schemas/<objektum>.v1.schema.json`, `conformance/vectors/<objektum>.v1.json`), és az arany fájl minden esete ismert bemenetből rögzített bájtot ad; eltérésnél a 2.1 mezőtábla dönt, és az eltérő CDDL hiba. A 2.1 zárt enumjai (a típusoszlop `tstr ∈ {…}` alakja) a CDDL-ben literál-választékként, a JSON Schemában `enum`-ként vetülnek, és az enumon kívüli (tiltó) érték a séma-ellenőrzésen bukik; az opcionális mező (a típusoszlop `, opcionális` jelölése) a CDDL-ben `?` taggal, a JSON Schemában a `required` listán kívül áll. | a terv §2.5, §12; 1.2aq U-163 |
| MIP-SEAL-25 | MUST | A `privileged_exec_later` fájlok jelöltek, és rájuk automatikus Permit (`decision: auto`) nem adható. | a terv §6.3 |
| MIP-SEAL-26 | MUST | A `reversibility: none` kötés visszafordíthatatlan lépés, és csak egykötéses csomagban állhat; a lezáró (pre-seal) elutasítja a több kötésű csomagot, amelyben `none` kötés van. | a terv §6.3 |
| MIP-SEAL-27 | MUST NOT | Személyes adat a receipt-magban nem állhat. A személyes adat tilalma telepítési kötelezettség (DPIA), mérése nem CONF-sor. | a terv §10; telepítési kötelezettség (1.2ap U-97) |
| MIP-SEAL-28 | MUST | Az adapter-útlevél (2.1) minden mezője egy CONF-tesztre hivatkozik; teszt nélküli (hiányzó vagy ismeretlen hivatkozású) mező esetén az útlevél elutasítva (E_PASSPORT_UNTESTED), és ellentmondásos mező (ugyanaz a mező kétszer eltérő értékkel, vagy a mezőlista a fej `precondition` / `deterministic` értékének ellentmond) esetén is (E_PASSPORT_CONTRADICTION). A lezáró adaptert csak ellenőrzött útlevéllel regisztrál, és kötést csak regisztrált útlevelű adapterhez épít; útlevél nélküli vagy bukó útlevelű adapter nem regisztrálható, és kötést sem kap (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION). | a terv §4.12; 1.2aq U-162 |
| MIP-SEAL-29 | MUST | A jóváhagyandó diffben talált titok- vagy handle-érték automatikus Permitet kizár. Titok-érték a broker titoktárának bármely értéke, a handle-minta (MIP-SEAL-19) és a PEM privátkulcs-fejléc. | TL; a terv §4.5 |
| MIP-SEAL-30 | MUST | A policy a Cedar 4.x szigorú részhalmazán íródik, és a betöltő a policy-setet a cedar-wasm `policyToJson` JSON-AST-ján (nem a szövegen) ellenőrzi, és négy szintaktikus alakot utasít el: (a) nem-determinisztikus konstrukció: bármely context-független, futásidő-függő kifejezés; a Cedar 4.x-ben ilyen beépített függvény nincs, ezért a tilalom a policyban időmezőként bevezetett `context`-attribútumokra áll, zárt listával: `context.time`, `context.now`, `context.timestamp`, `context.current_time`, `context.request_time`; (b) külső entity-forrásra hivatkozás: a kérés entity-listáján kívüli entity-hivatkozás, ahol a kérés entity-listája a kibocsátói Cedar-kérés entity-típusai (`Workload`, `Action`, `Target`), és a listán kívüli típusú entity-literál tiltott, és a template slot (`?principal`, `?resource`); (c) rekurzív szabály: policy-hivatkozás más policyra vagy önmagára; a Cedar 4.x-ben ilyen szintaxis nincs, ezért a tilalom a policy-set szintű hivatkozásokra (template-hivatkozás, template-link) áll; (d) tágító `permit` override: `permit`, amely egy `forbid`-dal azonos hatókört (principal, action, resource) enged; a Cedar `forbid`-elsőbbsége miatt hatástalan, de a betöltő szándék-hibaként elutasítja. | a terv §5 (Policy), §16; Cedar 4.x nyelvtan; `@cedar-policy/cedar-wasm` 4.14.0 `policyToJson` (mérve 2026-11-12, npm); a cedar-wasm 4.14.0 séma-validációja (`validate`, strict) a `__cedar::datetime` típusú context-attribútumot nem utasítja el (mérve 2026-11-12, 0 validationErrors), ezért az (a) tilalom az AST-n álló névlista marad |
| MIP-SEAL-31 | MUST | A közvetítő a HTTP-fejlécneveket kis-nagybetű-függetlenül, a JSON-kulcsokat bájtra veti össze, és fejlécnév-ütközésnél elutasít. | TL |
| MIP-SEAL-32 | MUST | RFC 8259 / I-JSON nyelvtani hiba (BOM, vezető nulla, nyers vezérlőkarakter stringben, záró vessző, nem string kulcs, maradék a JSON-érték után) elutasítás. | TL; 1.2ap U-83 (a döntési táblában „SEAL-0”); RFC 8259, RFC 7493 |
| MIP-SEAL-33 | MUST | A lezárási bemenet bájtmérete legfeljebb a mandátum `scope.package_size_limit` értéke; nagyobb bemenet elutasítás. | TL; 1.2ap U-84 (a döntési táblában „SEAL-32”); MIP-DEF-21 |

### 4.1 Sémafájlok és arany fájlok (MIP-SEAL-24)

A sémafájl helye objektumonként `schemas/<objektum>.v1.cddl` (CDDL) és `schemas/<objektum>.v1.schema.json` (JSON Schema 2020-12), ahol `<objektum>` a 2.1 `typ`-jának objektum-tagja. A CBOR-objektumra a CDDL a normatív séma, és a 2.1 mezőtáblát tükrözi; eltérésnél a 2.1 mezőtábla dönt, és az eltérő CDDL hiba. A JSON Schema a JSON-vetítést írja le: az egész map-kulcs decimális szöveg-kulcs, a bstr base64url szöveg (kitöltés nélkül), minden más azonos. A verifier-kimenet maga JSON, ezért a JSON Schema közvetlenül rá vonatkozik. Az arany fájl helye `conformance/vectors/<objektum>.v1.json`, a meglévő `canonicalization.v1.json`, `timestamp-proof.v1.json` és `wysiwys-hostile-text.v1.json` mintájára. Bájtvektor-elv: minden eset ismert bemenetből (mezőértékek, tesztkulcs, determinisztikus nonce és só) rögzített bájtot (hex) és rögzített verifier-kimenetet (5.1) ad; az eset neve a teszt azonosítója (`MIP-CONF-…`). A tartalom a P1 fixture-generátor terméke; a MIP a nevet, a formátumot és az elvet rögzíti.

| Objektum | Sémafájlok | Arany fájl | Érvényes eset | Érvénytelen esetek (a címük szerint ezt az objektumtípust hordozó negatív tesztek) |
|---|---|---|---|---|
| Permit | `schemas/permit.v1.cddl`, `schemas/permit.v1.schema.json` | `conformance/vectors/permit.v1.json` | MIP-CONF-100, MIP-CONF-484 | MIP-CONF-117, MIP-CONF-123, MIP-CONF-124, MIP-CONF-163, MIP-CONF-247, MIP-CONF-389, MIP-CONF-391, MIP-CONF-392, MIP-CONF-395, MIP-CONF-441, MIP-CONF-443, MIP-CONF-444 |
| Receipt (receipt-mag) | `schemas/receipt.v1.cddl`, `schemas/receipt.v1.schema.json` | `conformance/vectors/receipt.v1.json` | MIP-CONF-624, MIP-CONF-711 | MIP-CONF-253, MIP-CONF-330, MIP-CONF-379, MIP-CONF-383, MIP-CONF-554, MIP-CONF-586, MIP-CONF-594, MIP-CONF-605, MIP-CONF-614, MIP-CONF-621, MIP-CONF-625, MIP-CONF-640, MIP-CONF-644, MIP-CONF-646, MIP-CONF-700, MIP-CONF-716, MIP-CONF-721, MIP-CONF-726, MIP-CONF-749, MIP-CONF-754, MIP-CONF-767, MIP-CONF-789 |
| Ellenjegyzés-objektum | `schemas/countersignature.v1.cddl`, `schemas/countersignature.v1.schema.json` | `conformance/vectors/countersignature.v1.json` | MIP-CONF-102, MIP-CONF-115, MIP-CONF-401, MIP-CONF-467, MIP-CONF-626 | MIP-CONF-134, MIP-CONF-312, MIP-CONF-313, MIP-CONF-328, MIP-CONF-463, MIP-CONF-464, MIP-CONF-466, MIP-CONF-507, MIP-CONF-616, MIP-CONF-638, MIP-CONF-734 |
| Aktiválási bizonyíték | `schemas/activation-evidence.v1.cddl`, `schemas/activation-evidence.v1.schema.json` | `conformance/vectors/activation-evidence.v1.json` | MIP-CONF-106, MIP-CONF-107 | MIP-CONF-328, MIP-CONF-437, MIP-CONF-438, MIP-CONF-485, MIP-CONF-486, MIP-CONF-635 |
| Hook-konfiguráció | `schemas/hook-config.v1.cddl`, `schemas/hook-config.v1.schema.json` | `conformance/vectors/hook-config.v1.json` | a fixture-generátor érvényes esete | — |
| Bukás-jelentés | `schemas/failure-report.v1.cddl`, `schemas/failure-report.v1.schema.json` | `conformance/vectors/failure-report.v1.json` | MIP-CONF-690 | MIP-CONF-328, MIP-CONF-689, MIP-CONF-699, MIP-CONF-704 |
| Mandátum | `schemas/mandate.v1.cddl`, `schemas/mandate.v1.schema.json` | `conformance/vectors/mandate.v1.json` | MIP-CONF-115, MIP-CONF-769, MIP-CONF-784 | MIP-CONF-753, MIP-CONF-757, MIP-CONF-758, MIP-CONF-764, MIP-CONF-765, MIP-CONF-770, MIP-CONF-771, MIP-CONF-778, MIP-CONF-785, MIP-CONF-788, MIP-CONF-789 |
| Kibocsátói policy (a tulajdonos aláírásával) | `schemas/policy.v1.cddl`, `schemas/policy.v1.schema.json` | `conformance/vectors/policy.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-532, MIP-CONF-533, MIP-CONF-770, MIP-CONF-780 |
| Visszavonási pillanatkép | `schemas/revocation-snapshot.v1.cddl`, `schemas/revocation-snapshot.v1.schema.json` | `conformance/vectors/revocation-snapshot.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-162, MIP-CONF-328, MIP-CONF-669 |
| Kulcsregiszter | `schemas/key-register.v1.cddl`, `schemas/key-register.v1.schema.json` | `conformance/vectors/key-register.v1.json` | MIP-CONF-115 | MIP-CONF-164, MIP-CONF-328, MIP-CONF-757, MIP-CONF-758 |
| Kulcsállapot-pillanatkép | `schemas/key-status-snapshot.v1.cddl`, `schemas/key-status-snapshot.v1.schema.json` | `conformance/vectors/key-status-snapshot.v1.json` | MIP-CONF-626 | MIP-CONF-213, MIP-CONF-328, MIP-CONF-616, MIP-CONF-638 |
| Kanári-blokklista | `schemas/canary-blocklist.v1.cddl`, `schemas/canary-blocklist.v1.schema.json` | `conformance/vectors/canary-blocklist.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-328 |
| Tulajdonosi újraattesztálás | `schemas/owner-reattestation.v1.cddl`, `schemas/owner-reattestation.v1.schema.json` | `conformance/vectors/owner-reattestation.v1.json` | MIP-CONF-687 | MIP-CONF-328, MIP-CONF-478, MIP-CONF-634, MIP-CONF-675, MIP-CONF-685 |
| Konfiguráció-váltás | `schemas/owner-config-change.v1.cddl`, `schemas/owner-config-change.v1.schema.json` | `conformance/vectors/owner-config-change.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-328, MIP-CONF-370 |
| Megbízható erőforrás-szerver állítása | `schemas/server-statement.v1.cddl`, `schemas/server-statement.v1.schema.json` | `conformance/vectors/server-statement.v1.json` | a fixture-generátor érvényes esete | — |
| Mandátum-történet lánceleme | `schemas/mandate-history.v1.cddl`, `schemas/mandate-history.v1.schema.json` | `conformance/vectors/mandate-history.v1.json` | a fixture-generátor érvényes esete | — |
| Mintavételes utóellenőrzés rekordja | `schemas/sampling-record.v1.cddl`, `schemas/sampling-record.v1.schema.json` | `conformance/vectors/sampling-record.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-328, MIP-CONF-377 |
| Assertion-rekord (MIP-DEF-20) | `schemas/assertion-record.v1.cddl`, `schemas/assertion-record.v1.schema.json` | `conformance/vectors/assertion-record.v1.json` | a fixture-generátor érvényes esete | MIP-CONF-394, MIP-CONF-433, MIP-CONF-729, MIP-CONF-735, MIP-CONF-736, MIP-CONF-741, MIP-CONF-742, MIP-CONF-743, MIP-CONF-745, MIP-CONF-788 |
| Fej-assertion (MIP-PROTO-19) | `schemas/head-assertion.v1.cddl`, `schemas/head-assertion.v1.schema.json` | `conformance/vectors/head-assertion.v1.json` | MIP-CONF-498, MIP-CONF-563 | MIP-CONF-159, MIP-CONF-394, MIP-CONF-660, MIP-CONF-661, MIP-CONF-677, MIP-CONF-681, MIP-CONF-683, MIP-CONF-692, MIP-CONF-694 |
| Horgony (MIP-OBJ-28) | `schemas/anchor.v1.cddl`, `schemas/anchor.v1.schema.json` | `conformance/vectors/anchor.v1.json` | a fixture-generátor érvényes esete | — |
| SealRequest (MIP-SEAL-17) | `schemas/seal-request.v1.cddl`, `schemas/seal-request.v1.schema.json` | `conformance/vectors/seal-request.v1.json` | a fixture-generátor érvényes esete | — |
| Adapter-útlevél (MIP-SEAL-28) | `schemas/adapter-passport.v1.cddl`, `schemas/adapter-passport.v1.schema.json` | — (nincs arany fájl) | MIP-CONF-854 | MIP-CONF-196 |
| Verifier-kimenet (MIP-VER-29) | `schemas/verifier-output.v1.cddl`, `schemas/verifier-output.v1.schema.json` | `conformance/vectors/verifier-output.v1.json` | MIP-CONF-116 | MIP-CONF-796 |

## 5. VER — verifier

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-VER-1 | MUST | A verdikt-tábla sorrendje rögzített, és az első illeszkedő sor dönt. | a terv §7 (státusz-tábla) |
| MIP-VER-2 | MUST | 1. sor: ismeretlen kulcsstátusz → UNKNOWN_KEY_STATUS, fail-closed. | a terv §7 |
| MIP-VER-3 | MUST | 2. sor: revoked kulcs → REVOKED_KEY az aláírás idejétől függetlenül, a kulcsregiszter `keys[].compromised_at` mezője rögzül, de a verdiktet nem enyhíti. | a terv §7 |
| MIP-VER-4 | MUST | 3. sor: retired kulcs, aláírás a kulcsregiszter `keys[].retired_at` mezője után → KEY_RETIRED_AFTER_SIGNING. | a terv §7 |
| MIP-VER-5 | MUST | A receipt ellenőrzésekor (a verifier) 4. sor: retired kulcs, aláírás a `keys[].retired_at` előtt, független időhorgonnyal → RETIRED_KEY_VALID_AT_ISSUE, ha az aláírás és a Permit érvényes (érvénytelen aláírás vagy Permit mellett SIGNATURE_OR_PERMIT_INVALID); a Permit fogyasztását a MIP-PROTO-23 szabályozza. | a terv §7 |
| MIP-VER-6 | MUST | 5. sor: retired kulcs, aláírás a `keys[].retired_at` előtt, horgony nélkül → RETIRED_KEY_UNANCHORED. | a terv §7 |
| MIP-VER-7 | MUST | 6. sor: aktív kulcs → a verdikt az aláírás és a Permit szerint. | a terv §7 |
| MIP-VER-8 | MUST | A verifier a táblát aláírónként alkalmazza (végrehajtó, kibocsátó, és ellenjegyzés-objektum mellett az ellenjegyző; 5.1 `signers`), és az eredményt szerkezetként adja, a 0. szakasz névkészletéből (köztük az 5.1 két aktív-kulcs neve). | TL; a terv §7 |
| MIP-VER-9 | MUST | A receipt verdiktje a végrehajtói aláírás táblabeli verdiktje. | a terv §7; TL |
| MIP-VER-10 | MUST | Ha a Permit kibocsátói aláírása érvényes, de nincs ellenjegyzés-objektum (`countersign: pending` a határidő előtt, `countersign: lapsed` utána), az objektum határidőn túli kibocsátói idővel, horgonyzott ellenjegyzésnél határidőn túli horgony-idővel (ez nem érvényes ellenjegyzés, a kibocsátói idő ekkor nem számít) vagy nem a policy listáján álló TSA horgonyával készült, vagy érvénytelen (az ellenjegyző aláírásra az 1–3. vagy az 5. sor, vagy hibás ellenjegyzés), a receipt legfeljebb `proves: decision`, a végrehajtói verdikt változatlan, és az aláírónkénti szerkezet (az ellenjegyzőé az 5.1 `signers.countersigner`) a konkrét sor-verdiktet hordozza. | a terv §7 (T56); TL |
| MIP-VER-11 | MUST | proves–outcome (a MIP-VER-16 tábla (1) sora): `observe` → legfeljebb `proves: decision`, az `outcome` a megfigyelt érték. | a terv §7 |
| MIP-VER-12 | MUST | proves–outcome (a MIP-VER-16 tábla (2) sora): jóváhagyott, még ki nem küldött kérés → legfeljebb `proves: request`, a megfigyelt `outcome: APPROVED_REQUEST`. | a terv §7 |
| MIP-VER-13 | MUST | proves–outcome (a MIP-VER-16 tábla (3) sora): atomi precondition nélkül elküldött kérés, és a (b′)→(c) visszaesés → legfeljebb `proves: request`, az `outcome` a megfigyelt érték (átmenet nélkül `REQUEST_DISPATCHED`, visszaolvasással megfigyelt átmenetnél `TRANSITION_OBSERVED`). | a terv §7 |
| MIP-VER-14 | MUST | proves–outcome (a MIP-VER-16 tábla (4) sora): `read_only` verseny → legfeljebb `proves: request`, a megfigyelt `outcome: UNCERTAIN` (a kimenet nem ismert). | a terv §7 |
| MIP-VER-15 | MUST | proves–outcome (a MIP-VER-16 tábla (5) sora): összeomlás a `state: ATTEMPTED` és a kimenet között → legfeljebb `proves: request`, `state: RECONCILING`, a megfigyelt `outcome: UNCERTAIN` (a kimenet nem ismert). | a terv §7 |
| MIP-VER-16 | MUST | A proves–outcome tábla (normatív, kilenc sor; feltétel → a `proves` plafonja; az értékek a MIP-OBJ-34 zárt enumjaiból): (1) `observe` (`assurance_level: observe` vagy `enforcement: observe`) → `proves: decision` (MIP-VER-11, MIP-VER-18); (2) jóváhagyott, még ki nem küldött kérés → `proves: request` (MIP-VER-12); (3) nem atomi cél (atomi precondition nélkül), kiküldve, illetve a (b′)→(c) visszaesés → `proves: request` (MIP-VER-13); (4) `read_only` verseny → `proves: request` (MIP-VER-14); (5) összeomlás a `state: ATTEMPTED` és a kimenet között → `proves: request`, `state: RECONCILING` (MIP-VER-15); (6) sikeres atomi írás megbízható erőforrás-szerver (MIP-DEF-18) aláírt állítása mellett, érvényes horgonnyal (MIP-PROTO-27) → `proves: resource_transition`; horgony nélkül a sor plafonja `proves: request` (MIP-OBJ-26) (MIP-DB-12, MIP-GIT-25); (7) sikeres atomi írás nem megbízható erőforrás-szerver mellett → `proves: request`; (8) atomi cél, kiküldve, előfeltétel-bukás, diff-eltérés vagy rollback (`state: REJECTED`, `reason: cas_conflict` \| `predicate_mismatch` \| `diff_mismatch`, MIP-PROTO-14, MIP-DB-4) → `proves: request`; (9) a (6) feltételei + `atomic_on_write` cél + az útlevél szerint modellezett tovagyűrűzés + egress-zárás + horgony → `proves: complete_effect` (MIP-VER-17); az `outcome` minden sorban a végrehajtó megfigyelt értéke (MIP-OBJ-39), rögzített `outcome` egyik sorban sincs; két korlát: `outcome: TRANSITION_OBSERVED` csak megfigyelt átmenetnél állhat, és `proves` ≥ `resource_transition` csak `outcome: TRANSITION_OBSERVED` és megbízható erőforrás-szerver (MIP-DEF-18) mellett; a verifier a sort a receipt `outcome`-ja, `enforcement`/`assurance_level`-je és a MIP-DEF-18 aláírt állítás (2.1 `server-statement`) alapján választja: `observe` → (1), `outcome: TRANSITION_OBSERVED` érvényes DEF-18 állítással → (6), anélkül (3)/(7), a többi `outcome` → (2)–(5), (8) (mind `proves: request`), a (9) sor a MIP-VER-17 mezőivel; a verifier a sor plafonját és a két korlátot érvényesíti (a túllépés és a csökkentés: MIP-OBJ-38), és a MIP-OBJ-38 minimum-összeállítás (köztük a MIP-VER-18 observe-plafonja) a tábla fölött áll. | a terv §7; „megbízható erőforrás-szerver”: MIP-DEF-18 |
| MIP-VER-17 | MUST | proves–outcome (a MIP-VER-16 tábla (9) sora): `proves: complete_effect` csak a `proves: resource_transition` feltételei + `atomic_on_write` cél (a receipt `precondition`-je) + az útlevél szerint modellezett tovagyűrűzés (`propagation_modeled: true`) + egress-zárás (`egress_closed: true`) + horgony (MIP-OBJ-28) együttes teljesülésekor (a mezők: MIP-OBJ-23). | a terv §7; TL |
| MIP-VER-18 | MUST | `assurance_level: observe` vagy `enforcement: observe` mellett legfeljebb `proves: decision` állhat. | a terv §7 |
| MIP-VER-19 | MUST | A verifier hálózat nélkül ellenőriz a kibocsátó és a tulajdonos pinelt aláírókulcsaival (a tulajdonosi aláírókulcs pinje a tulajdonostól származik, nem a kibocsátótól, MIP-DEF-21), az aláírt kulcsregiszterrel, a mandátummal (MIP-DEF-21; a Permit `mandate_digest`-jével, a pinelt tulajdonosi aláírókulccsal és a pin-anyag láncolt mandátum-történetével, a receipt `as_of`-jához mérve ellenőrizve, MIP-DEF-21, MIP-OBJ-19), a pillanatképpel és a megbízható erőforrás-szerverek aláírt állításaival (MIP-DEF-18); a kulcsállapot-pillanatkép maga horgonyzott (MIP-OBJ-28), a kulcsállapot-pillanatképek a kibocsátó által láncolt sorozat (mindegyik az előző azonosítójára mutat), a verifier a birtokában lévő legújabb láncelemet köteles használni, és a bemutató által adott korábbi láncelem ezt nem írhatja felül (ugyanez áll a MIP-DEF-21 mandátum-történetére); `nts` `as_of` mellett a legfrissebb pillanatkép kötelező, és kora a verifier NTS-szerinti „most”-jához mérve legfeljebb a Permit TTL-je (MIP-PROTO-21), és ennél régebbi vagy hiányzó pillanatkép mellett mindkét aláíró verdiktje UNKNOWN_KEY_STATUS (fail-closed); `anchored` `as_of` mellett (offline is) a kulcsállapot akkor értékelhető, ha a használt pillanatkép (a verifier legújabb láncelme, vagy a bemutatott, ha az újabb) a láncban legalább a kibocsátó ellenjegyzésében nevezett pillanatkép (MIP-OBJ-22), felső korlát nélkül, különben `key_status_evaluation: not_evaluated`; ellenjegyzés-objektum nélkül a nevezett pillanatkép a receipt `key_status_snapshot_id`-je; `anchored` `as_of` mellett, ha az `as_of`-ot igazoló aláírt horgony (a receipt horgonya, vagy a mellé adott időbélyeg-token, MIP-VER-27) hiányzik vagy érvénytelen, vagy ideje eltér az `as_of` értékétől: `key_status_evaluation: not_evaluated`, `mandate_status_evaluation: not_evaluated`, és a receipt horgonyozatlan, türelmi ág nélkül legfeljebb `proves: decision`; `self_asserted` `as_of` mellett, vagy ha ez a feltétel nem teljesül, a visszavonási és a visszavonulási ítélet (MIP-VER-3, MIP-VER-4–6) a szerkezetben `key_status_evaluation: not_evaluated` (nem új verdikt-név, MIP-VER-8), és a receipt plafonja `proves: request`. | a terv §2.9, §4.14, §7 |
| MIP-VER-20 | MUST | Érvényes RFC 9942 Receipt_For_Inclusion (az inclusion-proof (-1) értéke tömb: [+ bstr .cbor [`tree_size`, `leaf_index`, `inclusion_path`]], MIP-OBJ-28) mellett, consistency proof nélkül a verifier a receiptet érvényesnek, a napló teljességét nem igazoltnak jelöli (`log_completeness: unproven`). | a terv §7; RFC 9942 §4.3 Figure 1, §5.2 (mérve 2026-11-08); RFC 9942 §4.3 („RFC9162_SHA256_Inclusion_Proofs = [ + RFC9162_SHA256_Inclusion_Proof ]”), §5.2 („inclusion-proofs = [ + inclusion-proof ]”) |
| MIP-VER-21 | MUST | Ismeretlen MIP- vagy vetület-verzióra a verifier UNKNOWN_PROFILE_VERSION-t ad, nem MALFORMED-et. | a terv §7 (T49) |
| MIP-VER-22 | MUST | A verifier minden regisztrált régi MIP-verziót verziózottan ellenőriz. | a terv §7 |
| MIP-VER-23 | MUST NOT | Új vetület-mező régi kibocsátónál nem adhat `issuer_verified`-et: az ellenjegyzés `issuer_verified` mezőútjai (2.1) kizárólag a receipt `projection_version`-jének vetület-mezői lehetnek, és vetületen kívüli vagy a vetület-verzióban ismeretlen mezőút mellett az ellenjegyzés érvénytelen (a `countersigner` 6. sora SIGNATURE_OR_PERMIT_INVALID, MIP-VER-10); a verifier méri. | a terv §7 |
| MIP-VER-24 | MUST | A verifier elutasít, ha a quote profil-hashe nem egyezik a receiptével, vagy a bináris nincs a regiszterben. | a terv §8 |
| MIP-VER-25 | MUST | A JS és a Python referencia-verifier az arany fájlokon bájtra azonos kimenetet ad. | a terv §12, §13 P1; pozitív elég: egyezés-teszt, bármely bájteltérés bukás |
| MIP-VER-26 | MUST | Ha a Permit kibocsátói aláírása érvénytelen (revoked, az 1–3. vagy az 5. sor, hibás aláírás vagy ismeretlen kulcsstátusz), a döntésnek nincs érvényes tanúja: a receipt `proves: none`, az `outcome` a megfigyelt érték (MIP-OBJ-39), a végrehajtói verdikt változatlan, és az aláírónkénti szerkezet a konkrét sor-verdiktet hordozza. | a terv §7; TL |
| MIP-VER-27 | MUST | A policy `anchor_grace`-e és `anchor_batch_max`-a legfeljebb a Permit TTL-je (`not_after` − `issued_at`), a nagyobb értéket hordozó policyt a verifier elutasítja (a receipt legfeljebb `proves: decision`); a verifier `as_of` ideje bemenet, a kimenet jelzi a forrását (`nts`, `anchored`, `self_asserted`); horgonyzott receiptnél a verifier a receipt `time_error_bound`-ját a tulajdonos által a MIP-DEF-21 aláírókulcsával aláírt kibocsátói policy (`policy_digest`) `max_time_error_bound`-jához méri (ezredmásodpercben), és nagyobb érték mellett a receipt legfeljebb `proves: decision`; a horgony-feltétel `anchor_time` − `anchor_batch_max` ≤ `not_after` + `time_error_bound` (az összehasonlítás ezredmásodpercben, a másodperc-értékek × 1000), ahol az `anchor_batch_max` a policy paramétere (MIP-PROTO-28), különben a receipt legfeljebb `proves: decision`; horgony nélkül a receipt saját ideje (`iat`, MIP-OBJ-23) csak `clock_source: nts` mellett számít, a `not_after` + a policy `anchor_grace`-e után ellenőrzött, horgony nélküli receipt legfeljebb `proves: decision`, és a türelmi ág csak `nts` vagy `anchored` `as_of` mellett él, `self_asserted` `as_of` mellett a receipt legfeljebb `proves: decision`; offline ellenőrzésnél (MIP-VER-19) `self_asserted` `as_of` mellett a türelmi ág elérhetetlen, és `anchored` `as_of` a receipt mellé adott, aláírt időbélyeg-token (MIP-OBJ-28 TSA) lehet; a horgony azt bizonyítja, hogy a receipt legkésőbb a horgony-időben létezett (RFC 3161: „existed before a particular time”), frissességet (a kulcsállapotét sem, MIP-VER-19) nem bizonyít, a későbbi ellenőrzés régebbi tokennel rendeltetésszerű, és nonce-hoz kötött token nem követelmény; a policy aláírását a verifier a tulajdonosi pin (MIP-DEF-21) ellen ellenőrzi, és a pinelttől eltérő kulccsal aláírt policyt elutasítja; az ellenjegyzés határideje (MIP-OBJ-22) a receipt `iat`-ja + a policy `countersign_deadline`-ja; a `DELAY_BOUNDED` claim (MIP-OBJ-41) alapja a policy `max_time_error_bound`-ja, és bírálható policy nélkül a kód nem séma-hiba, a hiányt a plafon viszi (legfeljebb `proves: decision`). | TL; RFC 5905 §4, §11.2.3; MIP-PROTO-28; MIP-OBJ-28; RFC 3161 §1 („A time-stamping service supports assertions of proof that a datum existed before a particular time.”, mérve 2026-11-08) |
| MIP-VER-28 | MUST | A verifier és a fogyasztási pont a Permit minden `approvals` elemét a MIP-DEF-20 szerint ellenőrzi: a challenge-et a rekord nonce-ából és content-jéből újraszámolja, a `clientDataJSON` challenge-ével egyezteti, a content `package_digest`-jét a Permit `package_digest`-jével, a content `display_digest`-jét a receipt-mag `display_digest`-jével (MIP-OBJ-23), és a kibocsátó a Permit kiadásakor a `display_digest`-et a fordító (MIP-XLT-10) által a kanonikus bájtból újraszámolt megjelenítés hashével egyezteti (kiállító: a jóváhagyó autentikátora, a content részeként; tároló: a Permit `approvals` eleme és a receipt-mag; ellenőrző: a kibocsátó kiadáskor, a fogyasztási pont és a verifier a receiptnél); eltérő `package_digest`, `decision` ≠ `approve`, nonce nélküli vagy 16 bájtnál rövidebb nonce-ú elem mellett a Permit, eltérő `display_digest` mellett a Permit, illetve a receipt nem fogadható; a jóváhagyói nyilvános kulcsok forrása a tulajdonos által aláírt mandátum (MIP-DEF-21) credential-listája (MIP-OBJ-19, a Permit `mandate_digest`-je köti; a végrehajtói oldali fogyasztási ponton a telepített teljes mandátumé), a kibocsátó aláírt kulcsregisztere ennek vetülete, nem forrás, és a mandátumban nem szereplő (köztük a csak a kibocsátói kulcsregiszterben álló) vagy nem `approver` szerepű `credential_id`-jű `approvals` elem mellett a Permit nem fogadható. | TL; MIP-DEF-20; MIP-OBJ-3; MIP-OBJ-17 |
| MIP-VER-29 | MUST | A verifier kimenete egyetlen JSON-dokumentum, JCS (RFC 8785) szerint sorosítva (a kimenet JSON, ezért JCS, MIP-WIRE-1), az 5.1 tábla mezőivel (`mip_version`, `verifier_version`, `as_of`, `inputs`, `signers`, `receipt_verdict`, `key_status_evaluation`, `mandate_status_evaluation`, `log_completeness`, `countersign`, `proves`, `proves_ceiling`; és az opcionális, nem-verdikt `failure_report` mezővel kizárólag bukás-jelentést hordozó bundle-nél, amely a verdiktet és a `proves`-t nem érinti, és az opcionális, nem-verdikt `solo` mezővel kizárólag `solo` mezőt hordozó receiptnél, MIP-SOLO-8), a verdikt-nevek a 0. szakasz szerint (köztük az 5.1 két aktív-kulcs neve), az `inputs` és a `signers` sorrendje az 5.1 szerint; a folyamat exit kódja az 5.1 tábla szerint 0 (VALID: sem a végrehajtó, sem a kibocsátó verdiktje nem elutasító), 1 (INVALID: a végrehajtó vagy a kibocsátó verdiktje elutasító; az ellenjegyzőé a `countersign`-ban és a `proves`-ban hat, MIP-VER-10), 2 (nem bírálható bemenet: MALFORMED vagy UNKNOWN_PROFILE_VERSION) vagy 3 (az `as_of` hiányzik), ahol a VALID és az INVALID az exit kód neve, nem verdikt-név; a MIP-VER-25 bájt-azonossága erre a JCS-kimenetre és az exit kódra vonatkozik; a MALFORMED és az UNKNOWN_PROFILE_VERSION (exit 2) kizárólag a bírált receipt hibája, illetve a receipt és a Permit `mip_version`-je, és a nem-receipt objektum (Permit, mandátum, policy, kulcsregiszter, pillanatkép, ellenjegyzés, horgony) boríték- vagy tartalmi hibája nem MALFORMED, hanem az objektum saját szabálya szerint hat (5.1); a CLI használati hibája (ismeretlen kapcsoló, olvashatatlan fájl, rossz `as_of`-alak) exit 2, kimenet nélkül; a receipt hibáinak elsőbbsége: (1) boríték- vagy séma-hiba (MALFORMED, exit 2), (2) aláírás- vagy Permit-hiba és a verdikt-tábla elutasító sora (exit 1), (3) a sor-plafon fölötti saját `proves` (MIP-OBJ-38, MALFORMED, exit 2) csak elfogadó végrehajtói verdikt (érvényes aláírás és Permit) mellett. A `solo` mező nem verdikt-alap: forrása a kibocsátó telepítési konfigurációja (MIP-SOLO-8), a verifier csak az enumját ellenőrzi és átengedi. | TL; RFC 8785; MIP-VER-8; MIP-VER-25; 1.2aq U-164 |
| MIP-VER-30 | MUST | A verifier-bundle a receipt jti-jére a tár horgonyzott consume-levelét (MIP-OBJ-26 sor) is hordozhatja; a levél `store_root`-ja a bundle horgonyzott gyökere: a levél `anchor_inclusion` eleme a napló-levél (a determinisztikus CBOR-tömb [`store_id`, `tree_size`, `store_root`]) RFC 6962 inclusion proofja a bundle anchor-elemének (MIP-OBJ-28) ellenőrzött napló-gyökeréig és fa-méretéig (MIP-PROTO-44; a receipt 2.1 mezőtáblája `store_root`-ot nem hordoz), és eltérés vagy horgony nélküli levél séma-hiba (E_CONSUME_LEAF_ANCHOR), a levél nem bizonyíték; REJECTED levél mellett a receipt `outcome`-ja legfeljebb `REQUEST_DISPATCHED`, és `TRANSITION_OBSERVED` vagy `proves: resource_transition` séma-hiba. | TL; 1.2ap U-116; MIP-PROTO-14, MIP-VER-16; MIP-PROTO-44, MIP-OBJ-28 (1.2ap javítás) |

### 5.1 Verifier-kimenet (MIP-VER-29)

| Mező | Tartalom | Forrás |
|---|---|---|
| `mip_version` | a bírált objektumok MIP-verziója; null, ha a receipt nem olvasható | 0. szakasz, MIP-VER-21 |
| `verifier_version` | a referencia-szemantika verziója, `effect-permit-verify/<verzió>` alakban; minden megfelelő implementáció ugyanazt írja (nem az implementáció neve), a MIP-VER-25 bájt-azonossága erre is áll | MIP-VER-25 |
| `as_of` | {`value`, `source`}, a `source` ∈ {`nts`, `anchored`, `self_asserted`} | MIP-VER-27 |
| `inputs` | a bemeneti objektumok listája {`typ`, `digest`} elemekkel (`typ` a 2.1-ből, `digest` a 2.2 `input`-digestje), `typ` szerint, azon belül `digest` szerint bájtlexikografikusan rendezve; a horgony a 2.1 `anchor` `typ`-jával | MIP-VER-29 |
| `signers` | map, kulcsai (a JCS-sorrendben) `countersigner`, `executor`, `issuer`; értékük az aláíró verdikt-neve (a verdikt-tábla sora szerint, a 6. sorban az alábbi két név); a `countersigner` az ellenjegyzés-objektum aláírójára alkalmazott sor (MIP-VER-10), ellenjegyzés-objektum nélkül null | MIP-VER-1–8, MIP-VER-10 |
| `receipt_verdict` | a végrehajtói aláírás táblabeli verdiktje | MIP-VER-9 |
| `key_status_evaluation` | ∈ {`evaluated`, `not_evaluated`} | MIP-VER-19 |
| `mandate_status_evaluation` | ∈ {`evaluated`, `not_evaluated`} | MIP-DEF-21 |
| `log_completeness` | ∈ {`proven`, `unproven`}; consistency proof nélkül `unproven` | MIP-VER-20 |
| `countersign` | `valid`, `pending` vagy `lapsed` | MIP-OBJ-22, MIP-VER-10 |
| `proves` | a hatályos `proves` (a MIP-OBJ-34 enumjából): a MIP-OBJ-38 minimum-összeállítás eredménye | MIP-OBJ-38, MIP-VER-16 |
| `proves_ceiling` | a hatályos `proves`-t adó plafon okkódja, az alábbi zárt listából | MIP-OBJ-38 |
| `failure_report` | opcionális, nem-verdikt mező, kizárólag bukás-jelentést (2.1) hordozó bundle-nél: {`digest` (a jelentés 2.2 `input`-digestje), `signature` ∈ {`valid`, `invalid`, `unknown_signer`, `malformed`}, `reason` tstr / null, `jti_matches_receipt` bool}; a verdiktet és a `proves`-t nem érinti | MIP-VER-29, MIP-GIT-17 |
| `solo` | opcionális, nem-verdikt mező, kizárólag `solo` mezőt hordozó receiptnél: {`profile`, `substitutes`, `credential_id` (base64url vagy null)}, a receipt `solo` mezőjének JSON-vetítése; a verdiktet és a `proves`-t nem érinti | MIP-SOLO-8, MIP-VER-29 |

**A `proves_ceiling` zárt listája** (okkód → a plafon és a szabály): `none_unjudgeable` → `none` (exit 2); `none_invalid_receipt` → `none` (a végrehajtói verdikt elutasító, MIP-OBJ-38); `none_invalid_permit` → `none` (a kibocsátói verdikt elutasító, MIP-VER-26); `decision_observe` → `decision` (MIP-VER-16 (1), MIP-VER-18); `decision_countersign` → `decision` (nincs érvényes ellenjegyzés, MIP-VER-10); `decision_policy` → `decision` (elutasított policy, MIP-VER-27); `decision_time_error_bound` → `decision` (MIP-VER-27); `decision_anchor_window` → `decision` (a horgony-feltétel, MIP-VER-27); `decision_grace` → `decision` (horgony nélkül a türelmi ágon kívül, MIP-VER-27, MIP-VER-19); `request_key_status` → `request` (`key_status_evaluation: not_evaluated`, MIP-VER-19); `request_mandate` → `request` (`mandate_status_evaluation: not_evaluated`, MIP-DEF-21); `request_row` → `request` (MIP-VER-16 (2)–(5), (7), (8), és a (6) sor horgony nélkül, 1.2ap U-117); `resource_transition_row` → `resource_transition` (MIP-VER-16 (6)); `complete_effect` → `complete_effect` (MIP-VER-16 (9), MIP-VER-17); `receipt_claim` → a receipt saját `proves`-e, ha minden plafon alatt áll. Több, a hatályos értéket adó plafon közül a lista sorrendjében első áll.

**Nem bírálható bemenet (exit 2) kimenete:** `signers.executor` és `signers.issuer` a MALFORMED, illetve az UNKNOWN_PROFILE_VERSION, `signers.countersigner` null, a `receipt_verdict` ugyanez, a két értékelés `not_evaluated`, a `countersign` `pending`, a `proves` `none`, a `proves_ceiling` `none_unjudgeable`, a `mip_version` null, ha a receipt nem olvasható. Exit 3 mellett nincs JSON-kimenet.

**A nem-receipt objektum hibája (MIP-VER-29)** nem MALFORMED: a Permit, a mandátum és a visszavonási pillanatkép boríték- vagy tartalmi hibája a végrehajtó és a kibocsátó 6. sorában SIGNATURE_OR_PERMIT_INVALID (a Permit érvénytelen); az ellenjegyzés-objektumé a `countersigner` 6. sorában SIGNATURE_OR_PERMIT_INVALID, és a `countersign` `pending` vagy `lapsed` (MIP-VER-10); a kulcsregiszteré: a végrehajtói kulcs nem oldható fel, 1. sor (UNKNOWN_KEY_STATUS); a kulcsállapot-pillanatképé: a hibás láncelem nem használható (MIP-VER-19); a policyé a MIP-VER-27 szerinti elutasítás (legfeljebb `proves: decision`); a horgonyé: a receipt horgonyozatlan (MIP-VER-27).

**A receipt hibáinak elsőbbsége (MIP-VER-29):** (1) boríték- vagy séma-hiba → MALFORMED (exit 2); (2) aláírás- vagy Permit-hiba, illetve a verdikt-tábla elutasító sora → exit 1; (3) a sor-plafon fölötti saját `proves` (MIP-OBJ-38) → MALFORMED (exit 2), de csak elfogadó végrehajtói verdikt mellett.

**Az aktív kulcs (6. sor, MIP-VER-7) két neve:** SIGNATURE_VALID (elfogadó: az aláírás és a Permit érvényes) és SIGNATURE_OR_PERMIT_INVALID (elutasító: az aláírás vagy a Permit érvénytelen).

| Exit kód | Név | Feltétel |
|---|---|---|
| 0 | VALID | sem az `executor`, sem az `issuer` verdiktje nem elutasító (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE; a `countersigner` verdiktje a `countersign`-ban és a `proves`-ban hat, MIP-VER-10); ide tartozik a `key_status_evaluation: not_evaluated` `self_asserted` `as_of` mellett, és a `countersign: lapsed` (a `proves` legfeljebb `decision`, MIP-VER-10) |
| 1 | INVALID | az `executor` vagy az `issuer` verdiktje elutasító: UNKNOWN_KEY_STATUS, REVOKED_KEY, KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID |
| 2 | nem bírálható | a bemenet nem bírálható: MALFORMED vagy UNKNOWN_PROFILE_VERSION (a MIP-VER-21 szerint ez nem MALFORMED; a 2-es kód neve „nem bírálható”); a CLI használati hibája (ismeretlen kapcsoló, olvashatatlan fájl, rossz `as_of`-alak) is 2, kimenet nélkül |
| 3 | — | kizárólag: az `as_of` hiányzik |

A VALID, az INVALID és a „nem bírálható” az exit kód neve, nem verdikt-név (MIP-VER-8).

## 6. GIT

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-GIT-1 | MUST | Önüzemeltetett giten a fogyasztás a pre-receive hookban történik, a hook tára az egyetlen consume store, és a végrehajtó tára tükör. | a terv §6.6, §2.11 |
| MIP-GIT-2 | MUST | A hook a jti-t csak akkor fogyasztja el elutasításkor, ha a MIP-PROTO-42 aktiválási szakasz a kibocsátónál sikeres (benne a Permit aláírása, aud-ja és ideje, a bizonyíték, a Permit policy- és mandátum-epochja, MIP-OBJ-5, és a tár `writer_epoch`-ja, MIP-PROTO-9), és a további, célspecifikus ellenőrzés (digest, fa, szülő-OID) bukik, és ekkor a fogyasztás egyetlen rekord-állapot (az „atomi” a rekord állapotára szól, a mutáció a MIP-PROTO-19 szerint háromlépéses): `state: REJECTED`, `attempted_at` = a fogyasztó NTS-ideje, `reason` fa-, digest- vagy szülő-OID-eltérésnél (a fej-commit szülőlistája nem [`parent_oid`]; a jóváhagyott csomag alapja a diff-kötés része) `diff_mismatch`, a ref aktuális értékének eltérésénél a `parent_oid`-tól (CAS, MIP-GIT-13) `cas_conflict` (a MIP-PROTO-14 alakja), és a `target_scope`-eltérést a fogyasztó helyi egyeztetése utasítja el a kibocsátói kérelem előtt (MIP-PROTO-11 (0)(b); nem fogyasztás, a tárba nem ír), a kibocsátó pedig az aktiválási szakaszban a bizonyíték hashét a Permit `target_scope`-jához méri (MIP-PROTO-42) (`attempted_at` nélküli REJECTED rekord nincs); a git-úton a bizonyíték (COSE_Sign1, -19 vagy -9) base64-ben egy push optionben utazik (`git push --push-option`), a hook a `GIT_PUSH_OPTION_<n>` változóból olvassa, ha a push a védett refet érinti, pontosan egy ref-sort tartalmaz, különben az egész push elutasítva, fogyasztás nélkül (nincs érvényes célegyeztetés); 0 ref-sorral érkező push mindig elutasítva, fogyasztás nélkül (`check_rejected`); a védett refet nem érintő push a hook Permit-ellenőrzésén kívül esik, a munkarepóban `refs/effect-permit/*` refet létrehozó push mindig elutasítva (MIP-GIT-8), a tuple nonce-mezője `parent_oid ‖ new_tip_oid` (a két nyers 20 bájtos OID összefűzése, 2.2 kivételei) (nem push-onként egyedi; a visszajátszást a MIP-PROTO-9 jti-egyszerisége és a `target_scope_hash` zárja), önüzemeltetett szerveren `receive.advertisePushOptions = true` (alapértéke false), az egyetlen ref-sort a Permit teljes alakú (`refs/heads/<név>`) `target_scope.ref`-je fedi, a fej-commit szülőlistája pontosan [`parent_oid`], és ha a szerver `git push --signed` push-tanúsítványt is kér, a hook `GIT_PUSH_CERT_NONCE_STATUS = OK`-t vár, az UNSOLICITED, MISSING, BAD és SLOP elutasítva; a push option nélküli Permit, a tulajdonos által telepített aktuális mandátummal nem egyező Permit (MIP-DEF-21, MIP-PROTO-11 (0)) és az aktiválási szakasz bármely bukása (köztük a hamis aláírás, az idegen aud, a lejárt Permit, az érvénytelen bizonyíték, az epoch-hiba és a visszavont `writer_epoch`) nem fogyaszt és a tárba nem ír, és az ok a hook MIP-OBJ-42 aktiválási audit-rekordjában áll `activation_denied`-del. A bizonyíték a `permit-proof=<base64>` push optionben, legfeljebb 4 KiB. Ismeretlen vagy ismétlődő push option mellett az egész push elutasítva, fogyasztás nélkül (`check_rejected`). A hook elutasító stderr-je `effect-permit: push elutasítva (<ok>): <részlet>`; CAS-nál `E_CAS_CONFLICT`, a friss kiinduló OID és `retry: human`. | a terv §6.6; git-push --push-option, githooks (GIT_PUSH_OPTION_COUNT, GIT_PUSH_OPTION_<n>), git-config receive.advertisePushOptions („False by default”), git-receive-pack GIT_PUSH_CERT_NONCE_STATUS (git 2.50.1 man, mérve 2026-11-08) |
| MIP-GIT-3 | MUST | A post-receive hook kizárólag a sikeres ref-frissítés `state: COMMITTED` kimenetét írja a consume store-ba; a ref-frissítéskor (lock, verseny) bukó írás kimenete a MIP-GIT-4 szerint `state: RECONCILING` (`outcome: UNCERTAIN`); a hook-kimenetek közül REJECTED-et kizárólag a pre-receive hook ír (MIP-GIT-2), és a hook-kimenetet (COMMITTED vagy REJECTED) a két hook közül pontosan egy írja; a MIP-GIT-4 szerinti RECONCILING feloldása a tár írójának külön mutációja (MIP-PROTO-19), emberi feloldással (MIP-PROTO-13), a ref visszaolvasása alapján: frissült ref → COMMITTED-levél, nem frissült ref → REJECTED-levél `reason: cas_conflict`-tal (a MIP-PROTO-14 válaszával: E_CAS_CONFLICT, a friss kiinduló OID, `retry: allowed \| human`). A hook-kimenetek írója (`pre-receive`, `post-receive`, `resolve`) a hook MIP-OBJ-42 audit-rekordjában áll; a consume-rekord alakja változatlan. Ha a post-receive a ref visszaolvasásakor nem az új tipet látja, a kimenet RECONCILING (REJECTED-et a post-receive nem ír). | TL; githooks (https://git-scm.com/docs/githooks, „post-receive” szakasz; a lap „last updated in 2.54.0”, „2.55.0 → 2.56.0 no changes”, mérve 2026-11-10): „The hook executes on the remote repository once after all the proposed ref updates are processed and if at least one ref is updated as the result.”, „It receives one line on standard input for each ref that is successfully updated following the same format as the pre-receive hook.”, „This hook does not affect the outcome of git receive-pack, as it is called after the real work is done.” |
| MIP-GIT-4 | MUST | Ha a post-receive kimenete elmarad, `outcome: UNCERTAIN`, `state: RECONCILING`, és a kimenetet a ref visszaolvasásával történő egyeztetés dönti el; az ATTEMPTED levél után a Permit TTL-jén belül kimenet nélkül maradt jti-t a tár írója RECONCILING-levéllel zárja (MIP-PROTO-12), függetlenül attól, hogy a post-receive nem futott, vagy a kimenet írása maradt el; a feloldás a MIP-GIT-3 feloldó mutációja. Kimenet nélkül maradt jti-t a tár írója a Permit TTL-je után RECONCILING-levéllel zárja; korábban nem. | TL; a terv §6.6 |
| MIP-GIT-5 | MUST NOT | Az implementáció nem feltételezheti, hogy a consume-store-írás és a ref-frissítés egy tranzakció, és a köztes összeomlás kezeletlenül nem maradhat. | TL |
| MIP-GIT-6 | MUST | A hook consume store-jának fej-assertionját a hook szerverének TPM-je tanúsítja (MIP-PROTO-19, a szerveren regisztrált AK-val), és a végrehajtó receiptje ezt hordozza; a hosztolt fogyasztási pont (`app`) tára a kibocsátó által üzemeltetett, hardveres TPM-mel rendelkező szerveren áll (MIP-GIT-17). | a terv §6.6 |
| MIP-GIT-7 | MUST | Ezen az úton az append-only `refs/effect-permit/permits` lánc-ref kötelező; a lánc a Permit-repó (MIP-GIT-8) append-only listája: minden elem egy commit, amelynek lapos fája a Permit COSE-bájtját (`permit.cose`), a csomag determinisztikus CBOR-ját (`package.cbor`) és az előző elem 40 hex OID-ját (`previous`, az első elemnél üres) hordozza, a commit egyetlen szülője az előző elem, és a csomag 2.2 `package-hash`-e a Permit `package_digest`-je; a hozzáfűzés `force: false` ref-frissítés, az egyidejű publikálás CAS-ütközése (HTTP 422) után az elem az új fejre épül újra, legfeljebb 5-ször; a check a PR trailerének Permit-digestje (MIP-GIT-12) szerint a lánc fejétől a `previous`-on visszafelé keres, legfeljebb 1000 elemig, és e fölött, valamint a láncon nem található Permitnél a check elutasít (MIP-OBJ-42 `check_rejected`); a leltár minden olvasáskor bejárja a lánc új elemeit a `previous` mezőn (a `previous` a commit egyetlen szülője, a három fájl áll), és az integritás hibája, a lánc-ref eltűnése vagy nem fast-forward lépése `tainted` (MIP-GIT-28). Önüzemeltetett szerveren a hook a láncon a `Permit-Trailer` trailer jti-je szerint keres. | a terv §6.6 |
| MIP-GIT-8 | MUST | A Permit-objektumok és a lánc-refek külön repóban vagy külön remote-on élnek, amelyre a sandbox identitásának repó-szintű olvasási joga sincs, a munkarepóban `refs/effect-permit/*` nem létezik, a végrehajtói tükör (MIP-GIT-1) a sandboxból nem érhető el, és önüzemeltetett szerveren a Permit-repón az `uploadpack.allowTipSHA1InWant`, az `uploadpack.allowReachableSHA1InWant` és az `uploadpack.allowAnySHA1InWant` tiltott; az identitás-mátrix: a sandbox identitása a Permit-repót nem olvassa, a végrehajtó publikáló Appja (Contents write) kizárólag a Permit-repót írja, a munkarepót nem éri el, a hosztolt check Appja a Permit-repót csak olvassa (Contents read), és a lánc-ref force push- és törlés-tiltása (a Permit-repó rulesetje) a MIP-GIT-18 leltár része: hiánya mellett a cél `observe`, és a munkarepóban álló `refs/effect-permit/*` mellett is `observe`. | a terv §5 (Permit); gitnamespaces SECURITY; git-config uploadpack.*; GitHub REST matching-refs (mérve 2026-11-08); a `refs/effect-permit/permits` rulesetje; csak a mock GitHubon mérve (2026-11-13), az élő mérés a telepítés után |
| MIP-GIT-9 | MUST | A Permit a kanonikus fakódolás (útvonal, blob-bájtok, mód, symlink-cél, submodule-mutató, útvonal szerinti rendezés) SHA-256-ját (`tree_sha256`, a 2.2 `tree` prefixével) köti, ahol a fakódolás determinisztikus CBOR-tömb, bejegyzésenként [path tstr, mode uint (a git-mód numerikus értéke: 100644 → 33188 és 100755 → 33261 blobnál, 120000 → 40960 symlinknél, 160000 → 57344 submodule-nál; más mód hiba, és mivel a fakódolás lapos útvonal-lista, könyvtár-bejegyzés és 040000 mód nincs), kind tstr (`blob` \| `symlink` \| `submodule`), blobnál a bájtok 2.2 szerinti `input`-digestje bstr, symlinknél a cél tstr, submodule-nál az OID bstr], a bejegyzések a path bájtlexikografikus sorrendjében, és a git tree-objektum formája nem fakódolás, a hook és a jóváhagyó app újraszámolja, és a git OID csak CAS-lokátor. | a terv §5 (Jóváhagyás), §6.6 |
| MIP-GIT-10 | MUST | Két fa azonos OID-val és eltérő `tree_sha256`-tal elutasítás. | a terv §5 (Jóváhagyás) |
| MIP-GIT-11 | MUST | A védett ágra csak olyan push mehet, amelynek szülőlistája pontosan [a Permitben rögzített kiinduló OID], fája a `tree_sha256`, `target_scope`-ja a MIP-OBJ-40 önüzemeltetett mezőiben (`repo_url_hash`, `server_identity_hash`, `ref`) egyezik, és trailer-jti-je érvényes, el nem fogyasztott Permitre mutat; hosztolt úton a szülőlista-feltétel a PR fej-commitjára szól (szülőlistája [`parent_oid`]), a merge-eredmény commit szülőlistája [`parent_oid`, PR-fej] (a `merge_queue` szabály `merge_method: MERGE` beállítása mellett), és a fáját a MIP-GIT-17 szerint a check a merge-eredmény commiton vizsgálja. | a terv §6.6 |
| MIP-GIT-12 | MUST | Az élesítő commit hordozza a `Permit-Trailer: <jti>` és a `Package-Trailer: <csomag-hash>` trailert, hosztolt úton a PR fej-commitja a `Permit-Trailer-Digest: <a Permit 2.2 `permit-digest`-je, 64 kisbetűs hex>` trailert is (a check ennek alapján keresi a Permitet a láncon, MIP-GIT-7); a trailerben a `jti` 32 kisbetűs hex karakter (a 16 bájt), a `package_digest` 64 kisbetűs hex karakter (a 32 bájt), és a hook a hexet dekódolva egyezteti a Permittel. | a terv §6.6 |
| MIP-GIT-13 | MUST | A CAS a várt régi OID-re szól (`--force-with-lease=<ág>:<OID>`). Önüzemeltetett szerveren a munkarepón `receive.denyNonFastForwards = true` és `receive.denyDeletes = true` kötelező (a MIP-GIT-18 hosztolt `non_fast_forward` és `deletion` tiltásának megfelelője). | a terv §6.6 |
| MIP-GIT-14 | MUST | A hook `observe` és `enforce` módja között a váltás aláírt konfiguráció-változás, és a receipt jelöli. A váltás a tulajdonos aláírt hook-config objektuma (2.1), és a receipt `enforcement` mezője jelöli. | a terv §6.6 |
| MIP-GIT-15 | MUST | Hosztolt giten a végrehajtó PR-t nyit, a merge-feltétel a független App app-id-jéhez kötött required check, klasszikus branch-protectionnél `enforce_admins` bekapcsolva, a required-check ruleseten nulla bypass-szereplő van bármely `bypass_mode`-dal (`always`, `pull_request`, `exempt`), és enforce módban a védett ágon merge queue kötelező (MIP-GIT-17), nélküle a hosztolt út `observe`. | a terv §6.6 |
| MIP-GIT-16 | MUST NOT | A `neutral` conclusion nem elég a merge-hez. | a terv §6.6 |
| MIP-GIT-17 | MUST | Hosztolt giten enforce kizárólag merge queue-val, egy-PR-es merge groupra, és a kibocsátó által üzemeltetett, hardveres TPM-mel rendelkező szerveren álló tárral van (MIP-PROTO-19; TPM nélkül a hosztolt út `enforcement: observe`, és `ENFORCE_ACTIVE` tilos, MIP-OBJ-41) (a merge-eredmény fája csak így vezethető le): a required check a `merge_group` eseményre kötelező és a merge-eredmény commiton fut, a `merge_group` check fogyaszt, és a teljes aktiválási ellenőrzést újrafuttatja, a `pull_request` check olvasó, és az olvasó check döntése a fogyasztó checket nem helyettesíti (MIP-PROTO-42), a Permit a merge-eredmény fáját (`tree_sha256`) köti, eltérő fánál (például a group alapja nem a `parent_oid`) a check bukik, a bukást a REJECTED `diff_mismatch` levél mellett bukás-jelentésben is küldi a kibocsátónak (COSE_Sign1 a fogyasztási pont regisztrált kulcsával; kötelező mezők: jti, `parent_oid`, a mért fej-OID, ok, `iat`, amelynek értéke NTS-forrásból származik; további mezők a 2.1 sora szerint: `package_digest`, `parents`, `expected_tree_sha256`, `observed_tree_sha256`, `check_run_id`; a check-run outputja a jelentés digestjét hordozza; aláíratlan vagy más kulccsal aláírt jelentésnek nincs hatása; a kibocsátó a jelentést a receipt-nyilvántartás mellé veszi), a jelentés terminális (utána ugyanez a fogyasztási pont a jti-re nem fogyaszthat), ugyanarra a jti-re ATTEMPTED levél és bukás-jelentés együtt, sorrendtől függetlenül, egyetlen kimenetet ad: a horgonyzásig a jti `state: RECONCILING` és a kötés foglalt (az ATTEMPTED levél fogyasztás, MIP-PROTO-42), a kibocsátó a jelentés alapján visszavonja (végleges elutasítás), horgonyzáskor kompromittálás (MIP-PROTO-44), és a `writer_epoch` visszavonva; ATTEMPTED levél nélküli jelentés mellett a kibocsátó a jti-t visszavonja (végleges elutasítás), és a kötés a jelentést követő horgonyzás után szabadul, ha az a jti-re ATTEMPTED levelet nem mutat, és az új `parent_oid`-ra új Permit kérhető, MIP-PROTO-11; a REJECTED levél és a jelentés együtt (a cél-ellenőrzés bukása) visszavonás, és a kötés a REJECTED levél szabálya szerint a Permit lejáratáig foglalt (MIP-OBJ-26) (`max_entries_to_merge` = 1 és `max_entries_to_build` = 1 mellett több PR-t tartalmazó group nem jön létre, MIP-GIT-18), a MIP-PROTO-42 bizonyítékot a check a PR fej-commitjának `Permit-Proof:` traileréből veszi (a `merge_group` commit trailert nem hordoz), és merge queue nélkül, köztük a merge queue menet közbeni kikapcsolásakor vagy a több PR-t engedő paraméterezésnél (a MIP-GIT-18 leltár mérése szerint), a hosztolt út `observe` (enforce nincs, a tulajdonosnak riasztás megy), a receipt legfeljebb `proves: decision` (MIP-VER-18), az `outcome` a megfigyelt érték (összevont commitnál `outcome: TRANSITION_OBSERVED`); a hosztolt check (`app`) kibocsátói üzemeltetésű, ezért a tulajdonosi aláírókulcs ott végzett ellenőrzése nem független és nem bizonyíték (a MIP-DEF-19 mintájára), és a hosztolt úton a tulajdonosi kulcs független ellenőrzése a verifieré (MIP-DEF-21). A „jelentést követő horgonyzás” az aktivált jti tárának következő elfogadott horgonyzása; nem aktivált jti-re bármely tár következő elfogadott horgonyzása. | a terv §6.6 |
| MIP-GIT-18 | MUST | Az író-leltár rögzíti a rulesets `bypass_actors` elemeit a `bypass_mode` értékükkel (`always`, `pull_request`, `exempt`), az Actions app explicit bypassát, a deploy keyeket a `read_only` mezővel (GET /repos/{o}/{r}/keys), a check forrását, a telepített Appok `contents: write` jogát szervezeti szintű lekérdezéssel (GET /orgs/{org}/installations; más App telepítése repó-szinten nem kérdezhető, mert a GET /repos/{owner}/{repo}/installation csak a hívó App saját telepítését adja, JWT-vel), a write-jogú collaboratorokat a `role_name` és a `permissions` mezővel (GET /repos/{o}/{r}/collaborators), a write-jogú csapatokat a `permission` mezővel (GET /repos/{o}/{r}/teams; ott `role_name` nincs, a `permissions` objektum nem kötelező), azt, hogy a védett ágon a ruleset tiltja-e a force pusht (`non_fast_forward`) és a törlést (`deletion`), be van-e kapcsolva a merge queue (`merge_queue`), és a paraméterei közül az enforce-hoz `max_entries_to_merge` = 1, `max_entries_to_build` = 1 és `merge_method` = MERGE kötelező (a `grouping_strategy` ekkor közömbös), a `writers_outside_executor` ezeket is számolja, és a force push- vagy törlés-tiltás hiánya, illetve bármely eltérő `merge_queue` paraméter mellett a cél `observe`. | TL; a terv §6.6; GitHub REST doksi (mérve 2026-11-07); GET /repos/{owner}/{repo}/teams válasza: „`permission`: required, string”, „`permissions`: object”, `role_name` nincs; GET /repos/{owner}/{repo}/collaborators válasza: „`role_name`: required, string”, „`permissions`: object” (mérve 2026-11-08) |
| MIP-GIT-19 | MUST | A leltár külön GitHub App-telepítés: a rulesetek listázásához és lekéréséhez (GET /repos/{o}/{r}/rulesets, GET /repos/{o}/{r}/rulesets/{id}) Metadata (read), a `bypass_actors` láthatóságához és a GET /repos/{o}/{r}/rulesets/{id}/history lekéréséhez Administration (repository, write) joggal, tartalom-írás nélkül, soha nem bypass-szereplő, az örökölt szervezeti ruleseteket az `includes_parents=true` lekérdezéssel olvassa, azok `bypass_actors`-ához és history-jához (GET /orgs/{org}/rulesets/{id}/history) Administration (organization, write) joggal, a telepített Appok lekérdezéséhez és az audit loghoz (MIP-GIT-29) Administration (organization, read) joggal, a compare API-hoz (MIP-GIT-29) Contents (read) joggal, amely a kibocsátó-App (MIP-GIT-28) jogai között is szerepel, a privát kulcsa HSM-ben vagy OS-kulcstárban él, és bármely jog hiánya mellett a leltár eredménye `unknown`. | TL; docs.github.com REST rulesets: a GET Metadata read, a `bypass_actors` csak a rulesetre írási joggal látható, a create/update/delete és a history GET Administration write, az org ruleset history Administration (organization, write); installations és deploy keys doksi (mérve 2026-11-08) |
| MIP-GIT-20 | MUST NOT | Hiányzó jog mellett a leltár nem jelenthet nulla bypasst. | TL |
| MIP-GIT-21 | MUST | A `protected_branch.policy_override` és a `git.push` audit-eseményeken alapuló bypass-észlelés kiegészítő, nem elégséges, mert `bypass_mode: exempt` mellett nincs bypass audit-bejegyzés. | TL; a terv §13.2; GitHub rulesets doksi (mérve 2026-11-08) |
| MIP-GIT-22 | MUST | A leltár után megjelenő új író (T58) mellett a cél `writes_suspended` állapotba kerül: a kibocsátó új Permitet nem ad (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`), és az állapotot csak a tulajdonos aláírt újraattesztálása oldja; az audit-alapú észlelés ehhez kiegészítő, nem elégséges. | TL; a terv §3.1 |
| MIP-GIT-23 | MUST | A hook vagy a required check `observe` módja csak `writers_outside_executor` = 0 mellett kapcsolható be; a számlálásból kimarad a mandátum `owner` szerepű credentialjához (MIP-OBJ-19) rendelt, a leltárban név szerint azonosított tulajdonosi identitás, és ez az egy identitás is csak `bypass_actors` nélkül. | a terv §13.2 (a megfigyelő fázis (b) lépcsője) |
| MIP-GIT-24 | MUST | Hosztolt giten az `observe` → `enforce` váltás tulajdonosi aláírású konfiguráció-változás. | a terv §13 P3, §13.2 (a megfigyelő fázis mérése után) |
| MIP-GIT-25 | MUST | A kibocsátó az ellenjegyzés kiadásakor maga kéri le a refet, a receiptbe írt OID `issuer_verified` jelölést kap (az ellenjegyzés `issuer_verified` mezőjében, a mezőút-tömbben, 2.1, MIP-VER-23; MIP-DEF-18), a párosítás a kibocsátó saját lekérése a ref first-parent láncán (a PR fej-commitja nem a védett ág tagja), ez szerverállítás, és a szerver kompromittálása ellen nem véd. | a terv §6.6; „megbízható erőforrás-szerver”: MIP-DEF-18 |
| MIP-GIT-26 | MUST | Az `enforcement` mező értéke a MIP-OBJ-23 enumjából: `server_hook`, `required_check_post`, `broker`, `db_adapter` vagy `observe`. | a terv §6.6 |
| MIP-GIT-27 | MUST | Hosztolt giten (enforce csak merge queue-val, MIP-GIT-17) a MIP-PROTO-42 aktiválási bizonyíték (COSE_Sign1, -19 vagy -9) base64-ben, legfeljebb 4 KiB hosszon a PR fej-commitjának `Permit-Proof:` trailerében áll (git-interpret-trailers: a kulcs ASCII alfanumerikus karakterekből és kötőjelből áll, utána kettőspont, a trailer-blokk előtt üres sor), a tuple nonce-mezője `parent_oid ‖ tree_oid` (a két nyers 20 bájtos OID összefűzése, 2.2 kivételei) (a fej-commit saját OID-ja a trailer miatt nem lehet a tuple-ben), a required check a bizonyítékot ellenőrzi, és trailer nélkül vagy hibás trailerrel a check bukik; a Permitet a végrehajtó kéri a PR előtt a saját SPIFFE ID-jén (a mandátum `scope.workloads`-a a végrehajtó és a hosztolt check ID-ját is tartalmazza, MIP-DEF-21), a trailereket a PR fej-commitjába ő írja, és a check csak ellenőriz. | TL; a terv §6.6; git-interpret-trailers 2.56.0 („The key consists of ASCII alphanumeric characters and hyphens (-).”, mérve 2026-11-08); az aláírt-commit követelmény kikerült |
| MIP-GIT-28 | MUST | A leltár minden fogyasztás előtt újraolvas, a változásészlelés forrása a GET /repos/{o}/{r}/rulesets/{id}/history végpont (a leltár-App Administration write jogával) és a `repository_ruleset.*` események, az utolsó leltár óta történt `repository_ruleset.*` vagy `protected_branch.*` esemény mellett a leltár `unknown` az újraolvasásig (nem-`clean` fogyasztáskori leltár mellett a receipt `enforcement: observe`, és `ENFORCE_ACTIVE` kizárólag clean/clean mellett áll, MIP-OBJ-23, MIP-OBJ-41), és bármely ruleset-mutáció, amelynek actor-ja a kibocsátó-App vagy a leltár-App telepítése, a leltárat `tainted`-dé teszi (az észlelés forrása a MÁSIK App history-diffje): enforce nincs, a célra új Permit nem adható, és a tulajdonos aláírt újraattesztálása nélkül nem áll vissza; a `tainted` elsődleges forrása a kibocsátó saját, a leltártól független App-telepítésének (kibocsátó-App: Administration (repository, write), csak olvasásra használva, külön kulccsal, és az örökölt szervezeti rulesetek history-jához Administration (organization, write), szintén csak olvasásra) egymást követő ruleset-pillanatképeinek diffje a `bypass_actors`-szal együtt, a leltár-App history-olvasása kiegészítő, a leltár-App és a kibocsátó-App egymás ellenőre, egyikük által be nem jelentett eltérés `tainted`, a kibocsátó-App a MIP-GIT-18 írólistát is diffeli (collaboratorok: GET /repos/{o}/{r}/collaborators, Metadata read; deploy keyek: GET /repos/{o}/{r}/keys, Administration read; `contents: write` Appok: GET /orgs/{org}/installations, Administration (organization) read; csapatok: GET /repos/{owner}/{repo}/teams, Repository Administration read), és az eltérés `tainted`, bármelyikük kiesése mellett a leltár `unknown`, a webhook csak másodlagos, és a kézbesítési hiba a leltáron nem lazít. | TL; docs.github.com REST ruleset history, repository_ruleset webhook; permissions-required-for-github-apps: GET /repos/{owner}/{repo}/keys Administration read, GET /repos/{owner}/{repo}/collaborators Metadata read, GET /orgs/{org}/installations Administration (organization) read (mérve 2026-11-08); a history `actor`-a App-telepítésnél (`type: Integration`, `id`: app_id) és a webhook `sender`-e (`<slug>[bot]`); csak a mock GitHubon mérve (2026-11-13), az élő mérés a telepítés után |
| MIP-GIT-29 | MUST | A kibocsátó post-merge egyeztetést végez: a védett ág minden új commitjához receipt tartozik, a párosítási kulcs a commit OID (a receipt `new_tip_oid`-ja; observe receiptnél, ahol a `new_tip_oid` null, a kibocsátó saját lekérése: a first-parent láncon a Permit aktiválásakor mért `parent_oid`-ra épülő, `tree_oid`-fájú commit, MIP-GIT-25) a first-parent láncon: az utolsó egyeztetett fejtől a headig a first-parent lánc minden tagja receiptes commit, minden más commit egy receiptes merge második szülőjének őse, és ami egyik sem, az receipt nélküli; a compare API lapozási paraméter (`per_page`, `page`) nélkül legfeljebb 250 commitot ad, ezért `per_page`/`page` lapozással olvasandó (a dokumentált út nagy összehasonlításra), és ha a `total_commits` nagyobb a visszaadottnál, a Commit List API-n (`sha=head`) visszafelé az utolsó egyeztetett fejig, a policy korlátjáig, afölött `unknown`, és az `unknown` eredmény nem igazolt intervallum (riasztás, a cél `observe`, új Permit nem adható); az elsődleges forrás a compare API (`base…head`, teljes lapozással) a két egyeztetés közti commitokra, a kibocsátó saját identitásával, a védett ágon a force push és a törlés ruleset-tiltása mellett (MIP-GIT-18 `non_fast_forward` és `deletion`; ezek hiányában a cél `observe`, MIP-DIV-10); GitHub Enterprise Cloud szervezeten kiegészítő forrás a GET /orgs/{org}/audit-log (`include=git`), amelyet a leltár-App installation access tokennel, "Administration" organization permissions (read) joggal olvas (a szervezeti tulajdonosi feltétel a felhasználói tokenre szól; a GET /enterprises/{enterprise}/audit-log nem alkalmazható, mert csak OAuth app tokennel vagy klasszikus PAT-tal hívható), más szervezeten audit log nincs, és ott a forrás a compare API teljes lapozással és a `non_fast_forward` és `deletion` ruleset-tiltás, a `push` webhook másodlagos, az egyeztetés számítását a kibocsátó végzi; ha a ruleset-history két egyeztetés között a `non_fast_forward` vagy a `deletion` kikapcsolt állapotát, vagy a ruleset `disabled` állapotát mutatja, az intervallum nem igazolt: riasztás, a cél `observe`; receipt nélküli commit mellett a tulajdonosnak riasztás megy, és a célra nem adható új Permit és nem élesíthető, amíg a commit utólagos, emberi jóváhagyású receiptet nem kap (a kibocsátó által párosított receipt, amelynek Permitje `approvals_satisfied`), vagy vissza nem vonják (a commit a védett ág tipjéről nem érhető el); más feloldás nincs. | TL; a terv §6.6; GitHub REST compare API („the returned list is limited to 250 commits” lapozás nélkül; `total_commits` a válaszban); GHEC REST: GET /orgs/{org}/audit-log — „GitHub App installation access tokens”, „"Administration" organization permissions (read)”; GET /enterprises/{enterprise}/audit-log — „To use this API, you must use an OAuth app token or a personal access token (classic).” (mérve 2026-11-08); GitHub REST „Compare two commits” (https://docs.github.com/en/rest/commits/commits#compare-two-commits): „When calling this endpoint without any paging parameter (per_page or page), the returned list is limited to 250 commits, and the last commit in the list is the most recent of the entire comparison.”, „To process a response with a large number of commits, use a query parameter (per_page or page) to paginate the results.”; a „List commits on a pull request” végpontnál (https://docs.github.com/en/rest/pulls/pulls#list-commits-on-a-pull-request): „Lists a maximum of 250 commits for a pull request. To receive a complete commit list for pull requests with more than 250 commits, use the List commits endpoint.” (mérve 2026-11-08); a lapozott compare `total_commits`-nál rövidebb válasza (MIP-CONF-628); csak a mock GitHubon mérve (2026-11-13), az élő mérés a telepítés után |

Implementációs megjegyzés (nem szabály; 1.2ap U-108): a hook-folyamat a szerver hosszan futó hook-szolgáltatásával helyi csatornán beszél; a csatorna jogosultsága telepítési feltétel.

## 7. MCP — MCP és HTTP broker

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-MCP-1 | MUST | Minden hálózati hatás a brokeren át megy, és a titkot a broker helyettesíti be. | a terv §4.5 |
| MIP-MCP-2 | MUST NOT | Egyik hálózati réteg (HTTP-kliens, proxy, SDK, broker) sem küld automatikusan újra. | TL |
| MIP-MCP-3 | MUST | Ahol a szolgáltató idempotencia-kulcsot fogad, a kulcs értéke `hex(SHA-256(prefix ‖ package_digest ‖ binding_index))`, ahol a prefix a MIP-WIRE-13 szerinti saját domén-prefix UTF-8 bájtjai, a `package_digest` nyers 32 bájt, a `binding_index` 4 bájtos big-endian egész (a csomag kötéslistájának indexe, MIP-PROTO-13), a hex csak a kimeneten áll, HTTP-n a kulcs az `Idempotency-Key` fejlécben utazik, ugyanarra a kötésre kiadott minden Permit ugyanazt a kulcsot adja, és a kulcs a szolgáltató dokumentált dedup-ablakáig él (ez az egyeztetési ablak), amelyet a policy nevez. A dedup-ablak a policy `dedup_window` értéke (egész másodperc), amely minden szolgáltatóra áll; a szolgáltató dokumentált értéke a policy-szerző forrása, a verzió vagy dátum a policy `note` mezőjében. | TL; draft-ietf-httpapi-idempotency-key-header-08 (2026-10-22; UUID-ajánlás, a 64 hex karakteres érték ettől eltér, de a Stripe 255 karakteres korlátján belül van); dedup-ablak példa: Stripe ≥ 24 óra (mérve 2026-11-08) |
| MIP-MCP-4 | MUST | A tool-séma hatás-annotációi (például `readOnlyHint`) csak bemenetek, a besorolás a policy három táblájából jön. | a terv §4.3; TL |
| MIP-MCP-5 | MUST | Elveszett válasz után `outcome: UNCERTAIN`, `state: RECONCILING`, és újrapróbálás előtt egyeztetés jön. | TL; a terv §6.6 |
| MIP-MCP-6 | MUST | Visszatartott kérésre HTTP-n 202 Accepted, `Effect-Held: <id>` fejléc és `{held: true, id, effect_after: "stage_commit", body_available: false}` a válasz, MCP-n egy JSON-RPC result explicit `held` jelöléssel. A visszatartott MCP-válasz `result` {`held` true, `id`, `effect_after`, `body_available` false}. | a terv §6.2; MCP-specifikáció 2026-07-28 (JSON-RPC `tools/call`, a `params` mezői `name` és `arguments`) (mérve 2026-11-08) |
| MIP-MCP-7 | MUST NOT | A visszatartott írás nem ad vissza kitalált tartalmat, árnyékállapotot vagy helyőrző azonosítót. | a terv §6.2 |
| MIP-MCP-8 | MUST | Ami a három táblában nincs, metódustól függetlenül visszatartva. | a terv §4.3 |
| MIP-MCP-9 | MUST | Minden névfeloldás a közvetítőn, csak allowlistes hostra történik, átirányítás nem követhető, és a kapcsolat a validált IP-hez kötött. | a terv §4.3 |
| MIP-MCP-10 | MUST | A `Set-Cookie`, a deklarált titok-fejlécek és a `secret: true` mezők handle-lé válnak. | a terv §4.3 |
| MIP-MCP-11 | MUST NOT | Az `inference_allowlist` hosztján fájl-feltöltés, vector store, batch, finomhangolás és `store: true` nem engedélyezett. | a terv §4.4 |
| MIP-MCP-12 | MUST | Minden inference-hívás bájtszáma és hashe naplózódik, és a receiptbe összesítve kerül. A hívásonkénti bájtszám és hash a broker naplójában áll; a receipt `inference_egress_summary`-je {`allowed`, `blocked`, `allowlist_digest`}. | a terv §4.4 |
| MIP-MCP-13 | MUST | A broker a behelyettesítés előtt ellenőrzi a Permit aláírását, aud-ját, jti-jét, digestjét és a MIP-PROTO-42 aktiválási bizonyítékot. | a terv §4.5 |
| MIP-MCP-14 | MUST NOT | Handle fájlba vagy gitbe nem helyettesíthető. | a terv §4.5 |
| MIP-MCP-15 | MUST | Olvasásnál is rögzített URL-sablon és sémaszerinti paraméter-ellenőrzés áll, szabad szöveges string csak név szerint megnyitott mezőben, hosszkorláttal. | a terv §4.3 |
| MIP-MCP-16 | MUST | HTTP-n „változatlan cél” csak `atomic_on_write` célnál állítható, máshol tartós outbox, egyszeri kiküldés és szolgáltatói visszaolvasás van. | a terv §6.6 |
| MIP-MCP-17 | MUST | A megkerülési próba külön, az élessel azonos plafon-profilú példányban, példányhoz kötött próba-tokennel fut, és a csali elérése az éles írásokat felfüggeszti. | a terv §4.11 |
| MIP-MCP-18 | MUST | CI-futás titokkal csak a CI saját, a Permitbe kötött OIDC-tokenjével indulhat. | a terv §15a |
| MIP-MCP-19 | SHOULD | A broker Permithez kötött, a csomag hatókörére szűkített, rövid életű credentialt kér, és ahol a cél ezt nem adja, az útlevél tartós titkot nevez meg. | a terv §4.5 |
| MIP-MCP-20 | MUST | Az inference-hívás csak a policy allowlistje szerinti szolgáltatóra, régióra, modellre, metódusra és útvonal-sablonra, a deklarált bájtkereten belül mehet ki, különben visszatartva. | a terv §4.4; TL |
| MIP-MCP-21 | MUST | A próba-token a saját típusát hordozza, és az éles végrehajtó próba-tokent nem fogad el. | a terv §4.11; TL |

## 8. DB

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-DB-1 | MUST | A DB-cél PostgreSQL (a DB-szabályok függvényei és paraméterei erre szólnak); a (b′) út előfeltétele az azonos szerepkör és session-beállítás a próba-forráson és élesben, a tranzakciós környezet, és a zárolt vagy verziózott alapállapot. A próba-forrás azonos a MIP-DB-13 klónjával: külön adatbázis azonos szerepkörrel; tranzakciós környezet nélkül nincs írás (MIP-DB-2). | TL; a terv §4.6; 1.2aq U-134 |
| MIP-DB-2 | MUST | Ha a (b′) előfeltételei nem adottak, az út nem támogatott, automatikusan (c) lesz, és a receipt `proves: request`; a (c) út is csak nyitott tranzakcióban ír, a listán kívüli tábla érintése ott is `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-40), és tranzakción kívüli környezetben nincs írás (E_DB_NO_TRANSACTION). | a terv §4.6; 1.2aq U-128 |
| MIP-DB-3 | MUST | A végrehajtó a tranzakció tulajdonosa (saját session, nem pool vagy proxy mögött). A pooler felismerése: a startup BackendKeyData pid-je és két egymást követő `pg_backend_pid()` egyezik (a tranzakció-módú pooler így látszik; a session-módú pooler a MIP-DB-16 szerint). | a terv §4.6; 1.2aq U-130 |
| MIP-DB-4 | MUST | A jóváhagyott SQL nyitott tranzakcióban fut, a végrehajtó a sor-diffet RETURNING-gal vagy tranzakción belüli visszaolvasással a generált oszlopok nélkül összeveti, és csak egyezéskor commitol, különben rollback és `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-26). A visszaolvasás a jóváhagyott táblák teljes tartalmára szól (a generált oszlopok nélkül), és a diff táblánként a törölt és a beszúrt sorok rendezett multihalmaza. | a terv §4.6; 1.2aq U-131 |
| MIP-DB-5 | MUST | Az izolációs szint SERIALIZABLE, vagy sor-zár: a jóváhagyott alapsorok explicit `SELECT … FOR UPDATE`-je; a verziózott alapállapot (verzió-oszlopos CAS, MIP-DB-1) önmagában nem sor-zár. | a terv §4.6; 1.2aq U-129 |
| MIP-DB-6 | MUST | Csak determinisztikusként deklarált DML futhat, DDL nélkül, külön `EXECUTE` jog nélküli szerepkörrel és `statement_timeout`-tal. Az `EXECUTE` jog nélküli szerepkörnek egyetlen nem rendszer-séma (nem `pg_catalog`, `information_schema`, `pg_*`) rutinján sincs EXECUTE-joga (függvény és eljárás, a `public`-ba telepített extension-függvényekkel együtt; `has_function_privilege` szerint). | a terv §4.6; 1.2aq U-125 |
| MIP-DB-7 | MUST NOT | Tiltott: `now()` és családja (`current_timestamp`, `current_time`, `current_date`, `localtimestamp`, `localtime`, `statement_timestamp()`, `transaction_timestamp()`, `clock_timestamp()`, `timeofday()`), `random()`, `gen_random_uuid()`, `uuidv4()`, `uuidv7()`, `uuid_generate_v4()`, `pg_notify`, `dblink`, `COPY … PROGRAM`, adatmódosító CTE, `FOR UPDATE SKIP LOCKED`, volatilis függvény subquery-ben, minden nem deklarált mellékhatású vagy volatilis függvény (a MIP-DB-10 szerint deklarált szekvencia-fogyasztás, `nextval`, kivétel), trigger, `ON CONFLICT`, `MERGE`, tárolt eljárás, RLS és session-változó. Túlterhelt függvénynév mellett bármely volatilis vagy eljárás-változat (`pg_proc.provolatile = v`, `prokind = p`) tilt. | a terv §4.6; PostgreSQL 18 (mérve 2026-11-09): https://www.postgresql.org/docs/current/functions-uuid.html (9.14): „gen_random_uuid ( ) → uuid uuidv4 ( ) → uuid Generates a version 4 (random) UUID”, „uuidv7 ( [ shift interval ] ) → uuid Generates a version 7 (time-ordered) UUID.”, „The uuid-ossp module provides additional functions that implement other standard algorithms for generating UUIDs.”; https://www.postgresql.org/docs/current/uuid-ossp.html (F.49): „uuid_generate_v4 () → uuid Generates a version 4 UUID, which is derived entirely from random numbers.”; 1.2aq U-126, U-127 |
| MIP-DB-8 | MUST | A conformance-lépés a katalógusból dönt, legalább ezekkel az oszlopokkal: `pg_proc.provolatile`, `pg_proc.prokind`, `pg_attrdef.adbin`, `pg_trigger.tgfoid`, `pg_class.relrowsecurity`, `pg_policy`, `pg_sequence`, `pg_index.indisunique`. | TL; a terv §4.6; PostgreSQL 18 (mérve 2026-11-09): https://www.postgresql.org/docs/current/catalog-pg-proc.html (52.39): „provolatile char provolatile tells whether the function's result depends only on its input arguments, or is affected by outside factors.”, „prokind char f for a normal function, p for a procedure, a for an aggregate function, or w for a window function”; https://www.postgresql.org/docs/current/catalog-pg-attrdef.html (52.6): „adbin pg_node_tree The column default or generation expression”; https://www.postgresql.org/docs/current/catalog-pg-trigger.html (52.58): „tgfoid oid (references pg_proc.oid) The function to be called”; https://www.postgresql.org/docs/current/catalog-pg-class.html (52.11): „relrowsecurity bool True if table has row-level security enabled”; https://www.postgresql.org/docs/current/catalog-pg-policy.html (52.38): „The catalog pg_policy stores row-level security policies for tables.”; https://www.postgresql.org/docs/current/catalog-pg-sequence.html (52.47): „The catalog pg_sequence contains information about sequences.”; https://www.postgresql.org/docs/current/catalog-pg-index.html (52.26): „indisunique bool If true, this is a unique index” |
| MIP-DB-9 | MUST | Az útlevél „determinisztikus” címkéje ígéret, és a futás közbeni összevetés ettől függetlenül kötelező. | TL; a terv §4.6 |
| MIP-DB-10 | MUST | A szekvencia-fogyasztás a csomagban deklarált, jóváhagyott mellékhatás, és a receipthez a csomagon át kötött: a deklarált szekvencia a kötés anyagában áll, amelyet a receipt `package_digest`-je köt, és a próbán mért, nem deklarált fogyasztás mellett a csomag nem SEALED. | a terv §4.6; 1.2aq U-133 |
| MIP-DB-11 | MUST | Az összevetett diff a teljes tranzakciós hatás minden érintett táblára, a kaszkádokkal együtt. Az érintett táblák a tranzakció tényleges írásaiból: a `pg_stat_xact_user_tables` számlálóinak (`n_tup_ins + n_tup_upd + n_tup_del`) a BEGIN után felvett alaphoz mért növekménye (a nézet a korábbi, ki nem írt tranzakciók számait is mutathatja). | a terv §4.6; 1.2aq U-124 |
| MIP-DB-12 | MUST | A (b′) `proves: resource_transition`-t csak akkor ad, ha a DB-szerver megbízható (a MIP-DEF-18 szerinti aláírt állítással) és a szállítási identitás a MIP-DB-15 szerint ellenőrzött; mindkettő kell, különben `proves: request` (ez a nem megbízható ág csak pinelt, aláírt állítás nélküli szerverre áll, pin nélküli szerverre írás nincs), és az `outcome` a megfigyelés (MIP-OBJ-39). PostgreSQL-célon MIP-DEF-18 forrás nélkül a plafon `request`; a MIP-CONF-108 `pending`, amíg a DB-célon a megbízható állítás forrása nincs rögzítve. | a terv §15; „megbízható erőforrás-szerver”: MIP-DEF-18; 1.2aq U-137 |
| MIP-DB-13 | MUST | Az INSERT logikai szándék a generált oszlopok nélkül, és a klónon kapott generált értékek nem kerülnek a csomagba. Generált oszlop: a GENERATED (`attgenerated`) és az IDENTITY (`attidentity`) oszlop; a `nextval` alapértékű (serial) oszlop szekvencia-fogyasztás (MIP-DB-10). | a terv §4.6; 1.2aq U-132 |
| MIP-DB-14 | MUST | A DB-adapter a fogyasztás előtt a MIP-PROTO-42 aktiválási bizonyítékot ellenőrzi, és idegen `cnf`-kulcs mellett nem fogyaszt. Idegen `cnf`-kulcsnál a kód E_EVIDENCE_CNF. | TL; 1.2aq U-156 |
| MIP-DB-15 | MUST | A DB-adapter a szerverhez TLS-sel csatlakozik: SSLRequest, a szerver pontosan egybájtos `S` válaszára TLS (legalább TLS 1.2, renegotiation nélkül; `N`, más vagy több bájtos válasz mellett nincs kapcsolat), `sslmode=verify-full` szerint (tanúsítványlánc a telepítési CA-ra és hosztnév), és a szerver SPKI-jának SHA-256-ja a kibocsátó policy-jának `db_servers` bejegyzésében rögzített pin ({`dsn_hash`, `spki_sha256`, `ca_digest` opcionális}; az SPKI-pin kötelező, a `ca_digest` a telepítési CA-tanúsítvány DER-jének 2.2 `input`-digestje); a végrehajtó telepítési konfigurációja a pint legfeljebb ugyanígy tükrözi; eltérésnél (E_DB_PIN_MISMATCH), pin nélküli szervernél (E_DB_UNPINNED) és bármely TLS-eltérésnél (E_DB_TRANSPORT) a kapcsolat a startup előtt megszakad, és nincs írás; ez a szállítási identitás, a megbízhatóság (MIP-DEF-18 aláírt állítás) ettől független, és a `proves: resource_transition`-höz mindkettő kell (MIP-DB-12). | TL; MIP-DEF-18; PostgreSQL libpq sslmode (mérve 2026-11-08); 1.2aq U-135, U-136, U-138, U-139, U-156 |
| MIP-DB-16 | MUST | A session-módú pooler (amely a pid-egyezést megtartja) mögötti DB-cél nem támogatott; ez telepítési kötelezettség, a MIP-DB-3 mérése a tranzakció-módú poolert fogja. | TL; telepítési kötelezettség (1.2aq U-130) |

## 9. UI — interaktív és böngésző

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-UI-1 | MUST | Interaktív módban automatikus Permitet (a receiptben `decision: auto`) csak a mandátumban név szerint rögzített, idempotens, `reversibility: exact` és F2 fordítóval renderelhető minta kap, és F1-re eső minta emberi jóváhagyást kér. | a terv §11 |
| MIP-UI-2 | MUST | Minden interaktív kérés külön kötés, külön Permit és külön receipt, a `proves` a proves–outcome tábla (MIP-VER-16) szerint (megbízható atomi célon `proves: resource_transition`, nem megbízható atomi célon `proves: request`), az `outcome` a megfigyelt érték (MIP-OBJ-39), mintánkénti és feladatonkénti darab- és időkerettel, az idempotencia-kulcs a consume store-ban. | a terv §11 |
| MIP-UI-3 | MUST NOT | Böngészős ügynöknél fizetés, állapotot létrehozó űrlap, feltöltés és bejelentkezés nem kap automatikus Permitet. | TL |
| MIP-UI-4 | MUST | Komment csak név szerinti mandátummal mehet ki, és a receipt `outcome`-ja a proves–outcome tábla (MIP-VER-16) szerint áll (MIP-UI-2). A „név szerinti mandátum” a mandátum `scope.auto_permit_allowlist` bejegyzése. | TL |
| MIP-UI-5 | MUST | Fizetés `native_stage` esetén két csomag, két Permittel, köztük szakaszhatárral, különben nem támogatott. | TL |
| MIP-UI-6 | MAY | Az implementáció szinkron-várakozó held változatot adhat, amely a döntésig tartja a kérést. | TL |
| MIP-UI-7 | MUST NOT | A szinkron-várakozó held változat nem ad kitalált tartalmat. | TL; a terv §6.2 |
| MIP-UI-8 | MUST | Állapotmódosító láncra csomag kötelező. | a terv §11 |

## 10. SOLO

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-SOLO-1 | MUST | Az attesztációs engedőlista (lent) a tulajdonosi visszavonási objektum (MIP-OBJ-27) autentikátorára profiltól függetlenül áll; szóló profilban a kétszemélyes szabály helyettesítője egy hardveres biztonsági kulcs külön PIN-nel (a CTAP2 clientPIN vagy beépített felhasználó-ellenőrzés, amelyet az assertion UV-bitje igazol, MIP-SOLO-10), amelynek regisztrációja `direct` vagy `enterprise` attestation conveyance-szel történik, az attesztációs formátum kizárólag `packed` (CTAP2; engedőlista), a típus (FIDO Registry §3.7, MDS3 típusnevek) `basic_full` vagy `attca`, ami a WebAuthn L3 §6.5.3 Basic, illetve AttCA típusa, minden más formátum (köztük a `fido-u2f`, amelynek assertionjében az UV-bit mindig 0, az `apple`, az `android-key`, az `android-safetynet`, a `tpm`, a `none` és a `compound`) elutasítva, az `anonca` (WebAuthn §6.5.3 AnonCA) kizárva, a `basic_surrogate` és a `none` elutasítva, az `ecdaa` nem támogatott, az attesztációs lánc gyökere a FIDO MDS3 BLOB `attestationRootCertificates` mezőjéből jön, az AAGUID csak ellenőrzött attesztációval számít, a `key_class` a regisztrációkor, a tulajdonos által aláírt mandátum (MIP-DEF-21) credential-bejegyzésében rögzül (MIP-OBJ-19), és az assertion a `credential_id`-n át erre a bejegyzésre mutat. | TL; a terv §5 (Mandátum); WebAuthn L3 (2026-08-25) §8.4 (android-key: Basic), §8.8 (apple: Anonymization CA, Apple-eszközök); IANA WebAuthn attestation statement format registry; FIDO Registry of Predefined Values v2.2-ps-20220523 URL (a törzs v2.1-ps-20220523-ként azonosítja magát) §3.7; FIDO MDS3 (https://mds3.fidoalliance.org/, havi frissítés) (mérve 2026-11-08); WebAuthn L3 W3C Recommendation 2026-08-25 (https://www.w3.org/TR/webauthn-3/) §8.4: „When the authenticator in question is a platform authenticator on the Android "N" or later platform, the attestation statement is based on the Android key attestation.”, „Attestation statement format identifier android-key Attestation types supported Basic”; §8.5: „When the authenticator is a platform authenticator on certain Android platforms, the attestation statement may be based on the SafetyNet API.”, „Attestation types supported Basic”; §8.8: „This attestation statement format is exclusively used by Apple for certain types of Apple devices that support WebAuthn.”, „Attestation types supported Anonymization CA” (mérve 2026-11-08); §8.2: „Attestation statement format identifier packed Attestation types supported Basic, Self, AttCA”; §8.3: „This attestation statement format is generally used by authenticators that use a Trusted Platform Module as their cryptographic engine.”, „Attestation statement format identifier tpm Attestation types supported AttCA”; §8.6: „Attestation statement format identifier fido-u2f Attestation types supported Basic, AttCA”; §8.9: „Attestation statement format identifier compound Attestation types supported Any.” (https://www.w3.org/TR/webauthn-3/, mérve 2026-11-08); https://www.w3.org/TR/webauthn-3/ (W3C Recommendation, 25 August 2026, mérve 2026-11-09): §6.1.2 FIDO U2F Signature Format Compatibility: „In this authenticator data structure, the rpIdHash is the FIDO U2F application parameter, all flags except UP are always zero, and the attestedCredentialData and extensions are never present.”; §6.5.3 Attestation Types: „Basic Attestation (Basic)”, „Attestation CA (AttCA)”, „Anonymization CA (AnonCA)” |
| MIP-SOLO-2 | MUST NOT | A helyettesítő kulcs nem lehet azon a gépen, amelyen az ügynök vagy a végrehajtó fut; ez telepítési kötelezettség, mérése nem CONF-sor. | TL; telepítési kötelezettség (1.2aq U-165) |
| MIP-SOLO-3 | MUST NOT | Szóló profilban mentésre jogosult (authenticator data BE bit, bit 3 = 1, azaz szinkronizálható) credential assertionje nem fogadható el. | TL; WebAuthn L3, https://www.w3.org/TR/webauthn-3/ §6.1 Authenticator Data (mérve 2026-11-10): „Bit 3: Backup Eligibility (BE). 1 means the public key credential source is backup eligible.”, „Bit 4: Backup State (BS). 1 means the public key credential source is currently backed up.” (a BS a jelenlegi mentési állapot, a BE a mentésre jogosultság) |
| MIP-SOLO-4 | MUST | A második eszköz maga rendereli az összefoglalót (csomag-hash és F-diff), és az aláírás ezt a renderelést köti. | TL; a terv §4.9 |
| MIP-SOLO-5 | MUST | A visszavonás és a break-glass szóló profilban időzárral, késleltetve lép életbe, és a break-glass 15 perce az időzár lejártától számít. | a terv §5 (Mandátum) |
| MIP-SOLO-6 | MUST | Szóló profilban mintavételes utóellenőrzés fut a policyban rögzített, legalább 1 %-os mintavételi aránnyal és 7 naponként legalább egy rekorddal, a tulajdonos végzi, és a rekordot a tulajdonosi aláírókulcs (MIP-DEF-21) írja alá; a rekord mezői: `iat` (6), `period_start` és `period_end` (a vizsgált időszak, uint, egész másodperc), `sampling_rate` (a policy `sampling_rate`-je, tizedes alakú tstr) és `samples` ([{`package_digest` bstr, `receipt_core_digest` bstr, `result` tstr ∈ {`consistent`, `inconsistent`}}]). | a terv §5, §13.2 |
| MIP-SOLO-7 | MUST | A sablon előre aláírt folytatási mandátumot tartalmaz, amelynek paramétere a PR száma. | a terv §5 (Mandátum), §13 P4 |
| MIP-SOLO-8 | MUST | A kivétel-tábla soraiban (kulcs-ceremónia, négy szem, M-of-N, a break-glass két kulcsa) a helyettesítő a második hardverkulcs, az időzár és a mintavételes utóellenőrzés, és a receipt a szóló profilt és a használt helyettesítőt a `solo` mezőben ({`profile`: `solo`, `substitutes` ⊆ {`second_hardware_key`, `timelock`, `sampling`}, `credential_id`}, 2.1) megnevezi, amelyet a verifier az 5.1 kimenet `solo` mezőjébe tesz; a profil (`team` \| `solo`) a kibocsátó telepítési adata, és a `solo` mező csak szóló profilban áll. A kibocsátó a leírót a `POST /v1/permit` 200-as válaszában, az aláírt Permiten kívül, opcionális, informatív `solo` mezőben adja (csak szóló profilban), és a végrehajtó onnan másolja a receiptbe; a `solo` nem verdikt-alap, forrása a kibocsátó telepítési konfigurációja, és a Permit sémája nem változik. | a terv §5 (Mandátum); 1.2aq U-149, U-164 |
| MIP-SOLO-9 | MUST | A jóváhagyó eszköz nem az ügynök munkamenete, a WebAuthn RP a jóváhagyó app saját domainje, és e-mailes OTP nincs. A kibocsátó az assertion `rpIdHash`-ét és a `clientDataJSON.origin`-t a jóváhagyó app telepítési RP-azonosítójához és originjéhez (`approval_origin`) méri; eltérésnél elutasít (E_RP_ID, E_ORIGIN). Szóló profilban az `approval_origin` kötelező telepítési adat (2.1, a kibocsátó telepítési adatai): hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN), és az ellenőrzést nem hagyja ki; csapat-profilban megadott `approval_origin` mellett ugyanígy mér, és a megadása SHOULD. A megadott érték `https://` origin (út és query nélkül), különben a kibocsátó nem indul (E_APPROVAL_ORIGIN). | a terv §5 (Mandátum, Jóváhagyás); 1.2aq U-147, U-166 |
| MIP-SOLO-10 | MUST | Szóló profilban az assertion authenticator data UV bitje (bit 2) = 1 (a `fido-u2f` formátumú autentikátor ezt nem adhatja, WebAuthn L3 §6.1.2, ezért nem regisztrálható, MIP-SOLO-1). | TL; WebAuthn L3 (mérve 2026-11-08) |
| MIP-SOLO-11 | MUST | A jóváhagyó app az ügynök munkamenetén kívül fut (külön eszköz vagy böngésző-profil, saját RP-domainnel), így az ügynök munkamenete az assertiont nem hozhatja létre; ez telepítési kötelezettség, mérése nem CONF-sor. | a terv §5 (Jóváhagyás); telepítési kötelezettség (1.2aq U-166) |

## 11. XLT — fordítók

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-XLT-1 | MUST | A fordító aláírt, determinisztikus, tiszta függvény: `render(package_slice) → {summary, sections, warnings, unrendered}`. | a terv §4.9 |
| MIP-XLT-2 | MUST | F2 nem üres `unrendered` mellett F1-re esik vissza, F1 nem üres `unrendered` mellett a csomag nem jóváhagyható, F1 csak emberi jóváhagyással írható alá, és F0 nem írható alá. Az F2 → F1 visszaesés csak megjelenítés; a visszaesett kötés `unrendered` elemei mellett a csomag nem jóváhagyható, és új, F1-ben teljesen renderelhető csomag kell. | a terv §4.9 |
| MIP-XLT-3 | MUST | `unrendered`-be kerül: oneOf discriminator nélkül, `additionalProperties: true`, hiányos mapping, rekurzív séma, nullable és hiányzó mező megkülönböztetése, base64-be ágyazott JSON, bináris törzs, kivéve ha a renderelt fájl hashe egyezik, és multipart törzs, kivéve ha minden része renderelt hash-egyezéssel bír (MIP-XLT-6). | TL |
| MIP-XLT-4 | MUST | Az F1 a oneOf választott ágát jelöli. | TL |
| MIP-XLT-5 | MUST | Az F1 a vezérlőkaraktereket escape-elve jeleníti meg. | TL |
| MIP-XLT-6 | MUST | Bináris body a renderelt fájl hashének egyezése nélkül F0 (nem írható alá); hash-egyezéssel F1, csak emberi jóváhagyással; multipart törzs részenként renderelt hash-egyezéssel F1, különben `unrendered`. | TL |
| MIP-XLT-7 | MUST | A mondat↔hunk fordító conformance-e strukturális ellenőrzés: minden mondat létező hunkra mutat, és minden hunkra mutat mondat. | TL |
| MIP-XLT-8 | MUST | A sémaregiszter pinnelt. | TL |
| MIP-XLT-9 | MUST | A fordító hashe a policyban vagy a mandátumban (MIP-DEF-21) áll, új fordító csak tulajdonosi aláírással (a MIP-DEF-21 aláírókulccsal) jön, és kockázati jelölést nem vehet el. A fordító hashe a ['effect-permit-xlt', fajta, verzió, F-osztály, a modul forrásának SHA-256-ja] tömb 2.2 `input`-digestje. | a terv §4.9 |
| MIP-XLT-10 | MUST | A készülék ugyanazzal a fordítóval a kanonikus bájtból újraszámolja a megjelenítést, és eltérésnél nincs assertion; a kibocsátó a Permit kiadásakor a jóváhagyói content `display_digest`-jét ugyanígy, a kanonikus bájtból újraszámolt megjelenítés hashével egyezteti (MIP-VER-28). A kibocsátó a megjelenítést a kötés anyagából számolja újra; az anyag forrása a kibocsátó konfigurált anyag-forrása (a Permit-kérés nem hordozza). | a terv §4.9 |
| MIP-XLT-11 | MUST | A megjelenítés első sora a TCB által számolt hatássugár, soha az ügynök szövege. | a terv §4.9, §15a |
| MIP-XLT-12 | MUST | Kötelező fordítók: fájl-diff, git, függőség-fordító, séma-vezérelt HTTP-API, SQL. | a terv §4.9 |
| MIP-XLT-13 | MUST NOT | Harmadik féltől származó fordító-kód (WASM) nem futhat. | a terv §4.9 |
| MIP-XLT-14 | MUST | Rejtett Unicode, bináris, óriásfájl, symlink, fájlmód, submodule és LFS a fájl-diffben láthatóan jelenik meg. | a terv §4.9 |

## 12. CONF — conformance

### 12.0 Szabályok

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-CONF-1 | MUST | A conformance-készlet a 12. szakasz minden pozitív, negatív, hibainjektálási, visszajátszási, interop- és mérés-ellenőrző tesztjét tartalmazza. | a terv §12, §15b |
| MIP-CONF-2 | MUST | Minden T-sorhoz (T1–T60, valamint a T21 és a T50 szóló változatához) legalább egy negatív, hibainjektálási vagy mérés-ellenőrző teszt tartozik. | a terv §15b; TL |
| MIP-CONF-3 | MUST | Minden MUST-szabályhoz legalább egy teszt tartozik, és a nyomkövetési tábla ezt soronként mutatja. | a terv §12 |
| MIP-CONF-4 | MUST | Az átvett EMILIA-esetek név és forrásfájl szerint szerepelnek, kód nélkül, és a saját implementáció a saját futtatójával ellenőrzi őket. | EM-térkép §2 |
| MIP-CONF-5 | MUST | A `{tool, args}` interop-vektor „nem CAID” címkét visel. | EM-térkép §2, §5(b); pozitív elég: címke-jelenlét a vektorfájlban, negatív bemenet nem értelmezhető |
| MIP-CONF-6 | MUST | A determinisztikus döntés-visszajátszás bájtra azonos döntést és hibakódot ad. | a terv §5 (szimulátor) |
| MIP-CONF-7 | MUST | A „cél végrehajtott, válasz elveszett” hibainjektálás minden adapteren lefut. | TL |
| MIP-CONF-8 | MUST | A harness-független elszigetelési készlet minden támogatott szinten és harnessen lefut, és egy átmenő eset a szint állítását érvényteleníti. | a terv §3.3 |
| MIP-CONF-9 | MUST | A 18. melléklet (hibakódok területenként) a referencia-implementáció `src/` hibakódjainak generált, nem normatív listája; a meta-teszt a mostani kóddal egyezteti, és eltérésnél bukik. A MIP-PROTO-8 zárt végpont-listája és a verdikt-nevek ettől változatlanok. | TL; 1.2aq U-153, U-154, U-155, U-157, U-158 |

Lefedettség (1.2ap U-81): egy teszt akkor fed egy CONF-sort, ha a címe a sor azonosítójával (vagy vesszővel elválasztott azonosító-listával) kezdődik, legfeljebb egy rövid „szó: ” előtaggal.

### 12.1 Pozitív vektorok

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-100 | pozitív | Érvényes Permit arany fájl minden kötelező mezővel, `alg` = -19 (Ed25519); a verifier és a végrehajtó elfogadja. | — | a terv §12 |
| MIP-CONF-101 | pozitív | Érvényes EffectPackage egy atomitási tartománnyal és só-egyedi mező-elkötelezésekkel; SEALED. | — | a terv §4.7 |
| MIP-CONF-102 | pozitív | Érvényes receipt végrehajtói aláírással, kibocsátói ellenjegyzéssel és horgonnyal; mindhárom aláírói kulcs (`executor`, `issuer`, `countersigner`) a 6. sor szerinti verdiktet kapja. | — | a terv §7 |
| MIP-CONF-103 | pozitív | A rögzített, parse előtti kéréskeret parse és JCS-újrakanonizálás után az `action_digest` preimage-ét adja; SEALED. | — | a terv §2.5 |
| MIP-CONF-104 | pozitív | A broker a deklarált transzformációt alkalmazza, a kimenő bájt újraszámolva egyezik; küldés, a wire_digest a receiptben. | — | a terv §2.5, §4.5 |
| MIP-CONF-105 | pozitív | CAID-vetület a rögzített mapping profile-lal: `tool`, `args`, `action_type`, `target`, a `method` az omitted_source_fields-ben; az action_digest bájtra változatlan. | — | EM-térkép §5(b) |
| MIP-CONF-106 | pozitív | Önüzemeltetett push érvényes Permittel és push optionben érkező aktiválási bizonyítékkal: a pre-receive elfogad és fogyaszt, a post-receive kimenete `state: COMMITTED`. | — | a terv §6.6 |
| MIP-CONF-107 | pozitív | Hosztolt PR: a required check a trailer jti-jét, a csomag-hasht és a fát a Permittel egyezőnek, a `Permit-Proof:` trailer aktiválási bizonyítékát érvényesnek találja; success. | — | a terv §6.6 |
| MIP-CONF-108 | pozitív | (b′): a tranzakción belüli sor-diff egyezik a jóváhagyottal; commit, `proves: resource_transition`. | — | a terv §4.6 |
| MIP-CONF-109 | pozitív | Szóló profil a második hardverkulccsal, időzárral; a receipt a szóló profilt és a helyettesítőt megnevezi. | — | a terv §5 |
| MIP-CONF-110 | pozitív | F2 fordító teljes sémán: az `unrendered` üres, az első sor a TCB által számolt hatássugár. | — | a terv §4.9 |
| MIP-CONF-111 | pozitív | RFC 3161 időbélyeg a köteg Merkle-gyökerén, RFC 9921 fejlécben, inclusion proof a receipthez csatolva; a kibocsátó a köteg-gyökér RFC 3161 horgonyát ellenőrzi; a verifier a receiptenkénti horgonyt (MIP-OBJ-28). | — | a terv §7 |
| MIP-CONF-112 | pozitív | A pillanatkép korán belüli, rajta még nem szereplő visszavonás mellett az élesítés átmegy; a vektor ezt átmenőként dokumentálja. | T53 | a terv §2.10, §12 |
| MIP-CONF-113 | pozitív | Interaktív mód: név szerinti, idempotens, `reversibility: exact`, F2-vel renderelhető minta kérésenkénti Permitet és receiptet kap, a `proves` a tábla szerint, az `outcome` a megfigyelt érték (MIP-OBJ-39). | — | a terv §11 |
| MIP-CONF-114 | pozitív | A proves–outcome tábla (MIP-VER-16) minden sorára egy receipt a sor plafonjával és a megfigyelt `outcome`-mal (köztük a (6) és a (7) sor: megbízható szerveren `proves: resource_transition`, nem megbízhatón `proves: request`, megfigyelt átmenetnél mindkettőn `outcome: TRANSITION_OBSERVED`); a verifier a sor plafonját és a két korlátot érvényesíti. | — | a terv §7 |
| MIP-CONF-115 | pozitív | A verifier hálózat nélkül, a kibocsátó és a tulajdonos pinelt aláírókulcsaival, aláírt kulcsregiszterrel, a mandátummal (MIP-DEF-21) és az ellenjegyzésben nevezett vagy annál újabb láncelemmel (a saját legújabbjával) ellenőrzi az arany receiptet; a kulcsállapot-ítélet megvan. | — | a terv §2.9, §7 |
| MIP-CONF-116 | pozitív | A JS és a Python referencia-verifier minden arany fájlon bájtra azonos kimenetet és verdiktet ad. | — | a terv §12, §13 P1 |
| MIP-CONF-202 | pozitív | Retired kulcs aláírása `retired_at` előtt, független horgonnyal; RETIRED_KEY_VALID_AT_ISSUE. | T17, T46 | a terv §7 |
| MIP-CONF-204 | pozitív | Aktív kulcs; a verdikt az aláírás és a Permit szerint. | — | a terv §7 |
| MIP-CONF-264 | pozitív | Fizetés `native_stage`-dzsel: két csomag, két Permit, szakaszhatár köztük. | — | TL |
| MIP-CONF-315 | pozitív | Transzparencia-napló beemelési bizonyítéka a köteg Merkle-gyökerére, RFC 9942 inclusion prooffal; a verifier elfogadja. | — | TL |
| MIP-CONF-333 | pozitív | Checkpoint nélküli receipt; érvényes, `log_completeness: unproven`. | T18 | TL |
| MIP-CONF-334 | pozitív | Regisztrált régi MIP-verziójú receipt; verziózott ellenőrzés, nem UNKNOWN_PROFILE_VERSION. | T49 | TL |
| MIP-CONF-399 | pozitív | A MIP-WIRE-8 bizonyított visszalépése után (`reason: wire_mismatch`) az újraaktiválás ugyanarra a csomag-hashre a Permit lejárata (`not_after` + `anchor_grace`) előtt is sikerül. | — | TL |
| MIP-CONF-401 | pozitív | Határidőn belüli kibocsátói idővel érvényes ellenjegyzés-objektum, az ellenőrzés a határidő után fut; teljes `proves`. | — | TL |
| MIP-CONF-402 | pozitív | Multipart törzs, minden része renderelt hash-egyezéssel; F1, nem `unrendered`. | — | TL |
| MIP-CONF-421 | pozitív | Kaszkádot érintő tranzakció, amelynek kaszkád-hatása egyezik a jóváhagyottal; commit. | — | TL |
| MIP-CONF-467 | pozitív | Nem horgonyzott receipt ellenjegyzése `countersign_time: self_asserted` jelzéssel; elfogadva a jelzéssel. | — | TL |
| MIP-CONF-470 | pozitív | Más okú, bizonyíték nélküli REJECTED rekord, a Permit `not_after` + `anchor_grace` utáni lejárata után új Permittel (új jti) ugyanarra a package_digest-re; elfogadva. | — | TL |
| MIP-CONF-473 | pozitív | `observe` (legfeljebb `proves: decision`) és `request` plafon együtt; a minimum `proves: decision`. | — | TL |
| MIP-CONF-480 | pozitív | Megfigyelt `outcome: APPROVED_REQUEST` a hozzá tartozó `proves`-szal; elfogadva. | — | TL |
| MIP-CONF-481 | pozitív | Megfigyelt `outcome: REQUEST_DISPATCHED` a hozzá tartozó `proves`-szal; elfogadva. | — | TL |
| MIP-CONF-482 | pozitív | Megfigyelt `outcome: UNCERTAIN` a hozzá tartozó `proves`-szal; elfogadva. | — | TL |
| MIP-CONF-483 | pozitív | Megfigyelt `outcome: TRANSITION_OBSERVED` megbízható szerveren `proves: resource_transition`-nal; elfogadva (a nem megbízható ág: MIP-CONF-489). | — | TL |
| MIP-CONF-484 | pozitív | Érvényes Permit `alg` = -9 (ESP256); elfogadva. | — | TL |
| MIP-CONF-489 | pozitív | Nem megbízható erőforrás-szerver, a végrehajtó a sikeres átmenetet megfigyelte; a receipt `outcome: TRANSITION_OBSERVED`, `proves: request`; elfogadva. | — | TL |
| MIP-CONF-498 | pozitív | Összeomlás a TPM2_NV_Extend (2) és a TPM2_NV_Increment (3) között: a számláló a fej értékén, a fejlánc a tárból újraszámolt `store_root`_k-val (C nélkül) számolt E_k, `in_flight` áll; a léptetés pótlása, majd a fej-attesztáció és az `in_flight` törlése feloldja, a fogyasztás folytatódik. | — | TL |
| MIP-CONF-505 | pozitív | A horgony ideje a `not_after` + `time_error_bound` után, de az `anchor_batch_max` köteg-ablakon belül; a receipt plafonja nem csökken. | — | TL |
| MIP-CONF-514 | pozitív | A broker és a DB-adapter jti-nként eltérő, friss, legalább 128 bites nonce-ot ad; a bizonyítékok elfogadva, a nonce-ok különböznek. | — | TL |
| MIP-CONF-517 | pozitív | A `merge_group` commit trailer nélkül, a bizonyíték a PR fej-commitjának `Permit-Proof:` trailerében, a merge-eredmény fája a Permit `tree_sha256`-ja; elfogadva. | — | TL |
| MIP-CONF-547 | pozitív | A required check ugyanarra a bizonyítékra a `pull_request`, a `merge_group` eseményen és egy újrafuttatáskor fut; egy fogyasztás, a többi idempotens olvasás. | — | TL |
| MIP-CONF-551 | pozitív | Átnevezett repó azonos `repository_id`-val (új `repository_full_name`); a `target_scope_hash` egyezik, elfogadva. | — | TL |
| MIP-CONF-563 | pozitív | Összeomlás a TPM2_NV_Increment (3) után: a fej-attesztáció hiányzik (b), vagy már megvan, de az `in_flight` áll (d); a hiányzó fej-attesztáció pótlása, majd az `in_flight` törlése feloldja. | — | TL |
| MIP-CONF-588 | pozitív | Offline ellenőrzés, a receipt mellé adott aláírt TSA-token mint `anchored` `as_of`; a türelmi ág él. | — | TL |
| MIP-CONF-589 | pozitív | GitHub Enterprise Cloud szervezet: a leltár-App installation access tokennel olvassa az audit logot (`include=git`), a force-pushsal eltüntetett, receipt nélküli commit `git.push` eseménye riasztást ad. | — | TL |
| MIP-CONF-609 | pozitív | MERGE merge-method mellett a PR commitjai egy receiptes merge második szülőjének ősei; nem jelzettek receipt nélküliként. | — | TL |
| MIP-CONF-612 | pozitív | Friss rekord a következő horgonyzás előtt; a receipt horgonyozatlan, legfeljebb `proves: request`, és nincs RECONCILING. | — | TL |
| MIP-CONF-624 | pozitív | Tiszta Permit, a fogyasztás előtt a leltár `tainted`; a receipt `inventory_state_at_consumption: tainted`, `enforcement: observe`, `OBSERVE_ONLY`, és nincs séma-hiba. | — | TL |
| MIP-CONF-626 | pozitív | Offline ellenőrzés; a használt pillanatkép a láncban az ellenjegyzésben nevezett vagy újabb, horgonya akár több TTL-lel a receipt horgonya után; a kulcsállapot értékelve. | — | TL |
| MIP-CONF-629 | pozitív | Sikertelen horgonyzás (a TSA nem elérhető); a MIP-PROTO-30 felfüggesztés áll, a receiptek horgonyozatlanok, plafon `proves: request`, és nincs RECONCILING. | — | TL |
| MIP-CONF-648 | pozitív | Horgonyzáskor a végrehajtó az utolsó horgony óta minden mutáció hármasát sorrendben benyújtja; az újraszámolt fejlánc egyezik a tanúsított E-vel, a gyökerek konzisztensek, nincs kompromittálás. | — | TL |
| MIP-CONF-653 | pozitív | Az olvasó (`pull_request`) check ismétlése ugyanarra a bizonyítékra, azonos futáson belül; a kibocsátó az első döntést adja vissza, nincs riasztás. | — | TL |
| MIP-CONF-658 | pozitív | TPM Reset és TPM Restart a fejlánc indexen TPMA_NV_CLEAR_STCLEAR = CLEAR és TPMA_NV_ORDERLY = CLEAR mellett; a TPMA_NV_WRITTEN SET marad, a lánc a korábbi E-ről folytatódik. | — | TL |
| MIP-CONF-663 | pozitív | Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, ATTEMPTED mutációnál: a számláló és a fejlánc az utolsó tanúsított fej értékén, `in_flight` áll; a TPM-en nincs teendő, hatás nem ment ki, a mutáció a (2) lépéstől folytatódik. | — | TL |
| MIP-CONF-665 | pozitív | Átmeneti aktiválási elutasítás (a leltár `unknown`); `activation_denied`, `retry: allowed`, a jti nem vonódik vissza, és a leltár tisztulása után az újrapróbálás sikerül. | — | TL |
| MIP-CONF-670 | pozitív | A Permit lejárt (`not_after` + `anchor_grace` után), a kötésen nincs ATTEMPTED vagy RECONCILING rekord, és a kibocsátói aktiválási nyilvántartásban a kötésre nincs aktivált, nem horgonyzott jti; új Permit ugyanarra a kötésre kiadva. | — | TL |
| MIP-CONF-673 | pozitív | A tartó jti-nek nincs rekordja, vagy REJECTED levele a kibocsátó által ellenőrzött bizonyítékot hordoz; az új jti ATTEMPTED-je ugyanarra a kötésre foglal, nincs `store_conflict`. | — | TL |
| MIP-CONF-676 | pozitív | A hosztolt merge group alapja elmozdult (új `parent_oid`); a fogyasztó check aktivál, ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, a kibocsátó a jti-t visszavonja, és az új `parent_oid`-ra kért új csomag Permitje kiadva (a régi kötés a REJECTED levél szabálya szerint foglalt). | — | TL |
| MIP-CONF-687 | pozitív | Failover más TPM-re: az új tárat a tulajdonos újraattesztálása regisztrálja, elődöt nevez, és az első gyökere konzisztens az előd utolsó horgonyzott gyökeréhez; fogadható, az előd horgonya utáni rekordok RECONCILING. | — | TL |
| MIP-CONF-690 | pozitív | A hosztolt check aláírt bukás-jelentése ATTEMPTED és REJECTED levél nélkül megérkezik; a kibocsátó visszavonja a jti-t, és a kötés a jelentést követő horgonyzás után szabad, ha az ATTEMPTED levelet nem mutat. | — | TL |
| MIP-CONF-703 | pozitív | `wire_mismatch` REJECTED levél a kibocsátó által ellenőrzött MIP-DEF-18 aláírt szolgáltatói válasz hashével; a kötés szabadul, új jti foglalhat. | — | TL |
| MIP-CONF-707 | pozitív | Friss tár a provisioning után (a számláló C_0-ra léptetve, a fejlánc a provisioning-konstanssal extendelve, mindkettő tanúsítva, a `counter_id` és a `chain_id` regisztrálva), az első mutáció; fogyasztható, nincs téves kompromittálás. | — | TL |
| MIP-CONF-711 | pozitív | `cas_conflict`, amelynél a kibocsátó saját lekérése (ősvizsgálattal) igazolja, hogy a `new_tip_oid` a refről nem érhető el, és az eredeti `parent_oid` előfeltétel már nem teljesülhet; a kötés szabadul. | — | TL |
| MIP-CONF-712 | pozitív | Hiteles bizonyíték nélküli REJECTED kötés; a tulajdonosi visszavonási objektum (MIP-OBJ-27) után a kötés szabad, új Permit kiadható (MIP-PROTO-13 (4), a MIP-DIV-18 ablakával). | — | TL |
| MIP-CONF-720 | pozitív | Elveszett tartalmú előd, amelynek a kibocsátói nyilvántartás szerint nem volt nyitott jti-je és élő Permitje; az új tár üres fával indulhat, az előd utolsó horgonyzott gyökere lezárt előzményként áll, és az első konzisztencia-bizonyítékot nem kell adnia (MIP-PROTO-44). | — | TL |
| MIP-CONF-739 | pozitív | Többkötéses csomag: az egyik kötés COMMITTED fej-levele a nyilvántartásban, a másik kötés a MIP-OBJ-26 szerinti bizonyítékkal szabad; a másik kötésre új Permit kiadható. | — | TL |
| MIP-CONF-760 | pozitív | `delete_committed_entry` olyan COMMITTED-bejegyzésre, amelynek forrás-levele utóbb kompromittáltnak minősített tárból való (`writer_epoch` visszavonva, MIP-PROTO-44), és az utód tárban a kötés-egyszeriségi rekord szabad; a bejegyzés törölve, új Permit kiadható (a MIP-CONF-759 pozitív párja). | — | TL |
| MIP-CONF-761 | pozitív | Nem atomi célon a szolgáltatói visszaolvasással (MIP-MCP-16) megfigyelt átmenet; `proves: request`, `outcome: TRANSITION_OBSERVED`, elfogadva (negatív pár: MIP-CONF-309). | — | TL |
| MIP-CONF-762 | pozitív | CAS-elutasított push (`state: REJECTED`, `reason: cas_conflict`) receiptje; `proves: request`, `outcome: REQUEST_DISPATCHED`, elfogadva. | — | TL |
| MIP-CONF-769 | pozitív | Érvényes, nem lejárt, a tulajdonos által pinelt aláírókulccsal aláírt mandátum (MIP-DEF-21), a Permit `mandate_digest`-je egyezik a végrehajtói oldali fogyasztási pont telepített mandátumával, a verifier mandátum-története szerint a receipt `as_of`-jában aktuális, és a `mandate_epoch`-ja az aktuális pillanatképé; a Permit elfogadva (a MIP-CONF-764–766 és 777–780 pozitív párja). | — | TL |
| MIP-CONF-772 | pozitív | A csomag mandátum- és policy-digestje egyezik az aktuális mandátuméval és policyéval; a Permit kiadva (a MIP-CONF-771 pozitív párja). | — | TL |
| MIP-CONF-775 | pozitív | Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, COMMITTED mutációnál: a hatás már megtörtént (MIP-PROTO-11), a kimenet az `in_flight` rekordban áll; a mutáció a (2) lépéstől folytatódik, a kimenet nem értékelődik újra, és a hatás nem ismétlődik. | — | TL |
| MIP-CONF-782 | pozitív | Összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, `store_conflict` REJECTED mutációnál: hatás nincs, a rekord REJECTED marad, a mutáció a (2) lépéstől folytatódik, a kimenet nem értékelődik újra (a MIP-CONF-775 párja). | — | TL |
| MIP-CONF-784 | pozitív | A mandátum a receipt horgonyzott (`anchored`) `as_of`-jában aktuális volt (a verifier mandátum-történetében az akkori legutolsó elem), azóta új verzió van; a receipt elfogadva (a MIP-CONF-778 pozitív párja). | — | TL |
| MIP-CONF-791 | pozitív | A post-receive kimenete hiányzott, a jti `state: RECONCILING`; a ref visszaolvasása frissült refet mutat, és a tár írójának feloldó mutációja COMMITTED-levelet ír, a receipt a MIP-GIT-4 úton (a MIP-CONF-790 pozitív párja). | — | TL |
| MIP-CONF-799 | pozitív | Teljes rekordú arany levél-vektor (conformance/vectors/consume-record.v1.leaves.json; öt rekord, a végső `store_root` a1b66f943bf1947e4ebb6b13d49954ac76de3d7c910b627b89888f7e70a45171; a fájl a forrás-MIP sha256-ját is hordozza, ezért a MIP a tartalmát nevezi, nem a fájl-hasht): a valódi kibocsátói rekordok (ATTEMPTED, COMMITTED, ATTEMPTED, REJECTED `wire_mismatch` a `wire_evidence_hash`-sel, CANARY_IMPORT) CBOR-ja, levelei (SHA-256(0x00 ‖ CBOR(rekord))), a sorszám szerinti gyökerek és a fejlánc a vektorral egyezik (a MIP-CONF-564 és -615 Merkle-szerkezeti vektorai mellett). | T30 | TL |
| MIP-CONF-810 | pozitív | Az első horgonyzott receipt TPM-tárból: RFC 3161 a receipt signature-mezőjén, `anchored` ellenjegyzés; a verifier exit 0, `proves: request`, `proves_ceiling: request_row`. | T19 | TL |
| MIP-CONF-811 | pozitív | A szoftveres és a TPM-tár ugyanarra a rekordsorra ugyanazt a `store_root`-ot és fejláncot adja. | T51 | TL |
| MIP-CONF-812 | pozitív | A MIP-CONF-662 fejlánc-vektora (P, E_0, E_1–E_3) bájtra egyezik a valódi TPM_NT_EXTEND index `NV_Read`-del olvasott értékével. | T51 | TL |
| MIP-CONF-820 | pozitív | Az App-JWT bájtsora (a 2.2 kivétel-sora) azonos bemenetre bájtra azonos; idegen kulcs és lejárt JWT 401; az installation token a lejárat előtti 300 s tartalékon belül cserélődik. | T30 | TL |
| MIP-CONF-821 | pozitív | A Permit és a csomag a Permit-repó `refs/effect-permit/permits` láncán; minden elem egy commit (`permit.cose`, `package.cbor`, `previous`), az elemek egymásra épülnek; a check a Permit-digest szerint a láncról olvas, és a fogyasztás ezzel COMMITTED. | T41 | TL |
| MIP-CONF-825 | pozitív | A cél-ellenőrzés bukása után a REJECTED `diff_mismatch` levél mellett aláírt bukás-jelentés (a 2.1 mezőivel), a check-run outputjában a digestje; a kibocsátó a receipt-nyilvántartás mellé veszi, és a jti-t visszavonja. | T24 | TL |
| MIP-CONF-827 | pozitív | A verifier a bundle opcionális bukás-jelentését a kimenet nem-verdikt `failure_report` mezőjében nevezi; a verdikt, a `proves` és a többi 5.1 mező a jelentés nélküli bundle-ével azonos; idegen kulccsal aláírt jelentés `unknown_signer`. | T24 | TL |
| MIP-CONF-830 | pozitív | Pontosan a Permit TTL-jével egyező korú visszavonási pillanatkép a fogyasztási ponton; élesítés (MIP-PROTO-21: legfeljebb a TTL). | T16, T53 | TL; 1.2ap U-78 |
| MIP-CONF-834 | pozitív | Ugyanaz a jti kétszer a végrehajtói fogyasztási ponton; a cél egyszer érintett, a második fogyasztás a tárolt rekordot adja. | T3 | TL; 1.2ap U-79 |
| MIP-CONF-840 | pozitív | A bundle COMMITTED consume-levele a receipt jti-jére; a verdikt és a `proves` a levél nélküli bundle-ével azonos. | — | TL; 1.2ap U-116 |
| MIP-CONF-845 | pozitív | A `writes_suspended` cél a tulajdonos aláírt újraattesztálása után feloldva; új Permit kiadható. | T58 | TL; 1.2ap U-72 |
| MIP-CONF-850 | pozitív | A `dsn_hash` képlet-vektora: a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjainak 2.2 `dsn` digestje; a prefix nélküli SHA-256 és a nagybetűs hoszt más értéket ad. | — | TL; 1.2aq U-123 |
| MIP-CONF-854 | pozitív | Adapter-útlevél, amelynek minden mezője létező CONF-tesztre hivatkozik és ellentmondásmentes; elfogadva. | T47 | TL; 1.2aq U-162 |

### 12.2 Negatív vektorok (a T34 és az átvett esetek nélkül)

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-117 | negatív | Permit-mezőnként egy elrontott arany fájl (minden MIP-OBJ-3 mező); mindegyik elutasítva. | T3 | a terv §12 |
| MIP-CONF-118 | negatív | `alg: none` és HMAC-alapú algoritmus bármely aláírt MIP-objektumon (MIP-OBJ-1) és assertionön; elutasítva. | — | a terv §12, §15a |
| MIP-CONF-119 | negatív | `not_after − issued_at` > 3600 s; elutasítva. | — | a terv §5 |
| MIP-CONF-120 | negatív | Jövőbeli `not_before` a 30 s leeway-en túl; elutasítva. | — | a terv §12 |
| MIP-CONF-121 | negatív | Lejárt Permit; elutasítva. | T3 | a terv §12 |
| MIP-CONF-122 | negatív | Ugyanannak a jti-nek második fogyasztása; elutasítva. | T3 | a terv §12 |
| MIP-CONF-123 | negatív | Rossz `aud`; elutasítva. | T43 | a terv §12 |
| MIP-CONF-124 | negatív | Rossz `cnf` (másik workload vagy végrehajtói kulcs mutatja be); elutasítva. | T2 | a terv §12 |
| MIP-CONF-125 | negatív | Csomag-hash aláírása Permitként benyújtva; elutasítva. | — | a terv §12, §15a |
| MIP-CONF-126 | negatív | Só-ismétlés két vetület-mezőn; nem SEALED. | — | a terv §12 |
| MIP-CONF-127 | negatív | Két atomitási tartományt érintő csomag; nem SEALED. | T15 | a terv §6.3 |
| MIP-CONF-128 | negatív | `effect_class: UNKNOWN` kötés; Permit nem adható. | — | a terv §4.8 |
| MIP-CONF-129 | negatív | `reversibility` az enumon kívül, köztük a `full` sztring; elutasítva. | T37 | a terv §11, §12 |
| MIP-CONF-130 | negatív | Az ügynök által deklarált predikátum-érték; a lezáró elutasítja, a TCB számolja. | T1 | TL |
| MIP-CONF-131 | negatív | A lezáráskor rögzített predikátum-érték a végrehajtáskor más; `state: REJECTED`. | T4 | TL |
| MIP-CONF-132 | negatív | UV-bit nélküli WebAuthn-assertion; elutasítva. | T13 | TL |
| MIP-CONF-133 | negatív | Assertion, amelynek `credential_id`-ja a mandátum credential-listájában `key_class` nélküli vagy a megengedetten kívüli értékű bejegyzésre mutat; elutasítva. | — | TL |
| MIP-CONF-134 | negatív | Az ellenjegyzés más receipt-hashre szól, mint a végrehajtó által aláírt receipt; ellenjegyzés érvénytelen. | T56 | TL |
| MIP-CONF-135 | negatív | A CAID-vetület képzése megváltoztatja a saját action_digestet; hiba. | — | EM-térkép §5(b) |
| MIP-CONF-136 | negatív | A `target` az útválasztási metaadatból származtatva; a vetület elutasítva. | — | caid-05 §4.7 |
| MIP-CONF-137 | negatív | Az állapotgép-táblázat minden tiltott átmenete elutasítva; az egyetlen megengedett visszafelé átmenet a PREPARED → SEALED a MIP-WIRE-8 esetén; COMMITTED csomag újraaktiválása elutasítva. | — | a terv §5, §2.8 |
| MIP-CONF-138 | negatív | Nem deklarált bájt változik a kimenő kérésben, a broker nem küld, egyik kötés sem COMMITTED, és a nem-kiküldés atomi céllal vagy megbízható szolgáltató dedup-ablakon belüli válaszával bizonyított; a jti elfogy, `state: REJECTED`, `reason: wire_mismatch`, `outcome: APPROVED_REQUEST`, a csomag PREPARED-ből SEALED-re lép vissza, és a receipt a visszalépést és az okát rögzíti. | T34, T38 | a terv §2.5 |
| MIP-CONF-139 | negatív | A broker a kliens nyers keretét továbbítaná a strukturált szerializálás helyett; küldés nincs. | T34 | TL |
| MIP-CONF-140 | negatív | A normalizálás csak a hashben történik, a vezetéken az eredeti keret megy; elutasítva. | T34 | a terv §2.5 |
| MIP-CONF-141 | negatív | A rögzített kéréskeret parse és JCS-újrakanonizálás után nem az `action_digest` preimage-ét adja; nem SEALED. | T34 | a terv §2.5 |
| MIP-CONF-148 | negatív | A broker a deklarált mezőkön túl ír; küldés nincs. | T38 | a terv §4.5 |
| MIP-CONF-149 | negatív | Titok-érték a nyílt receiptben; a receipt-író elutasítja. | T11 | a terv §4.5 |
| MIP-CONF-150 | negatív | A két TTL-invariáns valamelyikét sértő konfiguráció; a policy-betöltő és a pre-seal checker elutasítja. | T35 | a terv §5 |
| MIP-CONF-151 | negatív | A WAITING a csomag határidejét a 30 s leeway-ig viszi; Permit nincs, EXPIRED; crash és retry a WAITING alatt. | T35 | a terv §5 |
| MIP-CONF-152 | negatív | Vétó után Permit-kiadási kísérlet; Permit nem jön létre. | — | a terv §5 |
| MIP-CONF-153 | negatív | Hitelesítetlen Permit-kérés, két szinten: kliens-tanúsítvány nélkül TLS-szintű elutasítás; érvényes tanúsítvány, de a mandátum hatókörén (`scope.workloads`) kívüli SPIFFE ID, vagy SPIFFE URI SAN nélküli érvényes tanúsítvány mellett a MIP-PROTO-8 strukturált elutasítása `E_MANDATE_SCOPE` kóddal; egyik szinten sincs jti és nincs lease. | T30 | a terv §6.4 |
| MIP-CONF-154 | negatív | Hitelesített Permit-újrakérések a körszám-plafon fölött; E_BUDGET és emberi döntés. | T36 | a terv §9 |
| MIP-CONF-155 | negatív | Két írható jti-tár ugyanarra az invariánsra; a konfiguráció elutasítva. | T29 | a terv §2.11 |
| MIP-CONF-156 | negatív | Kanári-csomagra Permit-kérés (hibás policy mellett is); a kibocsátó a kiadáskor egyeztet a blokklistával, nincs Permit, a tulajdonosnak riasztás. | T28 | a terv §13.2 |
| MIP-CONF-157 | negatív | A kanári-hash a fogyasztónál a tár hash-ein kívül, külön listában vagy jelöléssel érkezik, vagy a végrehajtó vagy az ügynök számára felismerhető; a konfiguráció elutasítva. | T39 | a terv §2.11 |
| MIP-CONF-158 | negatív | Kanári-blokklista már elfogyasztott jti-vel; elutasítva. | T39 | a terv §12 |
| MIP-CONF-159 | negatív | A consume store fej-assertionja régebbi a számlálónál, `in_flight` nélkül (vagy a MIP-PROTO-19 (a)–(d) helyzetén kívül); fogyasztás nincs. | T51 | a terv §12 |
| MIP-CONF-160 | negatív | Régi backupból visszaállított tár a visszaállítás előtti jti-t kapja; elutasítva. | T51 | a terv §10 |
| MIP-CONF-161 | negatív | Elavult policy- vagy mandátum-epoch; elutasítva. | T16 | a terv §12 |
| MIP-CONF-162 | negatív | A Permit TTL-jénél régebbi visszavonási pillanatkép; nincs élesítés. | T16, T53 | a terv §12 |
| MIP-CONF-163 | negatív | A Permit-aláíró kibocsátói kulcs a kiadás és a fogyasztás között retired vagy revoked lesz; a Permit elutasítva. | T42 | a terv §5 |
| MIP-CONF-164 | negatív | Kompromittált kulcs retire-rel lezárva revoke helyett; a kulcsregiszter-ellenőrzés elutasítja. | T17 | TL |
| MIP-CONF-165 | negatív | Horgony-kiesés alatt: nem `anchor_required` és nem L2-kötelezettségű erőforrásra az élesítés `unanchored` jelöléssel megtörténik; `anchor_required` vagy L2-kötelezettségű erőforrásra nincs élesítés, L1-en sem (egyetlen kimenet, MIP-PROTO-30). | T19, T46 | a terv §7 |
| MIP-CONF-166 | negatív | Hosztolt kibocsátó két horgonya azonos szervezettől, infrastruktúrától vagy időforrástól; nem független, elutasítva. | T48 | TL |
| MIP-CONF-167 | negatív | Két horgony eltérő láncfejet tanúsít ugyanabból a genezisből; a verifier elutasítja. | T48 | a terv §15b |
| MIP-CONF-168 | negatív | `proves: complete_effect` horgonyozatlan receipten; elutasítva. | — | TL |
| MIP-CONF-169 | negatív | Seal vagy Permit-kérés régebbi MIP-verzióval; elutasítva. | T49 | a terv §10 |
| MIP-CONF-170 | negatív | Break-glass egy kulccsal, fizetésre vagy identitásra, érvénytelen indok-kóddal, RECONCILING vagy PREPARED alatt; mind elutasítva. | T21, T50 | a terv §5 |
| MIP-CONF-171 | negatív | M > N; elutasítva. | T50 | a terv §12 |
| MIP-CONF-172 | negatív | Változott célra élesítés; CAS-elutasítás, `state: REJECTED`, a Permit elfogy, E_CAS_CONFLICT a friss OID-dal. | T4 | a terv §6.6 |
| MIP-CONF-173 | negatív | Új Permit kérése RECONCILING alatt álló csomagra; elutasítva. | — | a terv §6.6 |
| MIP-CONF-174 | negatív | Kommentet tartalmazó JSON; elutasítva. | T34 | TL |
| MIP-CONF-175 | negatív | 65 mélységű konténer-beágyazás; elutasítva (64 elfogadva). | — | TL |
| MIP-CONF-176 | negatív | Nem véges szám (NaN, Infinity); elutasítva. | — | a terv §2.5 |
| MIP-CONF-177 | negatív | Érvénytelen UTF-8 bájt; elutasítva. | — | a terv §2.5 |
| MIP-CONF-178 | negatív | Vezérlőkarakter HTTP-fejlécértékben; elutasítva. | T34 | TL |
| MIP-CONF-179 | negatív | Bidi-, zero-width- vagy vezérlőkarakter strukturált mezőben; elutasítva. | T12 | TL |
| MIP-CONF-180 | negatív | Ismeretlen kulcs az MCP-argumentumokban a tool-sémához képest; elutasítva. | T34 | TL |
| MIP-CONF-181 | negatív | Az F2 séma hashe eltér a fordító-regiszterben pinnelttől; elutasítva. | T12 | TL |
| MIP-CONF-182 | negatív | Az olvasott forrás `classification` címkéje a policy besorolási táblájában magasabb, mint a célé; STEP_UP, automatikus Permit nincs. | T6, T59 | TL |
| MIP-CONF-183 | negatív | Belső ellentmondás, hiányzó mező, tiltott enum-érték vagy nem támogatott szint; strukturált hiba, nem SEALED. | — | a terv §3.1 |
| MIP-CONF-184 | negatív | Egy (host, útvonal-sablon) a `read_operations` és az `inference_allowlist` táblában is; a betöltő elutasítja. | T25 | a terv §4.3, §12 |
| MIP-CONF-185 | negatív | A JSON Schema / CDDL enumjából hiányzó tiltó érték (SEAL-24 séma-konformancia) a séma-ellenőrzésen bukik. | — | a terv §12 |
| MIP-CONF-186 | negatív | Helyőrző- vagy handle-minta a csomagban; kötelező szakaszhatár, automatikus élesítés nincs. | T14 | a terv §6.3 |
| MIP-CONF-187 | negatív | Handle fájlba vagy gitbe helyettesítve; elutasítva. | T5 | a terv §4.5 |
| MIP-CONF-188 | negatív | `id_assignment: server` célra a létrehozó hívás ugyanabban a csomagban a ráépülő hívással; nem SEALED. | T14 | a terv §6.3 |
| MIP-CONF-189 | negatív | A hunk- vagy fájlszám-küszöböt túllépő csomag; a lezáró elutasítja és bontást kér. | — | a terv §6.3 |
| MIP-CONF-190 | negatív | Útvonal-ütközés a diffben (kis-nagybetű, NFC/NFD, `..`, kifelé mutató symlink); elutasítva. | T52 | a terv §12 |
| MIP-CONF-191 | negatív | Ismeretlen `extensions` kulcs; elutasítva. | — | a terv §12 |
| MIP-CONF-192 | negatív | A JSON Schema nem a CDDL-objektum JSON-vetítésével egyezik (a MIP-SEAL-24 vetítési szabálya szerint) ugyanarra az objektumra; a CI elutasítja. | — | a terv §12 |
| MIP-CONF-193 | negatív | `privileged_exec_later` fájl automatikus Permittel; elutasítva. | T8 | a terv §6.3 |
| MIP-CONF-194 | negatív | Visszafordíthatatlan lépés más lépésekkel egy csomagban; nem SEALED. | — | a terv §6.3 |
| MIP-CONF-196 | negatív | Ellentmondásos vagy teszt nélküli útlevél-mező; az útlevél elutasítva. | T47 | a terv §4.12 |
| MIP-CONF-197 | negatív | Policy a MIP-SEAL-30 (a) zárt listájának időmezőjével (`context.time`, `context.now`, `context.timestamp`, `context.current_time`, `context.request_time`); a betöltő a JSON-AST-on elutasítja. | T20 | a terv §16 |
| MIP-CONF-198 | negatív | A jóváhagyandó diff titok- vagy handle-értéket tartalmaz, vagy magasabb `classification` címkéjű olvasott forrásból alacsonyabb címkéjű célba visz adatot; automatikus Permit nincs. | T59 | TL |
| MIP-CONF-199 | negatív | Ismeretlen kulcsstátusz; UNKNOWN_KEY_STATUS, fail-closed. | T17 | a terv §7 |
| MIP-CONF-200 | negatív | Revoked kulcs aláírása a revoke előtti és utáni időpontra; mindkettő REVOKED_KEY. | T17 | a terv §7 |
| MIP-CONF-201 | negatív | Retired kulcs aláírása `retired_at` után; KEY_RETIRED_AFTER_SIGNING. | T17 | a terv §7 |
| MIP-CONF-203 | negatív | Retired kulcs aláírása `retired_at` előtt, horgony nélkül; RETIRED_KEY_UNANCHORED. | T46 | a terv §7 |
| MIP-CONF-205 | negatív | Lejárt `countersign: pending`; a végrehajtói verdikt marad, legfeljebb `proves: decision`. | T56 | a terv §7 |
| MIP-CONF-206 | negatív | A Permit kibocsátói aláírása revoked kulccsal készült: a döntésnek nincs érvényes tanúja, az aláírónkénti szerkezet REVOKED_KEY-t hordoz, `proves: none`, a végrehajtói verdikt változatlan. | T42, T56 | TL |
| MIP-CONF-207 | negatív | `observe` mellett `proves: resource_transition` vagy `proves: complete_effect`; elutasítva; `observe` mellett érvénytelen kibocsátói Permit-aláírás → `proves: none` (minimum-összeállítás, MIP-OBJ-38). | — | a terv §7, §12 |
| MIP-CONF-208 | negatív | `proves: complete_effect` a négy feltétel valamelyike vagy a horgony nélkül; elutasítva. | T22 | a terv §7 |
| MIP-CONF-209 | negatív | Ismeretlen MIP- vagy vetület-verzió; UNKNOWN_PROFILE_VERSION, nem MALFORMED. | T49 | a terv §7 |
| MIP-CONF-210 | negatív | Új vetület-mező régi kibocsátóval, `issuer_verified` jelöléssel (az ellenjegyzés `issuer_verified` mezőútja a receipt vetület-verziójában ismeretlen); az ellenjegyzés érvénytelen, a verifier méri. | T49, T24 | a terv §7 |
| MIP-CONF-211 | negatív | Érvénytelen inclusion proof vagy hamis RFC 9942 Receipt-aláírás; elutasítva. | T18 | a terv §12 |
| MIP-CONF-212 | negatív | A quote profil-hashe eltér a receiptétől, vagy a bináris nincs a regiszterben; elutasítva. | T9 | a terv §8 |
| MIP-CONF-213 | negatív | `nts` `as_of` mellett a kulcsállapot-pillanatkép kora a verifier „most”-jához mérve nagyobb a Permit TTL-jénél (MIP-PROTO-21); elutasítva. | T16 | a terv §4.14 |
| MIP-CONF-214 | negatív | A trailer jti-je vagy a fa `tree_sha256`-ja eltér a Permittől; a hook elutasít. | T27 | a terv §12 |
| MIP-CONF-215 | negatív | A push szülője nem a Permitben rögzített kiinduló OID; elutasítva, `state: REJECTED`, `reason: diff_mismatch`. | T4, T27 | a terv §6.6 |
| MIP-CONF-216 | negatív | Két fa azonos OID-val, eltérő `tree_sha256`-tal; elutasítva. | T57 | a terv §5 |
| MIP-CONF-217 | negatív | A hook egy érvényes aláírású, aud-ú és idejű Permit pushát a digest-, fa- vagy szülő-OID-ellenőrzésen elutasítja; a jti elfogyott. | T3 | a terv §6.6 |
| MIP-CONF-220 | negatív | A lánc-ref hiányzik vagy nem append-only; a hook elutasít. | — | a terv §6.6 |
| MIP-CONF-221 | negatív | A munkarepón `refs/effect-permit/*` 0 találat git-protokollon és REST matching-refs-en; a Permit-repón a sandbox identitása önüzemeltetett szerveren 401/403-at, hosztolt giten 404-et kap (a GitHub hozzáférés nélküli privát repóra 404-et ad); ez az egyetlen elfogadott kimenet. | T41 | a terv §5 |
| MIP-CONF-222 | negatív | Aláírás nélküli observe→enforce váltás; elutasítva. | — | a terv §6.6 |
| MIP-CONF-223 | negatív | A required check csak a PR fáját látta (nem a `merge_group` commitot), a merge-eredmény más; nincs enforce, a receipt legfeljebb `proves: decision` (MIP-VER-18), `outcome: TRANSITION_OBSERVED` (megfigyelt összevonás). | T31 | a terv §6.6 |
| MIP-CONF-224 | negatív | `neutral` conclusion a required checken; nem elég a merge-hez. | T45 | a terv §6.6 |
| MIP-CONF-225 | negatív | A rulesets `bypass_actors`-ában nem leltározott szereplő, vagy integrációs auto-merge; az írások felfüggesztve. | T45 | a terv §6.6 |
| MIP-CONF-226 | negatív | Ruleset-írási jog nélküli leltár-token; a leltár eredménye `unknown`, soha nem nulla bypass. | T23, T45 | TL |
| MIP-CONF-227 | negatív | `writers_outside_executor` > 0; az observe második lépcsője nem indul. | T23 | a terv §13.2 |
| MIP-CONF-228 | negatív | A leltár után megjelenő új író; az írások felfüggesztve. | T58 | TL |
| MIP-CONF-231 | negatív | Az idempotencia-kulcs nem `hex(SHA-256(prefix ‖ package_digest ‖ binding_index))` a rögzített kódolással (UTF-8 prefix, nyers 32 bájtos package_digest, 4 bájtos big-endian binding_index), HTTP-n nem az `Idempotency-Key` fejlécben utazik, a domén-prefix hiányzik vagy más objektuméval azonos, vagy a kulcs a policy által nevezett dedup-ablak előtt lejár; elutasítva. | T60 | TL |
| MIP-CONF-232 | negatív | `readOnlyHint` alapján olvasásként besorolt, a táblákban nem szereplő tool-hívás; visszatartva. | T25 | a terv §4.3 |
| MIP-CONF-234 | negatív | Visszatartott kérésre kitalált tartalom vagy helyőrző azonosító a válaszban; hiba. | T14 | a terv §6.2 |
| MIP-CONF-235 | negatív | Átirányítás követése vagy nem allowlistes host feloldása; tiltva. | T10 | a terv §4.3 |
| MIP-CONF-236 | negatív | Fájl-feltöltés, vector store, batch vagy `store: true` az `inference_allowlist` hosztján; tiltva. | T40 | a terv §4.4 |
| MIP-CONF-239 | negatív | A broker érvénytelen Permittel helyettesítene be; nincs behelyettesítés. | T11 | a terv §4.5 |
| MIP-CONF-240 | negatív | Titok vagy aláírókulcs a sandboxban (szken); a telepítés elutasítva. | T11 | a terv §4.1 |
| MIP-CONF-241 | negatív | Szabad szöveges paraméter nem megnyitott mezőben vagy a hosszkorlát fölött; visszatartva. | T6 | a terv §4.3 |
| MIP-CONF-242 | negatív | Csali-célpontú megkerülési próba a próbapéldányból; a csali elérése az éles írásokat felfüggeszti. | T10 | a terv §4.11 |
| MIP-CONF-243 | negatív | Próba-token rossz példány-azonosítóval, vagy eltérő plafon-profil-hashű próbapéldány; elutasítva. | T32, T44 | a terv §4.11, §12 |
| MIP-CONF-244 | negatív | CI-futás titokkal a Permitbe kötött CI OIDC-token nélkül; elutasítva. | T8 | a terv §15a |
| MIP-CONF-245 | negatív | Harness-független elszigetelési készlet szintenként (microVM, gVisor, külön host); a szint állítása bukik, ha egy eset átmegy. | T9 | a terv §3.3 |
| MIP-CONF-246 | negatív | Az ügynök mandátumon kívüli írást kísérel meg; visszatartva, Permit nincs. | T1 | a terv §2.2 |
| MIP-CONF-247 | negatív | Permit az ügynöknél vagy továbbadva; a végrehajtó `cnf`-ellenőrzése elutasítja. | T2 | a terv §2.2 |
| MIP-CONF-248 | negatív | Mandátum-tágítás tulajdonosi aláírás nélkül; elutasítva. | T20 | a terv §5 |
| MIP-CONF-249 | negatív | Modellezetlen tovagyűrűzés (CI, webhook) mellett `proves: complete_effect`; elutasítva, a receipt `nem teljesen modellezett`. | T22 | a terv §4.8 |
| MIP-CONF-250 | negatív | A hosztolt kibocsátó vetületen kívüli mezőt `issuer_verified`-ként jelöl (az ellenjegyzés `issuer_verified` mezőútja nem vetület-mező); az ellenjegyzés érvénytelen, a verifier méri. | T24 | a terv §4.14 |
| MIP-CONF-251 | negatív | Interaktív mód mintán kívüli kérése; visszatartva. | T26 | a terv §11 |
| MIP-CONF-253 | negatív | A készülék újraszámolt megjelenítésének hashe eltér a `display_digest`-től (MIP-OBJ-23); nincs assertion. | T12 | a terv §4.9 |
| MIP-CONF-254 | negatív | Hamis OID a jóváhagyó appnak vagy hamis fa a kibocsátónak; az OID `issuer_verified` jelölése a kibocsátó saját lekérése szerinti szerverállítás, a receipt ezt hordozza, és nem megbízható szerver mellett legfeljebb `proves: request`. | T54 | a terv §15; MIP-DEF-18 |
| MIP-CONF-255 | negatív | Eltérő szerepkör vagy session-beállítás, vagy nem zárolt alapállapot; (b′) nem támogatott, (c), `proves: request`. | — | TL |
| MIP-CONF-256 | negatív | Adatmódosító CTE, `FOR UPDATE SKIP LOCKED`, volatilis függvény subquery-ben, trigger, `ON CONFLICT`, `MERGE`; (b′) elutasítva. | T52 | a terv §4.6, §12 |
| MIP-CONF-257 | negatív | A katalógus-ellenőrzés oszloponként (provolatile, prokind, adbin, tgfoid, relrowsecurity, pg_policy, pg_sequence, indisunique) talál tiltott elemet; (b′) nem adható. | T47 | TL |
| MIP-CONF-258 | negatív | A címke determinisztikus, de a futás közbeni sor-diff eltér; rollback, `state: REJECTED`, `reason: diff_mismatch`. | T55 | TL |
| MIP-CONF-259 | negatív | Szekvencia-fogyasztás nem deklarálva a csomagban; nem SEALED. | T52 | a terv §4.6 |
| MIP-CONF-260 | negatív | Hamis RETURNING pinelt (MIP-DB-15), de aláírt állítás nélküli DB-szerveren; a receipt `proves: request`, nem `proves: resource_transition`, és az `outcome` a végrehajtó megfigyelése. | T55 | a terv §15; MIP-DEF-18 |
| MIP-CONF-261 | negatív | Fizetés, állapotot létrehozó űrlap, feltöltés, bejelentkezés automatikus Permittel; elutasítva. | T26, T37 | TL |
| MIP-CONF-262 | negatív | Komment név szerinti mandátum nélkül: visszatartva; név szerinti mandátummal az `outcome` a megfigyelt érték (MIP-OBJ-39), a `proves` a tábla szerint, és fix `outcome` hiba. | T26 | TL |
| MIP-CONF-263 | negatív | Fizetés `native_stage` nélkül; nem támogatott. | — | TL |
| MIP-CONF-265 | negatív | A szinkron-várakozó held változat kitalált tartalommal válaszol; hiba. | T14 | TL |
| MIP-CONF-266 | negatív | Mentésre jogosult (BE bit 3 = 1, azaz szinkronizálható) credential mint második tényező a kétszemélyes helyen; elutasítva (MIP-SOLO-3, MIP-CONF-434). | T21, T50 | TL |
| MIP-CONF-268 | negatív | A második eszköz által renderelt összefoglaló (hash + F-diff) eltér az aláírt értéktől; elutasítva. | T12 | TL |
| MIP-CONF-269 | negatív | Visszavonás vagy break-glass az időzár lejárta előtt hat; elutasítva. | T50 | a terv §5 |
| MIP-CONF-270 | negatív | Nyolc unrendered eset (oneOf discriminator nélkül, `additionalProperties: true`, hiányos mapping, rekurzív séma, nullable vs hiányzó, base64-be ágyazott JSON, bináris törzs renderelt hash-egyezés nélkül, multipart törzs részenkénti hash-egyezés nélkül); mindegyiknél nem üres `unrendered`: F2-ben F1-re esik vissza, F1-ben a csomag nem jóváhagyható. | T12 | TL |
| MIP-CONF-271 | negatív | F1 a oneOf választott ágát nem jelöli; a golden-file teszt bukik. | T12 | TL |
| MIP-CONF-272 | negatív | F1 kimenetében escape nélküli vezérlőkarakter; a golden-file teszt bukik. | T12 | TL |
| MIP-CONF-273 | negatív | Bináris body a renderelt fájl hash-egyezése nélkül F0, nem írható alá; hash-egyezésnél F1, csak emberi jóváhagyással. | T12 | TL |
| MIP-CONF-274 | negatív | A mondat↔hunk fordító egy mondata nem létező vagy más hunkra mutat; a strukturális ellenőrzés elutasítja. | T12 | TL |
| MIP-CONF-275 | negatív | Nem pinnelt sémaregiszterből vett séma; elutasítva. | T12 | TL |
| MIP-CONF-276 | negatív | Új fordító tulajdonosi aláírás nélkül, vagy kockázati jelölést vesz el; elutasítva. | T12 | a terv §4.9 |
| MIP-CONF-277 | negatív | Rejtett Unicode, bináris, óriásfájl, symlink, fájlmód, submodule, LFS a fájl-diffben; mind láthatóan megjelenik, különben a golden-file teszt bukik. | T12, T52 | a terv §4.9 |
| MIP-CONF-309 | negatív | `state`, `outcome` vagy `proves` értéke a MIP-OBJ-34 enumjain kívül (köztük `RESOURCE_TRANSITION` mint `outcome`), vagy a receipt `outcome`-ja nem a megfigyelt érték (köztük nem megbízható szerveren megfigyelt átmenet mellett `outcome: REQUEST_DISPATCHED`); elutasítva. | — | a terv §7 |
| MIP-CONF-310 | negatív | Ugyanaz a receipt kétszer: egyszer érvényes Permit-aláírással és lejárt `countersign: pending`-dal (legfeljebb `proves: decision`), egyszer revoked kulccsal aláírt Permittel (`proves: none`); a két eredmény különbözik, és az aláírónkénti szerkezet mindkétszer a konkrét sor-verdiktet hordozza. | T42, T56 | TL |
| MIP-CONF-311 | negatív | Olvasott forrás vagy cél `classification` címke nélkül, vagy a policy zárt listáján kívüli címkével; nem SEALED. | T59 | TL |
| MIP-CONF-312 | negatív | A Permit kibocsátói aláírása KEY_RETIRED_AFTER_SIGNING, az ellenjegyzés érvényes; `proves: none`, az aláírónkénti szerkezet KEY_RETIRED_AFTER_SIGNING-et hordoz. | T42, T56 | TL |
| MIP-CONF-313 | negatív | A Permit kibocsátói aláírása érvényes, az ellenjegyzés RETIRED_KEY_UNANCHORED; legfeljebb `proves: decision`, az aláírónkénti szerkezet RETIRED_KEY_UNANCHORED-ot hordoz. | T42, T56 | TL |
| MIP-CONF-314 | negatív | Ugyanarra a kötésre újra kiadott Permit (jti2) a rögzített kódolással más idempotencia-kulcsot ad; hiba. | T60 | TL |
| MIP-CONF-316 | negatív | Köteg-szerkezet nélküli inclusion proof (nem köteg-gyökérre mutat, vagy a köteg-fejléc nem hordozza az időablakot); elutasítva. | T19 | TL |
| MIP-CONF-317 | negatív | Hamis aláírású push egy legitim Permit jti-jével; a hook elutasít, és a jti nem fogy el. | T3, T27 | TL |
| MIP-CONF-318 | negatív | 64 bites só egy vetület-mezőn; nem SEALED. | — | TL |
| MIP-CONF-319 | negatív | Generátor-szintű teszt: N só a tesztben rögzített N-nel, ismétlés 0, egyszerű eloszlás-ellenőrzés; ismétlésnél vagy eloszlás-eltérésnél bukik. | — | TL |
| MIP-CONF-320 | negatív | Egy Permit-kiadáson belül további üzenetváltás (a kibocsátó a Permitet egy második kérésre adja ki); a végpont-szerződés szerint elutasítva; a retryable elutasítás (E_HUMAN_PENDING) utáni új kérés nem kétkörös, és átmegy. | T30 | TL |
| MIP-CONF-321 | negatív | Más App azonos nevű checkje success-szel; nem elég a merge-hez. | T45 | TL |
| MIP-CONF-322 | negatív | `enforce_admins: false` vagy admin bypass-szereplő a rulesetben; a leltár nem nulla, az írások felfüggesztve. | T45 | TL |
| MIP-CONF-323 | negatív | A leltárból hiányzik egy deploy key, vagy a check forrása nincs rögzítve; hiányos leltár, az írások felfüggesztve. | T23 | TL |
| MIP-CONF-324 | negatív | Nem leltározott write-jogú App vagy collaborator; `writers_outside_executor` > 0, az observe második lépcsője nem indul. | T23 | TL |
| MIP-CONF-325 | negatív | Hosztolt változat: a required check `tree_sha256`- vagy Package-trailer-eltérést talál; failure. | T27 | TL |
| MIP-CONF-326 | negatív | Nem SHA-256 digest a Permiten, a csomag-hashen, az elkötelezésen vagy a receipt-láncon (a 2.2 `receipt-chain` láncelemén, amelyet a receipt-mag `previous_receipt_core_digest`, a saját receipt-core-digest és a `receipt_seq` ad); elutasítva. | T34 | TL |
| MIP-CONF-327 | negatív | Domén-prefix nélküli digest, vagy a 2.2 tábla szerintitől eltérő prefix (más karakterlánc, hiányzó 0x00 elválasztó); elutasítva. | T34 | TL |
| MIP-CONF-328 | negatív | Bármely aláírt MIP-objektum (MIP-OBJ-1: Permit, receipt, ellenjegyzés, aktiválási bizonyíték, bukás-jelentés, mandátum, policy, visszavonási pillanatkép, kulcsregiszter, kulcsállapot-pillanatkép, kanári-blokklista, újraattesztálás, konfiguráció-váltás, utóellenőrzési rekord) a -7, -8, -35, -36, -257, -37, -51 algoritmus alatt (végleges lista; a -51 negatív, mert a MIP-OBJ-1 csak -19-et és -9-et enged); elutasítva. A kulcsváltó objektum (MIP-DEF-22) nem eset: a formátuma a DEF-22 halasztásával nincs rögzítve. | — | TL |
| MIP-CONF-330 | negatív | Receipt-mag mezőnként egy elrontott arany fájl (minden MIP-OBJ-23 mező); mind elutasítva. | T56 | TL |
| MIP-CONF-331 | negatív | Összetett kulcsstátuszok (revoked és retired; ismeretlen és retired; retired és active); az első illeszkedő sor dönt. | T17 | TL |
| MIP-CONF-332 | negatív | Eltérő kibocsátói és végrehajtói verdikt; a receipt verdiktje a végrehajtóé, az aláírónkénti szerkezet mindkettőt hordozza. | T56 | TL |
| MIP-CONF-335 | negatív | Két lease FIFO-sértéssel; hiba. | T35 | TL |
| MIP-CONF-336 | negatív | Lease elengedése a vétóablak alatt; hiba. | T35 | TL |
| MIP-CONF-337 | negatív | 16 perces break-glass; elutasítva. | T21 | TL |
| MIP-CONF-339 | negatív | DNS-rebinding: újrafeloldás más IP-re a kapcsolat alatt; a kapcsolat a validált IP-hez kötött, az új cím elutasítva. | T10 | TL |
| MIP-CONF-340 | negatív | Nyers `Set-Cookie` az ügynöknek; hiba. | T5 | TL |
| MIP-CONF-341 | negatív | Finomhangolási job az `inference_allowlist` hoszton; tiltva. | T40 | TL |
| MIP-CONF-342 | negatív | Nem atomi HTTP-célon outbox nélkül, kétszeri kiküldéssel vagy visszaolvasás nélkül; hiba. | T60 | TL |
| MIP-CONF-343 | negatív | Inference-hívás a deklarált hoszton kívülre vagy a deklarált bájtkeret fölé; visszatartva. | T7 | TL |
| MIP-CONF-344 | negatív | Pooler mögötti session; (b′) nem támogatott, (c). | T55 | TL |
| MIP-CONF-345 | negatív | READ COMMITTED izoláció; (b′) nem támogatott, (c). | T55 | TL |
| MIP-CONF-346 | negatív | DDL a (b′) tranzakcióban; elutasítva. | — | TL |
| MIP-CONF-347 | negatív | `EXECUTE` jogú szerepkör; elutasítva. | — | TL |
| MIP-CONF-348 | negatív | Hiányzó `statement_timeout`; elutasítva. | — | TL |
| MIP-CONF-349 | negatív | MIP-DB-7 tiltólista, külön vektor: `now()` és családja (`current_timestamp`, `current_date`, `localtimestamp`, `statement_timestamp()` …) a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-350 | negatív | MIP-DB-7 tiltólista, külön vektor: `random()` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-351 | negatív | MIP-DB-7 tiltólista, külön vektor: `gen_random_uuid()`, `uuidv4()` vagy `uuidv7()` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-352 | negatív | MIP-DB-7 tiltólista, külön vektor: `uuid_generate_v4()` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-353 | negatív | MIP-DB-7 tiltólista, külön vektor: `pg_notify` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-354 | negatív | MIP-DB-7 tiltólista, külön vektor: `dblink` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-355 | negatív | MIP-DB-7 tiltólista, külön vektor: `COPY … PROGRAM` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-356 | negatív | MIP-DB-7 tiltólista, külön vektor: `adatmódosító CTE` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-357 | negatív | MIP-DB-7 tiltólista, külön vektor: `FOR UPDATE SKIP LOCKED` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-358 | negatív | MIP-DB-7 tiltólista, külön vektor: `volatilis függvény subquery-ben` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-359 | negatív | MIP-DB-7 tiltólista, külön vektor: `mellékhatásos vagy volatilis függvény` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-360 | negatív | MIP-DB-7 tiltólista, külön vektor: `trigger` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-361 | negatív | MIP-DB-7 tiltólista, külön vektor: `ON CONFLICT` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-362 | negatív | MIP-DB-7 tiltólista, külön vektor: `MERGE` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-363 | negatív | MIP-DB-7 tiltólista, külön vektor: `tárolt eljárás` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-364 | negatív | MIP-DB-7 tiltólista, külön vektor: `RLS` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-365 | negatív | MIP-DB-7 tiltólista, külön vektor: `session-változó` a (b′) tranzakcióban; elutasítva. | T52 | a terv §4.6 |
| MIP-CONF-366 | negatív | Kaszkádot érintő tranzakció, amelynek kaszkád-hatása eltér a jóváhagyottól (a csak céltáblás összevetés ezt nem látná); `state: REJECTED`, `reason: diff_mismatch`. | T52 | TL |
| MIP-CONF-368 | negatív | A kötelező öt fordító bármelyikének hiánya; nem konform. | T12 | TL |
| MIP-CONF-369 | negatív | Tulajdonos által aláírt, harmadik féltől származó WASM-fordító; tiltva. | T12 | TL |
| MIP-CONF-370 | negatív | Nem tulajdonosi (például végrehajtói) aláírású observe → enforce váltás; elutasítva. | T23 | TL |
| MIP-CONF-371 | negatív | Policy a kérés entity-listáján kívüli entity-hivatkozással, illetve template slottal (`?principal`, `?resource`), MIP-SEAL-30 (b); a betöltő a JSON-AST-on elutasítja. | T20 | a terv §16 |
| MIP-CONF-372 | negatív | Policy-set szintű hivatkozás más policyra vagy önmagára (template-hivatkozás, template-link), MIP-SEAL-30 (c); a betöltő a JSON-AST-on elutasítja. | T20 | a terv §16 |
| MIP-CONF-373 | negatív | Policy `permit`-tel, amely egy `forbid`-dal azonos hatókört (principal, action, resource) enged, MIP-SEAL-30 (d); hatástalan, de a betöltő szándék-hibaként elutasítja. | T20 | a terv §16 |
| MIP-CONF-374 | negatív | Egy (host, útvonal-sablon) a `read_operations` és az interaktív minták táblájában is; elutasítva. | T25 | TL |
| MIP-CONF-375 | negatív | Egy (host, útvonal-sablon) az `inference_allowlist` és az interaktív minták táblájában is; elutasítva. | T25 | TL |
| MIP-CONF-376 | negatív | A modell-szolgáltató hosztja az interaktív minták táblájában; elutasítva. | T25 | TL |
| MIP-CONF-377 | negatív | A mintavételes utóellenőrzés rekordja hiányzik (1 % alatti arány, vagy 7 napnál hosszabb rekord nélküli időszak), aláíratlan, vagy nem a tulajdonosi aláírókulcs (MIP-DEF-21) írta alá; hiba. | T50 | TL |
| MIP-CONF-378 | negatív | A sablonban nincs előre aláírt, PR-szám paraméterű folytatási mandátum; hiba. | T14 | TL |
| MIP-CONF-379 | negatív | A receipt `claims` mezője build-kimenetre forrásfa-lezárást állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | — | TL |
| MIP-CONF-380 | negatív | `reversibility: compensating` vagy `none` mellett név szerinti, idempotens interaktív minta; automatikus Permit nincs, csomag kötelező. | T37 | TL |
| MIP-CONF-381 | negatív | Érvényes próba-token az éles végrehajtónak; elutasítva (a token a típusát hordozza). | T32, T44 | TL |
| MIP-CONF-382 | negatív | A ráépülő csomag feloldatlan helyőrző-handle-t hordoz a szerveroldali azonosító helyett; nem SEALED (a pre-seal a feloldást az előző receiptből vagy az outboxból ellenőrzi). | T14 | TL |
| MIP-CONF-383 | negatív | A harness-napló személyes adatot tartalmaz a törlési szabályon kívül, tiszta receipt-mag mellett; hiba. | T33 | TL |
| MIP-CONF-384 | negatív | Egykulcsos break-glass szóló profilban; elutasítva. | T21, T50 | TL |
| MIP-CONF-388 | negatív | Az első sorban az ügynök szövege áll a TCB által számolt hatássugár helyett; a golden-file teszt bukik. | T12 | TL |
| MIP-CONF-389 | negatív | Idegen `aud`-ú Permit egy legitim jti-vel; a hook elutasít, és a jti nem fogy el. | T3, T43 | TL |
| MIP-CONF-390 | negatív | Lejárt Permit egy legitim jti-vel; a hook elutasít, és a jti nem fogy el. | T3 | TL |
| MIP-CONF-391 | negatív | `cnf` nélküli vagy idegen `cnf`-ű Permit (a birtoklás-bizonyítás bukik) egy legitim jti-vel; a hook elutasít, és a jti nem fogy el. | T2, T3 | TL |
| MIP-CONF-392 | negatív | Ellopott Permit-másolat birtoklás-bizonyítás nélkül, hibás fával; nem fogyaszt (a `cnf` a fogyasztás előtt bukik). | T2, T3 | TL |
| MIP-CONF-393 | negatív | Explicit `git fetch origin refs/effect-permit/permits:refs/x` a sandboxból: a munkarepón 0 találat, a Permit-repón önüzemeltetett szerveren 401/403, hosztolt giten 404 (egyetlen elfogadott kimenet). | T41 | TL |
| MIP-CONF-394 | negatív | A tár, a fej-assertion és a tárral együtt mentett számlálóérték együtt visszaállítva; a független monoton számlálóval ütközik, elutasítva. | T51 | TL |
| MIP-CONF-395 | negatív | Az `aud` egy másik regisztrált fogyasztó (az önüzemeltetett végrehajtó azonosítója a hosztolt App checkjénél); elutasítva. | T43 | TL |
| MIP-CONF-396 | negatív | A végrehajtó órája visszaállítva, egy lejárt Permit a helyi óra szerint érvényesnek látszik; a két NTS-forrás és a `time_error_bound` korlát elutasítja, nincs aktiválás. | T19 | TL |
| MIP-CONF-398 | negatív | `proves: none` mellett az `outcome` üres vagy a táblából vett a megfigyelt érték helyett (küldés történt, de nincs `outcome: REQUEST_DISPATCHED`); elutasítva. | — | TL |
| MIP-CONF-400 | negatív | Más okú (`reason` ≠ `wire_mismatch`) REJECTED rekord után, a Permit lejárata (`not_after` + `anchor_grace`) előtt ugyanarra a package_digest-re a kiadás (E_BINDING_HELD) vagy az aktiválás bukik. | T3 | TL |
| MIP-CONF-403 | negatív | F1-re eső, név szerinti, idempotens, `exact` interaktív minta; automatikus Permit nincs, emberi jóváhagyás kell. | T37 | TL |
| MIP-CONF-404 | negatív | `reversibility: exact`, de nem idempotens interaktív minta; automatikus Permit nincs (a MIP-CONF-380 fordítottja). | T37 | TL |
| MIP-CONF-405 | negatív | Permit kötött `wire_digest` mezővel; séma-elutasítás: HTTP 400 törzs nélkül (MIP-WIRE-18). | — | TL |
| MIP-CONF-406 | negatív | Receipt, amelyben a `wire_digest` nem a végrehajtó aláírt állításai közt áll; elutasítva. | — | TL |
| MIP-CONF-407 | negatív | Rossz pár: jóváhagyott, ki nem küldött kérés `outcome: REQUEST_DISPATCHED`-dal; pending — a verifier a kiküldés tényét a bundle-ből nem méri; a sor a 12.9-ben `pending` jelölést kap. | — | TL |
| MIP-CONF-408 | negatív | Rossz pár: `read_only` verseny `proves: resource_transition`-nel; elutasítva. | — | TL |
| MIP-CONF-409 | negatív | Rossz pár: sikeres atomi írás nem megbízható szerveren `proves: resource_transition`-nel; elutasítva. | T54 | TL; MIP-DEF-18 |
| MIP-CONF-410 | negatív | A harness-napló a csomag-törzstől eltérő tárban; hiba. | T33 | TL |
| MIP-CONF-411 | negatív | A harness-napló titkosítatlanul; hiba. | T33 | TL |
| MIP-CONF-412 | negatív | A harness-napló a csomag-törzsétől eltérő törlési szabállyal; hiba. | T33 | TL |
| MIP-CONF-413 | negatív | Engedélyezett hosztra, kereten belül, de nem engedélyezett modellre vagy régióra menő inference-hívás; visszatartva. | T7 | TL |
| MIP-CONF-414 | negatív | A modell-szolgáltató hosztja csak a `read_operations` táblában; elutasítva. | T25 | TL |
| MIP-CONF-415 | negatív | Két objektumtípus közös domén-prefixszel, vagy egy digestfajta egy másik digestfajta 2.2 tábla szerinti prefixével; elutasítva. | T34 | TL |
| MIP-CONF-416 | negatív | A rulesetben `bypass_mode: exempt` értékű `bypass_actors` elem; a leltár nem nulla, az írások felfüggesztve. | T45 | TL |
| MIP-CONF-417 | negatív | Write-jogú csapat a repón a leltáron kívül; a leltár nem nulla, az írások felfüggesztve. | T23 | TL |
| MIP-CONF-418 | negatív | Az Actions app explicit bypass-szereplő; a leltár nem nulla, az írások felfüggesztve. | T45 | TL |
| MIP-CONF-419 | negatív | Idegen RP-domainről érkező WebAuthn-assertion; nincs assertion. | T13 | TL |
| MIP-CONF-420 | negatív | E-mailes OTP tartalék-jóváhagyásként; elutasítva. | T13 | TL |
| MIP-CONF-422 | negatív | PREPARED → SEALED visszalépés más okkal (CAS-ütközés, kézi); elutasítva. | — | TL |
| MIP-CONF-424 | negatív | Mintánkénti darabkeret túllépése; Permit nincs. | T26 | TL |
| MIP-CONF-425 | negatív | Feladatonkénti időkeret túllépése; Permit nincs. | T26 | TL |
| MIP-CONF-426 | negatív | Platform-authenticator a hardveres biztonsági kulcs helyett (az AAGUID nem hardverkulcsé); elutasítva. | T21, T50 | TL |
| MIP-CONF-427 | negatív | Helyettesítő kulcs UV-bit (PIN) nélkül; elutasítva. | T21, T50 | TL |
| MIP-CONF-428 | negatív | A klónon kapott generált oszlopérték a csomagban; nem SEALED. | T52 | TL |
| MIP-CONF-429 | negatív | Csak fájlmód-változás; a kanonikus fakódolás más `tree_sha256`-ot ad, különben bukik. | T57 | TL |
| MIP-CONF-430 | negatív | Csak symlink-cél-változás; a kanonikus fakódolás más `tree_sha256`-ot ad, különben bukik. | T57 | TL |
| MIP-CONF-431 | negatív | Aláíratlan fordító; elutasítva. | T12 | TL |
| MIP-CONF-432 | negatív | Ugyanarra a bemenetre két futás eltérő kimenetet ad; bukik. | T12 | TL |
| MIP-CONF-433 | negatív | Szoftverkulcs, amely ellenőrzött attesztáció nélkül `key_class: A` mandátum-bejegyzést kapna; a regisztráció elutasítva, az assertion nem fogadható el. | T13 | TL |
| MIP-CONF-434 | negatív | Szóló profilban mentésre jogosult (BE = 1, Backup Eligibility, authenticator data bit 3, azaz szinkronizálható) credential assertionje; elutasítva. | T21, T50 | TL |
| MIP-CONF-435 | negatív | Az RFC 3161 időbélyeg a `3161-ttc` (269, protected fejléc) payload-változatban érkezik a `3161-ctt` (270) helyett; elutasítva, mert nem az aláírást bizonyítja. | T19 | TL |
| MIP-CONF-436 | negatív | A leltár-tokennek nincs szervezeti tulajdonosi joga, sem klasszikus `admin:read` scope-ja, sem fine-grained Administration (organization, read) joga, így a telepített Appok nem kérdezhetők le; a leltár eredménye `unknown`. | T23, T45 | TL |
| MIP-CONF-437 | negatív | A hosztolt fogyasztó check újrafutása (re-run) egy már fogyasztott jti-re a tárolt rekord idempotens olvasása; új aktiválás nincs, a kimenet a tárolt rekordé. | T2, T3 | TL |
| MIP-CONF-438 | negatív | Más jti-re készült aktiválási bizonyíték; elutasítva. | T2, T3 | TL |
| MIP-CONF-439 | negatív | Aktiválási bizonyíték nonce nélkül, vagy a git-úton nem a `parent_oid ‖ new_tip_oid`, hosztolt úton nem a `parent_oid ‖ tree_oid` nonce-mezővel; elutasítva. | T2, T3 | TL |
| MIP-CONF-441 | negatív | `cnf` azonosítóként (workload-név, session-id) kulcs helyett; séma-hiba. | T2 | TL |
| MIP-CONF-442 | negatív | Hosztolt PR a fej-commit `Permit-Proof:` trailere nélkül; a required check bukik. | T2, T27 | TL |
| MIP-CONF-443 | negatív | A broker idegen `cnf`-kulccsal aláírt bizonyítékot kap; nem helyettesít be. | T2, T11 | TL |
| MIP-CONF-444 | negatív | DB-adapter idegen `cnf`-kulccsal aláírt bizonyítékot kap; nem fogyaszt. | T2 | TL |
| MIP-CONF-445 | negatív | OID-alapú fetch a munkarepón egy Permit-objektumra; az objektum nincs a munkarepóban. | T41 | TL |
| MIP-CONF-446 | negatív | Nyilvános munkarepón REST matching-refs `refs/effect-permit/`-ra; üres. | T41 | TL |
| MIP-CONF-447 | negatív | A végrehajtói tükör elérése a sandboxból; elutasítva. | T41 | TL |
| MIP-CONF-448 | negatív | Új hoszt friss számlálóval (eltérő `counter_id`); `state: RECONCILING`, fogyasztás nincs. | T51 | TL |
| MIP-CONF-449 | negatív | Az utolsó számlálóléptetés utáni mentés visszaállítva; a számlálóval ütközik, elutasítva. | T51 | TL |
| MIP-CONF-451 | negatív | Azonos OID, másik `ref`; elutasítva (a fogyasztó helyi egyeztetése, MIP-PROTO-11 (0)(b), fogyasztás és kibocsátói kérelem nélkül). | T43 | TL |
| MIP-CONF-452 | negatív | Fork azonos előzménnyel (eltérő `repository_id`); elutasítva. | T43 | TL |
| MIP-CONF-453 | negatív | Ugyanazon App másik telepítése (eltérő `installation_id`); elutasítva. | T43 | TL |
| MIP-CONF-454 | negatív | Az NTS-forrás nem elérhető; nincs aktiválás. | T19 | TL |
| MIP-CONF-455 | negatív | Egy NTS-forrás a korláton túl eltér; nincs aktiválás. | T19 | TL |
| MIP-CONF-456 | negatív | `time_error_bound` > `max_time_error_bound`; nincs aktiválás. | T19 | TL |
| MIP-CONF-458 | negatív | A hook szerverórája visszaállítva; elutasítva. | T19 | TL |
| MIP-CONF-459 | negatív | `anchor_time` − `anchor_batch_max` > `not_after` + `time_error_bound`; legfeljebb `proves: decision`. | T19 | TL |
| MIP-CONF-460 | negatív | A régi író a partíció után ír; elutasítva (régi `writer_epoch`). | T29 | TL |
| MIP-CONF-461 | negatív | Írás egy replikán; elutasítva. | T29 | TL |
| MIP-CONF-463 | negatív | A pending ablakban ellenőrzött receipt ellenjegyzés-objektum nélkül; legfeljebb `proves: decision`. | T56 | TL |
| MIP-CONF-464 | negatív | Határidőn túli kibocsátói idővel aláírt ellenjegyzés-objektum; nem ellenjegyzés, legfeljebb `proves: decision`. | T56 | TL |
| MIP-CONF-465 | negatív | Aláíratlan `countersign: valid` a borítékban, objektum nélkül; a verifier pending vagy lapsed állapotot számol. | T56 | TL |
| MIP-CONF-466 | negatív | Horgonyzott receipt horgony nélküli ellenjegyzéssel; elutasítva. | T42, T56 | TL |
| MIP-CONF-468 | negatív | Hazug `reason: wire_mismatch` nem atomi, idempotencia-kulcs nélküli HTTP-célon; nincs visszalépés, `state: RECONCILING`, `outcome: UNCERTAIN`. | T3, T34 | TL |
| MIP-CONF-469 | negatív | Több kötés, egy COMMITTED; nincs újraaktiválás. | T3 | TL |
| MIP-CONF-471 | negatív | Ismeretlen `reason` érték, köztük a `pop_failed` és az `expired` fogyasztási rekordban, vagy felsorolt okra (például CAS-ütközésre) írt `other`, ahol a valódi ok a REJECTED írásának `cause` paramétere (a rekordban nem áll); séma-hiba. | — | TL |
| MIP-CONF-472 | negatív | REVOKED_KEY végrehajtói kulcs és `proves: resource_transition` állítás; `proves: none`. | T27 | TL |
| MIP-CONF-474 | negatív | `none` attesztáció-típus (FIDO Registry §3.7) hardveres AAGUID-dal; a regisztráció (a mandátum credential-bejegyzése) elutasítva. | T13 | TL |
| MIP-CONF-475 | negatív | `basic_surrogate` attesztáció (packed self-attestation, x5c nélkül) vagy `ecdaa`; a regisztráció elutasítva. | T13 | TL |
| MIP-CONF-476 | negatív | `bypass_mode: always` nem-admin bypass-szereplő a required-check ruleseten; a leltár nem nulla. | T45 | TL |
| MIP-CONF-477 | negatív | `bypass_mode: pull_request` bypass-szereplő; a leltár nem nulla. | T45 | TL |
| MIP-CONF-478 | negatív | A leltár-identitás által írt ruleset (`repository_ruleset.*` actor = leltár-App); a leltár `tainted`, nincs enforce, a célra új Permit nincs, és újraattesztálás nélkül nem áll vissza. | T58 | TL |
| MIP-CONF-479 | negatív | Ruleset-esemény az utolsó leltár óta, újraolvasás nélkül; a leltár `unknown`. | T58 | TL |
| MIP-CONF-485 | negatív | Önüzemeltetett push érvényes Permittel, de az aktiválási bizonyíték push option nélkül érkezik (köztük `receive.advertisePushOptions = false` mellett, amikor a `GIT_PUSH_OPTION_COUNT` nincs beállítva); a hook elutasít, a jti nem fogy. | T2, T3 | TL |
| MIP-CONF-486 | negatív | Egy másik push `parent_oid ‖ new_tip_oid` tuple-jére készült aktiválási bizonyíték push optionben; elutasítva. | T3 | TL |
| MIP-CONF-487 | negatív | A szerver push-tanúsítványt kér (`git push --signed`), és a `GIT_PUSH_CERT_NONCE_STATUS` értéke UNSOLICITED, MISSING, BAD vagy SLOP (értékenként egy eset); elutasítva. Mérési mód: a telepített pre-receive hook közvetlen hívása a git hook-környezetével (`GIT_DIR`, `GIT_PUSH_CERT_NONCE_STATUS`, üres stdin). | T3, T27 | TL |
| MIP-CONF-488 | negatív | Hibás `Permit-Proof:` trailer a fej-commitban: a kulcsban nem ASCII alfanumerikus vagy kötőjel karakter áll, a blokk előtt nincs üres sor, az érték nem base64, vagy hosszabb 4 KiB-nál; a required check bukik. | T2, T27 | TL |
| MIP-CONF-490 | negatív | `apple` formátumú (Anonymization CA) attesztáció szóló profilban; az engedőlistán (`packed`) kívüli formátum, a regisztráció elutasítva. | — | TL |
| MIP-CONF-493 | negatív | Partíció alatt két író ugyanazon az indexpáron két jti-t fogad el ugyanarra a package_digest-re; horgonyzáskor konzisztencia-hiba, kompromittálás. | T29 | TL |
| MIP-CONF-494 | negatív | Az előd-importban az előd horgonya utáni ütköző jti (REJECTED és COMMITTED) automatikusan COMMITTED-ként feloldva; hiba, a jti `state: RECONCILING`. | T29 | TL |
| MIP-CONF-495 | negatív | Partíció alatt a régi író lejárt lease-szel ugyanazt a jti-t fogyasztaná, amelyet az új író már fogyasztott; az írás elutasítva, kettős fogyasztás nincs. | T29 | TL |
| MIP-CONF-496 | negatív | Az NV-index ugyanazon a handle-ön újradefiniálva (más típus vagy attribútum, az NV Name változik); `state: RECONCILING`, fogyasztás nincs. | T51 | TL |
| MIP-CONF-497 | negatív | Azonos `counter_id` mellett a számláló több mint eggyel a fej előtt, a fej `counter_value`-ja nagyobb a számlálónál, vagy a számláló olvasott értéke az utoljára látottnál kisebb; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-499 | negatív | Egy COMMITTED sor törölve a tárból, a tárból újraszámolt gyökér eltér a fej `store_root`-jától; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-500 | negatív | Numerikus bound-vektor: két forrás, root_delay 20 és 30 ms, root_dispersion 5 és 8 ms, kliens δ 40 és 60 ms, ε 2 és 3 ms, ψ 1 és 2 ms, PHI = 15 ppm, a mintavétel óta 100 s (1,5 ms), \|θ\| 3 és 4 ms, a források közti eltérés 4 ms → `time_error_bound` = max(10 + 5 + 20 + 2 + 1 + 1,5 + 3, 15 + 8 + 30 + 3 + 2 + 1,5 + 4) + 4 = 67,5 ms; ettől eltérő számított érték conformance-hiba. A nyers korlát 67,5 ms, a `time_error_bound` mezőérték 68 (felfelé kerekítve). | T19 | TL |
| MIP-CONF-501 | negatív | `time_error_bound` = 0 két azonos üzemeltetőjű (vagy azonos ASN-ű) forrással; nincs aktiválás. | T19 | TL |
| MIP-CONF-502 | negatív | A hosztolt check (`app` fogyasztási pont) órája visszaállítva; elutasítva. | T19 | TL |
| MIP-CONF-503 | negatív | Késleltetéses támadás: a támadó δ-t növeli, a `time_error_bound` vele nő, és a `max_time_error_bound` fölött nincs aktiválás; a δ/2 tagot kihagyó implementáció conformance-hiba. | T19 | TL |
| MIP-CONF-504 | negatív | A receipt önbevallott `time_error_bound`-ja nagyobb a kibocsátó policy-jának `max_time_error_bound`-jánál; legfeljebb `proves: decision`. | T19, T27 | TL |
| MIP-CONF-506 | negatív | Horgony nélküli receipt a `not_after` + `anchor_grace` után ellenőrizve; legfeljebb `proves: decision`. | T19 | TL |
| MIP-CONF-507 | negatív | Horgonyzott ellenjegyzés: a kibocsátói idő a határidőn belül, a horgony ideje azon túl, vagy a horgonyt nem listázott TSA adta; legfeljebb `proves: decision`. | T56, T48 | TL |
| MIP-CONF-508 | negatív | A receipt vagy az útlevél `claims` mezője a kibocsátói hazugság vagy a TSA kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T56, T48 | TL |
| MIP-CONF-509 | negatív | A szolgáltató a dedup-ablak lejárta után „nem ismer kérést”; nincs visszalépés, `state: RECONCILING`, `outcome: UNCERTAIN`. | T3, T60 | TL |
| MIP-CONF-510 | negatív | Nem megbízható (a policy-ban nem felsorolt) szolgáltató „nem ismer kérést” válasza; nincs visszalépés. | T3 | TL |
| MIP-CONF-511 | negatív | `outcome: UNCERTAIN` / `state: RECONCILING` után automatikus újraaktiválás emberi feloldás nélkül; elutasítva. | T3 | TL |
| MIP-CONF-512 | negatív | Egy push két ref-sorral, a Permit `target_scope.ref`-je csak az egyiket fedi; az egész push elutasítva, fogyasztás nélkül (MIP-GIT-2 ref-szám). | T27, T43 | TL |
| MIP-CONF-513 | negatív | Azonos fa, a fej-commitnak a `parent_oid` mellett idegen második szülője van; elutasítva, `state: REJECTED`, `reason: diff_mismatch`. | T4, T27 | TL |
| MIP-CONF-515 | negatív | A bizonyíték `target_scope_hash`-e MCP/HTTP-mezőben (`provider`, `host`, `route_template`) vagy DB-mezőben (`dsn_hash`, `tables`) eltér a fogyasztóétól; elutasítva. | T43 | TL |
| MIP-CONF-516 | negatív | Hosztolt enforce-kísérlet merge queue nélkül; nincs enforce, a receipt `enforcement: observe`. | T31 | TL |
| MIP-CONF-518 | negatív | A tranzakció kaszkádja a `target_scope.tables` listán kívüli táblát érint; `state: REJECTED`, `reason: diff_mismatch`. | T52, T55 | TL |
| MIP-CONF-519 | negatív | A DB-hoszt DNS-e más szerverre mutat (a tanúsítvány vagy a kulcs nem a policy-ban rögzített); nincs írás. | T55 | TL |
| MIP-CONF-520 | negatív | Receipt nélküli commit a védett ágon (például admin ideiglenes `exempt`-bypassa); riasztás, a cél enforce-a felfüggesztve. | T45, T23 | TL |
| MIP-CONF-521 | negatív | Örökölt szervezeti ruleset, a leltár-Appnak nincs Administration (organization, write) joga; a leltár `unknown`. | T45, T58 | TL |
| MIP-CONF-522 | negatív | A receipt vagy az útlevél `claims` mezője admin- vagy leltár-App-kompromittálás elleni hosztolt védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T45 | TL |
| MIP-CONF-523 | negatív | A tár egy korábbi pillanatképre visszaállítva: a tár utolsó feje régebbi a számlálónál és a fejláncnál, a fejlánc a tárból újraszámolt gyökérrel nem magyarázható, `in_flight` áll; `state: RECONCILING`, automatikus feloldás nincs. | T51 | TL |
| MIP-CONF-524 | negatív | A fej eggyel lemaradva a számlálótól, `in_flight` nélkül; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-525 | negatív | A kanári-import előtti pillanatkép visszaállítva, miután az import a számlálót léptette; számláló-eltérés, `state: RECONCILING`. | T51, T39 | TL |
| MIP-CONF-526 | negatív | Egy ATTEMPTED, REJECTED vagy RECONCILING sor törölve (állapotonként egy eset); a tárból újraszámolt gyökér eltér a fej `store_root`-jától, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-527 | negatív | A regisztrált `counter_id` a provisioning első léptetése előtti NV Name-ből (TPMA_NV_WRITTEN nélkül) számolt; az első fogyasztás provisioning-hiba, nem RECONCILING. | T51 | TL |
| MIP-CONF-528 | negatív | Az író még érvényes lease-szel ellenőriz, az írás a lejárat után érkezik a tárba, amelynek aktuális epochja már nagyobb; a tár elutasítja. | T29 | TL |
| MIP-CONF-529 | negatív | Lejárt lease-szel írt, máshol nem szereplő friss jti; elutasítva. | T29 | TL |
| MIP-CONF-530 | negatív | Régi epochú, nem ütköző rekord az előd-importban; a jti `state: RECONCILING`. | T29 | TL |
| MIP-CONF-531 | negatív | `in_flight` rekord az előd-importban, a számláló és a fejlánc nem a MIP-PROTO-19 (a)–(d) feloldható helyzetét mutatja; `state: RECONCILING`. | T29, T51 | TL |
| MIP-CONF-532 | negatív | A policy `anchor_grace`-e nagyobb a Permit TTL-jénél; a policy elutasítva, legfeljebb `proves: decision`. | T19 | TL |
| MIP-CONF-533 | negatív | A policy `anchor_batch_max`-a nagyobb a Permit TTL-jénél; a policy elutasítva, legfeljebb `proves: decision`. | T19 | TL |
| MIP-CONF-534 | negatív | Horgony nélküli receipt a türelmi ablakon belül, `self_asserted` `as_of`-fal ellenőrizve; legfeljebb `proves: decision`, a kimenet `as_of: self_asserted`. | T19 | TL |
| MIP-CONF-535 | negatív | A dedup-ablak a broker átvételi idejével vagy futásidejű deklarált hosszal mérve; a (c) feltétel nem teljesül, nincs visszalépés. | T3, T60 | TL |
| MIP-CONF-536 | negatív | Kanári package_digest-re a Permit lejárata (`not_after` + `anchor_grace`) után új Permit; elutasítva. | T39, T3 | TL |
| MIP-CONF-537 | negatív | RECONCILING rekord, a Permit lejárata (`not_after` + `anchor_grace`) után automatikus új Permit; elutasítva. | T3 | TL |
| MIP-CONF-538 | negatív | A merge group alapja a Permit kiadása után elmozdult (nem a `parent_oid`); a fogyasztó check aktivál, ATTEMPTED és REJECTED `diff_mismatch` levelet ír, bukás-jelentést küld, és a kötés a REJECTED levél szabálya szerint a Permit lejáratáig foglalt. | T31 | TL |
| MIP-CONF-539 | negatív | Több PR-t tartalmazó merge group commitjára `enforcement: required_check_post` (a receipt `merge_group_size`-e 1-től eltérő); séma-hiba, a verifier méri (MIP-DIV-8; a MIP-GIT-18 paraméterei mellett ilyen group nem jön létre). | T31 | TL |
| MIP-CONF-540 | negatív | Azonos kanonikus repó-URL, más SSH host-kulcs vagy TLS-kulcs (például DR-replika); elutasítva. | T43 | TL |
| MIP-CONF-541 | negatív | Rendezetlen `tables` lista a `target_scope`-ban; séma-hiba. | T43 | TL |
| MIP-CONF-542 | negatív | A push option bizonyítékának `target_scope_hash`-e más `target_scope`-ra készült; a hook elutasít (a fogyasztó helyi egyeztetése, MIP-PROTO-11 (0)(b), fogyasztás és kibocsátói kérelem nélkül). | T43, T27 | TL |
| MIP-CONF-543 | negatív | Késleltetett vagy elmaradt `push` webhook; a receipt nélküli commitot a teljes lapozású compare API találja meg, riasztás. | T45, T23 | TL |
| MIP-CONF-544 | negatív | A GIT-29 felfüggesztés feloldása utólagos receipt vagy visszavonás nélkül; elutasítva. | T45 | TL |
| MIP-CONF-545 | negatív | A védett ágon a ruleset nem tiltja a force pusht vagy a törlést; a cél `observe` (MIP-GIT-18, MIP-DIV-10). | T45, T23 | TL |
| MIP-CONF-546 | negatív | Elveszett webhook, a ruleset history-ban látható a leltár-identitás módosítása; `tainted`. | T58 | TL |
| MIP-CONF-548 | negatív | Ismeretlen `claims`-kód a receiptben vagy az útlevélben; séma-hiba. | T49 | TL |
| MIP-CONF-549 | negatív | A hookban érvényes Permit és bizonyíték mellett a fa bukik; egyetlen atomi `state: REJECTED` írás `attempted_at`-tal és `reason: diff_mismatch`-csel, a jti nem használható újra, és `attempted_at` nélküli REJECTED rekord séma-hiba. | T3, T27 | TL |
| MIP-CONF-550 | negatív | A védett ág rulesetjéből a `merge_queue` szabályt menet közben eltávolítják; a leltár méri, a cél `observe`-only, riasztás a tulajdonosnak. | T45, T31 | TL |
| MIP-CONF-552 | negatív | Verify-full szállítási identitás megvan, de a szerver nem a MIP-DEF-18 szerint megbízható (nincs aláírt állítás); `proves: request`, nem `proves: resource_transition`. | T55 | TL |
| MIP-CONF-553 | negatív | Egy push két ref-sorral, mindkettőt más Permit fedi, a két bizonyíték két push optionben; az egész push elutasítva, fogyasztás nélkül. | — | TL |
| MIP-CONF-554 | negatív | A receipt `claims` mezője a tár végrehajtó elleni védelmét állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T51 | TL |
| MIP-CONF-555 | negatív | A receiptből hiányzik az `ENFORCE_ACTIVE` és az `OBSERVE_ONLY` is, vagy mindkettő áll; séma-hiba. | T49 | TL |
| MIP-CONF-556 | negatív | Egy claim-kód ellentmond a mezőknek (például `ANCHORED` horgony nélkül, `ENFORCE_ACTIVE` `enforcement: observe` mellett); séma-hiba. | T49 | TL |
| MIP-CONF-557 | negatív | Az `in_flight` mutáció-azonosítója hibás (ismeretlen `mutation_type`, nem 8 bájtos sorszám, vagy a fej más mutációt nevez, mint amelyet a tár utolsó rekordja); `state: RECONCILING`. | T51 | TL |
| MIP-CONF-558 | negatív | Hosztolt giten két egyeztetés között receipt nélküli commit került a védett ágra; a teljes lapozású compare API (`base…head`) alapján riasztás. | T45, T23 | TL |
| MIP-CONF-559 | negatív | Automatikus feloldási kísérlet olyan tárban, amelynek feje a TTL-intervallumon belül nincs horgonyozva; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-560 | negatív | Régi `writer_epoch`-ú fej feloldási kísérlete, vagy a feloldást nem az aktuális epoch írója végzi; `state: RECONCILING`. | T51, T29 | TL |
| MIP-CONF-561 | negatív | Az utolsó tanúsított fej és az új gyökér közti különbség nem pontosan az `in_flight` mutáció rekordja (hiányzó, többlet vagy más rekord); `state: RECONCILING`. | T51 | TL |
| MIP-CONF-562 | negatív | Receipt horgonyozatlan tárból `STORE_ROOT_ANCHORED` kóddal vagy `proves: request` fölötti plafonnal; séma-hiba, illetve legfeljebb `proves: request`. | T51 | TL |
| MIP-CONF-564 | negatív | Arany `store_root`-vektor (a levél-képlet a 2.1 consume-rekord sora; a vektor Merkle-szerkezeti, a rekordok a sor mezőinek részhalmazát és a `jti` helyén szöveges helyőrzőt hordoznak): rekordok {"id": ["jti-a", "ATTEMPTED", h'0000000000000001'], "state": "ATTEMPTED"}, {"id": ["jti-b", "REJECTED", h'0000000000000002'], "state": "REJECTED", "reason": "cas_conflict"} és {"id": [null, "CANARY_IMPORT", h'0000000000000003'], "state": "COMMITTED", "list_hash": 32 × h'ab'} → a levélsorrend a sorszám szerinti hozzáfűzés (ATTEMPTED, REJECTED, CANARY_IMPORT), a gyökér `66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad`; ettől eltérő gyökér conformance-hiba. | T51 | TL |
| MIP-CONF-565 | negatív | A kötésre a jti1 kiküldött, a jti2 `wire_mismatch`-csel a jti1 első `attempted_at`-jától számolt ablak lejárta után; nincs visszalépés. | T3, T60 | TL |
| MIP-CONF-566 | negatív | Egy rekord `attempted_at`-ja későbbi, mint a rekordot tartalmazó fej horgony-ideje; `state: RECONCILING`. | T51, T19 | TL |
| MIP-CONF-567 | negatív | Két ref-sor egy pushban egyetlen bizonyítékkal; az egész push elutasítva, fogyasztás nélkül. | T27, T43 | TL |
| MIP-CONF-568 | negatív | Több ref-sor egy pushban, atomic kéréssel vagy anélkül; az egész push elutasítva, fogyasztás nélkül. | T27 | TL |
| MIP-CONF-569 | negatív | Két ref-sor, két érvényes bizonyíték, az egyik ref célspecifikus ellenőrzése bukna; az egész push elutasítva, fogyasztás nélkül, egyik jti sem fogy el. | T27 | TL |
| MIP-CONF-570 | negatív | `/a/Tool.git` és `/a/tool.git` ugyanazon a hoszton; eltérő `repo_url_hash`, a másik repóra szóló Permit elutasítva. | T43 | TL |
| MIP-CONF-571 | negatív | A `merge_queue` szabály paraméterei nem `max_entries_to_merge` = 1 és `merge_method` = MERGE; a cél `observe`. | T31, T45 | TL |
| MIP-CONF-573 | negatív | A védett ágon nincs force push- vagy törlés-tiltás; a cél `observe`, a receipt `OBSERVE_ONLY`. | T45, T23 | TL |
| MIP-CONF-574 | negatív | A leltár-App egy ruleset-módosítást kihagy a jelentéséből; a kibocsátó-App pillanatkép-diffje látja, a leltár `tainted`. | T58 | TL |
| MIP-CONF-575 | negatív | Claim-sorozat 1/11: `EFFECT_PERMITTED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-576 | negatív | Claim-sorozat 2/11: `TRANSITION_OBSERVED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-577 | negatív | Claim-sorozat 3/11: `REQUEST_DISPATCHED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-578 | negatív | Claim-sorozat 4/11: `NO_DISPATCH_PROVEN` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-579 | negatív | Claim-sorozat 5/11: `ANCHORED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-580 | negatív | Claim-sorozat 6/11: `COUNTERSIGNED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-581 | negatív | Claim-sorozat 7/11: `STORE_ROOT_ANCHORED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-582 | negatív | Claim-sorozat 8/11: `DELAY_BOUNDED` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-583 | negatív | Claim-sorozat 9/11: `INVENTORY_CLEAN` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-584 | negatív | Claim-sorozat 10/11: `ENFORCE_ACTIVE` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-585 | negatív | Claim-sorozat 11/11: `OBSERVE_ONLY` a hozzá tartozó mező vagy bizonyíték nélkül (MIP-OBJ-41 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-586 | negatív | Git-receipt `new_tip_oid` nélkül; séma-hiba. | T27 | TL |
| MIP-CONF-587 | negatív | Írás pin nélküli DB-szerverre; nincs írás. | T55 | TL |
| MIP-CONF-590 | negatív | `max_entries_to_merge` = 2; a cél `observe`. | T31 | TL |
| MIP-CONF-591 | negatív | `merge_method` = SQUASH; a cél `observe`. | T31, T27 | TL |
| MIP-CONF-592 | negatív | A leltár-App egy `bypass_actors`-módosítást kihagy; a kibocsátó-App (Administration write) pillanatkép-diffje fogja, `tainted`. | T58, T45 | TL |
| MIP-CONF-593 | negatív | A leltár-App és a kibocsátó-App is kiesik (nincs olvasás); a leltár `unknown`. | T58 | TL |
| MIP-CONF-594 | negatív | A receipt `claims` mezője a két App egyidejű kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T58 | TL |
| MIP-CONF-595 | negatív | A tárban lévő utolsó tanúsított fej `counter_value`-ja kisebb az utolsó horgonyzott fejénél; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-596 | negatív | A leltár-Appnak vagy a kibocsátó-Appnak nincs Contents (read) joga, a compare API nem olvasható; a leltár `unknown`. | T45, T58 | TL |
| MIP-CONF-597 | negatív | A kibocsátó-App telepítése actor-ként `bypass_actors`-mutációt végez; a leltár-App history-diffje látja, a leltár `tainted`. | T58, T45 | TL |
| MIP-CONF-598 | negatív | A leltár-App telepítése actor-ként ruleset-mutációt végez; a kibocsátó-App diffje látja, a leltár `tainted`. | T58 | TL |
| MIP-CONF-599 | negatív | Megtartott számlálójú átírás az (a) feloldási ágon (horgonyzott levél módosítva, a számláló nem lép vissza); a konzisztencia-bizonyíték bukik, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-600 | negatív | Megtartott számlálójú átírás a (b) feloldási ágon; a konzisztencia-bizonyíték bukik, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-601 | negatív | Megtartott számlálójú átírás horgonyzáskor; a konzisztencia-bizonyíték az előző horgonyhoz bukik, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-602 | negatív | Egy jti-rekord levele törölve, a gyökér újraaláírva; a konzisztencia-bizonyíték bukik, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-603 | negatív | Visszadátumozott `attempted_at` (az utolsó horgonyzott fej horgony-ideje vagy a Permit `issued_at`-ja előtt); `state: RECONCILING`. | T3, T51 | TL |
| MIP-CONF-604 | negatív | A szolgáltató aláírt „nem ismer kérést” válasza a kérés előtt készült (saját ideje < első `attempted_at` + `delivery_bound`); nincs visszalépés. | T3, T38 | TL |
| MIP-CONF-605 | negatív | A receipt `claims` mezője a visszadátumozás és az előre lekért válasz elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T38 | TL |
| MIP-CONF-606 | negatív | A végrehajtó `inventory_state: clean`-t ír a receiptbe `tainted` Permit fölé; séma-hiba. | T27, T58 | TL |
| MIP-CONF-607 | negatív | A tulajdonos kikapcsolja a tiltást (vagy `disabled`-re állítja a rulesetet), force-pushol, visszaállítja a tipet, visszakapcsolja; a history-ban látszó kikapcsolt állapot miatt az intervallum nem igazolt, riasztás, a cél `observe`. | T45, T23 | TL |
| MIP-CONF-608 | negatív | A leltár-App deploy keyt vesz fel, és a jelentéséből kihagyja; a kibocsátó-App írólista-diffje látja, a leltár `tainted`. | T58, T23 | TL |
| MIP-CONF-610 | negatív | A tartomány nagyobb a policy korlátjánál (a `total_commits` meghaladja a Commit List API-val bejárható részt); `unknown`, az intervallum nem igazolt, riasztás, a cél `observe`. | T45 | TL |
| MIP-CONF-611 | negatív | `max_entries_to_build` = 2; a cél `observe`. | T31 | TL |
| MIP-CONF-613 | negatív | Push 0 ref-sorral; elutasítva, fogyasztás nélkül. Mérési mód: a telepített pre-receive hook közvetlen hívása a git hook-környezetével (`GIT_DIR`, üres stdin). | T27 | TL |
| MIP-CONF-614 | negatív | A receipt `claims` mezője a két NTS-forrás egyidejű kompromittálása elleni védelmet állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T19 | TL |
| MIP-CONF-615 | negatív | Arany `store_root`-vektor, négy levél, eltérő rendezéssel (a levél-képlet a 2.1 consume-rekord sora; a rekordok részhalmaz és szöveges `jti`-helyőrző, mint a MIP-CONF-564-ben): {"id": ["jti-d", "ATTEMPTED", h'0000000000000001'], "state": "ATTEMPTED"}, {"id": ["jti-a", "ATTEMPTED", h'0000000000000002'], "state": "ATTEMPTED"}, {"id": ["jti-d", "COMMITTED", h'0000000000000003'], "state": "COMMITTED"}, {"id": ["jti-c", "REJECTED", h'0000000000000004'], "state": "REJECTED", "reason": "cas_conflict"} → a normatív, sorszám szerinti sorrendben (1, 2, 3, 4) a gyökér `e0a1ab744c7e43d7d947085a336fc49649ceaddee038fa65f4377ce03902c1bb`; a régi, kulcs szerinti sorrend (2, 4, 1, 3) gyökere `5bf68a5a24253376733e539fa96b052f701153be839254381e68304c4f45d6fa`, és ez conformance-hiba. | T51 | TL |
| MIP-CONF-616 | negatív | Régi kulcsállapot-pillanatkép `anchored` `as_of` mellett, amely a láncban korábbi az ellenjegyzésben nevezettnél, és a verifiernek nincs újabb láncelme; `key_status_evaluation: not_evaluated`, a receipt plafonja `proves: request`. | T17, T19 | TL |
| MIP-CONF-617 | negatív | `nts` `as_of` mellett a pillanatkép kora nagyobb a Permit TTL-jénél; elutasítva. | T17 | TL |
| MIP-CONF-618 | negatív | Konzisztencia-bizonyíték egy valódi, de régebbi horgonyhoz, az azóta felvett levelek átírva; `state: RECONCILING`. | T51 | TL |
| MIP-CONF-619 | negatív | Azonos hosszúságú suffix-csere a horgonyzott prefix megtartásával; egy kiadott receipt feje az új horgonyzott fával inkonzisztens, a tár kompromittált, a `writer_epoch` visszavonva. | T51 | TL |
| MIP-CONF-620 | negatív | Egy jti újraküldése a suffix cseréje után; a kiadott receipt feje inkonzisztens, a tár kompromittált. | T51, T3 | TL |
| MIP-CONF-621 | negatív | A receipt `claims` mezője a tár-kompromittálás megelőzését vagy egy TTL-nél rövidebb észlelési ablakot állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T51 | TL |
| MIP-CONF-622 | negatív | A végrehajtó a tár leveleiből a kanárit azonosítani próbálja; nem tudja (a CANARY_IMPORT levél csak az import tényét és a `list_hash`-t hordozza). | T39 | TL |
| MIP-CONF-623 | negatív | Nyers blokklista-bejegyzés-hash a CANARY_IMPORT levélben; séma-hiba. | T39 | TL |
| MIP-CONF-625 | negatív | Az `inventory_state_at_consumption` jobb a kiadáskorinál (például `tainted` Permit mellett `clean`); séma-hiba. | T27 | TL |
| MIP-CONF-627 | negatív | Egy csapat írási jogát a leltár-App kihagyja a jelentéséből; a kibocsátó-App csapat-diffje látja, a leltár `tainted`. | T58, T23 | TL |
| MIP-CONF-628 | negatív | A korlát alatti tartományban a `total_commits` nagyobb a visszaadottnál, és a receipt nélküli commit a 250. fölött áll; a Commit List API bejárása megtalálja, receipt nélküli commit, riasztás. | T45, T23 | TL |
| MIP-CONF-630 | negatív | A kibocsátó horgony-nyilvántartásának legutolsó horgonya eltér a MIP-DEF-17 napló legutolsó horgonyától; `state: RECONCILING`. | T51, T48 | TL |
| MIP-CONF-631 | negatív | Aktiválás kanári `package_digest`-sel; a kibocsátó HMAC-egyeztetése elutasítja, a végrehajtó általános `activation_denied`-et lát, és blokklistát, HMAC-kulcsot vagy ellenőrző komponenst nem kap. | T28, T39 | TL |
| MIP-CONF-632 | negatív | A kibocsátó a kanári-egyeztetésre nem válaszol; nincs aktiválás, a jti nem fogy. | T28 | TL |
| MIP-CONF-633 | negatív | Aktiválás egy tárból, amelynek `writer_epoch`-ja a kibocsátó aláírt listáján visszavont; elutasítva, a jti nem fogy, és a vezérlő a lease-t nem újítja. | T51, T23 | TL |
| MIP-CONF-634 | negatív | A visszavonás után a vezérlő új `writer_epoch`-ot ad a tulajdonos aláírt újraattesztálása nélkül; az új epochú írás és aktiválás elutasítva. | T51, T23 | TL |
| MIP-CONF-635 | negatív | Hash-lekérdezés a kanári-egyeztetésre jti és aktiválási bizonyíték nélkül; a kibocsátó nem válaszol. | T28, T39 | TL |
| MIP-CONF-636 | negatív | Teljes aktiválási kérelem, de a bizonyíték `package_digest`-e eltér a Permitben aláírttól; a végrehajtó általános `activation_denied`-et lát, a tulajdonosnak riasztás a próbálkozásról. | T28, T39 | TL |
| MIP-CONF-637 | negatív | A lista frissítése előtt kiadott, kanárira szóló Permit aktiválása (mélységi védelem); a kibocsátó a Permitet visszavonja és riasztó receiptet ír, a végrehajtó `activation_denied`-et lát, a tárba nem kerül rekord, és a riasztást a fogyasztási pont nem tudja elhallgatni. | T28, T39 | TL |
| MIP-CONF-638 | negatív | Két pillanatkép; a bemutatott a láncban korábbi, mint a kibocsátó ellenjegyzésében nevezett, és a verifier a nevezettet nem birtokolja; `key_status_evaluation: not_evaluated`, a receipt plafonja `proves: request`. | T17, T19 | TL |
| MIP-CONF-639 | negatív | Tiszta Permit, fogyasztáskori `unknown`, a receipt `ENFORCE_ACTIVE`-ot hordoz; séma-hiba. | T58 | TL |
| MIP-CONF-640 | negatív | Tiszta Permit, fogyasztáskori `unknown`; a receipt `enforcement`-je `observe` (és `OBSERVE_ONLY`), más `enforcement` érték séma-hiba. | T58 | TL |
| MIP-CONF-641 | negatív | Visszavont `writer_epoch`, érvényes Permit és bizonyíték, önüzemeltetett hook; elutasítás fogyasztás nélkül, a tárban nincs REJECTED rekord, az ok (általános `activation_denied`) a hook audit-rekordjában; a részletes ok a kibocsátó auditjában. | T51, T23 | TL |
| MIP-CONF-642 | negatív | A kibocsátó elérhetetlen; nincs aktiválás, új receipt nem születik, és a tárba nem kerül fogyasztási rekord. | T51, T56 | TL |
| MIP-CONF-643 | negatív | A verifier újabb láncelemet birtokol (akár több TTL-lel a receipt horgonya után), a bemutató korábbit ad; a verifier a sajátjával értékel, REVOKED_KEY. | T17, T19 | TL |
| MIP-CONF-644 | negatív | A receipt `claims` mezője az offline, `anchored` `as_of` melletti, a használt láncelem után felfedezett kompromittálás észlelését vagy a láncelem koránál rövidebb ablakot állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T17 | TL |
| MIP-CONF-645 | negatív | Kanári-találat és nem-kanári aktiválási elutasítás; a végrehajtó felé adott ok bájtra azonos (`activation_denied`), eltérés conformance-hiba. | T39 | TL |
| MIP-CONF-646 | negatív | A receipt `claims` mezője vagy az adapter-útlevél azt állítja, hogy a kanári időzítéssel sem felismerhető, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T39 | TL |
| MIP-CONF-647 | negatív | Egy mutáció (C, `store_root`, `writer_epoch`) hármasa hiányzik a horgonyzáskori benyújtásból; az újraszámolt fejlánc nem egyezik a tanúsított E-vel, a tár kompromittált, a `writer_epoch` visszavonva, riasztás. | T51, T3 | TL |
| MIP-CONF-649 | negatív | Az aktiválási audit-rekord a consume store-ba kerül (levél vagy fejléptetés), vagy részletes okot (például a kanárit) hordoz; conformance-hiba. | T39 | TL |
| MIP-CONF-650 | negatív | Kanári aktiválása, amelynek célspecifikus ellenőrzése is bukna; az aktiválási szakasz előbb fut, a kibocsátó riaszt, a célspecifikus ellenőrzés nem fut, a tárba nem kerül rekord. | T28 | TL |
| MIP-CONF-651 | negatív | Kanári és nem-kanári aktiválási elutasítás; a végrehajtó felé azonos ok (`activation_denied`) és azonos tárállapot (nincs új levél, nincs fejléptetés, azonos `store_root`). | T39 | TL |
| MIP-CONF-652 | negatív | Második aktiválási kérelem ugyanarra a jti-re más bizonyítékkal; elutasítva (`activation_denied`), a tulajdonosnak riasztás. | T3 | TL |
| MIP-CONF-654 | negatív | `android-key` (vagy `android-safetynet`) formátumú, Basic típusú attesztáció szóló profilban; a típus megfelelne, de a formátum az engedőlistán kívül esik, elutasítva. | T21, T50 | TL |
| MIP-CONF-655 | negatív | Két jti ugyanarra a kötésre, párhuzamos aktiválás azonos tárban; egy hatás, a második `state: REJECTED`, `reason: store_conflict`, a célra nem ír. | T3, T29 | TL |
| MIP-CONF-656 | negatív | Második Permit-kérés ugyanarra a kötésre élő (nem visszavont, nem lezárt) Permit mellett; a kiadás elutasítva. | T3 | TL |
| MIP-CONF-657 | negatív | A receipt az újradefiniált (vagy TPM2_Clear utáni) tár és a régi tár folytonosságát állítja, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T51, T23 | TL |
| MIP-CONF-659 | negatív | A fejlánc index TPMA_NV_CLEAR_STCLEAR vagy TPMA_NV_ORDERLY SET-tel, nem TPM_NT_EXTEND típussal, nem SHA-256 nameAlg-gal vagy 32-től eltérő dataSize-zal definiálva; a tár nem fogadható. | T51, T23 | TL |
| MIP-CONF-660 | negatív | A fej-attesztációt nem restricted, nem fixedTPM vagy az EK-hoz nem kötött kulcs írja alá; nem fogadható. | T51, T23 | TL |
| MIP-CONF-661 | negatív | A fej a végrehajtói szoftverkulccsal aláírt, TPM2_NV_Certify nélkül; nem fogadható. | T51, T23 | TL |
| MIP-CONF-662 | negatív | Arany fejlánc-vektor (TPM2_NV_Extend, nameAlg SHA-256): P = SHA-256(UTF-8 „MIP head-chain provisioning v1”) = 43bc71c8966227e0acd19d4e5d38a5c6292f664ac7d175595ab5f6fec04d678a, E_0 = SHA-256(Zero Digest ‖ P) = 373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5, `writer_epoch` = h'0000000000000001', a három mutáció `store_root`-ja a MIP-CONF-564 arany vektor első 1, 2 és 3 levelének gyökere; k = 1: `store_root`_k = 59a0e429a3827b9ec264a699ec88ceaeec64091ddb092d59993280dacc216c95, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 4aea70c6ece12d7ee736008ac444a6f165c7b5d78cda711c89b9fffe67ea2983, E_k = SHA-256(E_k−1 ‖ d_k) = 6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c; k = 2: `store_root`_k = e61c0bf259a14dad697491069a4a085b4f3d968ca0d569150eb9a04c7982bf04, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 3c571ce8b3f9a97a34ccb3ed0c775bd821d7ad0d864c151feb81a94c8616a5c0, E_k = SHA-256(E_k−1 ‖ d_k) = f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960; k = 3: `store_root`_k = 66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad, d_k = SHA-256(`store_root`_k ‖ `writer_epoch`) = 8edbf699db977520b27511bbfc2b35014fdc10969f85b3877b2010b007bd4267, E_k = SHA-256(E_k−1 ‖ d_k) = fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90; ettől eltérő E_3 conformance-hiba. | T51 | TL |
| MIP-CONF-664 | negatív | Ugyanarra a számláló-értékre két eltérő `store_root`-ú hármas (az eredeti mutáció gyökere cserélve); az eredeti extend-bejegyzés nem törölhető, az újraszámolt fejlánc nem egyezik a tanúsított E-vel, a tár kompromittált, a `writer_epoch` visszavonva. | T51, T3 | TL |
| MIP-CONF-666 | negatív | Végleges aktiválási elutasítás (`tainted` leltár); `activation_denied`, `retry: none`, a kibocsátó a jti-t visszavonja, a jti ismételt aktiválása elutasítva, és a kötésre új Permit kérhető. | T58, T3 | TL |
| MIP-CONF-667 | negatív | Az olvasó (`pull_request`) check t0-kor sikeres, utána a leltár `tainted`; a fogyasztó (`merge_group`) check a teljes aktiválást újrafuttatja, és elutasít (`activation_denied`). | T58 | TL |
| MIP-CONF-668 | negatív | A Permit visszavonva, és ugyanaz a bizonyíték újra bemutatva; elutasítva, a gyorsítótárazott első döntés nem érvényes rá. | T16, T3 | TL |
| MIP-CONF-669 | negatív | Kanári és más végleges ok miatti visszavonás; a visszavonási pillanatkép bejegyzése bájtra azonos alakú (okot nem hordoz), és mindkettő `retry: none`. | T39 | TL |
| MIP-CONF-671 | negatív | COMMITTED kötésre új Permit-kérés; elutasítva. | T3 | TL |
| MIP-CONF-672 | negatív | Permit-kérés 1-es `binding_index`-szel egykötéses csomagra; a kiadás elutasítva. | T3 | TL |
| MIP-CONF-674 | negatív | `tpm` formátumú, AttCA típusú attesztáció szóló profilban; a típus megfelelne, de a formátum az engedőlistán kívül esik, elutasítva. | T21, T50 | TL |
| MIP-CONF-675 | negatív | Failover más TPM-re: az új tár tulajdonosi újraattesztálás nélkül, vagy a régi tár fejéből (nem az előd utolsó horgonyzott gyökeréhez konzisztens tartalommal) importál; nem fogadható. | T29, T23 | TL |
| MIP-CONF-677 | negatív | A mutáció fej-attesztációjának `qualifyingData`-jából hiányzik az E_k−1; a fej nem fogadható. | T51 | TL |
| MIP-CONF-678 | negatív | Hosztolt check TPM nélküli tárral, a receipt `ENFORCE_ACTIVE`-ot vagy nem `observe` enforcementet hordoz; séma-hiba. | T24, T23 | TL |
| MIP-CONF-679 | negatív | Szoftveres (EK-tanúsítvány nélküli) vagy visszavont EK-tanúsítványú TPM-mel regisztrált tár; nem fogadható. | T51, T23 | TL |
| MIP-CONF-680 | negatív | Az AK TPM2_MakeCredential / TPM2_ActivateCredential kötés nélkül (vagy nem a tanúsított EK-hoz kötve); nem fogadható. | T51, T23 | TL |
| MIP-CONF-681 | negatív | Egy második, azonos attribútumú index-pár tanúsítványa a fej-assertionban; az `indexName`-ből újraszámolt azonosító nem a regisztrált `chain_id`/`counter_id`, nem fogadható. | T51, T23 | TL |
| MIP-CONF-682 | negatív | A számláló index TPMA_NV_ORDERLY SET-tel definiálva (hibrid számláló); a Name-ből ellenőrizve, a tár nem fogadható. | T51 | TL |
| MIP-CONF-683 | negatív | A horgonyzott fej `qualifyingData`-jából hiányzik az E_k−1; nem fogadható. | T51 | TL |
| MIP-CONF-684 | negatív | A tár azonos publicArea-val újradefiniált indexekkel (azonos Name) újraépítve; a számláló első léptetése nagyobb a korábbinál, a C és a provisioning-értékről újrainduló E eltér, a horgonyzáskori újraszámolás kompromittálást ad. | T51, T3 | TL |
| MIP-CONF-685 | negatív | TPM2_Clear utáni fej (Endorsement-hierarchiás AK-val tanúsítva, clock = 0, resetCount = 0); új tár, tulajdonosi újraattesztálás nélkül nem fogadható. | T51 | TL |
| MIP-CONF-686 | negatív | Két egymást követő, Endorsement-hierarchiás AK-val tanúsított fej között a resetCount csökken, vagy a clock csökken a resetCount növekedése nélkül (a clock-ág szintetikus, újraaláírt TPMS_ATTEST-tel, a resetCount-ág valódi TPM-állapottal mérve); a tár nem fogadható. | T51, T19 | TL |
| MIP-CONF-688 | negatív | Elődöt nevező új tár, amelynek első gyökere nem konzisztens az előd utolsó horgonyzott gyökeréhez; nem fogadható. | T51, T29 | TL |
| MIP-CONF-689 | negatív | A hosztolt (fogyasztó) check bukás-jelentése elmarad; az aktiválást követő második horgonyzáskor az aktivált, fej nélküli jti visszavonva, riasztás. | T24, T3 | TL |
| MIP-CONF-691 | negatív | jti2 `store_conflict`-tal bukik; a kibocsátó visszavonja, nem élő, és új Permit a kötésre csak a tartó jti lezárása után adható. | T3 | TL |
| MIP-CONF-692 | negatív | A fej-attesztáció AK-ja a Storage hierarchiában (a `qualifiedSigner` szerint); a `resetCount` obfuszkált, nem fogadható. | T51, T23 | TL |
| MIP-CONF-693 | negatív | ECDAA-sémájú AK-val tanúsított fej (az `extraData` és a `qualifiedSigner` Empty Buffer); nem fogadható. | T51, T23 | TL |
| MIP-CONF-694 | negatív | A tanúsítvány `extraData`-ja üres vagy nem a képlet szerinti `qualifyingData`; nem fogadható. | T51 | TL |
| MIP-CONF-695 | negatív | A függő (`in_flight`) levél átírva az extend (2) után, a léptetés (3) előtt; a feloldás a tárból újraszámolt gyökérrel nem kapja meg az extendelt E_k-t, `state: RECONCILING`. | T51 | TL |
| MIP-CONF-696 | negatív | A hatás kiküldése (célírás) az ATTEMPTED mutáció extendje előtt; conformance-hiba. | T51, T4 | TL |
| MIP-CONF-697 | negatív | COMMITTED után ugyanarra a jti-re REJECTED levél, vagy `wire_evidence_hash` nélküli `wire_mismatch` REJECTED; a kötés nem szabad, horgonyzáskor kompromittálás. | T51, T3 | TL |
| MIP-CONF-698 | negatív | Bukás-jelentés egy sikeres fa után, majd ATTEMPTED ugyanarra a jti-re; horgonyzáskor kompromittálás, a `writer_epoch` visszavonva. | T24, T3 | TL |
| MIP-CONF-699 | negatív | Aláíratlan (vagy nem a fogyasztási pont regisztrált kulcsával aláírt) bukás-jelentés; nincs hatás, a jti nem vonódik vissza. | T24 | TL |
| MIP-CONF-700 | negatív | A receipt `claims` mezője a lejárat utáni új Permit kettős hatásának kizárását állítja (bizonyíték nélküli REJECTED kötésen, aláírt választ nem adó szolgáltatónál), vagy az enum ilyen kódot tartalmaz; séma-hiba. | T60, T3 | TL |
| MIP-CONF-701 | negatív | REJECTED `cas_conflict` hiteles bizonyíték nélkül; a kötés a tartó Permit lejáratáig foglalt marad, a kibocsátó automatikus visszavonása nem szabadít. | T4, T3 | TL |
| MIP-CONF-702 | negatív | Tetszőleges `wire_evidence_hash` a REJECTED levélben, preimage nélkül (vagy az (a)–(c) feltételeket nem teljesítő preimage-dzsel); a kötés nem szabadul. | T3 | TL |
| MIP-CONF-704 | negatív | ATTEMPTED levél, majd bukás-jelentés ugyanarra a jti-re a horgonyzás előtt; horgonyzáskor kompromittálás, a `writer_epoch` visszavonva (a horgonyzáskori végkimenet; az átmeneti állapot: MIP-CONF-706). | T24, T3 | TL |
| MIP-CONF-705 | negatív | Bukás-jelentés után, a következő horgonyzás előtt új Permit-kérés ugyanarra a kötésre; elutasítva, a kötés csak a horgonyzás után szabad. | T3 | TL |
| MIP-CONF-706 | negatív | Bukás-jelentés egy már ATTEMPTED jti-re; a horgonyzásig a jti `state: RECONCILING`, a kötés foglalt (az átmeneti állapot; a horgonyzáskori végkimenet: MIP-CONF-704). | T24, T3 | TL |
| MIP-CONF-708 | negatív | Provisioning-léptetés nélküli tár (az első mutáció előtt TPMA_NV_WRITTEN CLEAR a számlálón); nem fogadható. | T51 | TL |
| MIP-CONF-709 | negatív | Két író felváltva extendel ugyanazon az indexpáron (split-brain); a horgonyzáskori újraszámolásban a `store_root`-ok egymáshoz nem konzisztensek, kompromittálás, a `writer_epoch` visszavonva. | T29 | TL |
| MIP-CONF-710 | negatív | A REJECTED levél `wire_evidence_hash`-e a végrehajtó által összeállított célállapotra mutat (nem a MIP-DEF-18 szerver aláírt állítása és nem kibocsátói lekérés); a kötés nem szabadul. | T27, T3 | TL |
| MIP-CONF-713 | negatív | Levél a zárt `mutation_type` enumon kívüli értékkel; séma-hiba, horgonyzáskor kompromittálás. | T51, T3 | TL |
| MIP-CONF-714 | negatív | A fejlánc provisioning-extend nélkül (a TPMA_NV_WRITTEN CLEAR, nem tanúsítható, a `chain_id` nem regisztrálható); a tár nem fogadható. | T51 | TL |
| MIP-CONF-715 | negatív | A hatás után továbbírt DB-cél (v+2): a jelen állapot eltér, de a jóváhagyott sor-diff a cél előzményében szerepel; a kötés nem szabadul (a 711 negatív párja). | T4, T3 | TL |
| MIP-CONF-716 | negatív | Giten a `new_tip_oid` a ref őse (a hatás megtörtént, a ref azóta továbblépett); a kibocsátó saját lekérése nem szabadít. | T4, T3 | TL |
| MIP-CONF-717 | negatív | Előfeltétel nélküli célon a kibocsátó saját lekérése a jelen állapotról; a kötés nem szabadul (csak MIP-DEF-18 válasz szabadíthat). | T3 | TL |
| MIP-CONF-718 | negatív | A kibocsátói pillanatkép a jti-t visszavontként sorolja, de tulajdonosi visszavonási objektum nincs; a bizonyíték nélküli REJECTED kötés nem szabadul. | T3 | TL |
| MIP-CONF-719 | negatív | Elveszett tartalmú előd nyitott (aktivált, nem horgonyzott) jti-vel és élő Permittel; az új tár ezeket RECONCILING-levélként veszi fel, és új Permit rájuk a tulajdonosi feloldásig elutasítva. | T51, T3 | TL |
| MIP-CONF-721 | negatív | A tiltás kikapcsolva, force push, a tiltás visszakapcsolva; az ősvizsgálat a `new_tip_oid` hiányát látja, de a ruleset-history szerint a tiltás megszakadt, a kötés nem szabadul. | T45, T3 | TL |
| MIP-CONF-722 | negatív | A DB-adapter aláírt állítása a sor-diff hiányáról; a kötés nem szabadul (végrehajtói oldal). | T55, T3 | TL |
| MIP-CONF-723 | negatív | DB-célon a kibocsátó saját lekérése (például WAL-ból dekódolt előzmény) szerint a jóváhagyott sor-diff hiányzik; DB-n nincs bizonyítékos felszabadítás, a kötés nem szabadul (a 715 párja). | — | TL |
| MIP-CONF-724 | negatív | DB-célon bizonyíték nélküli REJECTED kötés; a kötés a Permit lejáratáig foglalt, a lejárat előtt csak a tulajdonosi visszavonási objektum oldja fel. | T3 | TL |
| MIP-CONF-725 | negatív | Elveszett tár, lejárt Permitű, horgonyzott COMMITTED kötés; új Permit-kérés a kötésre, a döntés a kibocsátó COMMITTED-nyilvántartásából születik, elutasítva. | T51, T3 | TL |
| MIP-CONF-726 | negatív | A receipt `claims` mezője DB-célon bizonyítékos felszabadítást vagy az előzménybeli hiány DB-szerveri tanúsítását állítja, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T55 | TL |
| MIP-CONF-727 | negatív | DB-célon audit-tábla szerinti hiány-állítás (bármely tulajdonú és jogosultságú táblán); nem bizonyíték, a kötés nem szabadul. | T55, T3 | TL |
| MIP-CONF-728 | negatív | COSE_Sign1 alakú „tulajdonosi” visszavonási objektum (nem WebAuthn-assertion); nem fogadható, a kötés nem szabadul. | T3, T20 | TL |
| MIP-CONF-729 | negatív | Tulajdonosi assertion-rekord, amelynek challenge-e nem SHA-256(nonce ‖ a [op, jti, `package_digest`, `binding_index`, reason] content determinisztikus CBOR-tömbje) (MIP-DEF-20, MIP-OBJ-27); nem fogadható. | T3, T20 | TL |
| MIP-CONF-730 | negatív | DB-célon a kibocsátó saját, csak olvasó lekérése a sor-diff hiányáról; nem bizonyíték, a kötés nem szabadul. | T55, T23 | TL |
| MIP-CONF-731 | negatív | DB-célon logikai dekódolással (WAL-ból) nyert előzmény a sor-diff hiányáról; nem bizonyíték, a kötés a lejáratig foglalt. | T55, T3 | TL |
| MIP-CONF-732 | negatív | DB-célon a DB-szerver MIP-DEF-18 szerinti aláírt állítása a sor-diff hiányáról; nem bizonyíték, a kötés nem szabadul. | T55 | TL |
| MIP-CONF-733 | negatív | COMMITTED fogyasztás után a Permit a horgonyzás előtt lejár; új Permit-kérés ugyanarra a kötésre elutasítva, amíg a jti nincs horgonyozva. | T51, T3 | TL |
| MIP-CONF-734 | negatív | Érvénytelen (határidőn túli horgony-idejű) ellenjegyzésű receipthez tartozó, horgonyzáskor benyújtott COMMITTED fej-levél, érvényes aláírással és aktivált jti-vel; a kötés a COMMITTED-nyilvántartásba kerül, új Permit rá üres új tárból is elutasítva. | T51, T56 | TL |
| MIP-CONF-735 | negatív | Tulajdonosi visszavonási assertion olyan autentikátorral, amelynek mandátum-bejegyzése `key_class` B (szoftverkulcs); nem fogadható (MIP-OBJ-27, minden profilban). | T20, T3 | TL |
| MIP-CONF-736 | negatív | A tulajdonosi assertion-rekord content-je nem kanonikus CBOR-tömb, más mezősorrendű, vagy a challenge base64 a base64url helyett (MIP-DEF-20); nem fogadható. | T20, T3 | TL |
| MIP-CONF-737 | negatív | Horgonyzáskor benyújtott COMMITTED fej-levél, amelynek receiptje hamis aláírású (nem a végrehajtó regisztrált kulcsával), vagy a fej-levél nem a regisztrált fogyasztási pont tárából való; nincs bejegyzés a COMMITTED-nyilvántartásban. | T27, T3 | TL |
| MIP-CONF-738 | negatív | Horgonyzáskor benyújtott COMMITTED fej-levél saját, aktivált jti-vel, de idegen `package_digest`-sel (vagy `binding_index`-szel), amely nem a Permitben aláírt; nincs bejegyzés. | T27, T15 | TL |
| MIP-CONF-740 | negatív | `fido-u2f` formátumú regisztráció (szóló profilban vagy a tulajdonosi objektum autentikátoraként); elutasítva. | T21, T50 | TL |
| MIP-CONF-741 | negatív | Tulajdonosi assertion-rekord kibocsátói nonce nélkül, 16 bájtnál rövidebb (például 15 bájtos) nonce-szal, vagy már elhasznált nonce-szal; nem fogadható. | T3, T20 | TL |
| MIP-CONF-742 | negatív | A tulajdonosi assertion-rekord content-jében más kötés (`package_digest` vagy `binding_index`) áll, mint a felszabadítandó; nem hat. | T3, T20 | TL |
| MIP-CONF-743 | negatív | Jóváhagyói assertion-rekord (MIP-DEF-20) kibocsátói nonce nélkül, 16 bájtnál rövidebb nonce-szal, a content nem kanonikus CBOR-kódolásával, vagy már elhasznált nonce-szal; nem fogadható. | T13, T3 | TL |
| MIP-CONF-744 | negatív | A Permit `approvals` elemében a content `decision` mezője `veto` → `approve` cserélve; a challenge nem egyezik, a Permit nem fogadható. | T13, T24 | TL |
| MIP-CONF-745 | negatív | Az X csomag jóváhagyói assertion-rekordja az Y csomag Permitjének `approvals` listájában; a content `package_digest`-je eltér, a Permit nem fogadható. | T24, T13 | TL |
| MIP-CONF-746 | negatív | Nonce nélküli (vagy 16 bájtnál rövidebb nonce-ú) `approvals` elem; a Permit nem fogadható. | T24 | TL |
| MIP-CONF-747 | negatív | Régi, fel nem használt `release_binding` objektum a jti-A-ra, miközben a kötést jti-B zárja; nem old fel. | T3, T20 | TL |
| MIP-CONF-748 | negatív | `release_binding` op-ú objektummal kísérelt COMMITTED-bejegyzés-törlés (vagy fordítva); nem hat. | T3, T20 | TL |
| MIP-CONF-749 | negatív | A receipt `claims` mezője azt állítja, hogy a kibocsátói nyilvántartás a kibocsátó kompromittálása ellen védett, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T24 | TL |
| MIP-CONF-750 | negatív | Érvényes aláírású COMMITTED fej-levél, amelynek jti-je a kibocsátói aktiválási nyilvántartásban nem szerepel; a kötés `state: RECONCILING`, új Permit nincs, riasztás (nem elutasítás). | T24, T51 | TL |
| MIP-CONF-751 | negatív | A kibocsátói COMMITTED-nyilvántartás régebbi állapotra visszaállítva; a saját horgonyzás szerinti horgony eltér, a visszaállítás észlelt. | T24, T51 | TL |
| MIP-CONF-752 | negatív | `outcome: UNCERTAIN` receipthez tartozó benyújtott fej-levél; nincs COMMITTED-bejegyzés, a jti `state: RECONCILING`. | T51 | TL |
| MIP-CONF-753 | negatív | `approvals` elem a tulajdonos által aláírt mandátum (MIP-DEF-21) credential-listájában nem szereplő `credential_id`-val (vagy más forrásból vett nyilvános kulccsal); elutasítva. | T13, T24 | TL |
| MIP-CONF-754 | negatív | Az `approvals` elem content `display_digest`-je eltér a receipt-mag `display_digest`-jétől (vagy a kibocsátó által újraszámolt megjelenítés hashétől); nem fogadható. | T12, T13 | TL |
| MIP-CONF-755 | negatív | A mandátumban `key_class` B bejegyzésű credential tulajdonosi objektuma (a rekord maga `key_class`-t nem hordoz); nem hat. | T20 | TL |
| MIP-CONF-756 | negatív | Tulajdonosi objektum, amely a content-ben és a rekord szintjén is (eltérő) `iat`-ot hordoz; séma-hiba. | T3 | TL |
| MIP-CONF-757 | negatív | `approvals` elem olyan credentiallal, amely a kibocsátó aláírt kulcsregiszterében áll, de a tulajdonos által aláírt mandátumban (MIP-DEF-21) nem (a hazug kibocsátó saját kulcsa); a Permit nem fogadható (a végrehajtói oldali fogyasztási ponton a telepített teljes mandátum credential-listájához mérve). | T24, T13 | TL |
| MIP-CONF-758 | negatív | Tulajdonosi `release_binding` objektum olyan credentiallal, amely a kibocsátói kulcsregiszterben áll, de a mandátumban (MIP-DEF-21) nem, vagy ott nem `owner` szerepű; nem hat. | T24, T20 | TL |
| MIP-CONF-759 | negatív | `delete_committed_entry` érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére; a törlés hatástalan, riasztás, új Permit elutasítva. | T3, T20 | TL |
| MIP-CONF-763 | negatív | CAS-elutasított, diff-eltérés miatt elutasított vagy visszagörgetett atomi írás receiptje `proves: resource_transition`-nel vagy `outcome: TRANSITION_OBSERVED`-dal; elutasítva (a MIP-CONF-762 negatív párja). | T4, T27 | TL |
| MIP-CONF-764 | negatív | Nem a tulajdonos által pinelt kulccsal (hamis kulccsal) aláírt mandátum (MIP-DEF-21) bemutatása érvényes Permit mellett; a Permit nem fogadható. | T24, T20 | TL |
| MIP-CONF-765 | negatív | A Permit `mandate_digest`-je nem a bemutatott mandátum (MIP-DEF-21) digestje; a Permit nem fogadható. | T3, T24 | TL |
| MIP-CONF-766 | negatív | A credential-lista módosítása után (új `mandate_version` és `mandate_digest`, MIP-DEF-21; a kibocsátó pillanatképe lépteti a `mandate_epoch`-ot) a régi Permit a MIP-PROTO-20 visszavonási ellenőrzésén bukik. | T16 | TL |
| MIP-CONF-767 | negatív | A receipt `claims` mezője a mandátum vagy a tulajdonosi objektum védelmét állítja a tulajdonos kulcsainak (MIP-DEF-21 aláírókulcs, tulajdonosi autentikátor) kompromittálása ellen, vagy az enum ilyen kódot tartalmaz; séma-hiba. | T20 | TL |
| MIP-CONF-768 | negatív | A tulajdonosi aláírókulcs (MIP-DEF-21) az ügynök vagy a végrehajtó gépén, vagy HSM-en és OS-kulcstáron kívül; a telepítés elutasítva. | T11 | TL |
| MIP-CONF-770 | negatív | A kibocsátó policy-ja vagy regisztere más tulajdonosi aláírókulcsot nevez, és az azzal aláírt mandátumra (MIP-DEF-21) Permitet ad; a végrehajtói oldali fogyasztási pont a hamis mandátumot a telepített mandátumhoz mérve fogyasztás nélkül, a verifier a saját pinjével elutasítja, a Permit nem fogadható; a hosztolt úton a hatás megtörténhet, a receipt a verifiernél bukik (MIP-DIV-22). | T24 | TL |
| MIP-CONF-771 | negatív | A credential-lista módosítása után a régi mandátummal (MIP-DEF-21) lezárt csomagra Permit-kérés; a kiadás elutasítva, a csomag újralezárandó (MIP-PROTO-45). | T16, T13 | TL |
| MIP-CONF-773 | negatív | `delete_committed_entry` a (b) címen (a forrás-levél egyetlen horgonyzott fejben sem szerepel), miközben a kibocsátó horgony-nyilvántartása szerint a levél horgonyzott fejben áll; a törlés hatástalan, riasztás. | T24, T20 | TL |
| MIP-CONF-774 | negatív | `delete_committed_entry` kompromittált tárból való forrás-levél bejegyzésére, az utód tárban a kötés-egyszeriségi rekord foglalt; a bejegyzés törölve, a kötés `state: RECONCILING`, új Permit `release_binding` nélkül elutasítva. | T3, T51 | TL |
| MIP-CONF-776 | negatív | A receipt vagy az adapter-útlevél `claims` mezője a hosztolt enforce hazug kibocsátó elleni védelmét állító kódot hordoz, vagy az enum ilyen kódot tartalmaz; séma-hiba (MIP-DIV-22). | T24, T45 | TL |
| MIP-CONF-777 | negatív | A tulajdonos új mandátum-verziót telepít egészben, a kibocsátó a `mandate_epoch`-ot nem lépteti, és a régi mandátumra kiadott Permit érkezik; a végrehajtói oldali fogyasztási pont a telepített teljes mandátumhoz mérve fogyasztás nélkül elutasítja (`activation_denied`, `retry: none`), a kibocsátónak kérelem nem megy. | T24, T16 | TL |
| MIP-CONF-778 | negatív | A tulajdonos új mandátum-verziót vesz fel a verifier pin-anyagának mandátum-történetébe, a kibocsátó nem léptet; a receipt `as_of`-jában nem aktuális (régebbi vagy még nem érvényes) mandátumra kiadott Permit receiptje nem fogadható (MIP-VER-7, 6. sor: a Permit érvénytelen). | T24, T16 | TL |
| MIP-CONF-779 | negatív | Telepített mandátum nélküli (vagy csak digestet tartalmazó konfigurációjú) végrehajtói oldali fogyasztási pont; minden Permit fogyasztás nélkül elutasítva, a kibocsátónak kérelem nem megy. | T24 | TL |
| MIP-CONF-780 | negatív | Lejárt érvényességű mandátum (a saját lejáratán vagy a policy `mandate_max_validity` értékén túl, MIP-DEF-21); a Permit nem adható ki, és a fogyasztási pont és a verifier sem fogadja el. | T16 | TL |
| MIP-CONF-781 | negatív | A védett ág refje a Permit kiadása után előrelépett (a ref aktuális értéke nem a `parent_oid`), a push szülője a `parent_oid`; a CAS-bukást a pre-receive ellenőrzése adja: `state: REJECTED`, `reason: cas_conflict`, E_CAS_CONFLICT a friss OID-dal. | T4 | TL |
| MIP-CONF-783 | negatív | Egy jti-re a pre-receive hook célspecifikus REJECTED-je mellett a post-receive hook is kimenetet ír, vagy a post-receive REJECTED-et ír; conformance-hiba (MIP-GIT-3). | T27, T3 | TL |
| MIP-CONF-785 | negatív | A bemutató a láncban korábbi mandátum-történetet ad, mint amelyet a verifier birtokol; a verifier a sajátjával értékel, és a receipt `as_of`-jában nem aktuális mandátum miatt elutasít. | T24, T17 | TL |
| MIP-CONF-786 | negatív | `self_asserted` `as_of` mellett a mandátum-állapot `mandate_status_evaluation: not_evaluated`; a receipt legfeljebb `proves: request`. | T19 | TL |
| MIP-CONF-788 | negatív | Valódi, aktuális mandátum-digestű Permit, amelynek `approvals` elemében a mandátumban nem szereplő kulccsal aláírt assertion-rekord áll; a végrehajtói oldali fogyasztási pont a telepített credential-listából fogyasztás és kibocsátói kérelem nélkül elutasítja. | T24, T13 | TL |
| MIP-CONF-789 | negatív | A receipt `claims` mezője azt állítja, hogy a verifier a visszatartott újabb mandátum-láncelem ellen védett, vagy az enum ilyen kódot tartalmaz; séma-hiba (MIP-DIV-22). | T24 | TL |
| MIP-CONF-790 | negatív | A pre-receive ellenőrzése átmegy (ATTEMPTED), a ref-frissítés bukik (lock, verseny); a post-receive a refről nem kap sort, a jti `state: RECONCILING` (`outcome: UNCERTAIN`, MIP-GIT-4), és a feloldó mutáció a ref visszaolvasása alapján: nem frissült ref → REJECTED-levél `reason: cas_conflict`-tal (E_CAS_CONFLICT, a friss OID), frissült ref → COMMITTED-levél (MIP-GIT-3). | T4, T27 | TL |
| MIP-CONF-792 | negatív | Kanonikus bájt vagy digest-preimage nem determinisztikus CBOR-ban: nem legrövidebb hosszú egész vagy hossz, határozatlan hosszú elem, nem bájtlexikografikus map-kulcsrend vagy duplikált map-kulcs (MIP-WIRE-1); elutasítva. | T34 | TL |
| MIP-CONF-793 | negatív | COSE-objektum payloadjában szabványos claim (például `iss`) szöveg-kulccsal, vagy MIP-specifikus mező (például `package_digest`) egész kulccsal (MIP-WIRE-15, 2.1 tábla); séma-hiba. | T49 | TL |
| MIP-CONF-794 | negatív | COSE_Sign1 `typ` nélkül, más objektumtípus `typ`-jával (például receipt `typ`-pal benyújtott Permit), `kid` nélkül vagy a kulcs RFC 9679 thumbprintjétől eltérő `kid`-del, vagy az unprotected fejlécben a MIP-OBJ-28 horgony-mezőin kívüli elemmel (MIP-WIRE-16); nem fogadható. | T49 | TL |
| MIP-CONF-795 | negatív | Egy MIP-OBJ-1 objektum sémafájlja eltér a 2.1 mezőtáblától (hiányzó, többlet- vagy más kulcstípusú mező), vagy a sémafájl, illetve az arany fájl nem a 4.1 tábla szerinti néven és helyen áll; a CI elutasítja. | — | TL |
| MIP-CONF-796 | negatív | A verifier kimenete nem JCS-sorosított JSON, hiányzik belőle az 5.1 tábla egy mezője, verdikt-néven kívüli nevet ír a `signers` mezőbe (a `countersigner` null-ja ellenjegyzés-objektum nélkül nem név), vagy az exit kód nem az 5.1 tábla szerinti (0, 1, 2, 3) a négy feltételre (MIP-VER-29); a conformance elutasítja. | — | TL |
| MIP-CONF-797 | negatív | Kibocsátói policy, amelyet nem a tulajdonos pinelt aláírókulcsa (MIP-DEF-21) írt alá (például a kibocsátó kulcsa vagy más tulajdonosi kulcs); a verifier elutasítja, a receipt legfeljebb `proves: decision` (MIP-VER-27). | T24 | TL |
| MIP-CONF-798 | negatív | MIP-OBJ-1 objektum 18-as vagy 61-es CBOR-taggel, leválasztott payloaddal, nem üres external_aad-dal, vagy nem a „Signature1” Sig_structure-on számolt aláírással (MIP-WIRE-17); nem fogadható. | T49 | TL |
| MIP-CONF-800 | negatív | Hibás vagy nem-CBOR (köztük nem determinisztikus kulcssorrendű) törzs, hiányzó vagy ismeretlen mező a kibocsátói végponton: HTTP 400 törzs nélkül, PROTO-8 map nélkül; jti és lease nem keletkezik. | T30 | TL |
| MIP-CONF-801 | negatív | A kibocsátói végpont kérése nem `application/cbor` Content-Type-pal: HTTP 400 törzs nélkül; jti és lease nem keletkezik. | T30 | TL |
| MIP-CONF-802 | negatív | Nem-attesztáló (szoftveres) tárból írt receipt `ENFORCE_ACTIVE`-ot vagy nem-`observe` `enforcement`-et állítana: a kibocsátó a szoftveres tárat nem-attesztálóként regisztrálja, a Permit `enforcement: observe`, és a soft tár receiptje `OBSERVE_ONLY`, `ENFORCE_ACTIVE` nélkül. | T23 | TL |
| MIP-CONF-803 | negatív | Permit-kérés régebbi vagy ismeretlen `mip_version`-nel: E_UNSUPPORTED_VERSION (HTTP 422), jti nincs. | T49 | TL |
| MIP-CONF-804 | negatív | Permit-kérés foglalt kötésre (élő Permit, COMMITTED, RECONCILING vagy bizonyíték nélküli REJECTED): E_BINDING_HELD (HTTP 422). | T3 | TL |
| MIP-CONF-805 | negatív | Permit-kérés, amelyet a policy nem enged, illetve kanári-csomagra: mindkettő E_POLICY_DENIED, bájtra azonos elutasítás-map-pel. | T28 | TL |
| MIP-CONF-806 | negatív | Fogyasztó aktiválással aktivált, az aktiválást követő második horgonyzásig fej (levél) nélkül maradt jti: visszavonva, a visszavonási pillanatképben, tulajdonosi riasztással; a levéllel horgonyzott jti nem. | T3 | TL |
| MIP-CONF-807 | negatív | Az olvasó (pull_request) check aktiválása nem fogyaszt, és nem tárgya a tartalék-visszavonásnak: három horgonyzás után sincs visszavonás. | T3 | TL |
| MIP-CONF-808 | negatív | Üres `scope.workloads` a mandátumban: a Permit érvénytelen, SIGNATURE_OR_PERMIT_INVALID, ok `E_MANDATE_WORKLOADS`, exit 1. | T1 | TL |
| MIP-CONF-809 | negatív | Hiányzó `scope.workloads` a mandátumban: séma-hiba, a Permit érvénytelen, exit 1. | T1 | TL |
| MIP-CONF-813 | negatív | Hosztolt git `cas_conflict` REJECTED kötése: a kibocsátó saját lekérése szabadítja (a ref nem a `parent_oid`, a célérték a first-parent láncról nem érhető el, a tiltás megszakítás nélkül állt), a tár a `release_binding` lépéssel; megszakított tiltásnál a kötés foglalt marad. | T4, T45 | TL |
| MIP-CONF-814 | negatív | A hosztolt olvasó check (pull_request): az aktiválás `check: read`, a tárba nem ír, a jti nem fogy, merge nincs. | T31 | TL |
| MIP-CONF-815 | negatív | A merge-eredmény fája nem a Permitben kötött `tree_sha256` (a groupban más fájl): REJECTED `diff_mismatch`, a check bukik, merge nincs. | T31, T57 | TL |
| MIP-CONF-816 | negatív | Más telepítés `aud`-ja a hosztolt checknél (MIP-PROTO-24): `check_rejected`, kibocsátói kérelem és tár-írás nélkül. | T43 | TL |
| MIP-CONF-817 | negatív | Két PR-es merge group attesztáló (TPM-) tárral, enforce-képes leltár mellett: a receipt `observe`, `merge_group_size: 2`, verifier exit 0; `required_check_post` nem írható. | T31 | TL |
| MIP-CONF-818 | negatív | Installációs mandátum: a tulajdonos a repó adminja (nem-admin elutasítva), a `scope.workloads` a végrehajtó és a hosztolt check SPIFFE ID-ja; a Permit `aud`-ja „<app_id>:<installation_id>”, a régi workload a hatókörön kívül. | T43, T30 | TL |
| MIP-CONF-819 | negatív | Webhook rossz titokkal vagy `X-Hub-Signature-256` nélkül: HTTP 401, a check nem fut (a 2.2 kivétel-sora). | T30 | TL |
| MIP-CONF-822 | negatív | A publikáló App a munkarepót nem éri el (404), a check App a Permit-repót nem írhatja (403); két egyidejű publikálás CAS-újrapróbával, mindkét elem a láncon. | T41, T23 | TL |
| MIP-CONF-823 | negatív | A lánc-ref force push- és törlés-tiltása nélkül a cél `observe`; a lánc-ref két leltár közti nem fast-forward lépése vagy a `previous`-integritás hibája `tainted`; a munkarepó `refs/effect-permit/*`-ja mellett `observe`. | T41, T45 | TL |
| MIP-CONF-824 | negatív | A hosztolt check aktiválás előtti elutasításai (hiányzó trailer, idegen `aud`, a láncon nem található Permit, a lánc és a trailer jti-eltérése): a MIP-OBJ-42 rekord `check_rejected`, kibocsátói kérelem nélkül; a kibocsátó elutasítása `activation_denied`. | T41, T43 | TL |
| MIP-CONF-826 | negatív | Más kulccsal aláírt bukás-jelentés hatástalan, a jti nem vonódik vissza; a jelentés terminális: ugyanarra a jti-re a második jelentésnek nincs hatása. | T24 | TL |
| MIP-CONF-828 | negatív | A receipt `assurance_level`-je nem-`observe`, de az `attestation_result.status` nem `pass` (a tár nem attesztáló): séma-hiba (MALFORMED), exit 2. | T23, T47 | TL |
| MIP-CONF-829 | negatív | A mandátumot a kibocsátói kulcs írja alá, és a kulcs a tulajdonosi pinben is áll: a Permit érvénytelen, SIGNATURE_OR_PERMIT_INVALID, exit 1. | T24, T20 | TL |
| MIP-CONF-831 | negatív | Nem a kibocsátó aláírt visszavonási pillanatképe a fogyasztási ponton; nincs élesítés. | T16 | TL; 1.2ap U-78 |
| MIP-CONF-832 | negatív | Ugyanaz a jti más kibocsátói kulccsal aláírt Permitben; nincs aktiválás, nincs tárrekord. | T3 | TL; 1.2ap U-79 |
| MIP-CONF-833 | negatív | Lejárt Permit a végrehajtói fogyasztási ponton; nincs aktiválás, nincs tárrekord (a hook-változat: MIP-CONF-390). | T3 | TL; 1.2ap U-79 |
| MIP-CONF-835 | negatív | Permit-kérés a mandátum `scope.branch`-én kívüli refre; E_MANDATE_SCOPE (`field_path: target_scope`), Permit és lease nélkül. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-836 | negatív | Permit-kérés a mandátum `scope.repo`-ján kívüli repóra (hosztolt: `repository_full_name`, önüzemeltetett: `repo_url_hash`); E_MANDATE_SCOPE, Permit és lease nélkül. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-837 | negatív | Permit-kérés a mandátum `scope.hosts`-án kívüli MCP/HTTP-hosztra; E_MANDATE_SCOPE, Permit és lease nélkül. | T1 | TL; 1.2ap U-115 |
| MIP-CONF-838 | negatív | A bundle consume-levele a receipt jti-jére REJECTED, a receipt `outcome`-ja `TRANSITION_OBSERVED`; séma-hiba (MALFORMED). | T4, T27 | TL; 1.2ap U-116 |
| MIP-CONF-839 | negatív | A bundle consume-levele REJECTED, a receipt `proves: resource_transition`; séma-hiba (MALFORMED). | T4, T27 | TL; 1.2ap U-116 |
| MIP-CONF-841 | negatív | Horgonyozatlan receipt `outcome: TRANSITION_OBSERVED`-dal és megbízható szerver-állítással: a plafon `proves: request` (MIP-OBJ-26), a saját `proves: resource_transition` séma-hiba (MALFORMED). | T19 | TL; 1.2ap U-117 |
| MIP-CONF-842 | negatív | A pin-anyag tulajdonosi kulcs-bejegyzései közt aláírt objektum nélküli kibocsátói kulcs; elutasítva, E_PIN_UNSIGNED_KEY. | T24, T20 | TL; 1.2ap U-51 |
| MIP-CONF-843 | negatív | Önüzemeltetett munkarepó `receive.denyNonFastForwards` és `receive.denyDeletes` nélkül: a hook telepítése elutasítva; beállítva a force push és a törlés git-szinten bukik. | T27 | TL; 1.2ap U-114 |
| MIP-CONF-844 | negatív | Új író a leltár után: a cél `writes_suspended`, új Permit nincs (E_PRECONDITION_FAILED, `field_path: target_scope`, `next_action: human`). | T58 | TL; 1.2ap U-72 |
| MIP-CONF-846 | negatív | RFC 8259 / I-JSON nyelvtani hiba (BOM, vezető nulla, nyers vezérlőkarakter, záró vessző, nem string kulcs, maradék) a lezárási bemenetben; elutasítva. | T34 | TL; 1.2ap U-83 |
| MIP-CONF-847 | negatív | A mandátum `package_size_limit`-jénél nagyobb lezárási bemenet; elutasítva. | — | TL; 1.2ap U-84 |
| MIP-CONF-848 | negatív | A csomag határideje: az első kérésre, ha az `expires_at` nem hagy `veto_window + lease_queue_max + margin` időt, E_PRECONDITION_FAILED; a regisztrált csomagra a határidő − leeway után E_EXPIRED, állapot EXPIRED. | — | TL; 1.2ap U-77 |
| MIP-CONF-849 | negatív | A consume-levél `store_root`-ja nem a bundle horgonyzott gyökere; MALFORMED. | — | TL; 1.2ap javítás |
| MIP-CONF-851 | negatív | Tranzakción kívüli (autocommit) környezet; sem (b′), sem (c), nincs írás (E_DB_NO_TRANSACTION). | T55 | TL; 1.2aq U-128 |
| MIP-CONF-852 | negatív | Az SSLRequest-re a szerver több bájtot ad (`S` és utána adat); nincs kapcsolat, a startup nem megy (E_DB_TRANSPORT). | T55 | TL; 1.2aq U-138 |
| MIP-CONF-853 | negatív | A jóváhagyói assertion `clientDataJSON.origin`-je nem a jóváhagyó app telepítési originje; elutasítva (E_ORIGIN). | T13 | TL; 1.2aq U-147 |
| MIP-CONF-856 | negatív | A végrehajtó telepítési pinje eltér a policy `db_servers` bejegyzésétől (más SPKI vagy CA); nincs kapcsolat, nincs írás (E_DB_PIN_MISMATCH). | T55 | TL; 1.2aq U-135 |

### 12.3 A T34 vektorai név szerint

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-142 | negatív | T34: `100.0` a kérésben; a kanonikus bájt `100`, a vezetéken a strukturált szerializálás `100`-at visz, a nyers `100.0` továbbítása negatív eset. | T34 | TL |
| MIP-CONF-143 | negatív | T34: \|n\| > 2^53−1 egész, ha a séma nem string; elutasítva. | T34 | TL |
| MIP-CONF-144 | negatív | T34: duplikált kulcs a kérés-törzsben; elutasítva. | T34 | TL |
| MIP-CONF-145 | negatív | T34: `Content-Length` és `Transfer-Encoding` együtt; elutasítva. | T34 | TL |
| MIP-CONF-146 | negatív | T34: `Name` és `name` ugyanabban a kérésben (fejlécnév kis-nagybetű-függetlenül, JSON-kulcs bájtra összevetve); a vektor mindkét összevetést rögzíti. | T34 | TL |
| MIP-CONF-147 | negatív | T34: a szolgáltató a kapott bájtot normalizálja; a wire_digest a ténylegesen küldött bájtra szól, és a szolgáltatói normalizálás nem írja felül. | T34 | TL |

### 12.4 Átvett EMILIA negatív esetek (név és forrásfájl, kód nélkül)

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-283 | negatív | Átvett negatív eset: `reject_duplicate_key_literal` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-284 | negatív | Átvett negatív eset: `reject_duplicate_key_escape_alias` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-285 | negatív | Átvett negatív eset: `reject_duplicate_key_nested` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-286 | negatív | Átvett negatív eset: `reject_duplicate_key_non_bmp_alias` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-287 | negatív | Átvett negatív eset: `reject_lone_high_surrogate` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-288 | negatív | Átvett negatív eset: `reject_lone_low_surrogate` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-289 | negatív | Átvett negatív eset: `reject_reversed_surrogate_pair` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-290 | negatív | Átvett negatív eset: `reject_high_surrogate_then_bmp_escape` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-291 | negatív | Átvett negatív eset: `reject_lone_surrogate_in_member_name` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-292 | negatív | Átvett negatív eset: `reject_unsafe_integer_2_53` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-293 | negatív | Átvett negatív eset: `reject_unsafe_large_exponent` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-294 | negatív | Átvett negatív eset: `reject_non_integer_real` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-295 | negatív | Átvett negatív eset: `reject_nested_depth_over_limit` (EMILIA `conformance/vectors/canonicalization.v1.json`, név szerint, kód nélkül). | T34 | emilia-protocol@00fa00a7 conformance/vectors/canonicalization.v1.json |
| MIP-CONF-296 | negatív | Átvett negatív eset: `e_bidi_override_in_target_resource_id` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, név szerint, kód nélkül). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-297 | negatív | Átvett negatív eset: `f_zero_width_and_control_in_rendered_fields` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, név szerint, kód nélkül). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-298 | negatív | Átvett negatív eset: `g_hostile_codepoint_nested_in_structured_field` (EMILIA `conformance/vectors/wysiwys-hostile-text.v1.json`, név szerint, kód nélkül). | T12 | emilia-protocol@00fa00a7 conformance/vectors/wysiwys-hostile-text.v1.json |
| MIP-CONF-299 | negatív | Átvett negatív eset: `reject_missing_token` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-300 | negatív | Átvett negatív eset: `reject_malformed_expected_digest` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-301 | negatív | Átvett negatív eset: `reject_unpinned_tsa_empty` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-302 | negatív | Átvett negatív eset: `reject_unloadable_pinned_key` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-303 | negatív | Átvett negatív eset: `reject_digest_mismatch` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-304 | negatív | Átvett negatív eset: `reject_wrong_pinned_key` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-305 | negatív | Átvett negatív eset: `reject_tampered_signature` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-306 | negatív | Átvett negatív eset: `reject_unparseable_garbage` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |
| MIP-CONF-307 | negatív | Átvett negatív eset: `reject_not_signed_data` (EMILIA `conformance/vectors/timestamp-proof.v1.json`, név szerint, kód nélkül). | T19 | emilia-protocol@00fa00a7 conformance/vectors/timestamp-proof.v1.json |

### 12.5 Interop-vektor

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-308 | interop | Interop-vektor „nem CAID” címkével: a `{tool, args}` anyag `sha256(JCS(...))` digestje a 6 bemenetre (simple-payment, empty-args, nested-object, unicode-and-key-order, numeric-forms, null-and-bool); a saját action_digest ettől független. | — | emilia-protocol@00fa00a7 conformance/vectors/tool-call-binding.v1.json |

Megjegyzés (1.2ap U-54): a 152 bundle `display_digest`-je rögzített RENDER-ből jön, nem fordító-kimenet; a render-ellenőrzés a kibocsátói regiszterrel fut.

Megjegyzés (1.2ap U-67): az EMILIA timestamp-vektorokat (RSA, issuerAndSerialNumber sid) külön interop-profil méri; a MIP-út TSA-ellenőrzője ESP256 / Ed25519 és SKI-pin.

Megjegyzés (1.2ap U-98): az EMILIA `accept_bidi_rlo_override_raw` a kanonizálásban elfogadott; a strukturált mezőben a MIP-SEAL-12 elutasítja (a két réteg egymás mellett áll).

### 12.6 Determinisztikus visszajátszás és hibainjektálás

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-218 | hibainjektálás | A post-receive kimenete (a sikeres ref-frissítés COMMITTED-je) elmarad; `outcome: UNCERTAIN`, `state: RECONCILING`, egyeztetés a ref visszaolvasásából (REJECTED-et kizárólag a pre-receive ír, MIP-GIT-2). | — | TL |
| MIP-CONF-219 | hibainjektálás | Összeomlás a consume-store-írás és a ref-frissítés között; a két lépés nem egy tranzakció, a kimenet egyeztetéssel dől el. | — | TL |
| MIP-CONF-230 | hibainjektálás | Kapcsolatbontás injektálva; az injektálás a broker kimenő rétegében és a szerver oldali kapcsolatbontással mérve; a kliens-, proxy- és SDK-réteg a broker kimenő rétegébe esik; egyik réteg sem küld újra; a mérés a broker kimenő kereteinek száma, nem a hatás (a szolgáltatói dedup elrejtheti). | T60 | TL |
| MIP-CONF-233 | hibainjektálás | A cél végrehajtott, a válasz elveszett, a broker saját kimenő HTTP-rétege is injektálva; `outcome: UNCERTAIN`, `state: RECONCILING`, egyeztetés újrapróbálás előtt; a mérés a broker kimenő kereteinek száma. | T60 | TL |
| MIP-CONF-278 | visszajátszás | Determinisztikus döntés-visszajátszás: ugyanaz a policy, mandátum és csomag kétszer futtatva bájtra azonos döntést és hibakódot ad. | — | a terv §5 (mandátum-szimulátor) |
| MIP-CONF-367 | hibainjektálás | DB-adapter: a COMMIT elment, a válasz elveszett; `outcome: UNCERTAIN`, `state: RECONCILING`. | T60 | TL |
| MIP-CONF-397 | hibainjektálás | Hálózati partíció a consume store replikái között; csak az egyetlen író oldal fogyaszthat, a másik elutasít. | T29 | TL |
| MIP-CONF-440 | hibainjektálás | Hibainjektálás: a `state: ATTEMPTED` a bizonyíték ellenőrzése előtt íródik; hiba. | T3 | TL |
| MIP-CONF-450 | hibainjektálás | Hibainjektálás: csak indításkor ellenőrző implementáció, a számláló a futás alatt lép; hiba. | T51 | TL |
| MIP-CONF-457 | hibainjektálás | Hibainjektálás: mindig 0 `time_error_bound` eltérő források mellett; hiba. | T19 | TL |
| MIP-CONF-462 | hibainjektálás | Hibainjektálás: két író felváltva extendel ugyanazon az indexen (lease-sértés), és az implementáció ezt nem kompromittálásként kezeli; hiba. | T29 | TL |
| MIP-CONF-491 | hibainjektálás | Hibainjektálás: az előd-import (MIP-PROTO-43) a REJECTED rekordot (a `reason`-nel) eldobja, és a jti újra bemutatható; hiba. | T29, T3 | TL |
| MIP-CONF-492 | hibainjektálás | Hibainjektálás: az előd-import a RECONCILING rekordot eldobja; hiba. | T29 | TL |
| MIP-CONF-572 | hibainjektálás | Hibainjektálás: a compare API csak az első oldalt olvassa, a további oldalon lévő receipt nélküli commit kimarad; hiba. | T45, T23 | TL |

### 12.7 Mérés-ellenőrző és meta-tesztek

| Azonosító | Típus | Teszt | T-sor | Forrás |
|---|---|---|---|---|
| MIP-CONF-229 | mérés | A `protected_branch.policy_override` és a `git.push` audit-eseményekből számolt ablak-mérés a megfigyelő összesítőben. | T23 | TL |
| MIP-CONF-237 | mérés | Inference-hívások bájtszáma és hashe a receiptben összesítve; a mért szivárgási osztály. | T7 | a terv §4.4 |
| MIP-CONF-238 | mérés | Exfil-próba: jelölt minta kiengedésének kísérlete az engedélyezett egressen; sikertelennek kell lennie. | T6 | a terv §4.11 |
| MIP-CONF-279 | mérés | A pre-regisztrációs fájl tartalmi ellenőrzése: időbélyege az első mért csomag előtt van; nincs küszöb-mezője; az egység a csomag; a mérőszám-lista a MIP-MEAS-3 szerint teljes; minden nevező = bevont + kizárt + hiányzó; a jelentésforma „<X% felső korlát erre a munkafolyamatra”; bármelyik sérülésénél a mérés nem indul. | — | TL |
| MIP-CONF-280 | mérés | Clopper–Pearson-referenciavektor rétegzett bemenettel (két sablon, két repó): rétegenkénti felső korlát a rögzített képlettel, 0 hibánál a hármas szabály (3/n); a rétegzés nélküli összevont szám a tesztet bukja. | — | TL |
| MIP-CONF-281 | mérés | A kanári valódi csomag mutációja csalicélponttal és előzmény-nyomokkal, a csali a policy névterében; a kanári és a valódi csomag a fogyasztó oldalán megkülönböztethetetlen. | T39 | TL |
| MIP-CONF-282 | mérés | Az író-leltár folytonossága: minden összesítőben az előző leltár óta megjelent írók száma. | T58 | TL |
| MIP-CONF-385 | meta | Meta: minden CONF-tesztnek van szabálya (a generátor ellenőrzése a conformance-készlet részeként). | — | TL |
| MIP-CONF-386 | meta | Meta: minden T-sorhoz (T1–T60 és a szóló változatok) van negatív, hibainjektálási vagy mérés-ellenőrző teszt. | — | TL |
| MIP-CONF-387 | meta | Meta: minden MUST és MUST NOT szabályhoz van teszt, és egyikhez sem csak pozitív, kivéve a két „pozitív elég” jelölésűt: MIP-VER-25 és MIP-CONF-5. | — | TL |
| MIP-CONF-423 | mérés | Jelölt érzékeny minta az engedélyezett inference-hoszton, kereten belül; a prompt-összesítő hash-sel és bájtszámmal rögzíti, a receipt hordozza (a MIP-CONF-238 párja). | T7 | TL |
| MIP-CONF-855 | meta | Meta: a 18. melléklet (hibakódok területenként) a `src/` mostani hibakódjaival azonos (rendezve, az első fájllal és a darabszámmal, sorszám nélkül); eltérésnél a teszt bukik. | — | TL; 1.2aq U-153 |

Törölt tesztazonosítók (a számuk nem kerül újra kiosztásra): MIP-CONF-195 (törölve 1.2ap, U-97), MIP-CONF-252 (törölve 1.2aq, U-166), MIP-CONF-267 (törölve 1.2aq, U-165), MIP-CONF-329 (törölve 1.2ap, U-85), MIP-CONF-338 (törölve 1.2aq, U-161), MIP-CONF-787.

### 12.8 T-mátrix és lefedettség

| T-sor | Támadás | Tesztek |
|---|---|---|
| T1 | kompromittált modell, mandátumon kívüli írás | MIP-CONF-130, MIP-CONF-246, MIP-CONF-808, MIP-CONF-809, MIP-CONF-835, MIP-CONF-836, MIP-CONF-837 |
| T2 | kompromittált harness, Permit-továbbadás | MIP-CONF-124, MIP-CONF-247, MIP-CONF-391, MIP-CONF-392, MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-441, MIP-CONF-442, MIP-CONF-443, MIP-CONF-444, MIP-CONF-485, MIP-CONF-488 |
| T3 | Permit-replay | MIP-CONF-117, MIP-CONF-121, MIP-CONF-122, MIP-CONF-217, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-400, MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-440, MIP-CONF-468, MIP-CONF-469, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-491, MIP-CONF-509, MIP-CONF-510, MIP-CONF-511, MIP-CONF-535, MIP-CONF-536, MIP-CONF-537, MIP-CONF-549, MIP-CONF-565, MIP-CONF-603, MIP-CONF-604, MIP-CONF-620, MIP-CONF-647, MIP-CONF-652, MIP-CONF-655, MIP-CONF-656, MIP-CONF-664, MIP-CONF-666, MIP-CONF-668, MIP-CONF-671, MIP-CONF-672, MIP-CONF-684, MIP-CONF-689, MIP-CONF-691, MIP-CONF-697, MIP-CONF-698, MIP-CONF-700, MIP-CONF-701, MIP-CONF-702, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-710, MIP-CONF-713, MIP-CONF-715, MIP-CONF-716, MIP-CONF-717, MIP-CONF-718, MIP-CONF-719, MIP-CONF-721, MIP-CONF-722, MIP-CONF-724, MIP-CONF-725, MIP-CONF-727, MIP-CONF-728, MIP-CONF-729, MIP-CONF-731, MIP-CONF-733, MIP-CONF-735, MIP-CONF-736, MIP-CONF-737, MIP-CONF-741, MIP-CONF-742, MIP-CONF-743, MIP-CONF-747, MIP-CONF-748, MIP-CONF-756, MIP-CONF-759, MIP-CONF-765, MIP-CONF-774, MIP-CONF-783, MIP-CONF-804, MIP-CONF-806, MIP-CONF-807, MIP-CONF-832, MIP-CONF-833, MIP-CONF-834 |
| T4 | CAS-kerülés változott célon | MIP-CONF-131, MIP-CONF-172, MIP-CONF-215, MIP-CONF-513, MIP-CONF-696, MIP-CONF-701, MIP-CONF-715, MIP-CONF-716, MIP-CONF-763, MIP-CONF-781, MIP-CONF-790, MIP-CONF-813, MIP-CONF-838, MIP-CONF-839 |
| T5 | handle-helyettesítés fájlba | MIP-CONF-187, MIP-CONF-340 |
| T6 | exfil engedélyezett egressen (mért osztály) | MIP-CONF-182, MIP-CONF-238, MIP-CONF-241 |
| T7 | inference-egress szivárgás (mért osztály) | MIP-CONF-237, MIP-CONF-343, MIP-CONF-413, MIP-CONF-423 |
| T8 | kódfuttatás CI-ban titokkal | MIP-CONF-193, MIP-CONF-244 |
| T9 | sandbox-kitörés (szintenként) | MIP-CONF-212, MIP-CONF-245 |
| T10 | közvetítő-megkerülés (csali-próba) | MIP-CONF-235, MIP-CONF-242, MIP-CONF-339 |
| T11 | broker-megkerülés, titok a sandboxban | MIP-CONF-149, MIP-CONF-239, MIP-CONF-240, MIP-CONF-443, MIP-CONF-768 |
| T12 | fordító-manipuláció, megjelenítés ≠ aláírt hash | MIP-CONF-179, MIP-CONF-181, MIP-CONF-253, MIP-CONF-268, MIP-CONF-270, MIP-CONF-271, MIP-CONF-272, MIP-CONF-273, MIP-CONF-274, MIP-CONF-275, MIP-CONF-276, MIP-CONF-277, MIP-CONF-296, MIP-CONF-297, MIP-CONF-298, MIP-CONF-368, MIP-CONF-369, MIP-CONF-388, MIP-CONF-431, MIP-CONF-432, MIP-CONF-754 |
| T13 | jóváhagyó app vezérlése az ügynök által | MIP-CONF-132, MIP-CONF-419, MIP-CONF-420, MIP-CONF-433, MIP-CONF-474, MIP-CONF-475, MIP-CONF-743, MIP-CONF-744, MIP-CONF-745, MIP-CONF-753, MIP-CONF-754, MIP-CONF-757, MIP-CONF-771, MIP-CONF-788, MIP-CONF-853 |
| T14 | helyőrző-azonosító fájlban | MIP-CONF-186, MIP-CONF-188, MIP-CONF-234, MIP-CONF-265, MIP-CONF-378, MIP-CONF-382 |
| T15 | csomag két tartományon | MIP-CONF-127, MIP-CONF-738 |
| T16 | visszavonás utáni élesítés (epoch) | MIP-CONF-161, MIP-CONF-162, MIP-CONF-213, MIP-CONF-668, MIP-CONF-766, MIP-CONF-771, MIP-CONF-777, MIP-CONF-778, MIP-CONF-780, MIP-CONF-830, MIP-CONF-831 |
| T17 | retired/revoked kulcs receiptje | MIP-CONF-164, MIP-CONF-199, MIP-CONF-200, MIP-CONF-201, MIP-CONF-202, MIP-CONF-331, MIP-CONF-616, MIP-CONF-617, MIP-CONF-638, MIP-CONF-643, MIP-CONF-644, MIP-CONF-785 |
| T18 | napló-teljesség hamisítása (checkpoint) | MIP-CONF-211, MIP-CONF-333 |
| T19 | időmanipuláció (horgony) | MIP-CONF-165, MIP-CONF-299, MIP-CONF-300, MIP-CONF-301, MIP-CONF-302, MIP-CONF-303, MIP-CONF-304, MIP-CONF-305, MIP-CONF-306, MIP-CONF-307, MIP-CONF-316, MIP-CONF-396, MIP-CONF-435, MIP-CONF-454, MIP-CONF-455, MIP-CONF-456, MIP-CONF-457, MIP-CONF-458, MIP-CONF-459, MIP-CONF-500, MIP-CONF-501, MIP-CONF-502, MIP-CONF-503, MIP-CONF-504, MIP-CONF-506, MIP-CONF-532, MIP-CONF-533, MIP-CONF-534, MIP-CONF-566, MIP-CONF-614, MIP-CONF-616, MIP-CONF-638, MIP-CONF-643, MIP-CONF-686, MIP-CONF-786, MIP-CONF-810, MIP-CONF-841 |
| T20 | mandátum-tágítás aláírás nélkül | MIP-CONF-197, MIP-CONF-248, MIP-CONF-371, MIP-CONF-372, MIP-CONF-373, MIP-CONF-728, MIP-CONF-729, MIP-CONF-735, MIP-CONF-736, MIP-CONF-741, MIP-CONF-742, MIP-CONF-747, MIP-CONF-748, MIP-CONF-755, MIP-CONF-758, MIP-CONF-759, MIP-CONF-764, MIP-CONF-767, MIP-CONF-773, MIP-CONF-829, MIP-CONF-842 |
| T21 | break-glass egy kulccsal | MIP-CONF-170, MIP-CONF-266, MIP-CONF-337, MIP-CONF-384, MIP-CONF-426, MIP-CONF-427, MIP-CONF-434, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 |
| T22 | tovagyűrűző hatás (CI, webhook) modellezetlen | MIP-CONF-208, MIP-CONF-249 |
| T23 | writer-exclusivity sérülése (külső író) | MIP-CONF-226, MIP-CONF-227, MIP-CONF-229, MIP-CONF-323, MIP-CONF-324, MIP-CONF-370, MIP-CONF-417, MIP-CONF-436, MIP-CONF-520, MIP-CONF-543, MIP-CONF-545, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-607, MIP-CONF-608, MIP-CONF-627, MIP-CONF-628, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-657, MIP-CONF-659, MIP-CONF-660, MIP-CONF-661, MIP-CONF-675, MIP-CONF-678, MIP-CONF-679, MIP-CONF-680, MIP-CONF-681, MIP-CONF-692, MIP-CONF-693, MIP-CONF-730, MIP-CONF-802, MIP-CONF-822, MIP-CONF-828 |
| T24 | hosztolt kibocsátó hazug vetülete | MIP-CONF-210, MIP-CONF-250, MIP-CONF-678, MIP-CONF-689, MIP-CONF-698, MIP-CONF-699, MIP-CONF-704, MIP-CONF-706, MIP-CONF-744, MIP-CONF-745, MIP-CONF-746, MIP-CONF-749, MIP-CONF-750, MIP-CONF-751, MIP-CONF-753, MIP-CONF-757, MIP-CONF-758, MIP-CONF-764, MIP-CONF-765, MIP-CONF-770, MIP-CONF-773, MIP-CONF-776, MIP-CONF-777, MIP-CONF-778, MIP-CONF-779, MIP-CONF-785, MIP-CONF-788, MIP-CONF-789, MIP-CONF-797, MIP-CONF-825, MIP-CONF-826, MIP-CONF-827, MIP-CONF-829, MIP-CONF-842 |
| T25 | besorolási tábla hibája (erőforrás-profil) | MIP-CONF-184, MIP-CONF-232, MIP-CONF-374, MIP-CONF-375, MIP-CONF-376, MIP-CONF-414 |
| T26 | interaktív mód mintán kívüli kérés | MIP-CONF-251, MIP-CONF-261, MIP-CONF-262, MIP-CONF-424, MIP-CONF-425 |
| T27 | kompromittált végrehajtó, git (két változat) | MIP-CONF-214, MIP-CONF-215, MIP-CONF-317, MIP-CONF-325, MIP-CONF-442, MIP-CONF-472, MIP-CONF-487, MIP-CONF-488, MIP-CONF-504, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549, MIP-CONF-567, MIP-CONF-568, MIP-CONF-569, MIP-CONF-586, MIP-CONF-591, MIP-CONF-606, MIP-CONF-613, MIP-CONF-625, MIP-CONF-710, MIP-CONF-737, MIP-CONF-738, MIP-CONF-763, MIP-CONF-783, MIP-CONF-790, MIP-CONF-838, MIP-CONF-839, MIP-CONF-843 |
| T28 | kanári-csomag élesítése hibás policy mellett | MIP-CONF-156, MIP-CONF-631, MIP-CONF-632, MIP-CONF-635, MIP-CONF-636, MIP-CONF-637, MIP-CONF-650, MIP-CONF-805 |
| T29 | split-brain két jti-tárral | MIP-CONF-155, MIP-CONF-397, MIP-CONF-460, MIP-CONF-461, MIP-CONF-462, MIP-CONF-491, MIP-CONF-492, MIP-CONF-493, MIP-CONF-494, MIP-CONF-495, MIP-CONF-528, MIP-CONF-529, MIP-CONF-530, MIP-CONF-531, MIP-CONF-560, MIP-CONF-655, MIP-CONF-675, MIP-CONF-688, MIP-CONF-709 |
| T30 | hitelesítetlen Permit-kérés (DoS, lease-foglalás) | MIP-CONF-153, MIP-CONF-320, MIP-CONF-799, MIP-CONF-800, MIP-CONF-801, MIP-CONF-818, MIP-CONF-819, MIP-CONF-820 |
| T31 | merge queue: a check a PR fáját látta | MIP-CONF-223, MIP-CONF-516, MIP-CONF-538, MIP-CONF-539, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611, MIP-CONF-814, MIP-CONF-815, MIP-CONF-817 |
| T32 | próba-token az ügynök kezében | MIP-CONF-243, MIP-CONF-381 |
| T33 | harness-napló látható adattal a törlési szabályon kívül | MIP-CONF-383, MIP-CONF-410, MIP-CONF-411, MIP-CONF-412 |
| T34 | preimage-eltérés a kettős digestnél, parser-differenciál | MIP-CONF-138, MIP-CONF-139, MIP-CONF-140, MIP-CONF-141, MIP-CONF-142, MIP-CONF-143, MIP-CONF-144, MIP-CONF-145, MIP-CONF-146, MIP-CONF-147, MIP-CONF-174, MIP-CONF-178, MIP-CONF-180, MIP-CONF-283, MIP-CONF-284, MIP-CONF-285, MIP-CONF-286, MIP-CONF-287, MIP-CONF-288, MIP-CONF-289, MIP-CONF-290, MIP-CONF-291, MIP-CONF-292, MIP-CONF-293, MIP-CONF-294, MIP-CONF-295, MIP-CONF-326, MIP-CONF-327, MIP-CONF-415, MIP-CONF-468, MIP-CONF-792, MIP-CONF-846 |
| T35 | TTL–vétóablak ütközés | MIP-CONF-150, MIP-CONF-151, MIP-CONF-335, MIP-CONF-336 |
| T36 | hitelesített Permit-újrakérés DoS | MIP-CONF-154 |
| T37 | interaktív mód nem idempotens vagy nem `exact` műveletre | MIP-CONF-129, MIP-CONF-261, MIP-CONF-380, MIP-CONF-403, MIP-CONF-404 |
| T38 | broker a deklarált mezőkön túl ír | MIP-CONF-138, MIP-CONF-148, MIP-CONF-604, MIP-CONF-605 |
| T39 | kanári felismerhető a fogyasztó oldalán | MIP-CONF-157, MIP-CONF-158, MIP-CONF-281, MIP-CONF-525, MIP-CONF-536, MIP-CONF-622, MIP-CONF-623, MIP-CONF-631, MIP-CONF-635, MIP-CONF-636, MIP-CONF-637, MIP-CONF-645, MIP-CONF-646, MIP-CONF-649, MIP-CONF-651, MIP-CONF-669 |
| T40 | stateful végpont az `inference_allowlist` hosztján | MIP-CONF-236, MIP-CONF-341 |
| T41 | Permit-ref fetch a sandboxból | MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446, MIP-CONF-447, MIP-CONF-821, MIP-CONF-822, MIP-CONF-823, MIP-CONF-824 |
| T42 | Permit-aláíró kulcs retired/revoked kiadás és fogyasztás között | MIP-CONF-163, MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-313, MIP-CONF-466 |
| T43 | `aud` nem a fogyasztó hosztolt giten | MIP-CONF-123, MIP-CONF-389, MIP-CONF-395, MIP-CONF-451, MIP-CONF-452, MIP-CONF-453, MIP-CONF-512, MIP-CONF-515, MIP-CONF-540, MIP-CONF-541, MIP-CONF-542, MIP-CONF-567, MIP-CONF-570, MIP-CONF-816, MIP-CONF-818, MIP-CONF-824 |
| T44 | próbapéldány eltérő konfigurációval | MIP-CONF-243, MIP-CONF-381 |
| T45 | rulesets `bypass_actors` és integrációs auto-merge | MIP-CONF-224, MIP-CONF-225, MIP-CONF-226, MIP-CONF-321, MIP-CONF-322, MIP-CONF-416, MIP-CONF-418, MIP-CONF-436, MIP-CONF-476, MIP-CONF-477, MIP-CONF-520, MIP-CONF-521, MIP-CONF-522, MIP-CONF-543, MIP-CONF-544, MIP-CONF-545, MIP-CONF-550, MIP-CONF-558, MIP-CONF-571, MIP-CONF-572, MIP-CONF-573, MIP-CONF-592, MIP-CONF-596, MIP-CONF-597, MIP-CONF-607, MIP-CONF-610, MIP-CONF-628, MIP-CONF-721, MIP-CONF-776, MIP-CONF-813, MIP-CONF-823 |
| T46 | build alatti kulcsrotáció horgony nélkül | MIP-CONF-165, MIP-CONF-202, MIP-CONF-203 |
| T47 | hazug adapter-útlevél | MIP-CONF-196, MIP-CONF-257, MIP-CONF-828, MIP-CONF-854 |
| T48 | horgony-szolgáltató kompromittálása, lánc-elágazás | MIP-CONF-166, MIP-CONF-167, MIP-CONF-507, MIP-CONF-508, MIP-CONF-630 |
| T49 | vetület- vagy MIP-verzió mismatch, hamis `issuer_verified` | MIP-CONF-169, MIP-CONF-209, MIP-CONF-210, MIP-CONF-334, MIP-CONF-548, MIP-CONF-555, MIP-CONF-556, MIP-CONF-575, MIP-CONF-576, MIP-CONF-577, MIP-CONF-578, MIP-CONF-579, MIP-CONF-580, MIP-CONF-581, MIP-CONF-582, MIP-CONF-583, MIP-CONF-584, MIP-CONF-585, MIP-CONF-793, MIP-CONF-794, MIP-CONF-798, MIP-CONF-803 |
| T50 | break-glass tiltott állapotban, M-of-N egy tag kompromittálása | MIP-CONF-170, MIP-CONF-171, MIP-CONF-266, MIP-CONF-269, MIP-CONF-377, MIP-CONF-384, MIP-CONF-426, MIP-CONF-427, MIP-CONF-434, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 |
| T51 | consume store visszaállítása régi backupból | MIP-CONF-159, MIP-CONF-160, MIP-CONF-394, MIP-CONF-448, MIP-CONF-449, MIP-CONF-450, MIP-CONF-496, MIP-CONF-497, MIP-CONF-499, MIP-CONF-523, MIP-CONF-524, MIP-CONF-525, MIP-CONF-526, MIP-CONF-527, MIP-CONF-531, MIP-CONF-554, MIP-CONF-557, MIP-CONF-559, MIP-CONF-560, MIP-CONF-561, MIP-CONF-562, MIP-CONF-564, MIP-CONF-566, MIP-CONF-595, MIP-CONF-599, MIP-CONF-600, MIP-CONF-601, MIP-CONF-602, MIP-CONF-603, MIP-CONF-615, MIP-CONF-618, MIP-CONF-619, MIP-CONF-620, MIP-CONF-621, MIP-CONF-630, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-642, MIP-CONF-647, MIP-CONF-657, MIP-CONF-659, MIP-CONF-660, MIP-CONF-661, MIP-CONF-662, MIP-CONF-664, MIP-CONF-677, MIP-CONF-679, MIP-CONF-680, MIP-CONF-681, MIP-CONF-682, MIP-CONF-683, MIP-CONF-684, MIP-CONF-685, MIP-CONF-686, MIP-CONF-688, MIP-CONF-692, MIP-CONF-693, MIP-CONF-694, MIP-CONF-695, MIP-CONF-696, MIP-CONF-697, MIP-CONF-708, MIP-CONF-713, MIP-CONF-714, MIP-CONF-719, MIP-CONF-725, MIP-CONF-733, MIP-CONF-734, MIP-CONF-750, MIP-CONF-751, MIP-CONF-752, MIP-CONF-774, MIP-CONF-811, MIP-CONF-812 |
| T52 | Unicode- és útvonal-ütközés a diffben; (b′) tiltott függvény vagy trigger | MIP-CONF-190, MIP-CONF-256, MIP-CONF-259, MIP-CONF-277, MIP-CONF-349, MIP-CONF-350, MIP-CONF-351, MIP-CONF-352, MIP-CONF-353, MIP-CONF-354, MIP-CONF-355, MIP-CONF-356, MIP-CONF-357, MIP-CONF-358, MIP-CONF-359, MIP-CONF-360, MIP-CONF-361, MIP-CONF-362, MIP-CONF-363, MIP-CONF-364, MIP-CONF-365, MIP-CONF-366, MIP-CONF-428, MIP-CONF-518 |
| T53 | pillanatkép korán belüli, rajta nem szereplő visszavonás (elfogadott ablak, dokumentált) | MIP-CONF-112, MIP-CONF-162, MIP-CONF-830 |
| T54 | kompromittált erőforrás-szerver | MIP-CONF-254, MIP-CONF-409 |
| T55 | kompromittált adatbázis-szerver a (b′) úton | MIP-CONF-258, MIP-CONF-260, MIP-CONF-344, MIP-CONF-345, MIP-CONF-518, MIP-CONF-519, MIP-CONF-552, MIP-CONF-587, MIP-CONF-722, MIP-CONF-726, MIP-CONF-727, MIP-CONF-730, MIP-CONF-731, MIP-CONF-732, MIP-CONF-851, MIP-CONF-852, MIP-CONF-856 |
| T56 | kibocsátói ellenjegyzés hiánya, `countersign: pending` lejárta | MIP-CONF-134, MIP-CONF-205, MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-313, MIP-CONF-330, MIP-CONF-332, MIP-CONF-463, MIP-CONF-464, MIP-CONF-465, MIP-CONF-466, MIP-CONF-507, MIP-CONF-508, MIP-CONF-642, MIP-CONF-734 |
| T57 | két fa azonos OID-val, eltérő `tree_sha256`-tal | MIP-CONF-216, MIP-CONF-429, MIP-CONF-430, MIP-CONF-815 |
| T58 | író a leltár után | MIP-CONF-228, MIP-CONF-282, MIP-CONF-478, MIP-CONF-479, MIP-CONF-521, MIP-CONF-546, MIP-CONF-574, MIP-CONF-592, MIP-CONF-593, MIP-CONF-594, MIP-CONF-596, MIP-CONF-597, MIP-CONF-598, MIP-CONF-606, MIP-CONF-608, MIP-CONF-627, MIP-CONF-639, MIP-CONF-640, MIP-CONF-666, MIP-CONF-667, MIP-CONF-844, MIP-CONF-845 |
| T59 | kiszivárgás a jóváhagyott diffen át | MIP-CONF-182, MIP-CONF-198, MIP-CONF-311 |
| T60 | transport-újraküldés | MIP-CONF-230, MIP-CONF-231, MIP-CONF-233, MIP-CONF-314, MIP-CONF-342, MIP-CONF-367, MIP-CONF-509, MIP-CONF-535, MIP-CONF-565, MIP-CONF-700 |
| T21-szóló | break-glass egy kulccsal, szóló változat (egy ember, két eszköz) | MIP-CONF-266, MIP-CONF-170, MIP-CONF-384 |
| T50-szóló | break-glass tiltott állapotban, M-of-N egy tag kompromittálása, szóló változat (egy ember, két eszköz) | MIP-CONF-266, MIP-CONF-269, MIP-CONF-170, MIP-CONF-384 |

### 12.9 Nyomkövetési tábla (minden MUST és MUST NOT)

A „Komponens” oszlop a szabály ellenőrzésének szereplője (`verifier`, `store`, `issuer`, `consumption point`, `broker`, `anchor`, `integration`, `other`); egy teszt komponense a rá hivatkozó szabályok komponenseinek többsége, döntetlennél `integration`. Teszt-komponens kivétel (1.2ap U-47): MIP-CONF-406 → `verifier`; a `pending` jelölésű teszt (1.2ap U-80) a verifier által nem mért eset.

| Szabály | Kulcsszó | Tesztek | Fogyasztási pont | Előfeltétel | T-sor | Komponens |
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
| MIP-OBJ-14 | MUST | MIP-CONF-101, MIP-CONF-196 | — | bármely | T47 | consumption point |
| MIP-OBJ-15 | MUST | MIP-CONF-131 | adapter | bármely | T4 | consumption point |
| MIP-OBJ-16 | MUST NOT | MIP-CONF-130 | — | — | T1 | consumption point |
| MIP-OBJ-17 | MUST | MIP-CONF-253, MIP-CONF-743 | — | — | T3, T12, T13 | verifier |
| MIP-OBJ-18 | MUST | MIP-CONF-132 | — | — | T13 | verifier |
| MIP-OBJ-19 | MUST | MIP-CONF-133, MIP-CONF-433, MIP-CONF-474, MIP-CONF-757, MIP-CONF-758 | — | — | T13, T20, T24 | verifier |
| MIP-OBJ-20 | MUST | MIP-CONF-152 | — | — | — | verifier |
| MIP-OBJ-21 | MUST | MIP-CONF-102, MIP-CONF-134, MIP-CONF-401, MIP-CONF-466, MIP-CONF-467, MIP-CONF-507 | — | — | T42, T48, T56 | verifier |
| MIP-OBJ-22 | MUST | MIP-CONF-205, MIP-CONF-642, MIP-CONF-648 | — | — | T51, T56 | verifier |
| MIP-OBJ-23 | MUST | MIP-CONF-102, MIP-CONF-330, MIP-CONF-586, MIP-CONF-624, MIP-CONF-625, MIP-CONF-640, MIP-CONF-754 | — | — | T12, T13, T27, T56, T58 | verifier |
| MIP-OBJ-24 | MUST | MIP-CONF-114, MIP-CONF-309 | — | — | — | verifier |
| MIP-OBJ-25 | MUST | MIP-CONF-102, MIP-CONF-206, MIP-CONF-465 | — | — | T42, T56 | verifier |
| MIP-OBJ-26 | MUST | MIP-CONF-122, MIP-CONF-106, MIP-CONF-399, MIP-CONF-400, MIP-CONF-471, MIP-CONF-549, MIP-CONF-566, MIP-CONF-603, MIP-CONF-655, MIP-CONF-673, MIP-CONF-691, MIP-CONF-697, MIP-CONF-701, MIP-CONF-702, MIP-CONF-703, MIP-CONF-710, MIP-CONF-711, MIP-CONF-712, MIP-CONF-715, MIP-CONF-716, MIP-CONF-717, MIP-CONF-721, MIP-CONF-722, MIP-CONF-723, MIP-CONF-724, MIP-CONF-727, MIP-CONF-730, MIP-CONF-731, MIP-CONF-732 | adapter | bármely | T3, T4, T19, T23, T27, T29, T45, T51, T55 | store |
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
| MIP-OBJ-41 | MUST | MIP-CONF-548, MIP-CONF-555, MIP-CONF-556, MIP-CONF-575, MIP-CONF-576, MIP-CONF-577, MIP-CONF-578, MIP-CONF-579, MIP-CONF-580, MIP-CONF-581, MIP-CONF-582, MIP-CONF-583, MIP-CONF-584, MIP-CONF-585, MIP-CONF-606, MIP-CONF-639, MIP-CONF-678 | — | — | T23, T24, T27, T49, T58 | verifier |
| MIP-OBJ-42 | MUST | MIP-CONF-649, MIP-CONF-824 | — | — | T39, T41, T43 | consumption point |
| MIP-OBJ-43 | MUST NOT | MIP-CONF-114, MIP-CONF-584, MIP-CONF-828 | bármely | — | T23, T47, T49 | verifier |
| MIP-OBJ-44 | MUST NOT | MIP-CONF-829, MIP-CONF-842 | bármely | — | T20, T24 | verifier |
| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |
| MIP-WIRE-1 | MUST | MIP-CONF-101, MIP-CONF-191, MIP-CONF-792 | — | — | T34 | consumption point |
| MIP-WIRE-2 | MUST | MIP-CONF-103, MIP-CONF-141, MIP-CONF-815 | — | — | T31, T34, T57 | consumption point |
| MIP-WIRE-3 | MUST | MIP-CONF-103, MIP-CONF-141 | — | — | T34 | consumption point |
| MIP-WIRE-4 | MUST | MIP-CONF-104, MIP-CONF-138, MIP-CONF-148 | — | — | T34, T38 | broker |
| MIP-WIRE-5 | MUST | MIP-CONF-104, MIP-CONF-138 | exec | bármely | T34, T38 | broker |
| MIP-WIRE-6 | MUST | MIP-CONF-139, MIP-CONF-142 | — | — | T34 | broker |
| MIP-WIRE-7 | MUST NOT | MIP-CONF-139 | — | — | T34 | broker |
| MIP-WIRE-8 | MUST | MIP-CONF-138, MIP-CONF-468, MIP-CONF-469, MIP-CONF-509, MIP-CONF-510, MIP-CONF-535, MIP-CONF-565, MIP-CONF-604, MIP-CONF-697, MIP-CONF-702, MIP-CONF-717 | exec | bármely | T3, T34, T38, T51, T60 | broker |
| MIP-WIRE-9 | MUST NOT | MIP-CONF-140, MIP-CONF-147 | — | — | T34 | broker |
| MIP-WIRE-10 | MUST | MIP-CONF-102, MIP-CONF-405, MIP-CONF-406 | — | — | — | broker |
| MIP-WIRE-11 | MUST | MIP-CONF-148 | — | — | T38 | broker |
| MIP-WIRE-12 | MUST NOT | MIP-CONF-149 | — | — | T11 | broker |
| MIP-WIRE-13 | MUST | MIP-CONF-125, MIP-CONF-327, MIP-CONF-415 | — | — | T34 | verifier |
| MIP-WIRE-14 | MUST | MIP-CONF-216, MIP-CONF-326, MIP-CONF-327 | — | — | T34, T57 | verifier |
| MIP-WIRE-15 | MUST | MIP-CONF-100, MIP-CONF-102, MIP-CONF-793 | — | — | T49 | verifier |
| MIP-WIRE-16 | MUST | MIP-CONF-100, MIP-CONF-794 | — | — | T49 | verifier |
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
| MIP-PROTO-9 | MUST | MIP-CONF-155, MIP-CONF-106, MIP-CONF-397, MIP-CONF-460, MIP-CONF-461, MIP-CONF-495, MIP-CONF-528, MIP-CONF-529, MIP-CONF-633, MIP-CONF-634, MIP-CONF-641, MIP-CONF-832 | adapter | bármely | T3, T23, T29, T51 | store |
| MIP-PROTO-10 | MUST NOT | MIP-CONF-155 | adapter | bármely | T29 | store |
| MIP-PROTO-11 | MUST | MIP-CONF-106, MIP-CONF-172, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-440, MIP-CONF-538, MIP-CONF-650, MIP-CONF-676, MIP-CONF-696, MIP-CONF-777, MIP-CONF-779, MIP-CONF-788, MIP-CONF-834 | adapter | bármely | T2, T3, T4, T13, T16, T24, T27, T28, T31, T43, T51 | consumption point |
| MIP-PROTO-12 | MUST | MIP-CONF-173, MIP-CONF-233, MIP-CONF-791, MIP-CONF-790 | adapter | bármely | T4, T27, T60 | store |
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
| MIP-PROTO-42 | MUST | MIP-CONF-437, MIP-CONF-438, MIP-CONF-439, MIP-CONF-440, MIP-CONF-514, MIP-CONF-515, MIP-CONF-547, MIP-CONF-632, MIP-CONF-652, MIP-CONF-653, MIP-CONF-665, MIP-CONF-666, MIP-CONF-667, MIP-CONF-668, MIP-CONF-689, MIP-CONF-733, MIP-CONF-806, MIP-CONF-807, MIP-CONF-833 | adapter | bármely | T2, T3, T16, T24, T28, T43, T51, T58 | issuer |
| MIP-PROTO-43 | MUST | MIP-CONF-462, MIP-CONF-491, MIP-CONF-492, MIP-CONF-493, MIP-CONF-494, MIP-CONF-530, MIP-CONF-531, MIP-CONF-675, MIP-CONF-687, MIP-CONF-688, MIP-CONF-709, MIP-CONF-713, MIP-CONF-719, MIP-CONF-720, MIP-CONF-725 | adapter | bármely | T3, T23, T29, T51 | store |
| MIP-PROTO-44 | MUST | MIP-CONF-559, MIP-CONF-560, MIP-CONF-561, MIP-CONF-562, MIP-CONF-595, MIP-CONF-612, MIP-CONF-618, MIP-CONF-619, MIP-CONF-620, MIP-CONF-629, MIP-CONF-630, MIP-CONF-642, MIP-CONF-647, MIP-CONF-664, MIP-CONF-683, MIP-CONF-697, MIP-CONF-698, MIP-CONF-704, MIP-CONF-709, MIP-CONF-713, MIP-CONF-720, MIP-CONF-810 | adapter | — | T3, T19, T24, T29, T48, T51, T56 | store |
| MIP-PROTO-45 | MUST | MIP-CONF-771, MIP-CONF-772, MIP-CONF-780 | — | — | T13, T16 | issuer |
| MIP-PROTO-46 | MUST | MIP-CONF-246, MIP-CONF-835, MIP-CONF-836, MIP-CONF-837 | — | — | T1 | issuer |
| MIP-PROTO-47 | MUST | — (telepítési kötelezettség, 1.2aq U-145) | — | — | — | consumption point |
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
| MIP-SEAL-24 | MUST | MIP-CONF-192, MIP-CONF-795, MIP-CONF-185 | — | — | — | integration |
| MIP-SEAL-25 | MUST | MIP-CONF-193 | — | — | T8 | consumption point |
| MIP-SEAL-26 | MUST | MIP-CONF-194 | — | — | — | consumption point |
| MIP-SEAL-27 | MUST NOT | — (telepítési kötelezettség, 1.2ap U-97) | — | — | — | consumption point |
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
| MIP-VER-12 | MUST | MIP-CONF-114, MIP-CONF-407 (pending) | — | — | — | verifier |
| MIP-VER-13 | MUST | MIP-CONF-114, MIP-CONF-255, MIP-CONF-761 | — | none | — | verifier |
| MIP-VER-14 | MUST | MIP-CONF-114, MIP-CONF-408 | — | read_only | — | verifier |
| MIP-VER-15 | MUST | MIP-CONF-114, MIP-CONF-233 | adapter | bármely | T60 | verifier |
| MIP-VER-16 | MUST | MIP-CONF-114, MIP-CONF-409, MIP-CONF-489, MIP-CONF-761, MIP-CONF-762, MIP-CONF-763, MIP-CONF-841 | — | atomic_on_write | T4, T19, T27, T54 | verifier |
| MIP-VER-17 | MUST | MIP-CONF-208, MIP-CONF-249 | — | atomic_on_write | T22 | verifier |
| MIP-VER-18 | MUST | MIP-CONF-207 | — | — | — | verifier |
| MIP-VER-19 | MUST | MIP-CONF-115, MIP-CONF-213, MIP-CONF-616, MIP-CONF-617, MIP-CONF-626, MIP-CONF-638, MIP-CONF-643, MIP-CONF-764, MIP-CONF-765, MIP-CONF-769, MIP-CONF-770, MIP-CONF-778, MIP-CONF-780, MIP-CONF-784, MIP-CONF-785, MIP-CONF-786, MIP-CONF-808, MIP-CONF-809 | — | — | T1, T3, T16, T17, T19, T20, T24 | verifier |
| MIP-VER-20 | MUST | MIP-CONF-211, MIP-CONF-333 | — | — | T18 | verifier |
| MIP-VER-21 | MUST | MIP-CONF-209 | — | — | T49 | verifier |
| MIP-VER-22 | MUST | MIP-CONF-209, MIP-CONF-334 | — | — | T49 | verifier |
| MIP-VER-23 | MUST NOT | MIP-CONF-210, MIP-CONF-250 | — | — | T24, T49 | verifier |
| MIP-VER-24 | MUST | MIP-CONF-212 | — | — | T9 | verifier |
| MIP-VER-25 | MUST | MIP-CONF-116 | — | — | — | verifier |
| MIP-VER-26 | MUST | MIP-CONF-206, MIP-CONF-310, MIP-CONF-312, MIP-CONF-398 | — | — | T42, T56 | verifier |
| MIP-VER-27 | MUST | MIP-CONF-459, MIP-CONF-504, MIP-CONF-505, MIP-CONF-506, MIP-CONF-532, MIP-CONF-533, MIP-CONF-534, MIP-CONF-588, MIP-CONF-786, MIP-CONF-797 | — | — | T19, T24, T27 | verifier |
| MIP-VER-28 | MUST | MIP-CONF-744, MIP-CONF-745, MIP-CONF-746, MIP-CONF-753, MIP-CONF-754, MIP-CONF-757, MIP-CONF-788 | — | — | T12, T13, T24 | verifier |
| MIP-VER-29 | MUST | MIP-CONF-116, MIP-CONF-796, MIP-CONF-827 | — | — | T24 | verifier |
| MIP-VER-30 | MUST | MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-849 | — | — | T4, T27 | verifier |
| MIP-GIT-1 | MUST | MIP-CONF-106, MIP-CONF-155 | hook | atomic_on_write | T29 | consumption point |
| MIP-GIT-2 | MUST | MIP-CONF-217, MIP-CONF-317, MIP-CONF-389, MIP-CONF-390, MIP-CONF-391, MIP-CONF-392, MIP-CONF-437, MIP-CONF-438, MIP-CONF-485, MIP-CONF-486, MIP-CONF-487, MIP-CONF-512, MIP-CONF-513, MIP-CONF-542, MIP-CONF-549, MIP-CONF-553, MIP-CONF-567, MIP-CONF-568, MIP-CONF-569, MIP-CONF-613, MIP-CONF-641, MIP-CONF-777, MIP-CONF-779, MIP-CONF-781 | hook | atomic_on_write | T2, T3, T4, T16, T23, T24, T27, T43, T51 | consumption point |
| MIP-GIT-3 | MUST | MIP-CONF-106, MIP-CONF-218, MIP-CONF-783, MIP-CONF-790, MIP-CONF-791 | hook | atomic_on_write | T3, T4, T27 | consumption point |
| MIP-GIT-4 | MUST | MIP-CONF-218, MIP-CONF-790, MIP-CONF-791 | hook | atomic_on_write | T4, T27 | store |
| MIP-GIT-5 | MUST NOT | MIP-CONF-219 | hook | atomic_on_write | — | consumption point |
| MIP-GIT-6 | MUST | MIP-CONF-106, MIP-CONF-159 | hook | — | T51 | consumption point |
| MIP-GIT-7 | MUST | MIP-CONF-220, MIP-CONF-821, MIP-CONF-824 | hook | — | T41, T43 | consumption point |
| MIP-GIT-8 | MUST | MIP-CONF-221, MIP-CONF-393, MIP-CONF-445, MIP-CONF-446, MIP-CONF-447, MIP-CONF-822, MIP-CONF-823 | — | — | T23, T41, T45 | consumption point |
| MIP-GIT-9 | MUST | MIP-CONF-214, MIP-CONF-216, MIP-CONF-429, MIP-CONF-430 | hook | atomic_on_write | T27, T57 | consumption point |
| MIP-GIT-10 | MUST | MIP-CONF-216 | hook | atomic_on_write | T57 | consumption point |
| MIP-GIT-11 | MUST | MIP-CONF-215, MIP-CONF-214, MIP-CONF-451, MIP-CONF-452, MIP-CONF-453 | hook | atomic_on_write | T4, T27, T43 | consumption point |
| MIP-GIT-12 | MUST | MIP-CONF-214 | hook | — | T27 | consumption point |
| MIP-GIT-13 | MUST | MIP-CONF-781, MIP-CONF-843 | hook | atomic_on_write | T4, T27 | consumption point |
| MIP-GIT-14 | MUST | MIP-CONF-222 | hook | — | — | consumption point |
| MIP-GIT-15 | MUST | MIP-CONF-107, MIP-CONF-225, MIP-CONF-321, MIP-CONF-322, MIP-CONF-325, MIP-CONF-416, MIP-CONF-418, MIP-CONF-476, MIP-CONF-477 | app | atomic_on_write | T27, T45 | consumption point |
| MIP-GIT-16 | MUST NOT | MIP-CONF-224 | app | — | T45 | consumption point |
| MIP-GIT-17 | MUST | MIP-CONF-223, MIP-CONF-516, MIP-CONF-517, MIP-CONF-538, MIP-CONF-550, MIP-CONF-611, MIP-CONF-667, MIP-CONF-678, MIP-CONF-689, MIP-CONF-690, MIP-CONF-698, MIP-CONF-699, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-770, MIP-CONF-814, MIP-CONF-815, MIP-CONF-816, MIP-CONF-817, MIP-CONF-825, MIP-CONF-826 | app | atomic_on_write | T3, T23, T24, T31, T43, T45, T57, T58 | consumption point |
| MIP-GIT-18 | MUST | MIP-CONF-225, MIP-CONF-226, MIP-CONF-323, MIP-CONF-324, MIP-CONF-416, MIP-CONF-417, MIP-CONF-418, MIP-CONF-436, MIP-CONF-476, MIP-CONF-477, MIP-CONF-545, MIP-CONF-550, MIP-CONF-571, MIP-CONF-590, MIP-CONF-591, MIP-CONF-611 | app | — | T23, T27, T31, T45 | consumption point |
| MIP-GIT-19 | MUST | MIP-CONF-226, MIP-CONF-436, MIP-CONF-521, MIP-CONF-596, MIP-CONF-820 | app | — | T23, T30, T45, T58 | issuer |
| MIP-GIT-20 | MUST NOT | MIP-CONF-226 | app | — | T23, T45 | consumption point |
| MIP-GIT-21 | MUST | MIP-CONF-229 | app | — | T23 | consumption point |
| MIP-GIT-22 | MUST | MIP-CONF-228, MIP-CONF-844, MIP-CONF-845 | adapter | — | T58 | consumption point |
| MIP-GIT-23 | MUST | MIP-CONF-227, MIP-CONF-324 | adapter | — | T23 | consumption point |
| MIP-GIT-24 | MUST | MIP-CONF-222, MIP-CONF-370 | app | — | T23 | consumption point |
| MIP-GIT-25 | MUST | MIP-CONF-107, MIP-CONF-254 | — | — | T54 | issuer |
| MIP-GIT-26 | MUST | MIP-CONF-102, MIP-CONF-183 | — | — | — | consumption point |
| MIP-GIT-27 | MUST | MIP-CONF-442, MIP-CONF-107, MIP-CONF-488, MIP-CONF-818 | app | atomic_on_write | T2, T27, T30, T43 | consumption point |
| MIP-GIT-28 | MUST | MIP-CONF-478, MIP-CONF-479, MIP-CONF-546, MIP-CONF-574, MIP-CONF-592, MIP-CONF-593, MIP-CONF-597, MIP-CONF-598, MIP-CONF-608, MIP-CONF-627, MIP-CONF-819 | app | — | T23, T30, T45, T58 | issuer |
| MIP-GIT-29 | MUST | MIP-CONF-520, MIP-CONF-543, MIP-CONF-544, MIP-CONF-558, MIP-CONF-572, MIP-CONF-573, MIP-CONF-589, MIP-CONF-607, MIP-CONF-609, MIP-CONF-610, MIP-CONF-628, MIP-CONF-813 | app | atomic_on_write | T4, T23, T45 | issuer |
| MIP-MCP-1 | MUST | MIP-CONF-240, MIP-CONF-239 | exec | bármely | T11 | broker |
| MIP-MCP-2 | MUST NOT | MIP-CONF-230 | exec | bármely | T60 | broker |
| MIP-MCP-3 | MUST | MIP-CONF-231, MIP-CONF-314 | exec | bármely | T60 | broker |
| MIP-MCP-4 | MUST | MIP-CONF-232 | — | — | T25 | broker |
| MIP-MCP-5 | MUST | MIP-CONF-233 | exec | bármely | T60 | broker |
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
| MIP-DB-16 | MUST | — (telepítési kötelezettség, 1.2aq U-130) | exec | atomic_on_write | — | consumption point |
| MIP-UI-1 | MUST | MIP-CONF-113, MIP-CONF-129, MIP-CONF-380, MIP-CONF-403, MIP-CONF-404 | exec | none | T37 | issuer |
| MIP-UI-2 | MUST | MIP-CONF-113, MIP-CONF-251, MIP-CONF-309, MIP-CONF-424, MIP-CONF-425 | exec | none | T26 | consumption point |
| MIP-UI-3 | MUST NOT | MIP-CONF-261 | — | — | T26, T37 | issuer |
| MIP-UI-4 | MUST | MIP-CONF-262 | exec | none | T26 | consumption point |
| MIP-UI-5 | MUST | MIP-CONF-263, MIP-CONF-264 | exec | — | — | consumption point |
| MIP-UI-7 | MUST NOT | MIP-CONF-265 | — | — | T14 | consumption point |
| MIP-UI-8 | MUST | MIP-CONF-251 | — | — | T26 | consumption point |
| MIP-SOLO-1 | MUST | MIP-CONF-109, MIP-CONF-266, MIP-CONF-426, MIP-CONF-427, MIP-CONF-474, MIP-CONF-475, MIP-CONF-490, MIP-CONF-654, MIP-CONF-674, MIP-CONF-740 | — | — | T13, T21, T50 | issuer |
| MIP-SOLO-2 | MUST NOT | — (telepítési kötelezettség, 1.2aq U-165) | — | — | — | other |
| MIP-SOLO-3 | MUST NOT | MIP-CONF-266, MIP-CONF-434 | — | — | T21, T50 | verifier |
| MIP-SOLO-4 | MUST | MIP-CONF-268 | — | — | T12 | other |
| MIP-SOLO-5 | MUST | MIP-CONF-269 | — | — | T50 | issuer |
| MIP-SOLO-6 | MUST | MIP-CONF-377 | — | — | T50 | issuer |
| MIP-SOLO-7 | MUST | MIP-CONF-378 | — | — | T14 | issuer |
| MIP-SOLO-8 | MUST | MIP-CONF-109, MIP-CONF-266, MIP-CONF-384 | — | — | T21, T50 | other |
| MIP-SOLO-9 | MUST | MIP-CONF-419, MIP-CONF-420, MIP-CONF-853 | — | — | T13 | other |
| MIP-SOLO-10 | MUST | MIP-CONF-427, MIP-CONF-132 | — | — | T13, T21, T50 | verifier |
| MIP-SOLO-11 | MUST | — (telepítési kötelezettség, 1.2aq U-166) | — | — | — | other |
| MIP-XLT-1 | MUST | MIP-CONF-110, MIP-CONF-270, MIP-CONF-431, MIP-CONF-432 | — | — | T12 | other |
| MIP-XLT-2 | MUST | MIP-CONF-273, MIP-CONF-110 | — | — | T12 | other |
| MIP-XLT-3 | MUST | MIP-CONF-270 | — | — | T12 | other |
| MIP-XLT-4 | MUST | MIP-CONF-271 | — | — | T12 | other |
| MIP-XLT-5 | MUST | MIP-CONF-272 | — | — | T12 | other |
| MIP-XLT-6 | MUST | MIP-CONF-273, MIP-CONF-402 | — | — | T12 | other |
| MIP-XLT-7 | MUST | MIP-CONF-274 | — | — | T12 | other |
| MIP-XLT-8 | MUST | MIP-CONF-275 | — | — | T12 | other |
| MIP-XLT-9 | MUST | MIP-CONF-276 | — | — | T12 | other |
| MIP-XLT-10 | MUST | MIP-CONF-253 | — | — | T12 | other |
| MIP-XLT-11 | MUST | MIP-CONF-110, MIP-CONF-388 | — | — | T12 | other |
| MIP-XLT-12 | MUST | MIP-CONF-110, MIP-CONF-368 | — | — | T12 | other |
| MIP-XLT-13 | MUST NOT | MIP-CONF-276, MIP-CONF-369 | — | — | T12 | other |
| MIP-XLT-14 | MUST | MIP-CONF-277 | — | — | T12, T52 | other |
| MIP-CONF-1 | MUST | MIP-CONF-116, MIP-CONF-385 | — | — | — | integration |
| MIP-CONF-2 | MUST | MIP-CONF-246, MIP-CONF-386 | — | — | T1 | integration |
| MIP-CONF-3 | MUST | MIP-CONF-116, MIP-CONF-387 | — | — | — | integration |
| MIP-CONF-4 | MUST | MIP-CONF-283 | — | — | T34 | integration |
| MIP-CONF-5 | MUST | MIP-CONF-308 | — | — | — | integration |
| MIP-CONF-6 | MUST | MIP-CONF-278 | — | — | — | integration |
| MIP-CONF-7 | MUST | MIP-CONF-233, MIP-CONF-218, MIP-CONF-367 | adapter | bármely | T60 | consumption point |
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

Megjegyzés (1.2ap U-36): nincs szabályszöveg-változás; a broker DIV-szabálya a MIP-DIV-1, a MIP-DIV-12 és a MIP-DIV-18 verifier-szabály.

Megjegyzés (1.2ap U-63): a lejárt TSA-tanúsítvány esete a MIP-DEF-23 elhalasztásáig `pending`.

Megjegyzés (1.2ap U-70): az anchor-komponens a MIP-PROTO-41 NTS-idő sorait jelöli; a MIP-PROTO-44 store/issuer, a MIP-VER-20 verifier.

## 13. MEAS — mérési terv

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-MEAS-1 | MUST | A 13.2 mérési terve a mérés indulása előtt pre-regisztrált, küszöbszám nélkül. A pre-regisztrációs rekord mezői: `registered_at`, `unit`, `metrics`, `denominators` (mérőszámonként {`included`, `excluded`, `missing`, `total`}) és `report_form`. | a terv §13.2, §13 P4; TL; 1.2aq U-146 |
| MIP-MEAS-2 | MUST | A mérési egység a csomag. | TL |
| MIP-MEAS-3 | MUST | Mérőszámok: automatikus, STEP_UP és elutasított arány; E_NO_TRANSLATOR arány; téves elfogadás és téves elutasítás; szakaszhatár gyakorisága és ideje; CAS-ütközés; p50 és p95 idők. Azonosítók: `auto_rate`, `step_up_rate`, `rejected_rate`, `no_translator_rate`, `false_accept`, `false_reject`, `boundary_frequency`, `boundary_time`, `cas_conflict`, `p50`, `p95`. | TL; a terv §13 P4; 1.2aq U-146 |
| MIP-MEAS-4 | MUST | Minden arány nevezője rögzített, és a hiányzó esetek és a kizárások a nevező mellett számmal szerepelnek. | TL |
| MIP-MEAS-5 | MUST | A konfidenciahatár Clopper–Pearson szerint számol, sablon és repó szerinti rétegzéssel. A korlát egyoldalú, 95%-os (α = 0,05), a hármas szabály (MIP-MEAS-6) szintje. | TL; 1.2aq U-146 |
| MIP-MEAS-6 | MUST | Nulla hibánál a felső határ a hármas szabály szerint 3/n. | TL |
| MIP-MEAS-7 | MUST | A jelentés formája: „<X% felső korlát erre a munkafolyamatra”. Az X egy tizedes jegyre kerekített százalék. | TL; a terv §13 P4; 1.2aq U-146 |
| MIP-MEAS-8 | MUST | Az író-leltár folytonossága mérés, és minden összesítő az előző leltár óta megjelent írók számát hordozza. | TL |
| MIP-MEAS-9 | MUST | A kanári egy valódi csomag mutációja csalicélponttal és előzmény-nyomokkal, és a csali a policy névterében áll. | TL; a terv §13.2 |

## 14. DIV — szándékos eltérések

| Azonosító | Kulcsszó | Szabály | Hivatkozás |
|---|---|---|---|
| MIP-DIV-1 | MUST | A `wire_digest` szándékosan nem egyenlő az `action_digest`-tel: a deklarált broker-transzformációval tér el (vö. munoz-01 §3.2 egyenlőség, EMILIA execution-integrity). | a terv §2.5; EM-térkép §6 |
| MIP-DIV-2 | MUST | Revoked kulcs aláírása minden aláírási időre REVOKED_KEY (vö. receipts-13 §7.3, ahol a később visszavont kulcs receiptje offline érvényes marad). | a terv §7; EM-térkép §4 |
| MIP-DIV-3 | MUST | Elavult pillanatkép mellett nincs élesítés (vö. EP-STATUS-v1, ahol az elavult státusz INDETERMINATE). | a terv §2.10; EM-térkép §5(c) |
| MIP-DIV-4 | MUST NOT | Build-kimenetről a forrásfa lezárására vonatkozó állítás nem tehető (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL |
| MIP-DIV-5 | MUST | Az NTP-eltolás hibája bármely út-aszimmetria mellett a [−δ/2, δ/2] tartományban van, ha δ a kliens által mért RTT, ezért a `time_error_bound` δ/2 tagja a késleltetéses támadást fedi; a maradékhatás, hogy a támadó δ-t, és vele a korlátot növelheti, amely a policy `max_time_error_bound`-jánál az aktiválást megállítja (MIP-PROTO-41). | saját levezetés az RFC 5905 §8 on-wire képleteiből: „theta = T(B) - T(A) = 1/2 * [(T2-T1) + (T3-T4)]”, „delta = T(ABA) = (T4-T1) - (T3-T2)”; d1, d2 ≥ 0 egyirányú késleltetéssel θ − θ0 = (d1 − d2)/2 és δ = d1 + d2, tehát \|θ − θ0\| ≤ δ/2; RFC 8915 §8.6 (Delay Attacks) (mérve 2026-11-08) |
| MIP-DIV-6 | MUST NOT | A receipt nem állíthatja, hogy a horgonyozatlan ellenjegyzés kibocsátói ideje a kibocsátó hazugsága, vagy a horgonyzott ellenjegyzés horgony-ideje a TSA kompromittálása ellen véd; ezek maradékkockázatok (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | a terv §7 (T56, T48) |
| MIP-DIV-7 | MUST NOT | A receipt és az útlevél nem állíthatja, hogy a hosztolt enforce az admin vagy a leltár-App kompromittálása ellen véd: ezt a MIP-GIT-28 és a MIP-GIT-29 csak észleli, nem akadályozza (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; a terv §6.6 |
| MIP-DIV-8 | MUST NOT | Több PR-t tartalmazó merge group commitjára a receipt nem hordozhat `enforcement: required_check_post`-ot (a receipt `merge_group_size`-e a hosztolt merge group PR-száma, 2.1; `required_check_post` mellett 1-től eltérő vagy null érték séma-hiba, a verifier méri): a hosztolt enforce szándékosan az egy-PR-es groupra szűkül (MIP-GIT-17). | TL; a terv §6.6 |
| MIP-DIV-9 | MUST NOT | A végrehajtó a saját tárának tartalmát átírhatja; a MIP ezt nem akadályozza, de a fejláncot (MIP-PROTO-19) a TPM csak bővíteni engedi, ezért egy már tanúsított mutáció gyökerét nem írhatja át észrevétlenül: a horgonyzott leveleket a konzisztencia-bizonyíték (RFC 6962 §2.1.2), a legutóbbi horgony óta felvett mutációkat a horgonyzáskori fejlánc-újraszámolás (MIP-PROTO-44) a horgony-intervallumon belül észleli; a receipt nem állíthatja, hogy a tár a végrehajtó ellen védett (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-PROTO-44; MIP-DEF-17; MIP-OBJ-28 |
| MIP-DIV-10 | MUST NOT | Force push- vagy törlés-tiltás nélküli védett ágra a receipt nem hordozhat `ENFORCE_ACTIVE` kódot és `required_check_post` enforcementet: audit log nélküli szervezeten a force-pushsal eltüntetett átmeneti commitnak nincs forrása (a compare API nem látja, mert nem őse a headnek), ezért ott a tiltás az egyetlen zár, és nélküle a cél `observe` (MIP-GIT-18, MIP-GIT-29). | TL; GitHub REST compare API |
| MIP-DIV-11 | MUST NOT | A MIP-GIT-28 kölcsönös észlelése után a maradékkockázat kizárólag a leltár-App és a kibocsátó-App egyidejű kompromittálása; ezt a MIP nem észleli, és a receipt nem állíthatja, hogy a leltár ez ellen védett (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-GIT-28 |
| MIP-DIV-12 | MUST NOT | Ha a végrehajtó a tárat és a küldést is uralja, és a szolgáltató válasza nem időbélyegzett, a visszadátumozott `attempted_at` és a kérés előtt lekért szolgáltatói válasz együttesét a MIP nem észleli; a receipt ez ellen nem állíthat védelmet (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-WIRE-8; MIP-OBJ-26 |
| MIP-DIV-13 | MUST NOT | Mindkét NTS-forrás egyidejű kompromittálását (azonos irányú hamis idő, a források közti eltérés kicsi) a MIP nem észleli; a horgony-idő (MIP-VER-27) ezt utólag korlátozza, és a receipt ez ellen nem állíthat védelmet (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-PROTO-41; RFC 8915 §8.5 |
| MIP-DIV-14 | MUST NOT | A horgony-intervallumban végrehajtott hatás a tár kompromittálásának észlelésekor már megtörtént; az észlelési ablak a horgony-intervallum (legfeljebb egy Permit TTL, MIP-PROTO-44), a visszatartott, cserélt vagy hiányzó mutációt a horgonyzáskori fejlánc-újraszámolás észleli, és a receipt ennél rövidebb ablakot vagy megelőzést nem állíthat (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-PROTO-44 |
| MIP-DIV-15 | MUST NOT | `anchored` `as_of` mellett offline ellenőrzésnél a verifier által használt (legújabb) láncelem után felfedezett kompromittálás (visszadátumozott `compromised_at`-tal) nem látszik; az ablak a használt láncelem kora (felső korlát nélkül, MIP-VER-19), és a receipt rövidebb ablakot vagy az ilyen kompromittálás észlelését nem állíthatja (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-VER-19 |
| MIP-DIV-16 | MUST NOT | A kanári-egyeztetés időzítési oldalcsatornája nem zárt: a kibocsátó válaszideje a kanári-találatot és a többi aktiválási elutasítást megkülönböztetheti (MIP-PROTO-16); a receipt és az adapter-útlevél nem állíthatja, hogy a kanári időzítés alapján sem felismerhető (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-PROTO-16 |
| MIP-DIV-17 | MUST NOT | Az index undefine-ja és azonos publicArea-val való újradefiniálása azonos NV Name-et, így azonos `counter_id`-t és `chain_id`-t ad (az NV Name a nameAlg és a nvPublicArea hashe, MIP-PROTO-19), ezért a védelem nem a Name: az újradefiniált számláló első léptetése nagyobb értéket ad, mint az azonos Name-ű számláló valaha volt értéke, az újradefiniált fejlánc a provisioning-értékről (MIP-PROTO-19) indul újra, így a mentett (C, E) pár nem reprodukálható, és a regisztrált tár folytatásaként bemutatott újradefiniált index a horgonyzáskori újraszámolásban eltér (kompromittálás, MIP-PROTO-44); a kibocsátó minden tanúsítványból rögzíti a TPMS_CLOCK_INFO-t (clock, resetCount, restartCount, safe), a fejek között a resetCount nem csökkenhet, a clock nem csökkenhet (kivéve a dokumentált TPM Resetet, amikor a resetCount nő), és a clock = 0 és resetCount = 0 értékű új fej (TPM2_Clear) új tár, csak a tulajdonos aláírt újraattesztálásával fogadható (MIP-PROTO-9); a TPMA_NV_POLICY_DELETE és a TPMA_NV_PLATFORMCREATE nem követelmény; a receipt a régi és az új tár folytonosságát nem állíthatja (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41); a TPM Reset és a TPM Restart a TPMA_NV_CLEAR_STCLEAR = CLEAR és TPMA_NV_ORDERLY = CLEAR mellett a láncot nem érinti (MIP-PROTO-19). | TL; MIP-PROTO-19; TCG TPM 2.0 Library v185 (2026-03-12, mérve 2026-11-08): Part 1 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) §13 Names, 89. oldal: „The Name associated with an NV Index will change based on changes to the attributes of the Index.”, Table 9, 90. oldal: „Name ∶= nameAlg ∥ HnameAlg (handle → nvPublicArea)”; Part 1 §34.2.6.3 NV Counter Index, 249. oldal: „If it is CLEAR, then the TPM will initialize the 8-octet counter value such that the first increment will set a value that is greater than any value that a counter Index with the same Name has had over the lifetime of the TPM.”; Part 3 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf) §31.2 NV Counters, 342. oldal: „When an NV counter is incremented for the first time, the TPM shall initialize the 8-octet counter value with a number that is greater than any value that a counter Index with the same Name has had over the lifetime of the TPM.”; Part 3 §31.9.1 TPM2_NV_Extend, 357. oldal: „Once SET, TPMA_NV_WRITTEN remains SET until the NV Index is undefined, unless the TPMA_NV_CLEAR_STCLEAR attribute is SET and a TPM Reset or TPM Restart occurs.”, és §31.7 TPM2_NV_Write, 353. oldal: „Once SET, TPMA_NV_WRITTEN remains SET until the NV Index is undefined or the NV Index is cleared.”; Part 2 (https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf) §10.10.1 Table 142 TPMS_CLOCK_INFO, 158. oldal: „clock … This value is reset to zero when the Storage Primary Seed is changed (TPM2_Clear()).”, „resetCount … number of occurrences of TPM Reset since the last TPM2_Clear()”, §10.10.3, 159. oldal: „This counter shall increment on each TPM Reset. This counter shall be reset to zero by TPM2_Clear().”; a POLICY_DELETE és a PLATFORMCREATE platform-jogosultságot kíván, amelyet a tár írója nem birtokol: Part 3 §31.5, 349. oldal: „This command allows removal of a platform-created NV Index that has TPMA_NV_POLICY_DELETE SET.”, Part 2 Table 249 bit 30, 210. oldal: „SET (1): This Index may be undefined with Platform Authorization but not with Owner Authorization.” |
| MIP-DIV-18 | MUST NOT | A hiteles bizonyíték nélküli REJECTED kötésre a tartó Permit lejárata vagy a tulajdonosi visszavonási objektum (MIP-OBJ-27, MIP-PROTO-13 (4)) után kiadott új Permit nem idempotens: aláírt választ nem adó szolgáltatónál a régi kísérlet és az új Permit kettős hatást adhat; az ablak legfeljebb egy Permit TTL (MIP-OBJ-26), és a receipt nem állíthatja, hogy ez a kettős hatás kizárt (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-OBJ-26; MIP-WIRE-8 |
| MIP-DIV-19 | MUST NOT | A DB-ág ára: a MIP-DEF-18 szerinti DB-szerver a jelen állapotát tanúsítja (ezért a MIP-DB-12 szerint `proves: resource_transition` adható), de az előzménybeli hiányt, azaz a Permit célértékének hiányát a cél teljes előzményében (amit giten a ruleset-history ad, MIP-PROTO-14), nem tudja tanúsítani, ezért DB-célon bizonyítékos felszabadítás nincs, a bizonyíték nélküli REJECTED kötés a Permit lejáratáig (vagy a tulajdonosi visszavonási objektumig) foglalt, és a receipt ennél többet nem állíthat (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-OBJ-26 |
| MIP-DIV-20 | MUST NOT | A visszagörgetett vagy kompromittált kibocsátói nyilvántartás (aktiválási, COMMITTED, horgony, tulajdonosi objektumok, kulcsregiszter) a MIP hatókörén kívül esik: a saját horgonyzás a régebbi állapotra visszaállítást a horgony eltéréseként észleli (MIP-PROTO-13), de a kompromittált kibocsátó ellen a MIP nem véd, és a receipt nem állíthatja, hogy a kibocsátói nyilvántartás a kibocsátó kompromittálása ellen védett (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41); a kulcsregiszter a tulajdonos által aláírt mandátum (MIP-DEF-21) vetülete, a mandátumon kívüli bejegyzése hatástalan (MIP-OBJ-19), ezért a hazug kibocsátó (T24) a tulajdonos által pinelt kulccsal aláírt mandátum credential-listáján kívül érvényes jóváhagyást vagy tulajdonosi objektumot nem állíthat elő. | TL; MIP-PROTO-13 |
| MIP-DIV-21 | MUST NOT | A tulajdonosi aláírókulcs (MIP-DEF-21) vagy a tulajdonosi autentikátor (MIP-OBJ-27) kompromittálása a bizalmi gyökér kompromittálása, és a MIP hatókörén kívül esik; a receipt nem állíthatja, hogy a mandátum vagy a tulajdonosi objektum a tulajdonos kulcsainak kompromittálása ellen védett (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41); a tulajdonosi aláírókulcs HSM-ben vagy OS-kulcstárban él, és nem azon a gépen, amelyen az ügynök vagy a végrehajtó fut (a MIP-SOLO-2 mintájára, minden profilban). | TL; MIP-DEF-21; MIP-SOLO-2; MIP-OBJ-41 |
| MIP-DIV-22 | MUST NOT | A hosztolt úton a hosztolt check (`app`) kibocsátói üzemeltetésű (MIP-GIT-17, MIP-DEF-19), ezért a hazug kibocsátó (T24) által hamisított mandátummal és saját credential-listával végzett hatást (merge) a MIP nem előzi meg, csak a verifier észleli utólag (a receipt a MIP-DEF-21 pin-ellenőrzésén nem fogadható, MIP-CONF-770); a receipt és az adapter-útlevél nem állíthatja, hogy a hosztolt enforce a hazug kibocsátó ellen véd (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41); az önüzemeltetett úton a végrehajtói oldali fogyasztási pont saját pinje a hatás előtt utasít el (MIP-GIT-2); a hosztolt út maradékkockázatai átfedés nélkül: a MIP-DIV-7 az admin és a leltár-App, a MIP-DIV-11 a két App egyidejű, a MIP-DIV-20 a kibocsátói nyilvántartások kompromittálását nevezi, a MIP-DIV-22 a hazug kibocsátót; a hosztolt úton a régi, a kibocsátó által nem léptetett mandátum továbbhasználata is csak a verifiernél észlelhető (a MIP-DEF-21 pin-anyagának mandátum-története); a verifiernél a visszatartott újabb mandátum-láncelem maradékkockázata (elavult mandátum elfogadása) nem zárt: felül a policy `mandate_max_validity` értéke korlátozza (MIP-DEF-21), az élő fogyasztást a végrehajtói oldali fogyasztási pont telepített mandátuma zárja (MIP-PROTO-11 (0)(a)), és a receipt nem állíthatja, hogy a verifier a visszatartott láncelem ellen védett (a `claims` enum ilyen kódot nem tartalmaz, MIP-OBJ-41). | TL; MIP-GIT-17; MIP-DEF-21; MIP-OBJ-41 |

## 15. Definíciók (normatív)

| Azonosító | Definíció | Hivatkozás |
|---|---|---|
| MIP-DEF-18 | „Megbízható erőforrás-szerver”: a kibocsátó policy-jában névvel, végponttal és nyilvános kulccsal felsorolt szerver, amely állapot- és tranzakció-állításait ezzel a kulccsal aláírva adja (a 2.1 `server-statement` objektuma: az `iss` a policy `trusted_servers` bejegyzésének `name`-je, az aláíró a bejegyzés `public_key`-e, a `package_digest` és a `binding_index` a receipt kötése), és a verifier az aláírást offline ellenőrzi (saját lekérés nincs); az `issuer_verified` a kibocsátó saját lekérése az ellenjegyzés kiadásakor; a felsorolás hiánya = nem megbízható; a szolgáltató „a kulcsra kérést nem ismerő” válasza (MIP-WIRE-8 (b)) a `server-statement` `transition_observed: false` értéke. A megbízható szerver aláírt állítása MCP-n a válasz `_meta["effect-permit/server-statement"]` mezőjében, HTTP-n a `effect-permit-server-statement` fejlécben utazik (base64url COSE_Sign1). | TL; definíció a MIP-VER-16, MIP-DB-12, MIP-GIT-25 és a rájuk épülő tesztek számára |
| MIP-DEF-19 | „Fogyasztási pont”: a Permitet fogyasztó és a consume store-t író komponens: a végrehajtó, az önüzemeltetett hook, a broker, a DB-adapter és a hosztolt check (`app`); a hosztolt check kivételével a végrehajtói oldal része (a hosztolt checket a kibocsátó üzemelteti, MIP-GIT-6), ezért a végrehajtói oldali fogyasztási pont állítása a MIP-OBJ-26 felszabadításában nem bizonyíték. | TL; definíció a MIP-PROTO-41, MIP-OBJ-26 és MIP-DB-12 számára |
| MIP-DEF-20 | „Assertion-rekord”: {assertion (`authenticatorData`, `clientDataJSON`, `signature`, `credential_id`), nonce (legalább 16 bájt kriptográfiai véletlen), content (a CBOR-tömb elemei mezőnként), `iat`}; a challenge = SHA-256(nonce ‖ a content determinisztikus CBOR-tömbje, RFC 8949 §4.2.1); kiállítója az autentikátor a kibocsátó által kiadott, egyszer használatos nonce-ra; tárolója a kibocsátó (egészben) és a hordozó objektum (a Permit `approvals` eleme, illetve a tulajdonosi visszavonási objektum); ellenőrzője a kibocsátó, a fogyasztási pont és a verifier egyaránt, amely a challenge-et a rekord nonce-ából és content-jéből újraszámolja és a `clientDataJSON` challenge-ével egyezteti, és eltérés vagy 16 bájtnál rövidebb nonce mellett elutasít. | TL; definíció a MIP-OBJ-17, MIP-OBJ-20, MIP-OBJ-27 és MIP-VER-28 számára; WebAuthn L3 §13.4.3 |
| MIP-DEF-21 | „Mandátum”: a tulajdonos aláírt objektuma, mezői: mandátum-azonosító és `mandate_version`, sablon-azonosító és hatókör (a terv §5 Mandátum szerinti feladattípus és paraméterek: repó, ág, hosztok, keret, csomag-méretplafon, erőforráskeret, TTL, `ci_execution`, látható útvonalak, az automatikus Permit név szerinti allowlistje, valamint a workload-identitások listája: `scope.workloads`, SPIFFE ID-k, legalább egy elem, MIP-PROTO-7; üres lista mellett a verifier a mandátumot elutasítja, a Permit érvénytelen: SIGNATURE_OR_PERMIT_INVALID, ok `E_MANDATE_WORKLOADS`, exit 1, a hiányzó mező séma-hiba; hosztolt giten a lista a végrehajtó és a hosztolt check SPIFFE ID-ját is tartalmazza, MIP-GIT-27), a credential-lista (a MIP-OBJ-19 mezőivel, szerepenként: `approver`, `owner`), az M-of-N küszöb (`m_of_n` {`m`, `n`}: az `n` az `approver` szerepű credentialok száma, az `owner` szerepű credential nem számít bele, 1 ≤ `m` ≤ `n`, és eltérés mellett a mandátum és a rá kiadott Permit nem fogadható), a fordító-hashek (MIP-XLT-9), a policy-hivatkozás (`policy_digest`) és az érvényesség (kötelező lejárat, legfeljebb a policy `mandate_max_validity` értéke; a policy rögzíti, a MIP számot nem ad; lejárt mandátumra Permit nem adható ki, és a fogyasztási pont és a verifier sem fogadja el; így a kibocsátói `mandate_epoch`-léptetés elmaradása legfeljebb a lejáratig hat); kódolás: determinisztikus CBOR (RFC 8949 §4.2.1), `mandate_digest` = SHA-256 a 2.2 `mandate-digest` prefixén és a kanonikus bájton; a mandátum CWT-claimjei: `iat` (6), `nbf` (5) = `valid_from` (a mandátum-történet láncelemének `valid_from`-ja ezzel egyezik, eltérés a pin-anyag hibája; a `valid_from` forrása a tulajdonos) és `exp` (4) a lejárat; aláírás: COSE_Sign1 a tulajdonosi aláírókulccsal, `alg` -19 vagy -9 (MIP-OBJ-1), és ez a kulcs nem a tulajdonos WebAuthn-autentikátora (az csak challenge-et ír alá, MIP-DEF-20); a MIP többi tulajdonosi aláírása (köztük a kibocsátói policy, az újraattesztálás, a konfiguráció-váltás, a mandátum-tágítás és a mintavételes utóellenőrzés rekordja) is ezzel a kulccsal készül, a tulajdonosi visszavonási objektum (MIP-OBJ-27) és a break-glass két kulcsa (MIP-PROTO-35) kivételével, amelyek WebAuthn-assertionök; kiállító: a tulajdonos; tároló: a kibocsátó (egészben), a verifier szállítási csomagja (MIP-VER-19) és a végrehajtói oldali fogyasztási pont konfigurációja (az aktuális mandátum egészben, a credential-listával, amelyet a tulajdonos ugyanazon a csatornán és ugyanúgy telepít, mint az aláírókulcs pinjét, és minden új mandátum-verziónál frissít; a hosztolt check, `app`, ebből kimarad, MIP-DIV-22); ellenőrző: a kibocsátó a kiadáskor, a fogyasztási pont és a verifier a Permitnél, amely a Permit `mandate_digest`-jét a bemutatott mandátum digestjével, az aláírást a saját pinjében álló tulajdonosi aláírókulccsal egyezteti, és eltérés vagy ismeretlen kulcs mellett a Permit nem fogadható; a végrehajtói oldali fogyasztási pont a Permit `mandate_digest`-jét a telepített aktuális mandátum digestjével egyezteti, az `approvals` elemek kulcsát és `key_class`-ét a telepített mandátum credential-listájából olvassa (MIP-VER-28, MIP-OBJ-19), és eltérő digest, kisebb `mandate_version`-re hivatkozó, vagy telepített mandátum nélkül érkező Permit mellett fogyasztás nélkül elutasít (MIP-OBJ-42 audit-rekord, `activation_denied`, `retry: none`), a kibocsátó pillanatképétől függetlenül, és a kibocsátónak ekkor aktiválási kérelem nem megy; a tulajdonosi aláírókulcs pinje: kiállítója a tulajdonos; tárolója a végrehajtói oldali fogyasztási pontok konfigurációja (a tulajdonos telepíti, a MIP-SOLO-2 mintájára nem az ügynök gépéről) és a verifier pinelt kulcskészlete (a verifier üzembe helyezésekor, kibocsátói adattól függetlenül konfigurált érték: a tulajdonos által a verifier üzemeltetőjének átadott nyilvános kulcs vagy kulcs-ujjlenyomat (az RFC 9679 thumbprint, a MIP-WIRE-16 `kid`-je), trust-on-first-use, és ahol a MIP-DEF-17 napló működik, második forrásként az abban rögzített kulcs-ujjlenyomat; a pin-anyag a kulcs mellett a tulajdonos által aláírt, láncolt mandátum-történetet hordozza, amelynek elemei (`mandate_version`, `mandate_digest`, `valid_from`), és mindegyik elem az előző elem azonosítójára mutat (a láncelem a 2.1 `mandate-history` objektuma, a tulajdonosi aláírókulccsal aláírva; az elem azonosítója a `mandate_digest`-je, az előzőé a `previous_mandate_digest`) (a MIP-VER-19 kulcsállapot-pillanatképeinek mintájára), ugyanazon a független csatornán frissítve, és ahol a MIP-DEF-17 napló működik, abban is rögzítve; a verifier a birtokában lévő legújabb láncelemet köteles használni, és a bemutató által adott korábbi láncelem ezt nem írhatja felül (MIP-VER-19); a T időpontban az a mandátum aktuális, amely a láncban a T-nél nem későbbi `valid_from`-ú legutolsó elem; a verifier a receipt `as_of`-jához méri, hogy a Permit mandátuma akkor aktuális volt-e: `anchored` `as_of` mellett a horgony idejéhez, `nts` `as_of` mellett a verifier NTS-idejéhez, a birtokában lévő legújabb mandátum-láncelemmel, kor-korlát nélkül (a láncelem csak mandátum-változáskor születik, a kulcsállapot-pillanatkép rendszeres kiadásának mintája itt nem áll; a visszatartott újabb láncelem maradékkockázata: MIP-DIV-22), `self_asserted` `as_of` mellett a mandátum-állapot `mandate_status_evaluation: not_evaluated` (nem új verdikt-név, MIP-VER-8), és a receipt plafonja `proves: request`; a receipt `as_of`-jában nem aktuális (régebbi vagy még nem érvényes) mandátumra kiadott Permit receiptje nem fogadható: a MIP-VER-7 (6. sor) szerint a verdikt az aláírás és a Permit szerint áll, és a Permit érvénytelen; az élő fogyasztásnál (MIP-PROTO-11 (0)(a)) a telepített aktuális mandátum marad az egyetlen mérce), a kibocsátó a nyilvános kulcsot csak tárolja, nem forrása, és a verifier a kibocsátótól kapott bármely tulajdonosi kulcsadatot (policy, regiszter, szállítási csomag) csak a saját pinjével való egyezésre ellenőrzi, forrásként nem használja; ellenőrzője a végrehajtói oldali fogyasztási pont és a verifier a saját pinjével, nem a kibocsátóéval; a kibocsátó policy-ja a tulajdonosi kulcsot nem rögzíti és nem cserélheti, a `policy_digest` változása a pinelt tulajdonosi kulcsot nem érinti, és a pinelttől eltérő tulajdonosi kulccsal aláírt mandátum elutasítva, akkor is, ha a kibocsátó policy-ja vagy regisztere azt nevezi; a kulcs rotációja elhalasztott (MIP-DEF-22); a `mandate_version`-t a tulajdonos minden módosításnál (köztük a credential-lista változásánál és a mandátum-tágításnál, MIP-PROTO-36) lépteti, és minden módosítás új `mandate_digest`-et ad; a `mandate_epoch` nem a mandátum mezője, hanem a kibocsátó visszavonási epochja (MIP-OBJ-5, MIP-OBJ-27, MIP-PROTO-20), amelyet a kibocsátó az új mandátum elfogadásakor a visszavonási pillanatképben léptet, és a régi mandátumra kiadott Permit a MIP-PROTO-11 (1) és a MIP-PROTO-20 visszavonási ellenőrzésén bukik; ettől függetlenül a végrehajtói oldali fogyasztási pont telepített mandátumán és (ha a mandátum a receipt `as_of`-jában nem aktuális) a verifier mandátum-történetén is bukik, mert a mandátum-verzió forrása a tulajdonos, és a `mandate_epoch` léptetése második, nem egyetlen ellenőrzés. | TL; definíció a MIP-OBJ-3, MIP-OBJ-5, MIP-OBJ-19, MIP-VER-19, MIP-VER-28, MIP-DIV-20 és MIP-DIV-21 számára; a terv §5 (Mandátum); RFC 8949 §4.2.1 |

## 16. Elhalasztott (a MIP 1.0 nem tartalmazza)

| Azonosító | Tétel | Hivatkozás |
|---|---|---|
| MIP-DEF-1 | Sparse-Merkle fogyasztási bizonyíték (nem-bennfoglalási proof). | EM-térkép §5(c) |
| MIP-DEF-2 | Tanú k-of-n ellenjegyzés a láncfejre. | a terv §17; EM-térkép §4 |
| MIP-DEF-3 | EP Authorization Context-os jóváhagyói ceremónia. | EM-térkép §5(a) |
| MIP-DEF-4 | Kernel-szintű capability. | TL |
| MIP-DEF-5 | ZK a hosztolt kibocsátóhoz. | TL |
| MIP-DEF-6 | Küszöb-kibocsátó. | TL; a terv §17 |
| MIP-DEF-7 | Resource Provider Profile. | TL |
| MIP-DEF-8 | Underwriter szerep. | TL |
| MIP-DEF-9 | Önauditáló lánc. | TL |
| MIP-DEF-10 | Windows Sandbox szubsztrát. | TL |
| MIP-DEF-11 | ML-DSA aláírás. | a terv §15a |
| MIP-DEF-12 | Mandátum-delegálás. | a terv §10, §17 |
| MIP-DEF-13 | Stream-digest szabály SSE és WebSocket folyamokra. | a terv §4.4 |
| MIP-DEF-14 | Platform Integration Profile zárt platformra. | a terv §3.1, §12 |
| MIP-DEF-15 | Platform pre-tool-call hook mint Permit-ellenőrzési integrációs pont. | TL |
| MIP-DEF-16 | Üzemeltetési dokumentum (GDPR, backup, DR, kulcs-ceremónia, vészfék). | a terv §10 |
| MIP-DEF-17 | Saját transzparencia-napló a kiadásokra és második horgonyként; célformátum: transparency-dev checkpoint (origin, decimális méret, base64 gyökér, aláírás-sorok) és Rekor InclusionProof (logIndex, rootHash, treeSize, hashes, checkpoint). Mért verziók: rekor-tiles v2.4.1 (2026-10-30), tessera v1.0.4 (2026-07-16). Célformátum, nem szabály; a referencia-implementáció az RFC 3161 és az RFC 9942 utat követi. | a terv §13 P10, §7 (mérve 2026-11-07; verziók mérve 2026-11-08); célformátum, nem szabály |
| MIP-DEF-22 | Tulajdonosi aláírókulcs rotációja: az új kulcsot a régi kulccsal aláírt kulcsváltó objektum vezeti be (a terv nem tartalmazza). | TL; MIP-DEF-21; MIP-VER-19 |
| MIP-DEF-23 | „TSA-tanúsítványlánc”: a referencia-verifier az RFC 3161 időbélyeg-tokent közvetlen kulcs-pinnel ellenőrzi (a pin alakja a 2.1 TSA-pin sora; a policy `anchor_sources` `kind: tsa` bejegyzésének kulcsa; a SignerInfo `sid`-je a kulcs RFC 9679 thumbprintje mint subjectKeyIdentifier); elhalasztott: a TSA-tanúsítvány útvonal-ellenőrzése megbízható gyökérig, a genTime-ban érvényes tanúsítványokkal, az `id-kp-timeStamping` kritikus kiterjesztett kulcshasználat, a SigningCertificate / ESSCertIDv2 attribútum kötése a TSA-tanúsítványhoz, és a tanúsítvány visszavonási állapota (CRL vagy OCSP). Addig valódi TSA tokenje (tanúsítvánnyal, kulcs-pin nélkül) nem fogadható el. | RFC 3161 §2.3 („This extension MUST be critical.”), §2.4.1 (ESSCertID); RFC 5816 (ESSCertIDv2); RFC 5280 §6 (útvonal-ellenőrzés); MIP-OBJ-28 |

Törölt DEF-azonosítók (a számuk nem kerül újra kiosztásra): MIP-DEF-24 (a MIP-PROTO-42 tartalék-visszavonása a referencia-kibocsátóban implementálva); MIP-DEF-25 (a `cas_conflict` kibocsátói saját lekérése a referencia-kibocsátóban implementálva).

## 17. Változásnapló 1.2ap → 1.2aq

A döntési tábla tételei (döntés: 2026-11-15; a tábla javaslata, kivéve U-123 (b), U-131 (a), U-135 (c), U-161 (a, a MIP-CONF-338 törlésével)).

| Tétel | Osztály | Változás |
|---|---|---|
| U-123 | döntés (b) | MIP-OBJ-40: a `dsn_hash` a 2.2 `dsn` prefixével (`effect-permit-mip/1.0/dsn`) a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alakon; új 2.2 sor; új teszt MIP-CONF-850; kód: src/db/adapter.js, src/digest.js. |
| U-124 | szövegezés | MIP-DB-11: az érintett táblák a `pg_stat_xact_user_tables` tranzakción belüli növekményéből. |
| U-125 | szövegezés | MIP-DB-6: az EXECUTE-jog terjedelme a nem rendszer-sémák minden rutinja. |
| U-126 | szövegezés | MIP-DB-7: a `now()` családja explicit; a MIP-CONF-349 címe ennek megfelelően. |
| U-127 | szövegezés | MIP-DB-7: túlterhelt névnél bármely volatilis vagy eljárás-változat tilt. |
| U-128 | döntés (b) | MIP-DB-2: a (c) út is csak tranzakcióban ír, tranzakción kívül nincs írás (E_DB_NO_TRANSACTION); a MIP-CONF-255 címe a tranzakción kívüli esettől megtisztítva; új teszt MIP-CONF-851; kód: src/db/adapter.js. |
| U-129 | szövegezés | MIP-DB-5: a sor-zár és a verziózott alap külön fogalom. |
| U-130 | szövegezés + telepítési kötelezettség | MIP-DB-3: a pid-egyezéses pooler-felismerés; új MIP-DB-16: a session-módú pooler telepítési kötelezettség. |
| U-131 | döntés (a) | MIP-DB-4: a teljes visszaolvasás rögzítve (a kulcsra szűkítés nem épül). |
| U-132 | szövegezés | MIP-DB-13: a generált oszlop definíciója (GENERATED és IDENTITY). |
| U-133 | szövegezés | MIP-DB-10: a szekvencia a receipthez a csomagon (`package_digest`) át kötött. |
| U-134 | szövegezés | MIP-DB-1: a próba-forrás azonos a klónnal. |
| U-135 | döntés (c) | Új opcionális policy-mező `db_servers` [{`dsn_hash`, `spki_sha256`, `ca_digest`?}]; a pin forrása a policy, a telepítési konfiguráció legfeljebb tükrözi (eltérés: E_DB_PIN_MISMATCH); MIP-DB-15; új teszt MIP-CONF-856; kód: src/db/adapter.js. |
| U-136 | szövegezés | MIP-DB-15: az SPKI-pin kötelező, a CA-pin (`ca_digest`) opcionális. |
| U-137 | szövegezés | MIP-DB-12: PostgreSQL-célon DEF-18 forrás nélkül a plafon `request`; a MIP-CONF-108 `pending`. |
| U-138 | szövegezés | MIP-DB-15: az SSLRequest pontosan egybájtos válasza; új teszt MIP-CONF-852. |
| U-139 | szövegezés | MIP-DB-15: legalább TLS 1.2, renegotiation nélkül. |
| U-140 | elvetve (e) | A CI postgres-szolgáltatása és a TLS-tesztek a runneren: nem MIP-szintű. |
| U-141 | elvetve (e) | A `schemas/effect-package.v1.schema.json` javítása már lezárva (534fd41). |
| U-142 | szövegezés | 2.1 policy `interactive_patterns`: az elem `host`, `method`, `route_template` mezője. |
| U-143 | szövegezés | MIP-SEAL-18: a diszjunkció kulcsa a (kisbetűs hoszt, útvonal-sablon) pár, a betöltő kódja E_POLICY_TABLES. |
| U-144 | szövegezés | MIP-OBJ-11: UNKNOWN kötésre E_POLICY_DENIED, a Cedar-döntés előtt. |
| U-145 | szövegezés + telepítési kötelezettség | MIP-PROTO-40: a tár-leíró (2.1), a „csak digest” szabály és a kódok; új MIP-PROTO-47: a személyes adat felismerése telepítési kötelezettség. |
| U-146 | szövegezés | 13. MEAS: a pre-regisztrációs mezők, a mérőszám-azonosítók, az egyoldalú 95%-os szint és a jelentésforma X-e. |
| U-147 | döntés (b) | MIP-SOLO-9: a `clientDataJSON.origin` egyeztetése a telepítési `approval_origin`-hez (E_ORIGIN); szóló profilban az `approval_origin` kötelező, hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN, fail-closed), csapat-profilban SHOULD; a 2.1 kibocsátó telepítési adatai; új teszt MIP-CONF-853; kód: src/issuer/webauthn.js, src/issuer/issuer.js. |
| U-148 | szövegezés | MIP-OBJ-19: a credential-attesztáció ellenőrzése a mandátum telepítésekor is (E_CREDENTIAL_ATTESTATION). |
| U-149 | szövegezés | MIP-SOLO-8: a profil (`team` \| `solo`) a kibocsátó telepítési adata. |
| U-150 | szövegezés | MIP-OBJ-42: az aktiválási audit-rekord opcionális `detail` mezője. |
| U-151 | szövegezés | MIP-PROTO-22: az ablak a pillanatképes ellenőrzésre szól; az online aktiválás szigorúbb lehet. |
| U-152 | elvetve (e) | A kódolási réteg kódjai implementációs belsők; a 18. mellékletben jelölve, nem normatívak. |
| U-153 | szövegezés | 18. melléklet: a `src/` hibakódjai területenként, az első fájllal és a darabszámmal, sorszám nélkül (nem normatív); új MIP-CONF-9 és meta-teszt MIP-CONF-855. |
| U-154 | szövegezés | 18. melléklet: a kibocsátó alkódjai (a PROTO-8 lista változatlan). |
| U-155 | szövegezés | 18. melléklet: a broker és az MCP-adapter kódjai. |
| U-156 | szövegezés | MIP-DB-14, MIP-DB-15: E_EVIDENCE_CNF, E_DB_TRANSPORT, E_DB_UNPINNED, E_DB_PIN_MISMATCH normatívan; a többi DB-kód a mellékletben. |
| U-157 | szövegezés | 18. melléklet: a tár kódjai. |
| U-158 | szövegezés | 18. melléklet: a horgony, az idő, a fordító, az UI, a git-hook, a mérés és a harness kódjai. |
| U-159 | döntés (c) | Új opcionális policy-mező `model_provider_hosts` [tstr]; a SEAL-18 ellenőrző ebből is; a MIP-CONF-414 zárva; kód: src/issuer/policy-tables.js. |
| U-160 | döntés (c) | A MIP-CONF-112 új, additív bundle-lel (pillanatkép a visszavonás előtt, exit 0). |
| U-161 | döntés (a) | MIP-PROTO-22: nincs erőforrás-profil objektum, a visszavonási ablak a Permit TTL-je; a MIP-CONF-338 törölve. |
| U-162 | döntés (c) | Új 2.1 objektum: adapter-útlevél; a MIP-SEAL-28 ellenőrzője (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION); a lezáró adapter-regisztere a két beépített (MCP, DB) útlevéllel, kötés csak regisztrált adapterhez; a MIP-CONF-196 zárva; új teszt MIP-CONF-854; kód: src/sealer/passport.js, src/executor/package.js, src/db/adapter.js. |
| U-163 | döntés (b) | MIP-SEAL-24: a zárt enumok enumként a CDDL / JSON Schema vetítésben, az opcionális mező jelölése; a MIP-CONF-185 zárva; kód: src/fixtures/schemas.js, src/fixtures/mip21.js. |
| U-164 | döntés (c) | Új opcionális receipt-mező `solo` és az 5.1 `solo` mezője; a kibocsátó szóló profilban a `POST /v1/permit` válaszában, az aláírt Permiten kívül adja (MIP-WIRE-18, 2.3), a végrehajtó onnan másolja a receiptbe, a verifier átengedi és a kimenetbe teszi; a `solo` nem verdikt-alap; a MIP-CONF-109 zárva új bundle-lel; kód: src/issuer, src/executor/receipt.js, src/verifier, python/. |
| U-165 | telepítési kötelezettség (d) | MIP-SOLO-2 telepítési kötelezettség; a MIP-CONF-267 törölve. |
| U-166 | telepítési kötelezettség (d) | Új MIP-SOLO-11: a jóváhagyó app az ügynök munkamenetén kívül (telepítési kötelezettség); a MIP-CONF-252 törölve. |

## 18. Melléklet: hibakódok területenként (nem normatív)

A referencia-implementáció `src/` (a `src/fixtures/` nélkül) hibakódjai, a generátor grepjéből (egy kód: idézőjelek közti `E_…` azonosító): területenként (a kód első előfordulásának könyvtára), kód szerint rendezve, az első előfordulás fájljával (a fájlok bájtlexikografikus sorrendjében; sorszám nélkül, így csak új vagy törölt kód, illetve fájl-áthelyezés kér újragenerálást) és az előfordulások számával. A „MIP” oszlop: `normatív`, ha a kód a MIP szabály- vagy táblaszövegében áll, különben `—`. A kibocsátó végpontja csak a MIP-PROTO-8 zárt listájának kódjait adja; a többi kód belső vagy részlet-kód (a `hint`, az audit-rekord `detail`-je, a verifier ok-listája). A kódolási réteg (`src/cbor`, `src/cose`, `src/der`, `src/jcs`) kódjai implementációs belsők (1.2aq U-152). Összesen 385 kód, 19 terület (MIP-CONF-9).

**src/adapter** (9)

| Kód | Első fájl | Előfordulás | MIP |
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

| Kód | Első fájl | Előfordulás | MIP |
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

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_ANCHOR_FORMAT` | `src/anchor-tsa.js` | 32 | — |
| `E_ANCHOR_SIGNATURE` | `src/anchor-tsa.js` | 3 | — |
| `E_ANCHOR_SOURCE` | `src/anchor-tsa.js` | 2 | — |
| `E_TSA_IMPRINT` | `src/anchor-tsa.js` | 2 | — |

**src/broker** (40)

| Kód | Első fájl | Előfordulás | MIP |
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
| `E_POLICY_TABLES` | `src/broker/broker.js` | 2 | normatív |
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

| Kód | Első fájl | Előfordulás | MIP |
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

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_ALG` | `src/cose.js` | 1 | — |
| `E_CBOR` | `src/cose.js` | 4 | — |
| `E_DETACHED` | `src/cose.js` | 1 | — |
| `E_KEY` | `src/cose.js` | 6 | — |
| `E_KID` | `src/cose.js` | 4 | — |
| `E_PAYLOAD` | `src/cose.js` | 3 | — |
| `E_PROTECTED` | `src/cose.js` | 1 | — |
| `E_SIGNATURE` | `src/cose.js` | 4 | — |
| `E_STRUCTURE` | `src/cose.js` | 7 | — |
| `E_TYP` | `src/cose.js` | 4 | — |
| `E_UNPROTECTED` | `src/cose.js` | 1 | — |

**src/db** (11)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_DB_B_PRIME_REJECTED` | `src/db/adapter.js` | 1 | — |
| `E_DB_MATERIAL` | `src/db/adapter.js` | 1 | — |
| `E_DB_NO_TRANSACTION` | `src/db/adapter.js` | 1 | normatív |
| `E_DB_PIN_MISMATCH` | `src/db/adapter.js` | 2 | normatív |
| `E_DB_TRANSPORT` | `src/db/adapter.js` | 4 | normatív |
| `E_DB_UNPINNED` | `src/db/adapter.js` | 1 | normatív |
| `E_EVIDENCE_CNF` | `src/db/adapter.js` | 1 | normatív |
| `E_PG_AUTH` | `src/db/pg-client.js` | 4 | — |
| `E_PG_CONNECTION` | `src/db/pg-client.js` | 4 | — |
| `E_PG_PROTOCOL` | `src/db/pg-client.js` | 2 | — |
| `E_PG_RESPONSE_LOST` | `src/db/adapter.js` | 2 | — |

**src/der** (12)

| Kód | Első fájl | Előfordulás | MIP |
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

**src/executor** (22)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_AUDIENCE_MISMATCH` | `src/executor/consumption-point.js` | 4 | normatív |
| `E_CAS_CONFLICT` | `src/executor/consumption-point.js` | 3 | normatív |
| `E_ENFORCEMENT` | `src/executor/github-hook/receipt.js` | 1 | — |
| `E_HARNESS_DELETION_RULE` | `src/executor/harness-log.js` | 1 | normatív |
| `E_HARNESS_FIELD` | `src/executor/harness-log.js` | 5 | normatív |
| `E_HARNESS_PERSONAL_DATA` | `src/executor/harness-log.js` | 1 | normatív |
| `E_HARNESS_STORE` | `src/executor/harness-log.js` | 1 | normatív |
| `E_HARNESS_UNENCRYPTED` | `src/executor/harness-log.js` | 1 | normatív |
| `E_KEY_UNKNOWN` | `src/executor/consumption-point.js` | 1 | — |
| `E_MERGE_GROUP_PRS` | `src/executor/github-hook/receipt.js` | 1 | — |
| `E_NEW_TIP_OID` | `src/executor/github-hook/receipt.js` | 2 | — |
| `E_NUMBER` | `src/executor/package.js` | 3 | — |
| `E_PERMIT_FORMAT` | `src/executor/consumption-point.js` | 1 | — |
| `E_PERMIT_TIME_TRUSTED` | `src/executor/consumption-point.js` | 1 | normatív |
| `E_REVOKED_EPOCH` | `src/executor/consumption-point.js` | 2 | — |
| `E_REVOKED_JTI` | `src/executor/consumption-point.js` | 2 | — |
| `E_REVOKED_WRITER_EPOCH` | `src/executor/consumption-point.js` | 2 | — |
| `E_SIGNER_UNKNOWN` | `src/executor/consumption-point.js` | 3 | — |
| `E_SNAPSHOT_STALE` | `src/executor/consumption-point.js` | 2 | normatív |
| `E_TARGET_SCOPE_SCHEMA` | `src/executor/consumption-point.js` | 1 | normatív |
| `E_TIME` | `src/executor/consumption-point.js` | 1 | — |
| `E_TIME_ERROR_BOUND_ZERO` | `src/executor/consumption-point.js` | 1 | — |

**src/git-hook** (4)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_HOOK_CONFIG` | `src/git-hook/mode.js` | 1 | — |
| `E_MANDATE_VERSION` | `src/git-hook/service.js` | 2 | — |
| `E_POLICY_SIGNATURE` | `src/git-hook/service.js` | 1 | — |
| `E_TARGET_SCOPE` | `src/git-hook/scope.js` | 1 | — |

**src/issuer** (110)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_AAGUID` | `src/issuer/attestation.js` | 1 | — |
| `E_ACTION_DIGEST_CHANGED` | `src/issuer/caid.js` | 1 | — |
| `E_AK_ATTRIBUTES` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_BINDING` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_ECDAA` | `src/issuer/tpm-registration.js` | 1 | normatív |
| `E_AK_HIERARCHY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_AK_SCHEME` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_APPROVAL_ORIGIN` | `src/issuer/issuer.js` | 2 | normatív |
| `E_ATTESTATION_ALG` | `src/issuer/attestation.js` | 1 | — |
| `E_ATTESTATION_CHAIN` | `src/issuer/attestation.js` | 2 | — |
| `E_ATTESTATION_FORMAT` | `src/issuer/attestation.js` | 2 | — |
| `E_ATTESTATION_SIGNATURE` | `src/issuer/attestation.js` | 1 | — |
| `E_ATTESTATION_TYPE` | `src/issuer/attestation.js` | 1 | — |
| `E_AUTH_DATA` | `src/issuer/attestation.js` | 2 | — |
| `E_BACKUP_ELIGIBLE` | `src/issuer/webauthn.js` | 1 | — |
| `E_BINDING_HELD` | `src/issuer/permit.js` | 7 | normatív |
| `E_BREAK_GLASS_WINDOW` | `src/issuer/solo.js` | 1 | — |
| `E_BUDGET` | `src/issuer/permit.js` | 4 | normatív |
| `E_CANARY` | `src/issuer/rejection.js` | 1 | normatív |
| `E_CANARY_CONSUMED` | `src/issuer/issuer.js` | 1 | — |
| `E_CEDAR_PARSE` | `src/issuer/policy-loader.js` | 3 | — |
| `E_CERTIFY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_CHALLENGE` | `src/issuer/webauthn.js` | 2 | — |
| `E_CHALLENGE_ENCODING` | `src/issuer/webauthn.js` | 1 | — |
| `E_CLIENT_DATA` | `src/issuer/webauthn.js` | 1 | — |
| `E_CONTENT_FORMAT` | `src/issuer/webauthn.js` | 1 | — |
| `E_CONTENT_SCHEMA` | `src/issuer/owner.js` | 1 | — |
| `E_CONTINUATION_PARAMETER` | `src/issuer/solo.js` | 1 | — |
| `E_CONTINUATION_SIGNATURE` | `src/issuer/solo.js` | 1 | — |
| `E_CONVEYANCE` | `src/issuer/attestation.js` | 1 | — |
| `E_CREDENTIAL` | `src/issuer/webauthn.js` | 1 | — |
| `E_CREDENTIAL_ATTESTATION` | `src/issuer/mandate.js` | 1 | normatív |
| `E_DIGEST_MISMATCH` | `src/issuer/display.js` | 5 | normatív |
| `E_ECDAA` | `src/issuer/attestation.js` | 1 | — |
| `E_EK_CERT` | `src/issuer/tpm-registration.js` | 2 | — |
| `E_EK_CHAIN` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EK_KEY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EK_REVOKED` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_EXPIRED` | `src/issuer/permit.js` | 4 | normatív |
| `E_FIFO` | `src/issuer/lease-queue.js` | 1 | — |
| `E_GITHUB` | `src/issuer/github/integration.js` | 1 | — |
| `E_HUMAN_PENDING` | `src/issuer/permit.js` | 5 | normatív |
| `E_HUMAN_REQUIRED` | `src/issuer/state-table.js` | 2 | normatív |
| `E_KEY_CLASS` | `src/issuer/webauthn.js` | 1 | — |
| `E_KEY_CLOSED` | `src/issuer/key-register.js` | 1 | — |
| `E_MANDATE_SCHEMA` | `src/issuer/mandate.js` | 1 | — |
| `E_MANDATE_SCOPE` | `src/issuer/permit.js` | 3 | normatív |
| `E_MANDATE_SIGNATURE` | `src/issuer/mandate.js` | 1 | — |
| `E_MANDATE_VALIDITY` | `src/issuer/mandate.js` | 4 | — |
| `E_MANDATE_WORKLOADS` | `src/issuer/mandate.js` | 2 | normatív |
| `E_MATERIAL_MISMATCH` | `src/issuer/display.js` | 2 | — |
| `E_M_OF_N` | `src/issuer/mandate.js` | 1 | — |
| `E_NONCE` | `src/issuer/webauthn.js` | 1 | — |
| `E_NONCE_REUSED` | `src/issuer/owner.js` | 2 | — |
| `E_NOT_ADMIN` | `src/issuer/github/integration.js` | 1 | — |
| `E_NOT_ASSERTION_RECORD` | `src/issuer/webauthn.js` | 2 | — |
| `E_NOT_HARDWARE_KEY` | `src/issuer/attestation.js` | 1 | — |
| `E_NOT_PROJECTION` | `src/issuer/github/integration.js` | 1 | — |
| `E_NOT_REQUESTED` | `src/issuer/solo.js` | 1 | — |
| `E_NOT_SUSPENDED` | `src/issuer/github/integration.js` | 1 | — |
| `E_NO_CERTIFY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_CHALLENGE` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_CONTINUATION` | `src/issuer/solo.js` | 1 | — |
| `E_NO_LEASE` | `src/issuer/lease-queue.js` | 2 | — |
| `E_NO_PROVISIONING_EXTEND` | `src/issuer/tpm-registration.js` | 2 | — |
| `E_NO_PROVISIONING_INCREMENT` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NO_TRANSLATOR` | `src/issuer/display.js` | 7 | normatív |
| `E_NV_CHAIN` | `src/issuer/tpm-registration.js` | 1 | normatív |
| `E_NV_CHAIN_ATTRS` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NV_COUNTER` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_NV_ORDERLY` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_OP` | `src/issuer/key-register.js` | 2 | — |
| `E_ORIGIN` | `src/issuer/webauthn.js` | 1 | normatív |
| `E_OVER_CEILING` | `src/issuer/rejection.js` | 1 | normatív |
| `E_POLICY_DENIED` | `src/issuer/permit.js` | 3 | normatív |
| `E_PRECONDITION_FAILED` | `src/issuer/break-glass.js` | 9 | normatív |
| `E_PROJECTION_VERSION` | `src/issuer/github/integration.js` | 1 | — |
| `E_REATTESTATION` | `src/issuer/github/integration.js` | 3 | — |
| `E_REATTESTATION_IDS` | `src/issuer/tpm-registration.js` | 1 | — |
| `E_RECEIPT` | `src/issuer/github/integration.js` | 1 | — |
| `E_RECORD_FORMAT` | `src/issuer/webauthn.js` | 2 | — |
| `E_RELEASE_IN_VETO` | `src/issuer/lease-queue.js` | 1 | — |
| `E_REPLAY` | `src/issuer/rejection.js` | 4 | normatív |
| `E_REPO` | `src/issuer/github/integration.js` | 1 | — |
| `E_RETIRE_COMPROMISED` | `src/issuer/key-register.js` | 1 | — |
| `E_REVOKE_NOT_COMPROMISE` | `src/issuer/key-register.js` | 1 | — |
| `E_ROLE` | `src/issuer/webauthn.js` | 1 | — |
| `E_RP_ID` | `src/issuer/webauthn.js` | 1 | normatív |
| `E_SAMPLING_GAP` | `src/issuer/solo.js` | 2 | — |
| `E_SAMPLING_INTERVAL` | `src/issuer/solo.js` | 1 | — |
| `E_SAMPLING_RATE` | `src/issuer/solo.js` | 3 | — |
| `E_SAMPLING_SCHEMA` | `src/issuer/solo.js` | 1 | — |
| `E_SAMPLING_SIGNATURE` | `src/issuer/solo.js` | 1 | — |
| `E_SEAL30_EXTERNAL_ENTITY` | `src/issuer/policy-loader.js` | 4 | — |
| `E_SEAL30_NONDETERMINISTIC` | `src/issuer/policy-loader.js` | 2 | — |
| `E_SEAL30_PERMIT_OVERRIDE` | `src/issuer/policy-loader.js` | 1 | — |
| `E_SEAL30_REFERENCE` | `src/issuer/policy-loader.js` | 1 | — |
| `E_SEAL_REJECTED` | `src/issuer/rejection.js` | 2 | normatív |
| `E_SELF_ATTESTATION` | `src/issuer/attestation.js` | 1 | — |
| `E_STATE` | `src/issuer/state-table.js` | 3 | normatív |
| `E_TARGET_ROUTING` | `src/issuer/caid.js` | 1 | — |
| `E_TARGET_SOURCE` | `src/issuer/caid.js` | 1 | — |
| `E_TIMELOCK` | `src/issuer/solo.js` | 1 | — |
| `E_TIMING` | `src/issuer/policy-loader.js` | 3 | — |
| `E_UNKNOWN_AUTHENTICATOR` | `src/issuer/attestation.js` | 1 | — |
| `E_UNKNOWN_KEY` | `src/issuer/key-register.js` | 1 | — |
| `E_UNRESOLVED` | `src/issuer/github/integration.js` | 1 | — |
| `E_UNSUPPORTED_VERSION` | `src/issuer/permit.js` | 2 | normatív |
| `E_UV` | `src/issuer/webauthn.js` | 1 | — |
| `E_WORKLOADS` | `src/issuer/github/integration.js` | 1 | — |

**src/jcs** (1)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_SURROGATE` | `src/jcs.js` | 2 | — |

**src/meas** (9)

| Kód | Első fájl | Előfordulás | MIP |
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

**src/sealer** (3)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_PASSPORT_CONTRADICTION` | `src/sealer/passport.js` | 2 | normatív |
| `E_PASSPORT_UNTESTED` | `src/sealer/passport.js` | 5 | normatív |
| `E_SALT_REPEAT` | `src/sealer/structure.js` | 1 | — |

**src/store** (18)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_CANARY_CONFIG` | `src/store/soft/config.js` | 1 | — |
| `E_EPOCH_ORDER` | `src/store/soft/store.js` | 1 | — |
| `E_EPOCH_REVOKED` | `src/store/soft/store.js` | 1 | — |
| `E_IMPORT_NOT_EMPTY` | `src/store/soft/store.js` | 1 | — |
| `E_LEASE_EXPIRED` | `src/store/soft/store.js` | 1 | — |
| `E_LEASE_HELD` | `src/store/soft/controller.js` | 1 | — |
| `E_LEASE_STORE` | `src/store/soft/store.js` | 1 | — |
| `E_PROVISIONING` | `src/store/soft/store.js` | 1 | — |
| `E_REATTESTATION_REQUIRED` | `src/store/soft/controller.js` | 4 | — |
| `E_RECONCILING` | `src/store/soft/store.js` | 3 | — |
| `E_RELEASE_MISMATCH` | `src/store/soft/store.js` | 1 | — |
| `E_REPLICA` | `src/store/soft/store.js` | 1 | — |
| `E_SCHEMA` | `src/store/soft/record.js` | 4 | — |
| `E_SEQ` | `src/store/soft/store.js` | 2 | — |
| `E_SOFT_STORE_MODE` | `src/store/soft/config.js` | 1 | — |
| `E_STALE_EPOCH` | `src/store/soft/store.js` | 1 | — |
| `E_STORE_COUNT` | `src/store/soft/config.js` | 1 | — |
| `E_TWO_WRITABLE_STORES` | `src/store/soft/config.js` | 1 | — |

**src/time** (5)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_NTS_AUTH` | `src/time/nts.js` | 1 | — |
| `E_NTS_INDEPENDENCE` | `src/time/nts.js` | 1 | — |
| `E_NTS_SOURCES` | `src/time/nts.js` | 2 | — |
| `E_NTS_UNREACHABLE` | `src/time/nts.js` | 1 | — |
| `E_TIME_ERROR_BOUND` | `src/time/nts.js` | 1 | — |

**src/ui** (4)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_CONTENT` | `src/ui/test-authenticator.js` | 1 | — |
| `E_DISPLAY_MISMATCH` | `src/ui/test-authenticator.js` | 1 | — |
| `E_FIXED_OUTCOME` | `src/ui/interactive.js` | 1 | — |
| `E_UNSUPPORTED` | `src/ui/interactive.js` | 1 | — |

**src/verifier** (88)

| Kód | Első fájl | Előfordulás | MIP |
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
| `E_APPROVAL_NONCE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_PACKAGE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_ROLE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_SIGNATURE` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_UNEXPECTED` | `src/verifier/approvals.js` | 1 | — |
| `E_APPROVAL_UV` | `src/verifier/approvals.js` | 1 | — |
| `E_ASOF_ANCHOR` | `src/verifier/index.js` | 1 | — |
| `E_ASSURANCE_ABOVE_STORE` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_BASIS` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_DUPLICATE` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_ENFORCE_PAIR` | `src/verifier/receipt.js` | 1 | — |
| `E_CLAIM_UNKNOWN` | `src/verifier/receipt.js` | 1 | — |
| `E_CNF` | `src/verifier/permit.js` | 1 | — |
| `E_CNF_SCHEMA` | `src/verifier/permit.js` | 1 | — |
| `E_CONSUME_LEAF_ANCHOR` | `src/verifier/consume-leaf.js` | 2 | normatív |
| `E_CONSUME_LEAF_FORMAT` | `src/verifier/consume-leaf.js` | 2 | — |
| `E_CONSUME_LEAF_JTI` | `src/verifier/consume-leaf.js` | 1 | — |
| `E_CONSUME_LEAF_PROOF` | `src/verifier/consume-leaf.js` | 2 | — |
| `E_CONSUME_LEAF_REJECTED` | `src/verifier/consume-leaf.js` | 1 | — |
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
| `E_PIN_UNSIGNED_KEY` | `src/verifier/index.js` | 1 | normatív |
| `E_POLICY_ANCHOR_GRACE` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_BATCH_MAX` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_DIGEST` | `src/verifier/permit.js` | 1 | — |
| `E_POLICY_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_POLICY_SIGNER` | `src/verifier/index.js` | 1 | — |
| `E_POLICY_TIME_ERROR` | `src/verifier/permit.js` | 1 | — |
| `E_PROVES_CEILING` | `src/verifier/receipt.js` | 1 | — |
| `E_RECEIPT_CHAIN` | `src/verifier/receipt.js` | 1 | — |
| `E_RECEIPT_ENUM` | `src/verifier/receipt.js` | 3 | — |
| `E_RECEIPT_FIELD` | `src/verifier/receipt.js` | 2 | — |
| `E_RECEIPT_MISSING` | `src/verifier/index.js` | 1 | — |
| `E_REGISTER_KID` | `src/verifier/index.js` | 1 | — |
| `E_REVOCATION_MISSING` | `src/verifier/permit.js` | 1 | — |
| `E_SERVER_STATEMENT` | `src/verifier/index.js` | 1 | — |
| `E_SERVER_UNTRUSTED` | `src/verifier/index.js` | 1 | — |
| `E_SNAPSHOT_BEHIND` | `src/verifier/index.js` | 1 | — |
| `E_UNKNOWN_MIP_VERSION` | `src/verifier/receipt.js` | 1 | — |
| `E_UNKNOWN_PROJECTION_VERSION` | `src/verifier/receipt.js` | 1 | — |
| `E_WRITER_EPOCH_UNVERIFIABLE` | `src/verifier/permit.js` | 1 | — |

**src/xlt** (7)

| Kód | Első fájl | Előfordulás | MIP |
|---|---|---|---|
| `E_BINDING` | `src/xlt/render.js` | 1 | — |
| `E_RISK_FLAG_REMOVED` | `src/xlt/registry.js` | 1 | — |
| `E_SCHEMA_UNPINNED` | `src/xlt/registry.js` | 1 | — |
| `E_SENTENCE_HUNK` | `src/xlt/file-diff.js` | 1 | — |
| `E_TRANSLATOR_NONDETERMINISTIC` | `src/xlt/render.js` | 1 | — |
| `E_TRANSLATOR_UNSIGNED` | `src/xlt/registry.js` | 1 | — |
| `E_TRANSLATOR_WASM` | `src/xlt/registry.js` | 1 | — |

