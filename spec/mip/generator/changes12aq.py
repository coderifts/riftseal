# MIP 1.2ap → 1.2aq réteg: a döntési tábla (~/Downloads/cc-mip-12aq-tabla.md, U-123…U-166) Péter döntésével (2026-11-15):
# a tábla javaslata áll minden sorban, kivéve U-123 (b), U-131 (a), U-135 (c), U-161 (a, a MIP-CONF-338 törlésével).
# A réteg az 1.2ap adatára (rules.py, tests.py, annex12ah.py, changes12ap.py) a generálás idején rakódik rá; az 1.2ap adat
# változatlan, és `MIP_LAYER=12ap` mellett a generátor az 1.2ap-t bájtra reprodukálja.
import json
import os
import re

VERSION = "1.2aq"
DATE = "2026-11-15"
OUT_NAME = "riftseal-mip-v1.2aq.md"
REVIEW_NAME = "hatasengedelyezo-mip-v1.2aq-biralati.md"
INTRO = ("Az 1.2aq kiadás az 1.2ap-ból: a döntési tábla 44 tétele (U-123…U-166; döntés: a tábla javaslata, kivéve U-123 (b), "
         "U-131 (a), U-135 (c), U-161 (a)): a DB-adapter, a szállítási identitás, a policy-táblák, a harness-napló, a mérési terv és a "
         "szóló profil szövegezése, három új opcionális mező (a policy `db_servers` és `model_provider_hosts`, a receipt `solo`), az "
         "adapter-útlevél objektum, a zárt enumok enum-vetítése, négy új szabály (MIP-DB-16, MIP-PROTO-47, MIP-SOLO-11, MIP-CONF-9), "
         "hét új conformance-teszt (MIP-CONF-850…856), három törölt (MIP-CONF-338, MIP-CONF-267, MIP-CONF-252), és a nem normatív "
         "18. melléklet (hibakódok területenként); tételenként: 17. Változásnapló.")
ASK_TAIL = "Ez az 1.2aq kiadás az 1.2ap-ból: a döntési tábla 44 tétele; tételenként a 17. Változásnapló."

# a zárt enumok (a kód konstansaival bájtra egyezően: src/verifier/constants.js, src/sealer/structure.js)
OUTCOMES = ["APPROVED_REQUEST", "REQUEST_DISPATCHED", "UNCERTAIN", "TRANSITION_OBSERVED"]
PROVES = ["none", "decision", "request", "resource_transition", "complete_effect"]
CLAIMS = ["EFFECT_PERMITTED", "TRANSITION_OBSERVED", "REQUEST_DISPATCHED", "NO_DISPATCH_PROVEN", "ANCHORED", "COUNTERSIGNED",
          "STORE_ROOT_ANCHORED", "DELAY_BOUNDED", "INVENTORY_CLEAN", "ENFORCE_ACTIVE", "OBSERVE_ONLY"]
ENFORCEMENT = ["server_hook", "required_check_post", "broker", "db_adapter", "observe"]
INVENTORY = ["clean", "unknown", "tainted"]
PRECONDITIONS = ["atomic_on_write", "read_only", "none"]
SUBSTITUTES = ["second_hardware_key", "timelock", "sampling"]


def enum(values):
    return "tstr ∈ {" + ", ".join(f"`{v}`" for v in values) + "}"


# U-163: a 2.1 típusoszlopa a zárt enum mezőknél (objektum-név → mezőút → típus)
ENUM_TYPES = {
    "permit": {"inventory_state": enum(INVENTORY), "enforcement": enum(ENFORCEMENT)},
    "receipt": {"decision": enum(["approve", "auto", "deny"]), "outcome": enum(OUTCOMES), "proves": enum(PROVES), "enforcement": enum(ENFORCEMENT),
                "inventory_state_at_issuance": enum(INVENTORY), "inventory_state_at_consumption": enum(INVENTORY),
                "claims": "array (" + enum(CLAIMS) + ")", "precondition": enum(PRECONDITIONS)},
    "countersignature": {"countersign_time": enum(["anchored", "self_asserted"])},
    "hook-config": {"mode": enum(["observe", "enforce"])},
    "mandate": {"credentials[].key_class": enum(["A", "B"]), "credentials[].role": enum(["approver", "owner"])},
    "key-register": {"keys[].status": enum(["active", "retired", "revoked"])},
    "owner-config-change": {"mode": enum(["observe", "enforce"])},
    "ActionBinding": {"form": enum(["diff", "request", "chain"]), "effect_class": enum(["READ", "MUTATE", "EXPORT", "UNKNOWN"]),
                      "reversibility": enum(["exact", "compensating", "none"]), "precondition": enum(PRECONDITIONS)},
    "SealRequest": {"requested_decision": enum(["auto", "approve"])},
}

# ---------------------------------------------------------------------------------------------------------------------
# szabályok

def _rule(R, area, n):
    return R[area][n - 1]


def _rep(R, area, n, old, new):
    r = _rule(R, area, n)
    assert r[1].count(old) == 1, (area, n, old)
    r[1] = r[1].replace(old, new)


def _app(R, area, n, frag):
    r = _rule(R, area, n)
    t = r[1].rstrip()
    r[1] = t + ("" if t.endswith((".", ")")) else ".") + " " + frag


def _tests(R, area, n, add=(), remove=()):
    r = _rule(R, area, n)
    r[3] = [k for k in r[3] if k not in remove] + [k for k in add if k not in r[3]]


def _ref(R, area, n, s):
    _rule(R, area, n)[2] += s


NEW_RULES = []  # (area, kw, text, ref, tests, cp, pre, component)


def apply_rules(R):
    # U-123 (b): a dsn_hash képlete a 2.2 `dsn` prefixével
    _rep(R, "OBJ", 40, "DB-célnál {`dsn_hash`, `tables`},", "DB-célnál {`dsn_hash` (a 2.2 `dsn` digestje a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjain, hitelesítő adat nélkül), `tables`},")
    _tests(R, "OBJ", 40, add=["pos-dsn-hash"]); _ref(R, "OBJ", 40, "; 1.2aq U-123")
    # U-144
    _app(R, "OBJ", 11, "Az elutasítás E_POLICY_DENIED, a Cedar-döntéstől függetlenül és előtte.")
    _ref(R, "OBJ", 11, "; 1.2aq U-144")
    # U-148
    _app(R, "OBJ", 19, "A kibocsátó a mandátum telepítésekor is ellenőrzi a credential-bejegyzések attesztációját a MIP-SOLO-1 engedőlistájához: az `owner` szerepű bejegyzését profiltól függetlenül, szóló profilban mindegyikét (E_CREDENTIAL_ATTESTATION).")
    _ref(R, "OBJ", 19, "; 1.2aq U-148")
    # U-150
    _rep(R, "OBJ", 42, "részletes okot (köztük a kanárit) nem hordoz,", "részletes okot (köztük a kanárit) az ok-enumban nem hordoz; az opcionális `detail` mező a fogyasztási pont saját, helyi ellenőrzésének részlet-kódját hordozhatja (például E_SNAPSHOT_STALE, E_PERMIT_TIME_TRUSTED, E_TARGET_SCOPE_SCHEMA; 18. melléklet), a kanárit soha,")
    _ref(R, "OBJ", 42, "; 1.2aq U-150")
    # U-151, U-161 (a): a visszavonási ablak = a Permit TTL-je; az erőforrás-profil objektum nincs, a MIP-CONF-338 törölve
    _rule(R, "PROTO", 22)[1] = ("A MIP kimondott ablaka: a fogyasztási pont pillanatképes ellenőrzésénél (MIP-PROTO-21) a pillanatkép korán belüli, rajta még nem "
                                "szereplő visszavonás mellett az élesítés átmegy; a visszavonási ablak a Permit TTL-je (`not_after − not_before`), és a "
                                "kibocsátó online aktiválása (MIP-PROTO-42) ennél szigorúbb lehet (a már visszavont jti-t elutasítja).")
    _tests(R, "PROTO", 22, add=["neg-snapshot-old"], remove=["neg-window-unstated"]); _ref(R, "PROTO", 22, "; 1.2aq U-151, U-161")  # az ablak felső határa: a TTL-nél régebbi pillanatkép (MIP-CONF-162)
    # U-145 (a) + (d)
    _app(R, "PROTO", 40, "A tár-leíró telepítési adat ({`id`, `encrypted`, `deletion_rule`: {`id`, `retention_seconds`}}, 2.1); a napló elemei csak digestet és rövid azonosítót hordoznak (a kérés- és a válasz-törzs, a titok és a szabad szöveg nem), és a kódok E_HARNESS_STORE, E_HARNESS_UNENCRYPTED, E_HARNESS_DELETION_RULE, E_HARNESS_FIELD, E_HARNESS_PERSONAL_DATA.")
    _ref(R, "PROTO", 40, "; 1.2aq U-145")
    NEW_RULES.append(("PROTO", "MUST", "A harness-napló személyes adatának felismerési módja (a minták és a DPIA szerinti adatkörök) telepítési kötelezettség; a MIP-PROTO-40 feltételeit a fogyasztási pont a telepítési felismerővel méri.",
                      "TL; telepítési kötelezettség (1.2aq U-145)", [], "—", "—", "consumption point"))
    # U-143, U-159: SEAL-18 kulcsa, kódja és a `model_provider_hosts`
    _rule(R, "SEAL", 18)[1] = ("A `read_operations`, az `inference_allowlist` és az interaktív minták táblája diszjunkt: ugyanaz a (kisbetűs hoszt, "
                               "útvonal-sablon) pár nem állhat két táblában; a modell-szolgáltató hosztja (az `inference_allowlist` bejegyzéseinek és a policy "
                               "opcionális `model_provider_hosts` listájának hosztja) csak az `inference_allowlist` bejegyzéseiben állhat; sértésnél a policy "
                               "betöltése elutasítva (E_POLICY_TABLES), és a broker sem fogad el ilyen policyt.")
    _ref(R, "SEAL", 18, "; 1.2aq U-143, U-159")
    # U-163 (b)
    _app(R, "SEAL", 24, "A 2.1 zárt enumjai (a típusoszlop `tstr ∈ {…}` alakja) a CDDL-ben literál-választékként, a JSON Schemában `enum`-ként vetülnek, és az enumon kívüli (tiltó) érték a séma-ellenőrzésen bukik; az opcionális mező (a típusoszlop `, opcionális` jelölése) a CDDL-ben `?` taggal, a JSON Schemában a `required` listán kívül áll.")
    _ref(R, "SEAL", 24, "; 1.2aq U-163")
    # U-162 (c)
    _rule(R, "SEAL", 28)[1] = ("Az adapter-útlevél (2.1) minden mezője egy CONF-tesztre hivatkozik; teszt nélküli (hiányzó vagy ismeretlen hivatkozású) "
                               "mező esetén az útlevél elutasítva (E_PASSPORT_UNTESTED), és ellentmondásos mező (ugyanaz a mező kétszer eltérő értékkel, vagy a "
                               "mezőlista a fej `precondition` / `deterministic` értékének ellentmond) esetén is (E_PASSPORT_CONTRADICTION). A lezáró "
                               "adaptert csak ellenőrzött útlevéllel regisztrál, és kötést csak regisztrált útlevelű adapterhez épít; útlevél nélküli vagy bukó "
                               "útlevelű adapter nem regisztrálható, és kötést sem kap (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION).")
    _tests(R, "SEAL", 28, add=["pos-passport"]); _ref(R, "SEAL", 28, "; 1.2aq U-162")
    # VER-29: a `solo` mező az 5.1 kimenetben (U-164)
    _rep(R, "VER", 29, "és az opcionális, nem-verdikt `failure_report` mezővel kizárólag bukás-jelentést hordozó bundle-nél, amely a verdiktet és a `proves`-t nem érinti)",
         "és az opcionális, nem-verdikt `failure_report` mezővel kizárólag bukás-jelentést hordozó bundle-nél, amely a verdiktet és a `proves`-t nem érinti, és az opcionális, nem-verdikt `solo` mezővel kizárólag `solo` mezőt hordozó receiptnél, MIP-SOLO-8)")
    _app(R, "VER", 29, "A `solo` mező nem verdikt-alap: forrása a kibocsátó telepítési konfigurációja (MIP-SOLO-8), a verifier csak az enumját ellenőrzi és átengedi.")
    _ref(R, "VER", 29, "; 1.2aq U-164")
    # DB
    _app(R, "DB", 1, "A próba-forrás azonos a MIP-DB-13 klónjával: külön adatbázis azonos szerepkörrel; tranzakciós környezet nélkül nincs írás (MIP-DB-2).")
    _ref(R, "DB", 1, "; 1.2aq U-134")
    _rule(R, "DB", 2)[1] = ("Ha a (b′) előfeltételei nem adottak, az út nem támogatott, automatikusan (c) lesz, és a receipt `proves: request`; a (c) út is "
                            "csak nyitott tranzakcióban ír, a listán kívüli tábla érintése ott is `state: REJECTED`, `reason: diff_mismatch` (MIP-OBJ-40), és "
                            "tranzakción kívüli környezetben nincs írás (E_DB_NO_TRANSACTION).")
    _tests(R, "DB", 2, add=["neg-db-no-transaction"]); _ref(R, "DB", 2, "; 1.2aq U-128")
    _app(R, "DB", 3, "A pooler felismerése: a startup BackendKeyData pid-je és két egymást követő `pg_backend_pid()` egyezik (a tranzakció-módú pooler így látszik; a session-módú pooler a MIP-DB-16 szerint).")
    _ref(R, "DB", 3, "; 1.2aq U-130")
    _app(R, "DB", 4, "A visszaolvasás a jóváhagyott táblák teljes tartalmára szól (a generált oszlopok nélkül), és a diff táblánként a törölt és a beszúrt sorok rendezett multihalmaza.")
    _ref(R, "DB", 4, "; 1.2aq U-131")
    _rule(R, "DB", 5)[1] = "Az izolációs szint SERIALIZABLE, vagy sor-zár: a jóváhagyott alapsorok explicit `SELECT … FOR UPDATE`-je; a verziózott alapállapot (verzió-oszlopos CAS, MIP-DB-1) önmagában nem sor-zár."
    _ref(R, "DB", 5, "; 1.2aq U-129")
    _app(R, "DB", 6, "Az `EXECUTE` jog nélküli szerepkörnek egyetlen nem rendszer-séma (nem `pg_catalog`, `information_schema`, `pg_*`) rutinján sincs EXECUTE-joga (függvény és eljárás, a `public`-ba telepített extension-függvényekkel együtt; `has_function_privilege` szerint).")
    _ref(R, "DB", 6, "; 1.2aq U-125")
    _rep(R, "DB", 7, "Tiltott: `now()`,", "Tiltott: `now()` és családja (`current_timestamp`, `current_time`, `current_date`, `localtimestamp`, `localtime`, `statement_timestamp()`, `transaction_timestamp()`, `clock_timestamp()`, `timeofday()`),")
    _app(R, "DB", 7, "Túlterhelt függvénynév mellett bármely volatilis vagy eljárás-változat (`pg_proc.provolatile = v`, `prokind = p`) tilt.")
    _ref(R, "DB", 7, "; 1.2aq U-126, U-127")
    _rep(R, "DB", 10, "és a receiptben szerepel.", "és a receipthez a csomagon át kötött: a deklarált szekvencia a kötés anyagában áll, amelyet a receipt `package_digest`-je köt, és a próbán mért, nem deklarált fogyasztás mellett a csomag nem SEALED.")
    _ref(R, "DB", 10, "; 1.2aq U-133")
    _app(R, "DB", 11, "Az érintett táblák a tranzakció tényleges írásaiból: a `pg_stat_xact_user_tables` számlálóinak (`n_tup_ins + n_tup_upd + n_tup_del`) a BEGIN után felvett alaphoz mért növekménye (a nézet a korábbi, ki nem írt tranzakciók számait is mutathatja).")
    _ref(R, "DB", 11, "; 1.2aq U-124")
    _app(R, "DB", 12, "PostgreSQL-célon MIP-DEF-18 forrás nélkül a plafon `request`; a MIP-CONF-108 `pending`, amíg a DB-célon a megbízható állítás forrása nincs rögzítve.")
    _ref(R, "DB", 12, "; 1.2aq U-137")
    _app(R, "DB", 13, "Generált oszlop: a GENERATED (`attgenerated`) és az IDENTITY (`attidentity`) oszlop; a `nextval` alapértékű (serial) oszlop szekvencia-fogyasztás (MIP-DB-10).")
    _ref(R, "DB", 13, "; 1.2aq U-132")
    _app(R, "DB", 14, "Idegen `cnf`-kulcsnál a kód E_EVIDENCE_CNF.")
    _ref(R, "DB", 14, "; 1.2aq U-156")
    _rule(R, "DB", 15)[1] = ("A DB-adapter a szerverhez TLS-sel csatlakozik: SSLRequest, a szerver pontosan egybájtos `S` válaszára TLS (legalább TLS 1.2, "
                             "renegotiation nélkül; `N`, más vagy több bájtos válasz mellett nincs kapcsolat), `sslmode=verify-full` szerint (tanúsítványlánc a "
                             "telepítési CA-ra és hosztnév), és a szerver SPKI-jának SHA-256-ja a kibocsátó policy-jának `db_servers` bejegyzésében rögzített pin "
                             "({`dsn_hash`, `spki_sha256`, `ca_digest` opcionális}; az SPKI-pin kötelező, a `ca_digest` a telepítési CA-tanúsítvány DER-jének 2.2 "
                             "`input`-digestje); a végrehajtó telepítési konfigurációja a pint legfeljebb ugyanígy tükrözi; eltérésnél (E_DB_PIN_MISMATCH), pin "
                             "nélküli szervernél (E_DB_UNPINNED) és bármely TLS-eltérésnél (E_DB_TRANSPORT) a kapcsolat a startup előtt megszakad, és nincs írás; "
                             "ez a szállítási identitás, a megbízhatóság (MIP-DEF-18 aláírt állítás) ettől független, és a `proves: resource_transition`-höz "
                             "mindkettő kell (MIP-DB-12).")
    _tests(R, "DB", 15, add=["neg-db-sslrequest-multibyte", "neg-db-pin-mismatch"]); _ref(R, "DB", 15, "; 1.2aq U-135, U-136, U-138, U-139, U-156")
    NEW_RULES.append(("DB", "MUST", "A session-módú pooler (amely a pid-egyezést megtartja) mögötti DB-cél nem támogatott; ez telepítési kötelezettség, a MIP-DB-3 mérése a tranzakció-módú poolert fogja.",
                      "TL; telepítési kötelezettség (1.2aq U-130)", [], "exec", "atomic_on_write", "consumption point"))
    # MEAS (U-146)
    _app(R, "MEAS", 1, "A pre-regisztrációs rekord mezői: `registered_at`, `unit`, `metrics`, `denominators` (mérőszámonként {`included`, `excluded`, `missing`, `total`}) és `report_form`.")
    _app(R, "MEAS", 3, "Azonosítók: `auto_rate`, `step_up_rate`, `rejected_rate`, `no_translator_rate`, `false_accept`, `false_reject`, `boundary_frequency`, `boundary_time`, `cas_conflict`, `p50`, `p95`.")
    _app(R, "MEAS", 5, "A korlát egyoldalú, 95%-os (α = 0,05), a hármas szabály (MIP-MEAS-6) szintje.")
    _app(R, "MEAS", 7, "Az X egy tizedes jegyre kerekített százalék.")
    for n in (1, 3, 5, 7): _ref(R, "MEAS", n, "; 1.2aq U-146")
    # SOLO
    _rule(R, "SOLO", 2)[1] = "A helyettesítő kulcs nem lehet azon a gépen, amelyen az ügynök vagy a végrehajtó fut; ez telepítési kötelezettség, mérése nem CONF-sor."
    _tests(R, "SOLO", 2, remove=["neg-solo-same-machine"]); _ref(R, "SOLO", 2, "; telepítési kötelezettség (1.2aq U-165)")
    _tests(R, "SOLO", 1, remove=["neg-solo-same-machine"])
    _rep(R, "SOLO", 8, "és a receipt a szóló profilt és a használt helyettesítőt megnevezi.",
         "és a receipt a szóló profilt és a használt helyettesítőt a `solo` mezőben ({`profile`: `solo`, `substitutes` ⊆ {`second_hardware_key`, `timelock`, `sampling`}, `credential_id`}, 2.1) megnevezi, amelyet a verifier az 5.1 kimenet `solo` mezőjébe tesz; a profil (`team` | `solo`) a kibocsátó telepítési adata, és a `solo` mező csak szóló profilban áll.")
    _app(R, "SOLO", 8, "A kibocsátó a leírót a `POST /v1/permit` 200-as válaszában, az aláírt Permiten kívül, opcionális, informatív `solo` mezőben adja (csak szóló profilban), és a végrehajtó onnan másolja a receiptbe; a `solo` nem verdikt-alap, forrása a kibocsátó telepítési konfigurációja, és a Permit sémája nem változik.")
    _ref(R, "SOLO", 8, "; 1.2aq U-149, U-164")
    _rep(R, "WIRE", 18, "`POST /v1/permit` (Permit-kérés → {`permit` bstr: a Permit COSE_Sign1, `mip_version`},",
         "`POST /v1/permit` (Permit-kérés → {`permit` bstr: a Permit COSE_Sign1, `mip_version`, szóló profilban az opcionális, informatív `solo` map (MIP-SOLO-8)},")
    _ref(R, "WIRE", 18, "; 1.2aq U-164")
    _app(R, "SOLO", 9, "A kibocsátó az assertion `rpIdHash`-ét és a `clientDataJSON.origin`-t a jóváhagyó app telepítési RP-azonosítójához és originjéhez (`approval_origin`) méri; eltérésnél elutasít (E_RP_ID, E_ORIGIN). Szóló profilban az `approval_origin` kötelező telepítési adat (2.1, a kibocsátó telepítési adatai): hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN), és az ellenőrzést nem hagyja ki; csapat-profilban megadott `approval_origin` mellett ugyanígy mér, és a megadása SHOULD. A megadott érték `https://` origin (út és query nélkül), különben a kibocsátó nem indul (E_APPROVAL_ORIGIN).")
    _tests(R, "SOLO", 9, add=["neg-approval-origin"], remove=["neg-app-control"]); _ref(R, "SOLO", 9, "; 1.2aq U-147, U-166")
    NEW_RULES.append(("SOLO", "MUST", "A jóváhagyó app az ügynök munkamenetén kívül fut (külön eszköz vagy böngésző-profil, saját RP-domainnel), így az ügynök munkamenete az assertiont nem hozhatja létre; ez telepítési kötelezettség, mérése nem CONF-sor.",
                      "v5.6a §5 (Jóváhagyás); telepítési kötelezettség (1.2aq U-166)", [], "—", "—", "other"))
    # 12.0: a melléklet és a meta-teszt
    NEW_RULES.append(("CONF", "MUST", "A 18. melléklet (hibakódok területenként) a referencia-implementáció `src/` hibakódjainak generált, nem normatív listája; a meta-teszt a mostani kóddal egyezteti, és eltérésnél bukik. A MIP-PROTO-8 zárt végpont-listája és a verdikt-nevek ettől változatlanok.",
                      "TL; 1.2aq U-153, U-154, U-155, U-157, U-158", ["meta-error-annex"], "—", "—", "integration"))
    for area, kw, text, ref, tests, cp, pre, _ in NEW_RULES:
        R[area].append([kw, text, ref, list(tests), cp, pre])


def new_rule_components(R):
    """Az új szabályok azonosítója → komponens (a components.json 1.2ap kiegészítése)."""
    out = {}
    for area, kw, text, ref, tests, cp, pre, comp in NEW_RULES:
        n = next(i for i, r in enumerate(R[area], 1) if r[1] == text)
        out[f"MIP-{area}-{n}"] = comp
    return out


# ---------------------------------------------------------------------------------------------------------------------
# tesztek (a CONF-szám = 100 + index; új sor csak a végére, szám nem kerül újra kiosztásra)

NEW_TESTS = [
    ("pos-dsn-hash", "P", "A `dsn_hash` képlet-vektora: a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjainak 2.2 `dsn` digestje; a prefix nélküli SHA-256 és a nagybetűs hoszt más értéket ad.", [], "TL; 1.2aq U-123"),
    ("neg-db-no-transaction", "N", "Tranzakción kívüli (autocommit) környezet; sem (b′), sem (c), nincs írás (E_DB_NO_TRANSACTION).", ["T55"], "TL; 1.2aq U-128"),
    ("neg-db-sslrequest-multibyte", "N", "Az SSLRequest-re a szerver több bájtot ad (`S` és utána adat); nincs kapcsolat, a startup nem megy (E_DB_TRANSPORT).", ["T55"], "TL; 1.2aq U-138"),
    ("neg-approval-origin", "N", "A jóváhagyói assertion `clientDataJSON.origin`-je nem a jóváhagyó app telepítési originje; elutasítva (E_ORIGIN).", ["T13"], "TL; 1.2aq U-147"),
    ("pos-passport", "P", "Adapter-útlevél, amelynek minden mezője létező CONF-tesztre hivatkozik és ellentmondásmentes; elfogadva.", ["T47"], "TL; 1.2aq U-162"),
    ("meta-error-annex", "G", "Meta: a 18. melléklet (hibakódok területenként) a `src/` mostani hibakódjaival azonos (rendezve, az első fájllal és a darabszámmal, sorszám nélkül); eltérésnél a teszt bukik.", [], "TL; 1.2aq U-153"),
    ("neg-db-pin-mismatch", "N", "A végrehajtó telepítési pinje eltér a policy `db_servers` bejegyzésétől (más SPKI vagy CA); nincs kapcsolat, nincs írás (E_DB_PIN_MISMATCH).", ["T55"], "TL; 1.2aq U-135"),
]
DELETED_TESTS = {"neg-window-unstated": "törölve 1.2aq, U-161", "neg-solo-same-machine": "törölve 1.2aq, U-165", "neg-app-control": "törölve 1.2aq, U-166"}
RETITLED = {
    "neg-bprime-prereq": "Eltérő szerepkör vagy session-beállítás, vagy nem zárolt alapállapot; (b′) nem támogatott, (c), `proves: request`.",
    "neg-db7-01": "MIP-DB-7 tiltólista, külön vektor: `now()` és családja (`current_timestamp`, `current_date`, `localtimestamp`, `statement_timestamp()` …) a (b′) tranzakcióban; elutasítva.",
}


def apply_tests(T):
    for i, (k, typ, title, trs, src) in enumerate(T):
        if k in DELETED_TESTS: T[i] = (k, "D", DELETED_TESTS[k], [], src)
        elif k in RETITLED: T[i] = (k, typ, RETITLED[k], trs, src)
    T.extend(NEW_TESTS)


PENDING_ADD = {"pos-db-bprime"}  # U-137: a MIP-CONF-108


def apply_solo_variants(sv):
    return {k: [x for x in v if x not in DELETED_TESTS] for k, v in sv.items()}


# ---------------------------------------------------------------------------------------------------------------------
# 2.1 (annex12ah adata)

def _fields(annex, name):
    for n, slug, src, fs in annex.OBJ:
        if n == name or slug == name: return fs
    for n, src, fs in annex.PACKAGE:
        if n == name: return fs
    raise KeyError(name)


def _set_field(fs, path, *, typ=None, desc=None):
    for i, f in enumerate(fs):
        if f[0] == path:
            n, k, t, d, s = f
            fs[i] = (n, k, typ if typ is not None else t, desc if desc is not None else d, s)
            return
    raise KeyError(path)


def _insert_after(fs, path, rows):
    i = next(i for i, f in enumerate(fs) if f[0] == path)
    fs[i + 1:i + 1] = rows


def patch_annex(annex):
    # U-163: zárt enumok a típusoszlopban
    for obj, m in ENUM_TYPES.items():
        fs = _fields(annex, obj)
        for path, t in m.items(): _set_field(fs, path, typ=t)
    pol = _fields(annex, "policy")
    # U-142
    _set_field(pol, "interactive_patterns", desc="az interaktív minták táblája (MIP-MCP-4); elem {`name`, `count_limit` uint, `task_seconds` uint, `host` tstr, `method` tstr, `route_template` tstr}; a broker besorolása és a MIP-SEAL-18 diszjunkciója a `host` / `route_template` párból (1.2aq U-142)")
    # U-135, U-159: opcionális policy-mezők
    pol.extend([
        ("db_servers", "tstr", "array (map), opcionális", "a DB-szerverek pinjei (MIP-DB-15, 1.2aq U-135)", "szabály"),
        ("db_servers[].dsn_hash", "tstr", "bstr, 32", "a DB-cél `dsn_hash`-e (MIP-OBJ-40)", "szabály"),
        ("db_servers[].spki_sha256", "tstr", "bstr, 32", "a szerver SubjectPublicKeyInfo-jának SHA-256-ja", "szabály"),
        ("db_servers[].ca_digest", "tstr", "bstr, 32, opcionális", "a telepítési CA-tanúsítvány DER-jének 2.2 `input`-digestje", "szabály"),
        ("model_provider_hosts", "tstr", "array (tstr), opcionális", "a modell-szolgáltatók hosztjai (MIP-SEAL-18, 1.2aq U-159); kisbetűs hosztnév", "szabály"),
    ])
    # U-164: opcionális receipt-mező
    rc = _fields(annex, "receipt")
    rc.extend([
        ("solo", "tstr", "map, opcionális", "kizárólag szóló profilban: a szóló profil és a használt helyettesítő (MIP-SOLO-8, 1.2aq U-164)", "szabály"),
        ("solo.profile", "tstr", enum(["solo"]), "a profil", "szabály"),
        ("solo.substitutes", "tstr", "array (" + enum(SUBSTITUTES) + ")", "a használt helyettesítők", "szabály"),
        ("solo.credential_id", "tstr", "bstr / null", "a második hardverkulcs `credential_id`-je, ha a helyettesítő az; különben null", "szabály"),
    ])
    # U-162: az adapter-útlevél objektum; U-145: a harness-napló tár-leírója (telepítési adat)
    annex.PACKAGE.extend([
        ("Adapter-útlevél (az adapter deklarációja, nem aláírt)", "MIP-SEAL-28, MIP-OBJ-14, MIP-PROTO-9, MIP-DB-9 (1.2aq U-162)", [
            ("adapter_id", "tstr", "tstr", "az adapter azonosítója", "szabály"),
            ("consume_store", "tstr", "tstr", "az adapter egyetlen consume store-ja (MIP-PROTO-9)", "szabály"),
            ("precondition", "tstr", enum(PRECONDITIONS), "a kötések előfeltétele (MIP-OBJ-14)", "szabály"),
            ("deterministic", "tstr", "bool", "a „determinisztikus” címke (ígéret, MIP-DB-9)", "szabály"),
            ("fields", "tstr", "array (map)", "a deklarált mezők", "szabály"),
            ("fields[].name", "tstr", "tstr", "a mező neve", "szabály"),
            ("fields[].value", "tstr", "tstr", "a deklarált érték szöveges alakja", "szabály"),
            ("fields[].test", "tstr", "tstr", "a mezőt mérő CONF-teszt azonosítója (`MIP-CONF-<szám>`)", "szabály"),
        ]),
        ("Kibocsátó telepítési adatai (nem aláírt)", "MIP-SOLO-8, MIP-SOLO-9 (1.2aq U-147, U-164)", [
            ("profile", "tstr", enum(("team", "solo")), "a kibocsátó profilja; a `solo` leíró forrása (MIP-SOLO-8)", "szabály"),
            ("approval_origin", "tstr", "tstr / null", "a jóváhagyó app `https://` originje; szóló profilban kötelező, hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN); csapat-profilban SHOULD (MIP-SOLO-9)", "szabály"),
            ("rp_id", "tstr", "tstr", "a jóváhagyó app WebAuthn RP-azonosítója (az `rpIdHash` mérőpontja, MIP-SOLO-9)", "szabály"),
        ]),
        ("Harness-napló tár-leírója (telepítési adat, nem aláírt)", "MIP-PROTO-40 (1.2aq U-145)", [
            ("id", "tstr", "tstr", "a tár azonosítója; a csomag-törzs tárával azonos", "szabály"),
            ("encrypted", "tstr", "bool", "titkosított tár", "szabály"),
            ("deletion_rule", "tstr", "map", "a törlési szabály; a csomag-törzsével azonos", "szabály"),
            ("deletion_rule.id", "tstr", "tstr", "a szabály azonosítója", "szabály"),
            ("deletion_rule.retention_seconds", "tstr", "uint", "a megőrzési idő, egész másodperc", "szabály"),
        ]),
    ])
    # a 4.1 golden-listákból a törölt tesztek kimaradnak (konzisztencia)
    deleted = {195, 252, 267, 329, 338}
    for slug, g in annex.G.items():
        for k in ("pos", "neg"):
            if k in g: g[k] = [x for x in g[k] if x not in deleted]
    annex.G.setdefault("adapter-passport", {"pos": [854], "neg": [196]})


def patch_text(L):
    """Sor-szintű kiegészítések a renderelt szövegben (horgonyzott, egyetlen előfordulással)."""
    def after(prefix, lines):
        idx = [i for i, x in enumerate(L) if x.startswith(prefix)]
        assert len(idx) == 1, (prefix, len(idx))
        L[idx[0] + 1:idx[0] + 1] = lines
    # U-123: a 2.2 `dsn` prefix
    after("| `input`-digest", ["| `dsn_hash` (MIP-OBJ-40) | `riftseal-mip/1.0/dsn` | a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alak UTF-8 bájtjai (a hitelesítő adat nem része) | MIP-OBJ-40, MIP-DB-15 |"])
    # U-164: az 5.1 `solo` mezője
    after("| `failure_report` |", ["| `solo` | opcionális, nem-verdikt mező, kizárólag `solo` mezőt hordozó receiptnél: {`profile`, `substitutes`, `credential_id` (base64url vagy null)}, a receipt `solo` mezőjének JSON-vetítése; a verdiktet és a `proves`-t nem érinti | MIP-SOLO-8, MIP-VER-29 |"])
    # U-164: a `POST /v1/permit` 200-as válasza a `solo` mezővel (az aláírt Permiten kívül)
    idx = [i for i, x in enumerate(L) if x.startswith("| `POST /v1/permit` |")]
    assert len(idx) == 1 and L[idx[0]].count("200: {`permit` bstr (a Permit COSE_Sign1), `mip_version`}") == 1
    L[idx[0]] = L[idx[0]].replace("200: {`permit` bstr (a Permit COSE_Sign1), `mip_version`}",
                                  "200: {`permit` bstr (a Permit COSE_Sign1), `mip_version` [, `solo` map: szóló profilban, az aláírt Permiten kívül, informatív, MIP-SOLO-8]}")
    # U-162: a 4.1 sora az adapter-útlevélre
    after("| SealRequest (MIP-SEAL-17) |", ["| Adapter-útlevél (MIP-SEAL-28) | `schemas/adapter-passport.v1.cddl`, `schemas/adapter-passport.v1.schema.json` | — (nincs arany fájl) | MIP-CONF-854 | MIP-CONF-196 |"])


# ---------------------------------------------------------------------------------------------------------------------
# 18. melléklet: hibakódok területenként (a src/ grepjéből, fixtures nélkül; rendezve, az első fájllal, sorszám nélkül)

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
CODE = re.compile(r"['\"`](E_[A-Z0-9_]+)['\"`]")


def error_codes(root=ROOT):
    """{kód: (első előfordulás fájlja `src/…`, előfordulások száma)}; a fájlok bájtlexikografikus sorrendben, soronként."""
    files = []
    for d, _, fs in os.walk(os.path.join(root, "src")):
        rel = os.path.relpath(d, root).replace(os.sep, "/")
        if rel == "src/fixtures" or rel.startswith("src/fixtures/"): continue
        files += [f"{rel}/{f}" for f in fs if f.endswith(".js")]
    out = {}
    for f in sorted(files, key=lambda s: s.encode("utf-8")):
        for line in open(os.path.join(root, f), encoding="utf-8"):
            for c in CODE.findall(line):
                first, n = out.get(c, (f, 0))
                out[c] = (first, n + 1)
    return out


# Since 1.2as the annex of the published Hungarian 1.2aq and the English 1.2ar comes from a frozen snapshot of the grep (the src/
# error codes as of commit 998c003, frozen/error-codes-1.2ar.json); a new or moved code in src/ changes only the 1.2as annex, so the
# 1.2aq and 1.2ar reproduction stays byte-identical. The live grep (error_codes()) feeds the 1.2as annex and test/p11-mip-meta.test.js.
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2ar.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen snapshot, in the same form as error_codes()."""
    return {c: (first, n) for c, (first, n) in json.load(open(path, encoding="utf-8")).items()}


def area_of(path):
    parts = path.split("/")
    return "/".join(parts[:2]) if len(parts) > 2 else parts[0] + "/" + parts[1].split(".")[0]


def annex_lines(main_text):
    codes = frozen_error_codes()
    words = set(re.findall(r"\w+", main_text))  # fix-081: the text read once, not once per code (65 s of a layer's run)
    groups = {}
    for c, (first, n) in codes.items(): groups.setdefault(area_of(first), []).append((c, first, n))
    L = ["## 18. Melléklet: hibakódok területenként (nem normatív)", "",
         "A referencia-implementáció `src/` (a `src/fixtures/` nélkül) hibakódjai, a generátor grepjéből (egy kód: idézőjelek közti `E_…` "
         "azonosító): területenként (a kód első előfordulásának könyvtára), kód szerint rendezve, az első előfordulás fájljával (a fájlok "
         "bájtlexikografikus sorrendjében; sorszám nélkül, így csak új vagy törölt kód, illetve fájl-áthelyezés kér újragenerálást) és az előfordulások számával. A „MIP” oszlop: `normatív`, ha a kód a MIP szabály- vagy táblaszövegében "
         "áll, különben `—`. A kibocsátó végpontja csak a MIP-PROTO-8 zárt listájának kódjait adja; a többi kód belső vagy részlet-kód (a "
         f"`hint`, az audit-rekord `detail`-je, a verifier ok-listája). A kódolási réteg (`src/cbor`, `src/cose`, `src/der`, `src/jcs`) kódjai "
         f"implementációs belsők (1.2aq U-152). Összesen {len(codes)} kód, {len(groups)} terület (MIP-CONF-9).", ""]
    for g in sorted(groups):
        L += [f"**{g}** ({len(groups[g])})", "", "| Kód | Első fájl | Előfordulás | MIP |", "|---|---|---|---|"]
        for c, first, n in sorted(groups[g]):
            normative = "normatív" if c in words else "—"
            L.append(f"| `{c}` | `{first}` | {n} | {normative} |")
        L.append("")
    return L


# ---------------------------------------------------------------------------------------------------------------------
# 17. Változásnapló

CHANGES = [
    ("U-123", "döntés (b)", "MIP-OBJ-40: a `dsn_hash` a 2.2 `dsn` prefixével (`riftseal-mip/1.0/dsn`) a `postgresql://<kisbetűs hoszt>:<port>/<adatbázis>` alakon; új 2.2 sor; új teszt MIP-CONF-850; kód: src/db/adapter.js, src/digest.js."),
    ("U-124", "szövegezés", "MIP-DB-11: az érintett táblák a `pg_stat_xact_user_tables` tranzakción belüli növekményéből."),
    ("U-125", "szövegezés", "MIP-DB-6: az EXECUTE-jog terjedelme a nem rendszer-sémák minden rutinja."),
    ("U-126", "szövegezés", "MIP-DB-7: a `now()` családja explicit; a MIP-CONF-349 címe ennek megfelelően."),
    ("U-127", "szövegezés", "MIP-DB-7: túlterhelt névnél bármely volatilis vagy eljárás-változat tilt."),
    ("U-128", "döntés (b)", "MIP-DB-2: a (c) út is csak tranzakcióban ír, tranzakción kívül nincs írás (E_DB_NO_TRANSACTION); a MIP-CONF-255 címe a tranzakción kívüli esettől megtisztítva; új teszt MIP-CONF-851; kód: src/db/adapter.js."),
    ("U-129", "szövegezés", "MIP-DB-5: a sor-zár és a verziózott alap külön fogalom."),
    ("U-130", "szövegezés + telepítési kötelezettség", "MIP-DB-3: a pid-egyezéses pooler-felismerés; új MIP-DB-16: a session-módú pooler telepítési kötelezettség."),
    ("U-131", "döntés (a)", "MIP-DB-4: a teljes visszaolvasás rögzítve (a kulcsra szűkítés nem épül)."),
    ("U-132", "szövegezés", "MIP-DB-13: a generált oszlop definíciója (GENERATED és IDENTITY)."),
    ("U-133", "szövegezés", "MIP-DB-10: a szekvencia a receipthez a csomagon (`package_digest`) át kötött."),
    ("U-134", "szövegezés", "MIP-DB-1: a próba-forrás azonos a klónnal."),
    ("U-135", "döntés (c)", "Új opcionális policy-mező `db_servers` [{`dsn_hash`, `spki_sha256`, `ca_digest`?}]; a pin forrása a policy, a telepítési konfiguráció legfeljebb tükrözi (eltérés: E_DB_PIN_MISMATCH); MIP-DB-15; új teszt MIP-CONF-856; kód: src/db/adapter.js."),
    ("U-136", "szövegezés", "MIP-DB-15: az SPKI-pin kötelező, a CA-pin (`ca_digest`) opcionális."),
    ("U-137", "szövegezés", "MIP-DB-12: PostgreSQL-célon DEF-18 forrás nélkül a plafon `request`; a MIP-CONF-108 `pending`."),
    ("U-138", "szövegezés", "MIP-DB-15: az SSLRequest pontosan egybájtos válasza; új teszt MIP-CONF-852."),
    ("U-139", "szövegezés", "MIP-DB-15: legalább TLS 1.2, renegotiation nélkül."),
    ("U-140", "elvetve (e)", "A CI postgres-szolgáltatása és a TLS-tesztek a runneren: nem MIP-szintű."),
    ("U-141", "elvetve (e)", "A `schemas/effect-package.v1.schema.json` javítása már lezárva (534fd41)."),
    ("U-142", "szövegezés", "2.1 policy `interactive_patterns`: az elem `host`, `method`, `route_template` mezője."),
    ("U-143", "szövegezés", "MIP-SEAL-18: a diszjunkció kulcsa a (kisbetűs hoszt, útvonal-sablon) pár, a betöltő kódja E_POLICY_TABLES."),
    ("U-144", "szövegezés", "MIP-OBJ-11: UNKNOWN kötésre E_POLICY_DENIED, a Cedar-döntés előtt."),
    ("U-145", "szövegezés + telepítési kötelezettség", "MIP-PROTO-40: a tár-leíró (2.1), a „csak digest” szabály és a kódok; új MIP-PROTO-47: a személyes adat felismerése telepítési kötelezettség."),
    ("U-146", "szövegezés", "13. MEAS: a pre-regisztrációs mezők, a mérőszám-azonosítók, az egyoldalú 95%-os szint és a jelentésforma X-e."),
    ("U-147", "döntés (b)", "MIP-SOLO-9: a `clientDataJSON.origin` egyeztetése a telepítési `approval_origin`-hez (E_ORIGIN); szóló profilban az `approval_origin` kötelező, hiányában a kibocsátó nem indul (E_APPROVAL_ORIGIN, fail-closed), csapat-profilban SHOULD; a 2.1 kibocsátó telepítési adatai; új teszt MIP-CONF-853; kód: src/issuer/webauthn.js, src/issuer/issuer.js."),
    ("U-148", "szövegezés", "MIP-OBJ-19: a credential-attesztáció ellenőrzése a mandátum telepítésekor is (E_CREDENTIAL_ATTESTATION)."),
    ("U-149", "szövegezés", "MIP-SOLO-8: a profil (`team` | `solo`) a kibocsátó telepítési adata."),
    ("U-150", "szövegezés", "MIP-OBJ-42: az aktiválási audit-rekord opcionális `detail` mezője."),
    ("U-151", "szövegezés", "MIP-PROTO-22: az ablak a pillanatképes ellenőrzésre szól; az online aktiválás szigorúbb lehet."),
    ("U-152", "elvetve (e)", "A kódolási réteg kódjai implementációs belsők; a 18. mellékletben jelölve, nem normatívak."),
    ("U-153", "szövegezés", "18. melléklet: a `src/` hibakódjai területenként, az első fájllal és a darabszámmal, sorszám nélkül (nem normatív); új MIP-CONF-9 és meta-teszt MIP-CONF-855."),
    ("U-154", "szövegezés", "18. melléklet: a kibocsátó alkódjai (a PROTO-8 lista változatlan)."),
    ("U-155", "szövegezés", "18. melléklet: a broker és az MCP-adapter kódjai."),
    ("U-156", "szövegezés", "MIP-DB-14, MIP-DB-15: E_EVIDENCE_CNF, E_DB_TRANSPORT, E_DB_UNPINNED, E_DB_PIN_MISMATCH normatívan; a többi DB-kód a mellékletben."),
    ("U-157", "szövegezés", "18. melléklet: a tár kódjai."),
    ("U-158", "szövegezés", "18. melléklet: a horgony, az idő, a fordító, az UI, a git-hook, a mérés és a harness kódjai."),
    ("U-159", "döntés (c)", "Új opcionális policy-mező `model_provider_hosts` [tstr]; a SEAL-18 ellenőrző ebből is; a MIP-CONF-414 zárva; kód: src/issuer/policy-tables.js."),
    ("U-160", "döntés (c)", "A MIP-CONF-112 új, additív bundle-lel (pillanatkép a visszavonás előtt, exit 0)."),
    ("U-161", "döntés (a)", "MIP-PROTO-22: nincs erőforrás-profil objektum, a visszavonási ablak a Permit TTL-je; a MIP-CONF-338 törölve."),
    ("U-162", "döntés (c)", "Új 2.1 objektum: adapter-útlevél; a MIP-SEAL-28 ellenőrzője (E_PASSPORT_UNTESTED, E_PASSPORT_CONTRADICTION); a lezáró adapter-regisztere a két beépített (MCP, DB) útlevéllel, kötés csak regisztrált adapterhez; a MIP-CONF-196 zárva; új teszt MIP-CONF-854; kód: src/sealer/passport.js, src/executor/package.js, src/db/adapter.js."),
    ("U-163", "döntés (b)", "MIP-SEAL-24: a zárt enumok enumként a CDDL / JSON Schema vetítésben, az opcionális mező jelölése; a MIP-CONF-185 zárva; kód: src/fixtures/schemas.js, src/fixtures/mip21.js."),
    ("U-164", "döntés (c)", "Új opcionális receipt-mező `solo` és az 5.1 `solo` mezője; a kibocsátó szóló profilban a `POST /v1/permit` válaszában, az aláírt Permiten kívül adja (MIP-WIRE-18, 2.3), a végrehajtó onnan másolja a receiptbe, a verifier átengedi és a kimenetbe teszi; a `solo` nem verdikt-alap; a MIP-CONF-109 zárva új bundle-lel; kód: src/issuer, src/executor/receipt.js, src/verifier, python/."),
    ("U-165", "telepítési kötelezettség (d)", "MIP-SOLO-2 telepítési kötelezettség; a MIP-CONF-267 törölve."),
    ("U-166", "telepítési kötelezettség (d)", "Új MIP-SOLO-11: a jóváhagyó app az ügynök munkamenetén kívül (telepítési kötelezettség); a MIP-CONF-252 törölve."),
]
