import json, os, re, sys
sys.path.insert(0, os.path.dirname(__file__))
from rules import R, DEF
from tests import T as TESTS
from changes12ap import CHANGES, NOTES, TEST_COMPONENT, PENDING
import statetable
# A réteg: `MIP_LAYER=12ap` az 1.2ap bájtra azonos reprodukciója, a `12aq` az 1.2aq réteg (changes12aq.py) ráépítve.
# MIP 1.2ar (English edition): `MIP_LAYER=12ar` builds the 1.2aq text in memory and composes the English base onto it
# (changes12ar.py, base12ar.md); `12aq` and `12ap` reproduce the Hungarian editions byte for byte.
# MIP 1.2as: `MIP_LAYER=12as` builds the 1.2ar text in memory and applies the 1.2as changes onto it (changes12as.py);
# `12ar` reproduces the English 1.2ar byte for byte.
# MIP 1.2at (schema-4): `MIP_LAYER=12at` builds the 1.2as text in memory and applies the 1.2at changes onto it
# (changes12at.py); `12as` reproduces 1.2as byte for byte.
# MIP 1.2au (hotfix-011-b2): `MIP_LAYER=12au` builds the 1.2at text in memory (with its frozen annex) and regenerates
# annex 18 onto it (changes12au.py); `12at` reproduces 1.2at byte for byte.
# MIP 1.2av (semakor-a-1): `MIP_LAYER=12av` builds the 1.2au text in memory (with its frozen annex) and applies the 1.2av
# layer onto it (changes12av.py); `12au` reproduces 1.2au byte for byte.
# MIP 1.2aw (semakor-b-1): `MIP_LAYER=12aw` builds the 1.2av text in memory (with its frozen annex) and applies the 1.2aw
# layer onto it (changes12aw.py); `12av` reproduces 1.2av byte for byte.
# MIP 1.2ax (t6b-sidecar-f1): `MIP_LAYER=12ax` builds the 1.2aw text in memory (with its frozen annex) and applies the 1.2ax
# layer onto it (changes12ax.py); `12aw` reproduces 1.2aw byte for byte.
# MIP 1.2ay (fix-041): `MIP_LAYER=12ay` builds the 1.2ax text in memory (with its frozen annex) and applies the 1.2ay
# layer onto it (changes12ay.py); `12ax` reproduces 1.2ax byte for byte.
# MIP 1.2az (deploy-gate-1): `MIP_LAYER=12az` builds the 1.2ay text in memory (with its frozen annex) and applies the 1.2az
# layer onto it (changes12az.py); `12ay` reproduces 1.2ay byte for byte.
# MIP 1.2ba (fix-050): `MIP_LAYER=12ba` builds the 1.2az text in memory (with its frozen annex) and applies the 1.2ba
# layer onto it (changes12ba.py); `12az` reproduces 1.2az byte for byte.
# MIP 1.2bb (hook-gate-1): `MIP_LAYER=12bb` builds the 1.2ba text in memory (with its frozen annex) and applies the 1.2bb
# layer onto it (changes12bb.py); `12ba` reproduces 1.2ba byte for byte.
# MIP 1.2bc (fix-060): `MIP_LAYER=12bc` builds the 1.2bb text in memory (with its frozen annex) and applies the 1.2bc
# layer onto it (changes12bc.py); `12bb` reproduces 1.2bb byte for byte.
# MIP 1.2bd (gitea-gate-1): `MIP_LAYER=12bd` builds the 1.2bc text in memory (with its frozen annex) and applies the 1.2bd
# layer onto it (changes12bd.py); `12bc` reproduces 1.2bc byte for byte.
# MIP 1.2be (tool-gate-1): `MIP_LAYER=12be` builds the 1.2bd text in memory (with its frozen annex) and applies the 1.2be
# layer onto it (changes12be.py); `12bd` reproduces 1.2bd byte for byte.
# MIP 1.2bf (fix-080): `MIP_LAYER=12bf` builds the 1.2be text in memory (with its frozen annex) and applies the 1.2bf
# layer onto it (changes12bf.py); `12be` reproduces 1.2be byte for byte.
# MIP 1.2bg (fix-081): `MIP_LAYER=12bg` builds the 1.2bf text in memory (with its frozen annex) and applies the 1.2bg
# layer onto it (changes12bg.py); `12bf` reproduces 1.2bf byte for byte.
# MIP 1.2bh (fix-082): `MIP_LAYER=12bh` builds the 1.2bg text in memory (with its frozen annex) and applies the 1.2bh
# layer onto it (changes12bh.py); `12bg` reproduces 1.2bg byte for byte.
# MIP 1.2bi (fix-083): `MIP_LAYER=12bi` builds the 1.2bh text in memory (with its frozen annex) and applies the 1.2bi
# layer onto it (changes12bi.py); `12bh` reproduces 1.2bh byte for byte.
# MIP 1.2bj (gate-provision-1): `MIP_LAYER=12bj` (default) builds the 1.2bi text in memory (with its frozen annex) and applies the 1.2bj
# layer onto it (changes12bj.py); `12bi` reproduces 1.2bi byte for byte.
LAYER = os.environ.get("MIP_LAYER", "12bj")
AQ = None
AR = None
AS = None
AT = None
AU = None
AV = None
AW = None
AX = None
AY = None
AZ = None
BA = None
BB = None
BC = None
BD = None
BE = None
BF = None
BG = None
BH = None
BI = None
BJ = None
if LAYER in ("12ar", "12as", "12at", "12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12ar as AR
if LAYER in ("12as", "12at", "12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12as as AS
if LAYER in ("12at", "12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12at as AT
if LAYER in ("12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12au as AU
if LAYER in ("12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12av as AV
if LAYER in ("12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12aw as AW
if LAYER in ("12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12ax as AX
if LAYER in ("12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12ay as AY
if LAYER in ("12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12az as AZ
if LAYER in ("12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12ba as BA
if LAYER in ("12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12bb as BB
if LAYER in ("12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12bc as BC
if LAYER in ("12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12bd as BD
if LAYER in ("12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12be as BE
if LAYER in ("12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12bf as BF
if LAYER in ("12bg", "12bh", "12bi", "12bj"):
    import changes12bg as BG
if LAYER in ("12bh", "12bi", "12bj"):
    import changes12bh as BH
if LAYER in ("12bi", "12bj"):
    import changes12bi as BI
if LAYER == "12bj":
    import changes12bj as BJ
if LAYER in ("12aq", "12ar", "12as", "12at", "12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    import changes12aq as AQ
    R = {a: [list(x) for x in rs] for a, rs in R.items()}
    DEF = [list(x) for x in DEF]
    TESTS = list(TESTS)
    AQ.apply_rules(R)
    AQ.apply_tests(TESTS)
    PENDING = set(PENDING) | AQ.PENDING_ADD
elif LAYER != "12ap":
    raise SystemExit(f"ismeretlen MIP_LAYER: {LAYER}")
VERSION = AQ.VERSION if AQ else "1.2ap"

OUTDIR = os.environ.get("MIP_OUTDIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"))
os.makedirs(OUTDIR, exist_ok=True)
OUT = os.environ.get("MIP_OUT", os.path.join(OUTDIR, BJ.OUT_NAME if BJ else BI.OUT_NAME if BI else BH.OUT_NAME if BH else BG.OUT_NAME if BG else BF.OUT_NAME if BF else BE.OUT_NAME if BE else BD.OUT_NAME if BD else BC.OUT_NAME if BC else BB.OUT_NAME if BB else BA.OUT_NAME if BA else AZ.OUT_NAME if AZ else AY.OUT_NAME if AY else AX.OUT_NAME if AX else AW.OUT_NAME if AW else AV.OUT_NAME if AV else AU.OUT_NAME if AU else AT.OUT_NAME if AT else AS.OUT_NAME if AS else AR.OUT_NAME if AR else AQ.OUT_NAME if AQ else "riftseal-mip-v1.2ap.md"))
STATS = os.environ.get("MIP_STATS", os.path.join(OUTDIR, "stats.json"))
import annex12ah as annex12ad
COMP = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "components.json"), encoding="utf-8"))
if AQ:
    COMP = {**COMP, **AQ.new_rule_components(R)}
    AQ.patch_annex(annex12ad)

AREAS = [("OBJ", "1. OBJ — objektumok"), ("WIRE", "2. WIRE — bájtok és digestek"), ("PROTO", "3. PROTO — protokoll és időzítés"),
         ("SEAL", "4. SEAL — pre-seal szabályok"), ("VER", "5. VER — verifier"), ("GIT", "6. GIT"), ("MCP", "7. MCP — MCP és HTTP broker"),
         ("DB", "8. DB"), ("UI", "9. UI — interaktív és böngésző"), ("SOLO", "10. SOLO"), ("XLT", "11. XLT — fordítók")]
LATE = [("MEAS", "13. MEAS — mérési terv"), ("DIV", "14. DIV — szándékos eltérések")]

TNAMES = {
 "T1": "kompromittált modell, mandátumon kívüli írás", "T2": "kompromittált harness, Permit-továbbadás", "T3": "Permit-replay",
 "T4": "CAS-kerülés változott célon", "T5": "handle-helyettesítés fájlba", "T6": "exfil engedélyezett egressen (mért osztály)",
 "T7": "inference-egress szivárgás (mért osztály)", "T8": "kódfuttatás CI-ban titokkal", "T9": "sandbox-kitörés (szintenként)",
 "T10": "közvetítő-megkerülés (csali-próba)", "T11": "broker-megkerülés, titok a sandboxban", "T12": "fordító-manipuláció, megjelenítés ≠ aláírt hash",
 "T13": "jóváhagyó app vezérlése az ügynök által", "T14": "helyőrző-azonosító fájlban", "T15": "csomag két tartományon",
 "T16": "visszavonás utáni élesítés (epoch)", "T17": "retired/revoked kulcs receiptje", "T18": "napló-teljesség hamisítása (checkpoint)",
 "T19": "időmanipuláció (horgony)", "T20": "mandátum-tágítás aláírás nélkül", "T21": "break-glass egy kulccsal",
 "T22": "tovagyűrűző hatás (CI, webhook) modellezetlen", "T23": "writer-exclusivity sérülése (külső író)", "T24": "hosztolt kibocsátó hazug vetülete",
 "T25": "besorolási tábla hibája (erőforrás-profil)", "T26": "interaktív mód mintán kívüli kérés", "T27": "kompromittált végrehajtó, git (két változat)",
 "T28": "kanári-csomag élesítése hibás policy mellett", "T29": "split-brain két jti-tárral", "T30": "hitelesítetlen Permit-kérés (DoS, lease-foglalás)",
 "T31": "merge queue: a check a PR fáját látta", "T32": "próba-token az ügynök kezében", "T33": "harness-napló látható adattal a törlési szabályon kívül",
 "T34": "preimage-eltérés a kettős digestnél, parser-differenciál", "T35": "TTL–vétóablak ütközés", "T36": "hitelesített Permit-újrakérés DoS",
 "T37": "interaktív mód nem idempotens vagy nem `exact` műveletre", "T38": "broker a deklarált mezőkön túl ír", "T39": "kanári felismerhető a fogyasztó oldalán",
 "T40": "stateful végpont az `inference_allowlist` hosztján", "T41": "Permit-ref fetch a sandboxból", "T42": "Permit-aláíró kulcs retired/revoked kiadás és fogyasztás között",
 "T43": "`aud` nem a fogyasztó hosztolt giten", "T44": "próbapéldány eltérő konfigurációval", "T45": "rulesets `bypass_actors` és integrációs auto-merge",
 "T46": "build alatti kulcsrotáció horgony nélkül", "T47": "hazug adapter-útlevél", "T48": "horgony-szolgáltató kompromittálása, lánc-elágazás",
 "T49": "vetület- vagy MIP-verzió mismatch, hamis `issuer_verified`", "T50": "break-glass tiltott állapotban, M-of-N egy tag kompromittálása",
 "T51": "consume store visszaállítása régi backupból", "T52": "Unicode- és útvonal-ütközés a diffben; (b′) tiltott függvény vagy trigger",
 "T53": "pillanatkép korán belüli, rajta nem szereplő visszavonás (elfogadott ablak, dokumentált)", "T54": "kompromittált erőforrás-szerver", "T55": "kompromittált adatbázis-szerver a (b′) úton",
 "T56": "kibocsátói ellenjegyzés hiánya, `countersign: pending` lejárta", "T57": "két fa azonos OID-val, eltérő `tree_sha256`-tal",
 "T58": "író a leltár után", "T59": "kiszivárgás a jóváhagyott diffen át", "T60": "transport-újraküldés",
}
SOLO_VARIANTS = {"T21-szóló": ["neg-solo-synced", "neg-solo-same-machine", "neg-breakglass", "neg-solo-single-key-bg"], "T50-szóló": ["neg-solo-synced", "neg-solo-timelock", "neg-breakglass", "neg-solo-single-key-bg"]}
if AQ: SOLO_VARIANTS = AQ.apply_solo_variants(SOLO_VARIANTS)

# --- tesztek: azonosítók 100-tól, definíciós sorrendben
tid, tinfo, DELETED = {}, {}, []
for i, (k, typ, title, trs, src) in enumerate(TESTS):
    assert k not in tid, k
    tid[k] = f"MIP-CONF-{100 + i}"
    if typ == "D":  # törölt teszt: a száma foglalt marad, nem kerül újra kiosztásra; a cím a törlés jelölése
        DELETED.append((tid[k], title)); continue
    tinfo[k] = (typ, title, trs, src)

# --- szabályok: azonosítók területenként 1-től
rules = []
for area in [a for a, _ in AREAS] + ["CONF"] + [a for a, _ in LATE]:
    for n, (kw, text, ref, tk, cp, pre) in enumerate(R[area], 1):
        for k in tk:
            assert k in tid, (area, n, k)
        rules.append(dict(id=f"MIP-{area}-{n}", area=area, kw=kw, text=text, ref=ref, tests=tk, cp=cp, pre=pre))

must = [r for r in rules if r["kw"] in ("MUST", "MUST NOT")]
# telepítési kötelezettség (1.2ap U-97): a szabály mérése nem CONF-sor, a hivatkozás jelöli
DEPLOY = [r["id"] for r in must if not r["tests"] and "telepítési kötelezettség" in r["ref"]]
missing_tests = [r["id"] for r in must if not r["tests"] and r["id"] not in DEPLOY]
assert not missing_tests, missing_tests
# F2: fázis-hivatkozás (P<szám>) csak a Hivatkozás oszlopban állhat, a szabályszövegben nem
phase_in_text = [r["id"] for r in rules if re.search(r"\bP\d+\b", r["text"])]
assert not phase_in_text, phase_in_text

# F1: MUST/MUST NOT szabályhoz nem tartozhat csak pozitív teszt, kivéve "pozitív elég" jelöléssel a Hivatkozásban
DECIDING = ("N", "F", "M", "G", "R")
positive_only = [r["id"] for r in must if r["tests"] and not any(tinfo[k][0] in DECIDING for k in r["tests"]) and "pozitív elég" not in r["ref"]]
positive_ok = [r["id"] for r in must if not any(tinfo[k][0] in DECIDING for k in r["tests"]) and "pozitív elég" in r["ref"]]
assert not positive_only, positive_only
used = {k for r in rules for k in r["tests"]} | {k for v in SOLO_VARIANTS.values() for k in v}
cover = {t: [] for t in TNAMES}
for k, (typ, title, trs, src) in tinfo.items():
    for t in trs:
        assert t in cover, (k, t)
        if typ in ("N", "F", "M", "P"):
            cover[t].append(k)
uncovered = [t for t, v in cover.items() if not v]

def esc(s):
    return s.replace("|", "\\|")

def rule_rows(area):
    out = ["| Azonosító | Kulcsszó | Szabály | Hivatkozás |", "|---|---|---|---|"]
    for r in rules:
        if r["area"] == area:
            out.append(f"| {r['id']} | {r['kw']} | {esc(r['text'])} | {esc(r['ref'])} |")
    return out

L = []
A = L.append
A("# RiftSeal Minimális Integrációs Profil (MIP)")
A("")
A(f"**MIP-verzió: {VERSION}** · azonosító-karakterlánc a receiptben és a végpont-szerződésben: `riftseal-mip/1.0` · kelt: 2026-11-15 · belső fájl")
A("")
A(AQ.INTRO if AQ else "Az 1.2ap build-javító kiadás az 1.2ao-ból: a döntési tábla 87 tétele (U-35…U-122): 25 döntés (a (d) változat, kivéve U-57, U-97, U-114: (e)), 61 szövegezés és egy kódváltozás (U-73); öt új szabály a területek végén (MIP-OBJ-45, MIP-PROTO-46, MIP-SEAL-32, MIP-SEAL-33, MIP-VER-30), két törölt teszt (MIP-CONF-329, MIP-CONF-195), 20 új conformance-teszt, három új 2.1 sor (SealRequest, hook-config, próba-token) és a bundle `consume-leaf` eleme, a commit előtti javítással (J-1…J-4: a consume-levél tár-gyökerének horgonya, a MIP-OBJ-45 teljes átmenet-táblája, a 0 ref-soros push, a nem egész szám kódja); tételenként: 17. Változásnapló.")
A("")
A("## 0. Hatókör, verzió, kulcsszavak, azonosítók, hivatkozások")
A("")
A("- **Hatókör.** A MIP a RiftSeal normatív része: objektumok, bájtok, protokoll, pre-seal szabályok, verifier, adapterek (git, MCP/HTTP, adatbázis, interaktív), szóló profil, fordítók, conformance, mérési terv. Az indoklás a v5.6a tervben él; a MIP csak szabályt és tesztet tartalmaz.")
A(f"- **Verzió.** Ez a fájl a MIP {VERSION}; a dokumentum-revízió nem a wire-verzió, ezért a `riftseal-mip/1.0` azonosító-karakterlánc változatlan. A receipt és minden végpont-üzenet hordozza a `mip_version` mezőt; ismeretlen verzióra a verifier UNKNOWN_PROFILE_VERSION-t ad (MIP-VER-21).")
A("- **Kulcsszavak.** MUST, MUST NOT, SHOULD, MAY az RFC 2119 szerint. Minden MUST és MUST NOT sorhoz legalább egy conformance-teszt tartozik (12.9).")
A("- **Azonosítók.** `MIP-<TERÜLET>-<szám>`, területek: OBJ, WIRE, PROTO, SEAL, VER, GIT, MCP, DB, UI, SOLO, XLT, CONF, MEAS, DIV, DEF. Az azonosítók stabilak: törölt szabály száma nem kerül újra kiosztásra, új szabály a terület végére kerül. A conformance-tesztek a CONF területen a 100-as sávtól számozódnak (MIP-CONF-100 …), a CONF-szabályok 1-től.")
A("- **Verdikt-nevek** kizárólag a v5.6a 7. státusz-táblájából és a 7. pont UNKNOWN_PROFILE_VERSION státuszából, és a MIP 5.1 táblájának két aktív-kulcs nevéből (SIGNATURE_VALID, SIGNATURE_OR_PERMIT_INVALID); az aláírónkénti státusz szerkezet, nem új verdikt.")
A("- **Hivatkozások.** `v5.6a §x` = a terv adott szakasza (ott él az indoklás); `TL` = a 2026-11-07-i bírálati tétellista (ahol ütközik, az újabb); `EM-térkép §x` = a 2026-11-07-i EMILIA-térkép szakasza; `receipts-13`, `caid-05`, `munoz-01` = a megnevezett Internet-Draft revízió.")
A("- **Rövidítések a nyomkövetési táblában.** Fogyasztási pont: `hook` (önüzemeltetett git pre-receive tára), `app` (hosztolt git App tára), `exec` (a végrehajtó attested consume store-ja), `adapter` (az útlevél szerinti, adapterenként egy), `—` (nem fogyasztási szabály). Előfeltétel: `atomic_on_write`, `read_only`, `none`, `bármely`, `—`.")
A("")
for area, title in AREAS:
    A(f"## {title}"); A(""); L.extend(rule_rows(area)); A("")
    for n in NOTES.get(area, []): A(n); A("")
    if area == "OBJ": L.extend(statetable.table_lines())  # 1.2ap javítás: a MIP-OBJ-45 teljes táblája
    if area in annex12ad.ANNEX: L.extend(annex12ad.ANNEX[area]())

# 12. CONF
A("## 12. CONF — conformance"); A("")
A("### 12.0 Szabályok"); A(""); L.extend(rule_rows("CONF")); A("")
for n in NOTES.get("12.0", []): A(n); A("")
groups = [
 ("12.1 Pozitív vektorok", lambda k, t: t[0] == "P" and not k.startswith("em-")),
 ("12.2 Negatív vektorok (a T34 és az átvett esetek nélkül)", lambda k, t: t[0] == "N" and not k.startswith(("t34-", "em-"))),
 ("12.3 A T34 vektorai név szerint", lambda k, t: k.startswith("t34-")),
 ("12.4 Átvett EMILIA negatív esetek (név és forrásfájl, kód nélkül)", lambda k, t: k.startswith("em-")),
 ("12.5 Interop-vektor", lambda k, t: t[0] == "I"),
 ("12.6 Determinisztikus visszajátszás és hibainjektálás", lambda k, t: t[0] in ("R", "F")),
 ("12.7 Mérés-ellenőrző és meta-tesztek", lambda k, t: t[0] in ("M", "G")),
]
TYP = {"P": "pozitív", "N": "negatív", "F": "hibainjektálás", "R": "visszajátszás", "I": "interop", "M": "mérés", "G": "meta"}
for gt, pred in groups:
    A(f"### {gt}"); A("")
    A("| Azonosító | Típus | Teszt | T-sor | Forrás |"); A("|---|---|---|---|---|")
    for k, t in tinfo.items():
        if pred(k, t):
            A(f"| {tid[k]} | {TYP[t[0]]} | {esc(t[1])} | {', '.join(t[2]) or '—'} | {esc(t[3])} |")
    A("")
    for n in NOTES.get(gt.split(" ")[0], []): A(n); A("")
if DELETED:
    A("Törölt tesztazonosítók (a számuk nem kerül újra kiosztásra): " + ", ".join(f"{i} ({t})" if t.startswith("törölve") else i for i, t in DELETED) + "."); A("")
A("### 12.8 T-mátrix és lefedettség"); A("")
A("| T-sor | Támadás | Tesztek |"); A("|---|---|---|")
for t, name in TNAMES.items():
    A(f"| {t} | {name} | {', '.join(tid[k] for k in cover[t]) or '**nincs**'} |")
for t, ks in SOLO_VARIANTS.items():
    A(f"| {t} | {TNAMES[t.split('-')[0]]}, szóló változat (egy ember, két eszköz) | {', '.join(tid[k] for k in ks)} |")
A("")
A("### 12.9 Nyomkövetési tábla (minden MUST és MUST NOT)"); A("")
COMPONENTS = ("verifier", "store", "issuer", "consumption point", "broker", "anchor", "integration", "other")
assert sorted(COMP) == sorted(r["id"] for r in must), "components.json ≠ a MUST/MUST NOT szabályok"
assert all(v in COMPONENTS for v in COMP.values())
A("A „Komponens” oszlop a szabály ellenőrzésének szereplője (" + ", ".join(f"`{c}`" for c in COMPONENTS) + "); egy teszt komponense a rá hivatkozó szabályok komponenseinek többsége, döntetlennél `integration`." + " Teszt-komponens kivétel (1.2ap U-47): " + ", ".join(f"{tid[k]} → `{v}`" for k, v in TEST_COMPONENT.items()) + "; a `pending` jelölésű teszt (1.2ap U-80) a verifier által nem mért eset."); A("")
A("| Szabály | Kulcsszó | Tesztek | Fogyasztási pont | Előfeltétel | T-sor | Komponens |"); A("|---|---|---|---|---|---|---|")
for r in must:
    trs = sorted({t for k in r["tests"] for t in tinfo[k][2]}, key=lambda x: int(re.sub(r"\D", "", x)))
    dep = re.search(r"telepítési kötelezettség \((1\.2a[pq] U-\d+)\)", r["ref"])
    tl = ", ".join(tid[k] + (" (pending)" if k in PENDING else "") for k in r["tests"]) or (f"— (telepítési kötelezettség, {dep.group(1) if dep else '1.2ap U-97'})" if r["id"] in DEPLOY else "—")
    A(f"| {r['id']} | {r['kw']} | {tl} | {r['cp']} | {r['pre']} | {', '.join(trs) or '—'} | {COMP[r['id']]} |")
A("")
for n in NOTES.get("12.9", []): A(n); A("")
for area, title in LATE:
    A(f"## {title}"); A(""); L.extend(rule_rows(area)); A("")
NORM_DEF = [n for n, (txt, ref) in enumerate(DEF, 1) if ref.startswith("TL; definíció")]
DEL_DEF = [n for n, (txt, ref) in enumerate(DEF, 1) if txt == "TÖRÖLT"]  # törölt tétel: a száma nem kerül újra kiosztásra
A("## 15. Definíciók (normatív)"); A("")
A("| Azonosító | Definíció | Hivatkozás |"); A("|---|---|---|")
for n, (txt, ref) in enumerate(DEF, 1):
    if n in NORM_DEF: A(f"| MIP-DEF-{n} | {esc(txt)} | {esc(ref)} |")
A("")
A("## 16. Elhalasztott (a MIP 1.0 nem tartalmazza)"); A("")
A("| Azonosító | Tétel | Hivatkozás |"); A("|---|---|---|")
for n, (txt, ref) in enumerate(DEF, 1):
    if n not in NORM_DEF and n not in DEL_DEF: A(f"| MIP-DEF-{n} | {esc(txt)} | {esc(ref)} |")
A("")
if DEL_DEF:
    A("Törölt DEF-azonosítók (a számuk nem kerül újra kiosztásra): " + "; ".join(f"MIP-DEF-{n} ({DEF[n - 1][1].removeprefix('TÖRÖLT 1.2ao: ')})" for n in DEL_DEF) + "."); A("")
if AQ:
    A("## 17. Változásnapló 1.2ap → 1.2aq"); A("")
    A("A döntési tábla tételei (döntés: 2026-11-15; a tábla javaslata, kivéve U-123 (b), U-131 (a), U-135 (c), U-161 (a, a MIP-CONF-338 törlésével)).")
    A("")
    A("| Tétel | Osztály | Változás |"); A("|---|---|---|")
    for u, cls, txt in AQ.CHANGES: A(f"| {u} | {cls} | {esc(txt)} |")
    A("")
    AQ.patch_text(L)
    L.extend(AQ.annex_lines("\n".join(L)))
else:
    A("## 17. Változásnapló 1.2ao → 1.2ap"); A("")
    A("A döntési tábla tételei (döntés: 2026-11-15; a (d) változat, kivéve U-57, U-97, U-114: (e)).")
    A("")
    A("| Tétel | Osztály | Változás |"); A("|---|---|---|")
    for u, cls, txt in CHANGES: A(f"| {u} | {cls} | {esc(txt)} |")
    A("")

text = "\n".join(L)
translated = None
if AR:
    text, translated = AR.compose(text)
if AS:
    text = AS.apply(text)
if AT:
    text = AT.apply(text)
if AU:
    text = AU.apply(text)
if AV:
    text = AV.apply(text)
if AW:
    text = AW.apply(text)
if AX:
    text = AX.apply(text)
if AY:
    text = AY.apply(text)
if AZ:
    text = AZ.apply(text)
if BA:
    text = BA.apply(text)
if BB:
    text = BB.apply(text)
if BC:
    text = BC.apply(text)
if BD:
    text = BD.apply(text)
if BE:
    text = BE.apply(text)
if BF:
    text = BF.apply(text)
if BG:
    text = BG.apply(text)
if BH:
    text = BH.apply(text)
if BI:
    text = BI.apply(text)
if BJ:
    text = BJ.apply(text)
open(OUT, "w", encoding="utf-8").write(text + "\n")

kwc = {}
for r in rules: kwc[r["kw"]] = kwc.get(r["kw"], 0) + 1
per_area = {}
for r in rules: per_area[r["area"]] = per_area.get(r["area"], 0) + 1
tc = {}
for k, t in tinfo.items(): tc[t[0]] = tc.get(t[0], 0) + 1
stats = dict(positive_only=positive_only, positive_ok=positive_ok, rules=len(rules), per_area=per_area, keywords=kwc, must_total=len(must), def_items=len(DEF) - len(DEL_DEF), deleted_defs=[f'MIP-DEF-{n}' for n in DEL_DEF],
             tests=len(tinfo), tests_by_type=tc, negative_like=sum(v for k, v in tc.items() if k in ("N",)),
             uncovered_T=uncovered, deleted_tests=[i for i, _ in DELETED], deployment_obligations=DEPLOY, changes=len(AQ.CHANGES if AQ else CHANGES), unused_tests=[tid[k] + " " + k for k in tinfo if k not in used],
             lines=text.count("\n") + 1, bytes=len(text.encode("utf-8")))
if AR:
    stats = dict(stats, version=AS.VERSION if AS else AR.VERSION, translated_sections=translated)
if AS:
    stats = AS.adjust_stats(stats)
if AT:
    stats = AT.adjust_stats(stats)
if AU:
    stats = AU.adjust_stats(stats)
if AV:
    stats = AV.adjust_stats(stats)
if AW:
    stats = AW.adjust_stats(stats)
if AX:
    stats = AX.adjust_stats(stats)
if AY:
    stats = AY.adjust_stats(stats)
if AZ:
    stats = AZ.adjust_stats(stats)
if BA:
    stats = BA.adjust_stats(stats)
if BB:
    stats = BB.adjust_stats(stats)
if BC:
    stats = BC.adjust_stats(stats)
if BD:
    stats = BD.adjust_stats(stats)
if BE:
    stats = BE.adjust_stats(stats)
if BF:
    stats = BF.adjust_stats(stats)
if BG:
    stats = BG.adjust_stats(stats)
if BH:
    stats = BH.adjust_stats(stats)
if BI:
    stats = BI.adjust_stats(stats)
if BJ:
    stats = BJ.adjust_stats(stats)
json.dump(stats, open(STATS, "w"), ensure_ascii=False, indent=1)
print(json.dumps(stats, ensure_ascii=False, indent=1))
