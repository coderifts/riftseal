Mérő: CC

# P2-felmérés (csak olvasás, 2026-11-12)

Fa: `~/riftseal`, HEAD = origin/main = `2e1d5d4`, tiszta fa. A repóba nem írtam. A mérő szkriptek és a letöltött anyagok (cedar-wasm tarball, mTLS-próba, csomaglisták) a scratchpad `p2/` könyvtárában vannak.

Források:
- `spec/mip/riftseal-mip-v1.2al.md` (sha256 `bc315bda…`): a 12.9 tábla gépi kiolvasása (294 MUST/MUST NOT sor a Komponens-oszloppal, 698 teszt), a 2.1 tábla, a szabályszövegek;
- `spec/plan/riftseal-v5.6c.md`: 13. P2 („Riftlock és a stub … Mérendő: T3, T16, T28, T29, T30”), 4.13–4.14, 5., 6.;
- `~/Downloads/cc-p1-leltar-2026-11-11.md`, 4. pont.

**A teszt-komponens** az 1.2al 12.9 szabálya szerint (a rá hivatkozó szabályok komponenseinek többsége, döntetlennél integration). Mérve: consumption point 234, verifier 142, issuer 113, store 100, integration 63, anchor 26, other 20.

## 1. A kibocsátó objektumai, végpontjai és szabályai

**A kibocsátó által aláírt vagy írt objektumok** (a leltár 4. pontja, az 1.2al-lel egyeztetve):
- Permit, ellenjegyzés, visszavonási pillanatkép, kulcsregiszter és kulcsállapot-pillanatkép-lánc, kanári-blokklista;
- nem aláírt állapotként: aktiválási nyilvántartás, COMMITTED-nyilvántartás, horgony-nyilvántartás (PROTO-13, PROTO-44).

A kibocsátó **olvassa** az aktiválási bizonyítékot (a végrehajtó írja a `cnf`-kulccsal), a bukás-jelentést, a mandátumot, a policyt, a tulajdonosi assertion-rekordokat és a horgonyzáskori fej-assertionöket.

**Végpontok a MIP-ből** (hálózati alakjuk a MIP-ben nincs rögzítve, csak a kérés-válasz tartalma):
1. Permit-kérés (PROTO-5–8; egy kérés-válasz, Permit vagy strukturált elutasítás, mTLS + workload-identitás);
2. aktiválás (PROTO-42);
3. ellenjegyzés (OBJ-21/22);
4. horgonyzáskori fej-benyújtás (PROTO-44, a végrehajtó nyújtja be);
5. a pillanatképek és a kulcsregiszter kiadása;
6. a tulajdonosi objektumok fogadása (OBJ-27: `release_binding`, `delete_committed_entry`; PROTO-43 újraattesztálás).

**Szabályonként** („P1 ellenőrzi” = a P1 verifier a szabály kimenetét bírálja). A stub-szám a szabály issuer-komponensű tesztjeiből a helyi, hálózat nélküli stubbal futtatható; az osztályozás a tesztcímek egyenkénti olvasásából, a módszer lent.

| Szabály (komponens) | P1 ellenőrzi? | tesztek / ebből issuer | stub | soft-tár kell | GitHub kell |
|---|---|---|---:|---:|---:|
| PROTO-5 (issuer) | nem (vétóablak, kibocsátói állapot) | 1 / 0 | — | — | — |
| PROTO-6 (issuer) | részben: a Permit objektumot igen (aláírás, mezők, TTL), a kérés-válasz kört nem | 3 / 2 | 2 | 0 | 0 |
| PROTO-7 (issuer) | nem (mTLS + workload-identitás) | 1 / 1 | 1 | 0 | 0 |
| PROTO-8 (issuer) | nem (strukturált elutasítás) | 3 / 1 | 1 | 0 | 0 |
| PROTO-13 (issuer) | nem (kötés-egyszeriség, COMMITTED-nyilvántartás) | 27 / 20 | 8 | 12 | 0 |
| PROTO-42 (issuer) | nem (az aktiválási bizonyíték nincs a P1-ben) | 16 / 11 | 10 | 1 | 0 |
| PROTO-20 (issuer) | igen (jti, epochok, `writer_epoch` a pillanatképből) | 6 / 2 | 2 | 0 | 0 |
| PROTO-21 (consumption point) | részben: a kulcsállapot-pillanatkép korát nts mellett igen, a visszavonási pillanatképét nem | 1 / 0 | — | — | — |
| OBJ-21 (verifier) | igen | 6 / 0 | — | — | — |
| OBJ-22 (verifier) | igen (pending/lapsed) | 3 / 0 | — | — | — |
| VER-19 (verifier) | igen (regiszter, lánc, kor) | 16 / 1 | 1 | 0 | 0 |
| PROTO-15 (issuer) | nem (a kanári-blokklista nincs a P1-ben) | 3 / 2 | 2 | 0 | 0 |
| PROTO-16 (issuer) | nem | 10 / 10 | 7 | 3 | 0 |
| PROTO-17 (issuer) | nem | 3 / 3 | 3 | 0 | 0 |
| PROTO-18 (issuer) | nem | 1 / 1 | 1 | 0 | 0 |
| PROTO-44 (store) | nem (fej-benyújtás) | 21 / 0 | — | — | — |

**Mind a 113 issuer-komponensű teszt:**
- **75 futtatható tiszta helyi stubbal, hálózat nélkül.** Ebben benne van 6 SOLO-1 attesztáció-formátum teszt (426, 475, 490, 654, 674, 740): ezekhez szintetikus WebAuthn-attesztáció-fixture kell, hálózat nem. Benne van a 547 és a 653 is (`pull_request` / `merge_group` esemény): ezeket a stub szimulált esemény-bemenettel futtathatja.
- **15 kell a horgonyzáskor benyújtott fej-levél vagy tár-állapot**, soft tár-backenddel futtatható: 622, 623, 651, 733, 734, 737, 738, 739, 750, 751, 752, 759, 760, 773, 774.
- **23 hosztolt git / GitHub API-függő:** 254, 478, 479, 520, 521, 543, 544, 546, 558, 572, 574, 589, 592, 593, 596, 597, 598, 607, 608, 609, 610, 627, 628 (GIT-19/25/28/29: leltár-App, ruleset, webhook, compare API, audit log). Ezek offline csak GitHub-API-hamisítvánnyal futnának, ami nem „helyi stub”; a P3 git-adapteréhez tartoznak.

Módszer és bizonytalanság: a 113 tesztcímet egyenként olvastam; a besorolás a cím szerinti, nem a teszt megírt kódja szerinti. A 15 „soft-tár” teszt a store-felület meglétét kéri, ezért a 2. és az 5. pont után futtatható.

## 2. A végrehajtó stub minimuma

| Elem | MIP | Ami a P1 fixture-ből kész (sor) | Ami hiányzik |
|---|---|---|---|
| EffectPackage-lezárás | OBJ-7, OBJ-8 | `build.js`: `effectPackage` (16), `actionBinding` (11), `salted` (4), `fixed` (1, a determinisztikus só); a 2.2 `package-hash` és `salted-commitment` digest a `src/digest.js`-ben | a sók véletlen előállítása élesben (a fixture `fixed()`-et használ); a só-ütközés vizsgálata (OBJ-8: „só-ütközésnél a csomag nem SEALED”); a vetület-mezőkészlet |
| Aktiválási bizonyíték | PROTO-42, 2.1 `activation-evidence` (7 mező: jti, aud, iat, package_digest, consumption_point_id, target_scope_hash, nonce ≥ 16) | `bundle-build.js` `signObject` (4) a COSE-aláíráshoz; a `cnf`-kulcs a `conformance/keys/executor-signing.esp256.json`; a 2.2 `target-scope` digest | a bizonyíték-építő (becslés kb. 25–35 sor, a `receiptPayload` mintájára); a `target_scope_hash` preimage-e (a Permit `target_scope`-ja a tájékoztató mezők nélkül) |
| Receipt-mag | OBJ-23 (37 mező a 2.1-ben) | `build.js` `receiptPayload` (23 sor, mind a 37 mezővel), `signObject`, a horgonyok (`buildAnchor` 13, `buildTsaToken` 20, `merkle.js` 33) | a mezők élő értékei (outcome, enforcement, inventory-állapot, `receipt_seq` / `previous_receipt_core_digest` lánc) a tár állapotából |
| Consume-rekord | OBJ-26 (szöveg), a levél- és `store_root`-alak a CONF-564 és -615 arany vektoraiban | nincs | a rekord és a levél kódolása; **a 2.1-ben nincs sora** (a mezők az OBJ-26 szövegében, a levél-alak a CONF-564 / -615 vektorában), ezért a P2 előtt egy 2.1-sor kellene |

**Újrahasznosítható kód, mérve** (a függvények sorszáma):
- a `build.js` 328 sorából a payload-építők kb. 140 sort tesznek ki: `effectPackage`, `actionBinding`, `salted`, `brokerTransform`, `receiptPayload`, `permitPayload`, `policyPayload`, `mandatePayload`, `keyRegisterPayload`, `keyStatusPayload`, `revocationPayload`, `assertionRecord`;
- a `bundle-build.js` 141 sorából a `signObject`, a `kstate` és a `buildAnchor` (kb. 25 sor);
- a `tsa-build.js` (34) és a `merkle.js` (33) egészben.

Ezek a fixture-hez rögzített értékekkel (T0, `fixed()`) dolgoznak; a stubhoz paraméterezni kell az időt, a sót és a nonce-ot.

## 3. Cedar-részhalmaz

**A MIP-ben** csak a SEAL-30 négy tételes szintaktikus tiltólistája áll: nem-determinisztikus konstrukció, külső entity-forrás, rekurzív szabály, tágító `permit` override. Mellette a policy `cedar_policy` tstr mezője áll. A „Cedar” szó az 1.2al-ben 5 sorban áll (mérve).
- **Tesztek:** a SEAL-30-hoz 4 negatív betöltő-teszt tartozik (197, 371, 372, 373, mind issuer). Egyik sem kér kiértékelést, csak betöltéskori elutasítást.
- **A többi policy-döntés** (UI-1 / UI-3 interaktív minták, a három tábla, az allowlist) a MIP-ben táblás és mezős szabály, nem Cedar-kifejezés.
- **A terv 5. pontja** (123. sor): „a Cedar szigorú részhalmaza mint referencia; a tiltott konstrukciók listája betöltéskor elutasítva; saját AST nincs”.
- **A fixture** `cedar_policy`-ja: `permit(principal, action, resource);`.

**Egy saját kiértékelő minimuma a 698 teszthez** (mérésből, nem döntés):
- elég a `permit` / `forbid` hatókör-korlátokkal (principal, action, resource: `==`, `in`) és `when` / `unless` feltétellel;
- összehasonlítások, `&&` / `||` / `!`, attribútum-elérés, `has`, halmaz-`contains`;
- és a négy tiltott konstrukció felismerése.

A négy tiltott elem közül a „rekurzív szabály” és a „külső entity-forrás” a Cedar nyelvében nem szintaktikus elem (a Cedar-szabály nem hivatkozik másik szabályra, az entity-adat a kérés bemenete). A betöltő mit utasítson el — ezt a MIP-ben pontosítani kellene, különben a 371 és a 372 nem írható meg egyértelműen.

**Mérve: `@cedar-policy/cedar-wasm`** (npm, 2026-11-12T20:52Z):

| | |
|---|---|
| verzió, licenc | 4.14.0, Apache-2.0, `dependencies` nincs, `engines` nincs megadva |
| méret | tarball 4 482 526 bájt (sha256 `844aeeb7…`), kicsomagolva 13 545 292 bájt, 21 fájl; a 4 446 668 bájtos `cedar_wasm_bg.wasm` három példányban (esm, web, nodejs) |
| Node 20 / 24 | a `package/nodejs/cedar_wasm.js` betöltve, az `isAuthorized` egy `permit … when { context.size < 10 }` policyra `allow`-t ad; v20.20.2-n és v24.12.0-n is (scratchpad, telepítés nélkül) |
| API | többek közt `isAuthorized`, `validate`, `checkParsePolicySet`, `policyToJson` (a tiltólista ellenőrzése a JSON-AST-on lehetséges), `getCedarVersion` → 4.14.0 |

Megjegyzés: a P1 futásidejű függősége 0. A cedar-wasm egy 4,5 MB-os wasm-függőséget hozna, a Python-paritáshoz pedig a Python-oldalon is Cedar kellene (a `cedarpy` nincs mérve).

## 4. mTLS + workload-identitás (PROTO-7)

- **A szabály:** a Permit-kérés workload-identitással és mTLS-sel hitelesített, és hitelesítetlen kérésre nincs jti és nincs lease.
- **Teszt:** egyetlen, a **CONF-153** („Hitelesítetlen Permit-kérés; nincs jti és nincs lease.”, T30, issuer); más teszt nem említ mTLS-t vagy workload-identitást (mérve, cím-kereséssel). A T30 másik tesztje a 320 (PROTO-6, kétkörös kiadás). A workload-identitás alakját (SPIFFE, SAN-típus) a MIP nem rögzíti.
- **Mérve helyben** (scratchpad, OpenSSL 3.6.4, P-256): CA, szerver-tanúsítvány (DNS:localhost, IP:127.0.0.1) és kliens-tanúsítvány `URI:spiffe://riftseal.test/workload/wl-test-1` SAN-nal és `clientAuth` EKU-val. Node `https.createServer({ requestCert: true, rejectUnauthorized: true })` mellett, v20.20.2-n és v24.12.0-n azonosan:
  - kliens-tanúsítvánnyal: `200`, `authorized: true`, `subjectaltname: "URI:spiffe://riftseal.test/workload/wl-test-1"`;
  - nélküle: `ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED` (a kérés el sem jut a kezelőig).
- **Ami kell a 7-hez és a CONF-153-hoz:**
  - egyszer előállított teszt-CA és két tanúsítvány a `conformance/keys/` mintájára (TEST ONLY). Node-ban nincs X.509-előállító API, ezért vagy az OpenSSL CLI egyszer, vagy a saját DER-íróval (`der-write.js`) készülnek;
  - a stubban a SAN → workload-azonosító leképezés;
  - a CONF-153 negatív esete a TLS-szinten elutasított kapcsolat: nincs alkalmazás-szintű válasz, ezért jti és lease sem keletkezik. Ha a teszt alkalmazás-szintű strukturált elutasítást vár, akkor `rejectUnauthorized: false` és kézi ellenőrzés kell. A MIP ezt nem dönti el.

## 5. Riftlock és a TPM

**Absztrakt felület** (PROTO-19, PROTO-9, PROTO-44, OBJ-26 szerint):
- `nvIncrement(counter)`, `nvExtend(chain, data32)`, `nvCertify(index, qualifyingData) → {attest, signature}`, `nvReadPublic(index) → {publicArea, name}`;
- `storeRoot(records)`: RFC 6962 Merkle a levelekből, az arany vektor a CONF-564 és -615;
- `append(record, writerEpoch, lease)` (CAS az epochra, OBJ-26 kötés-egyszeriség);
- `head() → (C, store_root, writer_epoch, E)`.

**A store-komponensű 100 teszt** (egyenkénti olvasás):
- **80 fedhető soft backenddel**: a számláló és a fejlánc szoftveres szimulációja, attesztáció nélkül. Ide tartoznak az anti-rollback és a mentés-visszaállítás, a lease / epoch / replika és a T29 partíció, a `store_root` és a konzisztencia, a crash-feloldás (498, 563, 663, 775, 782), az előd-import, a DB-cél kötés-felszabadítás, a 662-es fejlánc-vektor, a 709 split-brain.
- **20 kér valódi TPM-szemantikát**: 496, 527, 658, 659, 660, 677, 679, 680, 681, 682, 683, 684, 685, 686, 692, 693, 694, 707, 708, 714 (NV-attribútumok és Name, TPMS_ATTEST `extraData` / `qualifiedSigner`, EK / AK, MakeCredential, ECDAA, clockInfo, TPM2_Clear).
- **Korlát:** a soft backend fejei szoftverkulccsal aláírtak, ezt a CONF-661 maga utasítja el. A soft backend pozitív útjai tehát csak egy kibocsátói teszt-módban futnak, és a PROTO-19 megfelelést nem bizonyítják; a 661 negatívként épp a soft fejjel fut.
- **A 20 TPM-teszt swtpm-mel futtatható** (valódi TPM 2.0 parancskészlet szoftverben; az EK-tanúsítvány a policy `tpm_vendor_roots`-ában rögzített teszt-gyökérhez). A 679 („szoftveres, EK-tanúsítvány nélküli TPM”) swtpm mellett is negatív eset marad.

**Elérhetőség** (mérve 2026-11-12T20:53Z; telepítés nincs):

| | Homebrew (helyi, 7.0.10) | Ubuntu 26.04 „resolute” (az `ubuntu-latest` mostani képe) |
|---|---|---|
| swtpm | `swtpm: stable 0.10.2`, BSD-3-Clause, nincs telepítve | `0.10.1+ds-1ubuntu3` (misc), packages.ubuntu.com |
| tpm2-tools | nincs formula („No available formula”; `tpm2-tss` sincs) | `5.7-1build1` (universe) |
| a runner-képen előtelepítve | — | nincs: az `actions/runner-images` Ubuntu2604-Readme (Image Version 20261101.186.1) nem említ TPM-et; CI-ben `apt-get install swtpm` kell |

Az `apt-cache policy` helyben nem futtatható (macOS); a fenti verziók a packages.ubuntu.com keresőjéből valók.

**A TPM2 parancs-marshaller mérete (becslés, nem mérés):**
- a négy parancs (NV_Increment, NV_Extend, NV_Certify, NV_ReadPublic) fejléce, handle-jei és jelszavas munkamenet-területe (TPM_RS_PW);
- a TPM2B / TPMT szerkezetek;
- a TPMS_ATTEST és a TPMS_NV_CERTIFY_INFO, illetve TPMS_NV_DIGEST_CERTIFY_INFO értelmezése;
- az swtpm TCP-csatornája (parancs- és vezérlőport).

Ez függőség nélkül kb. 300–450 sor JS, és ugyanennyi a Python-paritáshoz. A Part 3 v185 táblái alapján, a PDF-et nem töltöttem le és nem számoltam. A parancskódokat emlékezetből nem írom ide; a Part 2 táblájából kell venni.

## 6. Javasolt P2a / P2b bontás (becslés a mérésből)

**P2a — kibocsátó- és végrehajtó-stub, soft Riftlock, TPM nélkül:**
- **Fájlok** (kb. 18–24): `src/issuer/` (Permit-kiadás, aktiválás, visszavonás, ellenjegyzés, regiszter / pillanatkép, kanári, COMMITTED-nyilvántartás, policy-betöltő a SEAL-30 tiltólistával, https + mTLS); `src/executor/` (lezárás, aktiválási bizonyíték, receipt-mag, a build.js-ből paraméterezve); `src/riftlock/` (felület, soft backend, `store_root`, fejlánc-szimuláció); teszt-CA a `conformance/keys/` alá.
- **Tesztek** (a 698-ból): issuer 90 (75 stub + 15 soft-tár), store 80 (soft). A consumption point és az integration T3-esetei részben (lent). Ez együtt kb. 170–200 CONF-teszt.
- **Mérendő T-sorok** (a 698 teszt T-oszlopából, mérve):
  - T3: 80 teszt (issuer 24, store 17, consumption point 19, integration 16, verifier 4);
  - T16: 9 (issuer 3, integration 3, verifier 2, consumption point 1);
  - T28: 7 (issuer 6, consumption point 1);
  - T29: 19 (mind store; a soft backend fedi);
  - T30: 2 (153, 320; issuer).

  A T3 consumption-point és integration része (35) adapter-függő is lehet; a P2a ezek közül csak az executor-stubbal futtathatókat viheti.
- **Előfeltétel a MIP-ben:**
  1. 2.1-sor a consume-rekordnak / tár-levélnek;
  2. a Permit-kérés és az aktiválás hálózati alakja (végpont, kódolás);
  3. a workload-identitás alakja és a CONF-153 elvárt alakja (TLS- vagy alkalmazás-szintű elutasítás);
  4. a SEAL-30 „rekurzív” és „külső entity-forrás” tilalmának szintaktikus pontosítása.

**P2b — TPM-backend:**
- **Fájlok** (kb. 5–7): `src/riftlock/tpm/` (marshaller, swtpm-szállítás, TPMS_ATTEST-értelmezés, NV-attribútum és Name), teszt-EK-gyökér a policy `tpm_vendor_roots`-ához, CI-lépés (`apt-get install swtpm tpm2-tools`).
- **Tesztek:** a 20 TPM-szemantikájú store-teszt, és a soft backend pozitív útjai valódi attesztációval (a PROTO-19 megfelelés csak itt bizonyítható).
- **Kockázat:** a swtpm a macOS-en Homebrew-ból, a CI-ben apt-ből jön; a verziók eltérnek (0.10.2 és 0.10.1).

**Ami nem P2:** a 23 GitHub-függő issuer-teszt (P3, git-adapterek); a hosztolt kibocsátó és a második horgony (P10).

## Nyitott kérdések (mérésből, döntés nélkül)

1. A cedar-wasm (4,5 MB wasm, Apache-2.0, Node 20-on fut) vagy saját részhalmaz-kiértékelő? A P1 függőség nélküli; a terv „saját AST nincs” mondata a Cedar-referenciára mutat.
2. A soft backend teszt-módja (szoftveres fej elfogadása) megengedett-e conformance-futásban, vagy csak fejlesztői módban?
3. A workload-identitás SAN-típusa (URI / SPIFFE vagy DNS) és a CONF-153 elutasításának szintje.
