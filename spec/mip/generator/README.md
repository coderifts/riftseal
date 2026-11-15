# MIP-generátor

Ebből a könyvtárból áll elő a MIP belső fájlja (`spec/mip/riftseal-mip-v1.2ap.md`) és a bírálati másolata (`spec/mip/review/hatasengedelyezo-mip-v1.2ap-biralati.md`). Az előző kiadások (1.2ai, 1.2aj, 1.2ak, 1.2al, 1.2am, 1.2an, 1.2ao) fájljai a `spec/mip/` alatt maradnak; a generátor korábbi állapota a git-történetben él (1.2ai: `a085d1e`, 1.2aj: `7f7a8d8`, 1.2ak: `5f45065`, 1.2al: `2e1d5d4`, 1.2am: `1d0002d`, 1.2an: `8bc8813`, 1.2ao: `48c22db`).

## Fájlok

- `gen.py`: a MIP-fájl generátora; a `rules.py`, a `tests.py` és az `annex12ah.py` alapján írja ki a teljes fájlt.
- `rules.py`: a szabályok területenként, és a DEF-tételek.
- `tests.py`: a conformance-tesztek. Az átvett EMILIA-eseteket az `imported.json`-ból olvassa.
- `annex12ah.py`: a szabálytáblák után beszúrt normatív táblák (2.1, 2.2, 2.3, 4.1, 5.1). A `golden12ad.json`-t olvassa.
- `rulesio.py`: a `rules.py` determinisztikus be- és visszaírása (a módosító szkriptek használják).
- `changes12ap.py`: az 1.2ao → 1.2ap változásnapló (17. szakasz), a szakaszvégi megjegyzések, a teszt-komponens kivételek és a `pending` tesztek.
- `copy.py`: a bírálati másolat a belső fájlból, a név-súroló cserékkel és a tiltott szavak mérésével.
- `components.json`: a 12.9 „Komponens” oszlopa, MUST és MUST NOT szabályonként (a P1-leltár szabály→komponens besorolása, 1.2aj óta). A `gen.py` ellenőrzi, hogy minden MUST/MUST NOT szabálynak pontosan egy bejegyzése van.

## Futtatás

```
cd spec/mip/generator
python3 gen.py     # → out/riftseal-mip-v1.2ap.md és out/stats.json
python3 copy.py    # → out/hatasengedelyezo-mip-v1.2ap-biralati.md (stdout: cserék és tiltott-szó mérés)
```

A kimeneti könyvtár alapból `out/` (gitignore-olt). A környezeti változók felülírják:

| változó | jelentés |
| --- | --- |
| `MIP_OUTDIR` | a kimeneti könyvtár |
| `MIP_OUT` | a belső fájl útja (a `copy.py` is ezt olvassa) |
| `MIP_STATS` | a `stats.json` útja |
| `MIP_REVIEW_OUT` | a bírálati másolat útja |

Külső függőség nincs: Python 3 és a standard könyvtár.

## A reprodukálás szabálya

- Minden MIP-kiadás előtt a generátor a változatlan adatból bájtra reprodukálja az előző kiadást. A kimenet sha256-ja egyezzen a közzétett fájléval, a `cmp` is egyezzen. Csak ezután módosítható az adat. (Terv, 13.4 (14).)
- A jelenlegi elvárt értékek:
  - `out/riftseal-mip-v1.2ap.md`: `3b8e8c2a8da8b75e736ff9d364802c7db746822141f88ce72f032e19e4ec2bfc`;
  - `out/hatasengedelyezo-mip-v1.2ap-biralati.md`: `0f9135518a719d054432420ece9511e0369c69a565eb5530a9b78911d16935e6`.
  - Az 1.2ao (`0454f512…1dd5`, `98c3dc8f…453a`) a `48c22db` generátor-állapotából reprodukálható.
- A közzétett fájlt nem a generátor írja felül. A kimenet az `out/`-ba megy, és a `spec/mip/` példánya csak az egyezés után cserélhető.
- A fagyasztás után minden változás build-javító kiadás (1. út): verziózott javítás, konzisztencia-menet, panel nélkül (terv, Fagyasztás).
