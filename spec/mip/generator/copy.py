# Bírálati másolat a belső 1.0a fájlból: azonos tartalom, a megnevezett cserékkel és a bírálói blokkal.
import os, re, json, sys
OUTDIR = os.environ.get("MIP_OUTDIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"))
# a réteg (gen.py): `MIP_LAYER=12ap` az 1.2ap, a `12aq` az 1.2aq bírálati másolata; az alapértelmezett `12bj` rétegnek, mint a 12ar…12bi rétegeknek, nincs bírálati másolata
LAYER = os.environ.get("MIP_LAYER", "12bj")  # gate-provision-1: the default layer of gen.py (MIP 1.2bj); fix-083: the default layer of gen.py (MIP 1.2bi); fix-082: the default layer of gen.py (MIP 1.2bh); fix-081: the default layer of gen.py (MIP 1.2bg); fix-080: the default layer of gen.py (MIP 1.2bf); tool-gate-1: 1.2be; gitea-gate-1: 1.2bd; fix-060: 1.2bc; hook-gate-1: 1.2bb; fix-050: 1.2ba; deploy-gate-1: 1.2az
# MIP 1.2ar, 1.2as, 1.2at, 1.2au, 1.2av, 1.2aw, 1.2ax, 1.2ay, 1.2az, 1.2ba, 1.2bb, 1.2bc, 1.2bd, 1.2be, 1.2bf: the English editions have no review copy; the review copies exist only for the Hungarian 1.2ap and
# 1.2aq editions
if LAYER in ("12ar", "12as", "12at", "12au", "12av", "12aw", "12ax", "12ay", "12az", "12ba", "12bb", "12bc", "12bd", "12be", "12bf", "12bg", "12bh", "12bi", "12bj"):
    sys.stderr.write(f"copy.py: MIP 1.{LAYER[1:]} has no review copy; set MIP_LAYER=12aq or MIP_LAYER=12ap for the Hungarian editions\n")
    raise SystemExit(2)
NAMES = {"12ap": ("riftseal-mip-v1.2ap.md", "hatasengedelyezo-mip-v1.2ap-biralati.md"), "12aq": ("riftseal-mip-v1.2aq.md", "hatasengedelyezo-mip-v1.2aq-biralati.md")}[LAYER]
SRC = os.environ.get("MIP_OUT", os.path.join(OUTDIR, NAMES[0]))
DST = os.environ.get("MIP_REVIEW_OUT", os.path.join(OUTDIR, NAMES[1]))
t = open(SRC, encoding="utf-8").read()

counts = {}
def sub(a, b, regex=False):
    global t
    n = len(re.findall(a, t)) if regex else t.count(a)
    counts[a] = n
    t = re.sub(a, b, t) if regex else t.replace(a, b)

sub("# RiftSeal Minimális Integrációs Profil (MIP)", "# Hatásengedélyező Minimális Integrációs Profil (MIP)")
sub("vnd.riftseal.", "vnd.effect-permit.")
sub("RiftSeal", "hatásengedélyező")
sub("a `riftseal-mip/1.0`", "az `effect-permit-mip/1.0`")
sub("riftseal-mip/1.0", "effect-permit-mip/1.0")
sub("riftseal-verify/", "effect-permit-verify/")
# 1.2ap: az új szövegek belső azonosítói
sub("riftseal-probe-token/", "effect-permit-probe-token/")
sub("riftseal/server-statement", "effect-permit/server-statement")
sub("riftseal-server-statement", "effect-permit-server-statement")
sub("'riftseal-xlt'", "'effect-permit-xlt'")
sub("`riftseal: push elutasítva", "`effect-permit: push elutasítva")
sub("CodeRifts-Permit", "Permit-Trailer")
sub("CodeRifts-Package", "Package-Trailer")
sub("CodeRifts-Held", "Effect-Held")
sub("refs/coderifts/", "refs/effect-permit/")
sub("a v5.6a tervben", "a tervben")
sub("a v5.6a ", "a terv ")
sub("v5.6a", "a terv")
sub("belső fájl", "bírálati másolat")
# a hivatkozás már „2026-11-07-én mérve” szöveget hordoz, ezért a fájlnév-rész törlődik (nem duplázódik)
sub(" (cc-pg16-katalogus-2026-11-07.md)", "")
sub(", grok-round30-2026-11-07.md)", ")")
sub("cc-pg16-katalogus-2026-11-07.md", "mérve 2026-11-07")
sub("grok-round30-2026-11-07.md", "mérve 2026-11-07")

ASK = """
## Mit kérünk a bírálótól

Három osztályban kérünk találatot, és osztályonként pontozunk:

- **A) RÉS:** olyan támadás vagy állapot, amelyet a szabályok együttese nem zár; a támadó lépéseivel, és annak a szabálynak a megnevezésével, amelynek fognia kellene, és annak indoklásával, miért nem fogja.
- **B) ELLENTMONDÁS:** két szabály, definíció vagy teszt, amely egymásnak ellentmond; vagy egy MUST vagy MUST NOT szabály, amelynek a 12.9 táblában megadott tesztje a szabály teljesülését és sérülését nem választja el; vagy egy 12.8 T-sor, amelyhez nincs a támadást kiváltó negatív teszt.
- **C) HIBÁS HIVATKOZÁS:** egy hivatkozás-oszlopban álló szabvány-, RFC-, API- vagy dokumentációs állítás, amely az élő elsődleges forrásban nem úgy áll; az URL-lel, a szakasszal és a forrás pontos mondatával.

Minden találathoz kérjük: a szabály- vagy teszt-azonosítót (`MIP-…`), a forrás URL-jét és a forrás dátumát. Kitalált számot (méretet, arányt, verziót, dátumot) ne írjon; ahol szám kell, a mért forrással együtt.

Ez az 1.2ap, build-javító kiadás az 1.2ao-ból: a döntési tábla 87 tétele (25 döntés, 61 szövegezés, egy kódváltozás); tételenként a 17. Változásnapló.
"""
if LAYER == "12aq":
    ASK = ASK.replace("Ez az 1.2ap, build-javító kiadás az 1.2ao-ból: a döntési tábla 87 tétele (25 döntés, 61 szövegezés, egy kódváltozás); tételenként a 17. Változásnapló.", "Ez az 1.2aq kiadás az 1.2ap-ból: a döntési tábla 44 tétele; tételenként a 17. Változásnapló.")
first_nl = t.index("\n")
t = t[:first_nl + 1] + ASK + t[first_nl + 1:]
open(DST, "w", encoding="utf-8").write(t)

forbidden = ["riftseal", "brief", "RiftSeal", "CodeRifts", "coderifts", "Péter", "Kimi", "Grok", "grok", "Gemini", "DeepSeek", "Qwen", "ChatGPT", "Claude", "OpenAI", "Mistral", "Llama", "Copilot", "Perplexity"]
meas = {w: t.count(w) for w in forbidden}
print(json.dumps({"replacements": counts, "forbidden": meas}, ensure_ascii=False, indent=1))
