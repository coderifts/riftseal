# rules.py betöltése és determinisztikus visszaírása (a tartalom változatlan marad).
import importlib, os, sys
BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

HEADER = ("# Szabályok területenként: (kulcsszó, mondat, hivatkozás, [teszt-kulcsok], fogyasztási pont, előfeltétel)\n"
          "# fogyasztási pont: hook | app | exec | adapter | —   előfeltétel: atomic_on_write | read_only | none | bármely | —\n"
          "# A fájlt a 1.1-kör óta a rulesio.py írja vissza; kézi szerkesztés helyett a patch-szkriptek módosítják.\n")

def load():
    import rules
    importlib.reload(rules)
    R = {a: [list(x) for x in rs] for a, rs in rules.R.items()}
    D = [list(x) for x in rules.DEF]
    return R, D

def dump(R, D, path=os.path.join(BASE, "rules.py")):
    L = [HEADER, "R = {}\n"]
    for a, rs in R.items():
        L.append(f"\nR[{a!r}] = [\n")
        for kw, text, ref, tk, cp, pre in rs:
            L.append(f" ({kw!r}, {text!r}, {ref!r}, {list(tk)!r}, {cp!r}, {pre!r}),\n")
        L.append("]\n")
    L.append("\nDEF = [\n")
    for txt, ref in D:
        L.append(f" ({txt!r}, {ref!r}),\n")
    L.append("]\n")
    open(path, "w", encoding="utf-8").write("".join(L))

if __name__ == "__main__":
    R, D = load()
    snap = (repr(R), repr(D))
    dump(R, D)
    R2, D2 = load()
    assert (repr(R2), repr(D2)) == snap
    print("round-trip OK:", sum(len(v) for v in R.values()), "szabály,", len(D), "DEF")
