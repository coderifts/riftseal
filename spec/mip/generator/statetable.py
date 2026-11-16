# The MIP-OBJ-45 transition–code table of the Hungarian layers (MIP 1.2ap fix, 1.2ap and 1.2aq). Since 1.2as the reference
# implementation src/issuer/state-table.js carries the English condition texts of the 1.2ar/1.2as table, so the Hungarian table
# of 1.2ap/1.2aq is generated from a frozen copy of the file as it was at 1.2ar (frozen/state-table-1.2aq.js, byte-identical to
# src/issuer/state-table.js at commit 998c003); only this keeps the 1.2ap and 1.2aq reproduction byte-identical. The JS file
# holds one object literal per row ({ id, machine, from, event, to, allowed, code, rules }); the parser accepts only that form
# and asserts the row count. test/state-machine.test.js measures the frozen copy against the 1.2ap table and TRANSITIONS of
# src/ against the 1.2as table (identity).
import os
import re

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "state-table-1.2aq.js")
STR = r"'([^'\\]*)'"
ROW = re.compile(r"^\s*\{ id: " + STR + r", machine: " + STR + r", from: " + STR + r", event: " + STR + r", to: (?:" + STR + r"|null), allowed: (true|false), code: (?:" + STR + r"|null), rules: \[([^\]]*)\] \},$")
MACHINE = {"package": "csomag (MIP-OBJ-33)", "binding": "kötés (MIP-PROTO-13)", "record": "fogyasztási rekord (MIP-OBJ-26, MIP-OBJ-34)"}
EXPECTED_ROWS = 24


def transitions(path=SRC):
    """A `TRANSITIONS` sorai dict-ként, a forrás sorrendjében."""
    s = open(path, encoding="utf-8").read()
    body = s[s.index("export const TRANSITIONS = Object.freeze(["):s.index("]);", s.index("export const TRANSITIONS"))]
    rows = []
    for line in body.split("\n")[1:]:
        if not line.strip() or line.strip().startswith("//"):
            continue
        m = ROW.match(line)
        assert m, f"state-table.js: nem várt sor: {line[:80]}"
        rid, machine, frm, event, to, allowed, code, rules = m.groups()
        rows.append({"id": rid, "machine": machine, "from": frm, "event": event, "to": to, "allowed": allowed == "true", "code": code,
                     "rules": re.findall(STR, rules)})
    assert len(rows) == EXPECTED_ROWS, f"a TRANSITIONS sorainak száma {len(rows)}, nem {EXPECTED_ROWS}"
    return rows


def esc(t):
    return t.replace("|", "\\|")


def table_lines():
    """A MIP-OBJ-45 táblája Markdown-sorokként."""
    L = [f"**MIP-OBJ-45 átmenet–kód tábla** (normatív; {EXPECTED_ROWS} átmenet: állapot → állapot, feltétel, kód; a kibocsátó állapottáblájából generálva, a kód tesztje ehhez a táblához mér)", "",
         "| Azonosító | Gép | Állapot | Feltétel (esemény) | Új állapot | Megengedett | Kód | Szabályok |", "|---|---|---|---|---|---|---|---|"]
    for r in transitions():
        L.append(f"| {r['id']} | {MACHINE[r['machine']]} | {esc(r['from'])} | {esc(r['event'])} | {esc(r['to']) if r['to'] else '—'} | {'igen' if r['allowed'] else 'nem'} | {('`' + r['code'] + '`') if r['code'] else '—'} | {', '.join(r['rules'])} |")
    L.append("")
    return L
