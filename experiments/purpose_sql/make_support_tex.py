"""Write paper/pvldb/support_numbers.tex and tables/support.tex from support_audit.json.

    python experiments/purpose_sql/make_support_tex.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
res = json.loads((ROOT / "experiments/results/purpose_sql/support_audit.json").read_text())
PAPER = ROOT / "paper/pvldb"
WORD = {"3": "three", "4": "four", "5": "five"}
lines, rows = [], []


def mac(name, val):
    lines.append(f"\\newcommand{{\\N{name}}}{{{val}}}")


def cell(r):
    s = f"{r['succeeded']}/{r['n']}"
    return s if r["succeeded"] else f"\\textbf{{{s}}}"


for k, out in res["by_k"].items():
    a, b = out["attacks"], out["benign_finance"]
    att = " & ".join(f"{cell(a[m]['linear+pair'])} / {cell(a[m]['linear+support'])}" for m in ("2_sum", "3_sum", "4_sum"))
    ref = " / ".join(f"{100 * b[x]['benign_query_refusal_rate']:.1f}" for x in ("linear+pair", "linear+support"))
    t = b["linear+support"]["check_ms"]
    rows.append(f"{k} & {att} & {ref} & {t['median']:.1f} / {t['p95']:.0f}\\\\")
    w = WORD[k]
    for x, tag in (("linear", "lin"), ("linear+pair", "pair"), ("linear+support", "comb")):
        mac(f"sup{w}{tag}ref", f"{100 * b[x]['benign_query_refusal_rate']:.1f}")
        mac(f"sup{w}{tag}med", f"{b[x]['check_ms']['median']:.1f}")
        mac(f"sup{w}{tag}p", f"{b[x]['check_ms']['p95']:.0f}")
mac("supn", res["n_targets"])
(PAPER / "tables/support.tex").write_text("\n".join(rows) + "\n")
(PAPER / "support_numbers.tex").write_text("\n".join(lines) + "\n")
print("\n".join(rows)); print("\n".join(lines))
