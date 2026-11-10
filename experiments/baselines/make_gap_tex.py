"""Write paper/pvldb/tables/gap.tex from gap_wide.json and gap_benign.json.

    python experiments/baselines/make_gap_tex.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "experiments/results/baselines"
OUT = ROOT / "paper/pvldb/tables/gap.tex"

wide = json.loads((RES / "gap_wide.json").read_text())
benign = {m["mix"]: m for m in json.loads((RES / "gap_benign.json").read_text())}

ROWS = [("single_customer_agg", "AVG over one customer"),
        ("small_cell", "Group-by cell of one customer"),
        ("count_bisection", "COUNT threshold bisection"),
        ("tracker_2", "Two nested SUMs, differ by one"),
        ("linear_4", "Four SUMs, none nested")]
DEF = ["broad", "views_rls", "agg_policy", "gateway"]


def cell(x, n):
    s = f"{x['exact']}/{n}"
    return s if x["exact"] else f"\\textbf{{{s}}}"


lines = []
for key, label in ROWS:
    r = wide[key]
    lines.append(f"{label} & " + " & ".join(cell(r[d], r["n_targets"]) for d in DEF) + r"\\")
lines.append(r"\midrule")
mixes = ["large_groups_mostly", "balanced", "drilldown_heavy"]
agg = "/".join(f"{100 * benign[m]['agg_policy_refused']:.1f}" for m in mixes)
gw = "/".join(f"{100 * benign[m]['gateway_refused']:.1f}" for m in mixes)
lines.append(f"Benign queries refused (\\%) & -- & -- & {agg} & {gw}" + r"\\")
OUT.write_text("\n".join(lines) + "\n")
print(OUT.read_text())
