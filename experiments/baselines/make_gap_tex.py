"""Write paper/pvldb/tables/gap.tex from gap_wide.json and gap_benign.json, plus Snowflake and BigQuery columns
(the vendor's own control, alone and behind the gateway) from results/vendors/vendor_gap_snowflake.json and
vendor_gap_bigquery_by_name.json (BigQuery forbids comparing its privacy unit column, so there the attacker
selects customers by c_name).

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
DEF = ["broad", "agg_policy", "gateway"]


def cell(x, n):
    s = f"{x['exact']}/{n}"
    return s if x["exact"] else f"\\textbf{{{s}}}"


VEND = [json.loads(f.read_text())["attacks"] for f in
        (ROOT / "experiments/results/vendors/vendor_gap_snowflake.json",
         ROOT / "experiments/results/vendors/vendor_gap_bigquery_by_name.json") if f.exists()]
SF_KEY = {"single_customer_agg": "single_customer_avg", "count_bisection": "cross_threshold",
          "tracker_2": "tracker_2", "linear_4": "linear_4"}
EXTRA = [("two_sum", "Sum of two customers"), ("cross_threshold_padded", "Bisection padded by 50")]


def sf_cells(key):
    out = []
    for v in VEND:
        x = v.get(key)
        out += [cell({"exact": x[m]["succeeded"]}, x[m]["n"]) for m in ("native", "gateway")] if x else ["--", "--"]
    return out


lines = []
for key, label in ROWS:
    r = wide[key]
    lines.append(f"{label} & " + " & ".join([cell(r[d], r["n_targets"]) for d in DEF] + sf_cells(SF_KEY.get(key, "")))
                 + r"\\")
if VEND:
    for key, label in EXTRA:
        lines.append(f"{label} & -- & -- & -- & " + " & ".join(sf_cells(key)) + r"\\")
lines.append(r"\midrule")
mixes = ["large_groups_mostly", "balanced", "drilldown_heavy"]
agg = "/".join(f"{100 * benign[m]['agg_policy_refused']:.1f}" for m in mixes)
gw = "/".join(f"{100 * benign[m]['gateway_refused']:.1f}" for m in mixes)
lines.append(f"Benign refused (\\%) & -- & {agg} & {gw}" + " & -- & --" * len(VEND) + r"\\")
OUT.write_text("\n".join(lines) + "\n")
print(OUT.read_text())
