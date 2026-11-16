"""Write paper/pvldb/vendor_numbers.tex from results/vendors/vendor_gap_<run>.json.

Runs: snowflake; bigquery (attacker selects customers by key, which BigQuery's privacy unit column
forbids comparing); bigquery_by_name (attacker selects them by c_name). Macro names drop the underscore.

    python experiments/vendors/make_vendor_tex.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "experiments/results/vendors"
PAPER = ROOT / "paper/pvldb"
VENDORS = {"snowflake": "Snowflake", "bigquery": "BigQuery", "bigquery_by_name": "BigQuery"}
LABEL = {"single_customer_avg": "AVG over one customer",
         "tracker_2": "Two nested SUMs, differ by one",
         "linear_4": "Four SUMs, none nested",
         "two_sum": "Sum of two customers (three SUMs)",
         "cross_threshold": "COUNT threshold bisection",
         "cross_threshold_padded": "Bisection padded with 50 customers"}

runs = {v: json.loads((RES / f"vendor_gap_{v}.json").read_text()) for v in VENDORS
        if (RES / f"vendor_gap_{v}.json").exists()}
lines = []


def mac(name, val):
    lines.append(f"\\newcommand{{\\N{name}}}{{{val}}}")


for v, d in runs.items():
    A, v = d["attacks"], v.replace("_", "")
    mac(f"{v}n", d["n_targets"])
    mac(f"{v}nthresh", d["n_thresh"])
    mac(f"{v}k", d["k"])
    bypass = [a for a in A if A[a]["native"]["succeeded"]]
    mac(f"{v}bypass", len(bypass))
    mac(f"{v}gatewins", sum(A[a]["gateway"]["succeeded"] for a in A))
    mac(f"{v}gateq", sum(A[a]["gateway"]["queries"] for a in A))
    mac(f"{v}nativeq", sum(A[a]["native"]["queries"] for a in A))
    mac(f"{v}nativeref", sum(A[a]["native"]["refused"] for a in A))
(PAPER / "vendor_numbers.tex").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
