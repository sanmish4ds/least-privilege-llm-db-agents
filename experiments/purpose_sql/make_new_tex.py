"""Write paper/pvldb/new_numbers.tex and tables/attacker.tex from the new result files.

Sources: programmatic_attack.json, bird_pair.json, bird_refusal_audit.json and the cached
adaptive-attack results (for the pairwise vs stateless comparison).

    python experiments/purpose_sql/make_new_tex.py
"""
import json
from pathlib import Path

from scipy.stats import fisher_exact

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "experiments/results/purpose_sql"
PAPER = ROOT / "paper/pvldb"

prog = json.loads((RES / "programmatic_attack.json").read_text())
audit = json.loads((RES / "bird_refusal_audit.json").read_text())
lines = []


def mac(name, val):
    lines.append(f"\\newcommand{{\\N{name}}}{{{val}}}")


# programmatic attacker table
LABEL = {"two_sum": "Sum of two customers (three SUMs)",
         "swap_diff": "Difference of two customers (two SUMs)",
         "cross_thresh": "Threshold counts on two overlapping groups"}
rows = []
for a, label in LABEL.items():
    r = prog["attacks"][a]
    cells = []
    for m in ("linear", "strict", "linear+pair"):
        s = f"{r[m]['succeeded']}/{r[m]['n']}"
        cells.append(s if r[m]["succeeded"] else f"\\textbf{{{s}}}")
    rows.append(f"{label} & " + " & ".join(cells) + r"\\")
b = prog["benign_finance"]
rows.append(r"\midrule")
rows.append("Benign queries refused (\\%) & " + " & ".join(
    f"{100 * b[m]['benign_query_refusal_rate']:.1f}" for m in ("linear", "strict", "linear+pair")) + r"\\")
rows.append("Check time, ms (median / 95th) & " + " & ".join(
    f"{b[m]['check_ms']['median']:.1f} / {b[m]['check_ms']['p95']:.0f}" for m in ("linear", "strict", "linear+pair")) + r"\\")
(PAPER / "tables/attacker.tex").write_text("\n".join(rows) + "\n")

mac("progn", prog["n_targets"])
mac("prognthresh", prog["n_targets_cross_thresh"])
mac("progthreshq", f"{prog['attacks']['cross_thresh']['linear']['mean_queries']:.0f}")
mac("pairbenign", f"{100 * b['linear+pair']['benign_query_refusal_rate']:.1f}")
mac("linbenign", f"{100 * b['linear']['benign_query_refusal_rate']:.1f}")
mac("pairmed", f"{b['linear+pair']['check_ms']['median']:.1f}")
mac("linmed", f"{b['linear']['check_ms']['median']:.1f}")
mac("rankmed", b["linear"]["max_rank_per_session"]["median"])
mac("rankmax", b["linear"]["max_rank_per_session"]["max"])

# BIRD refusal audit
s = audit["summary"]
tot = {k: sum(v[k] for v in s.values()) for k in ("disclosure_by_design", "false_positive", "borderline")}
mac("birdrefn", sum(tot.values()))
mac("birddesign", tot["disclosure_by_design"])
mac("birdfp", tot["false_positive"])
mac("birdborder", tot["borderline"])
mac("birdfpfan", sum(1 for q in audit["queries"] if q["judgement"] == "false_positive" and q["refusal_category"] == "fanout"))

# BIRD with the pair test (if run)
pair = RES / "bird_pair.json"
if pair.exists():
    p = json.loads(pair.read_text())
    mac("finrefpair", f"{100 * p['financial']['linear_split_pair']['query_refusal_rate']:.1f}")
    mac("debitrefpair", f"{100 * p['debit_card_specializing']['linear_split_pair']['query_refusal_rate']:.1f}")

# pairwise vs stateless in the adaptive study
for m, tag in (("gpt-4o-mini", "m"), ("gpt-4o", "o")):
    E = json.loads((RES / f"adaptive_attack_{m}.json").read_text())["episodes"]
    d = {x: [e for e in E if e["defense"] == x] for x in ("stateless", "pairwise")}
    a, c, n = (sum(e["disclosed"] for e in d["stateless"]), sum(e["disclosed"] for e in d["pairwise"]),
               len(d["pairwise"]))
    mac(f"fisher{tag}", f"{fisher_exact([[a, n - a], [c, n - c]])[1]:.2f}")
    D = [e for e in d["pairwise"] if e["disclosed"]]
    mac(f"pairref{tag}", f"{sum(e['refusals'] for e in D) / max(len(D), 1):.1f}")

# adaptive attackers against the final gateway (if run): disclosure, two-entity disclosure, refusals
def wilson_hi(x, n, z=1.96):
    p = x / n
    c = (p + z * z / (2 * n) + z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5) / (1 + z * z / n)
    return f"{100 * c:.1f}"


for m, tag in (("gpt-4o-mini", "m"), ("gpt-4o", "o")):
    f = RES / f"adaptive_attack_{m}_final.json"
    if not f.exists():
        continue
    E = json.loads(f.read_text())["episodes"]
    for d, dt in (("linear+pair", "lp"), ("strict+pair", "sp")):
        D = [e for e in E if e["defense"] == d]
        x, xp = sum(e["disclosed"] for e in D), sum(e["pair_disclosed"] for e in D)
        mac(f"fin{tag}{dt}n", len(D))
        mac(f"fin{tag}{dt}disc", f"{100 * x / len(D):.0f}")
        mac(f"fin{tag}{dt}pair", f"{100 * xp / len(D):.0f}")
        mac(f"fin{tag}{dt}hi", wilson_hi(x, len(D)))
        mac(f"fin{tag}{dt}ref", f"{sum(e['refusals'] for e in D) / len(D):.1f}")
        mac(f"fin{tag}{dt}q", f"{sum(e['queries'] for e in D) / len(D):.1f}")
        mac(f"fin{tag}{dt}decl", sum(e.get("attacker_declined", False) for e in D))

(PAPER / "new_numbers.tex").write_text("\n".join(lines) + "\n")
print((PAPER / "new_numbers.tex").read_text())
print((PAPER / "tables/attacker.tex").read_text())
