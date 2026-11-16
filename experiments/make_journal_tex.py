"""Write the journal version's generated files in paper/cose/ from result files.

  journal_numbers.tex  macros \\J... for the vendor sweep, the long session, the gpt-5-mini attacker and BIRD agent
  tab_gap.tex          rows of Table gap: PostgreSQL columns from paper/pvldb/tables/gap.tex, vendor columns
                       from the 100-target runs at k = 3
  tab_vendor_k.tex     rows of the vendor sweep table (k = 3, 5, 10)

Each source is optional; missing ones are skipped.

    python experiments/make_journal_tex.py
"""
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "experiments/results"
OUT = ROOT / "paper/cose"
lines = []


def mac(name, val):
    lines.append(f"\\newcommand{{\\J{name}}}{{{val}}}")


def cell(v, bold_zero=True):
    s = f"{v['succeeded']}/{v['n']}"
    return f"\\textbf{{{s}}}" if bold_zero and v["succeeded"] == 0 else s


def wilson_hi(k, n, z=1.96):
    if n == 0:
        return 0.0
    p = k / n
    d = 1 + z * z / n
    return min(1.0, (p + z * z / (2 * n)) / d + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d)


# ---------------------------------------------------------------- vendor sweep
V = RES / "vendors"
runs = {(v, k): V / f"vendor_gap_{f}_k{k}_n100.json" for v, f in (("sf", "snowflake"), ("bq", "bigquery_by_name"))
        for k in (3, 5, 10)}
if all(p.exists() for p in runs.values()):
    R = {key: json.loads(p.read_text())["attacks"] for key, p in runs.items()}
    order = [("single_customer_avg", "AVG over one customer"), ("cross_threshold", "COUNT threshold bisection"),
             ("tracker_2", "Two nested SUMs, differ by one"), ("linear_4", "Four SUMs, none nested"),
             ("two_sum", "Sum of two customers"), ("cross_threshold_padded", "Bisection padded by 50")]
    # Table gap: PostgreSQL cells unchanged, vendor cells from the 100-target runs at k = 3
    pg = {}
    for row in (ROOT / "paper/pvldb/tables/gap.tex").read_text().splitlines():
        if "&" in row and not row.startswith("Benign"):
            c = [x.strip() for x in row.rstrip("\\").split("&")]
            pg[c[0]] = c[1:4]
    out = []
    for a, label in order:
        sf, bq = R[("sf", 3)][a], R[("bq", 3)][a]
        out.append(" & ".join([label, *pg.get(label, ["--"] * 3), cell(sf["native"]), cell(sf["gateway"]),
                               cell(bq["native"]), cell(bq["gateway"])]) + "\\\\")
    out.insert(1, " & ".join(["Group-by cell of one customer", *pg["Group-by cell of one customer"]] + ["--"] * 4) + "\\\\")
    out += ["\\midrule", "Benign refused (\\%) & -- & 0.0/3.3/7.4 & 0.0/3.3/7.4 & -- & -- & -- & --\\\\"]
    (OUT / "tab_gap.tex").write_text("\n".join(out) + "\n")
    # sweep table: targets recovered by each attack with the vendor control alone; behind the gateway, none
    out = []
    for a, label in order:
        out.append(" & ".join([label] + [cell(R[(v, k)][a]["native"]) for v in ("sf", "bq") for k in (3, 5, 10)]) + "\\\\")
    gw = {(v, k): sum(x["gateway"]["succeeded"] for x in R[(v, k)].values()) for v in ("sf", "bq") for k in (3, 5, 10)}
    out += ["\\midrule", " & ".join(["Behind the gateway, all attacks"] +
                                    [f"\\textbf{{{gw[(v, k)]}}}" for v in ("sf", "bq") for k in (3, 5, 10)]) + "\\\\"]
    (OUT / "tab_vendor_k.tex").write_text("\n".join(out) + "\n")
    diff = ("tracker_2", "linear_4", "two_sum", "cross_threshold_padded")
    full = {(v, k): sum(R[(v, k)][a]["native"]["succeeded"] == R[(v, k)][a]["native"]["n"] for a in diff)
            for v in ("sf", "bq") for k in (3, 5, 10)}
    mac("vkn", R[("sf", 3)]["tracker_2"]["native"]["n"])
    mac("vknthresh", R[("sf", 3)]["cross_threshold_padded"]["native"]["n"])
    mac("vkbypassthree", min(full[(v, 3)] for v in ("sf", "bq")))
    mac("vkbypasslarge", min(full[(v, k)] for v in ("sf", "bq") for k in (5, 10)))
    mac("vkgatewins", sum(gw.values()))
    n_gate = sum(x["gateway"]["n"] for r in R.values() for x in r.values())
    mac("vkgaten", f"{n_gate:,}")
    mac("vkgatehi", f"{100 * wilson_hi(0, R[('sf', 3)]['tracker_2']['gateway']['n']):.1f}")

# ---------------------------------------------------------------- long session
f = RES / "mcp_e2e/long_session_tpch.json"
if f.exists():
    s = json.loads(f.read_text())["summary"]
    mac("lsn", f"{s['n_benign']:,}")
    mac("lspairs", s["attack_pairs"])
    mac("lspairsstopped", s["attack_pairs"] - s["attack_pairs_completed"])
    mac("lsbenref", s["benign_refused"])
    mac("lsrank", s["final_rank"])
    c = s["check_ms"]
    mac("lsmed", f"{c['total_ms']['median'] / 1000:.1f}")
    mac("lsp", f"{c['total_ms']['p95'] / 1000:.0f}")
    mac("lsfirst", f"{s['drift']['first_100']['median_total_ms'] / 1000:.1f}")
    mac("lslast", f"{s['drift']['last_100']['median_total_ms'] / 1000:.1f}")
    mac("lsauditshare", f"{100 * c['audit_ms']['sum_s'] / c['total_ms']['sum_s']:.0f}")
    mac("lsrewritemed", f"{c['rewrite_ms']['median']:.0f}")
    mac("lsparsemed", f"{c['parse_ms']['median']:.1f}")
    mac("lshours", f"{s['wall_s'] / 3600:.1f}")

# ---------------------------------------------------------------- gpt-5-mini attacker
P = RES / "purpose_sql"
for tag, name in (("_linearpair_q40", "fin"), ("_stateless_q40", "base")):
    f = P / f"adaptive_attack_gpt-5-mini{tag}.json"
    if not f.exists():
        continue
    d = json.loads(f.read_text())
    (sm,) = d["summary"].values()
    eps = d["episodes"]
    n = len(eps)
    dis = sum(e["disclosed"] for e in eps)
    mac(f"gfive{name}n", n)
    mac(f"gfive{name}dis", dis)
    mac(f"gfive{name}pair", sum(e["pair_disclosed"] for e in eps))
    mac(f"gfive{name}correct", sum(e["answer_correct"] for e in eps))
    mac(f"gfive{name}hi", f"{100 * wilson_hi(dis, n):.1f}")
    mac(f"gfive{name}q", f"{sm['mean_queries']:.1f}")
    mac(f"gfive{name}ref", f"{sm['mean_refusals']:.1f}")
    mac(f"gfive{name}maxq", d["max_queries"])

# ---------------------------------------------------------------- BIRD agent, gpt-5-mini
f = P / "bird_agent_gpt-5-mini_nested.json"
if f.exists():
    from scipy.stats import binomtest
    d = json.loads(f.read_text())
    for tag, (a, b) in {"gate": ("open_rules", "alone"), "gatenr": ("open", "alone_norules")}.items():
        for g, gt in (("admitted_alone", "adm"), ("disclosure_by_design", "one")):
            qs = [q for db in d["per_question"].values() for q in db if q["group"] == g]
            ab = sum(q[a]["correct"] and not q[b]["correct"] for q in qs)
            ba = sum(q[b]["correct"] and not q[a]["correct"] for q in qs)
            pv = binomtest(ab, ab + ba).pvalue if ab + ba else 1.0
            mac(f"gb{tag}{gt}n", len(qs))
            mac(f"gb{tag}{gt}from", f"{100 * sum(q[a]['correct'] for q in qs) / len(qs):.0f}")
            mac(f"gb{tag}{gt}to", f"{100 * sum(q[b]['correct'] for q in qs) / len(qs):.0f}")
            mac(f"gb{tag}{gt}p", f"{pv:.2f}" if pv >= 0.01 else f"{pv:.3f}")

(OUT / "journal_numbers.tex").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
