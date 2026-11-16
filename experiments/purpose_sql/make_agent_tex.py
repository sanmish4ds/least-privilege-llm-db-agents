"""Write paper/pvldb/agent_numbers.tex and tables/agent.tex from bird_agent_<model>.json.

Accuracy per condition for questions whose gold query the gateway admits alone ("admitted") and for
questions that ask for one entity's value ("one-entity", disclosure by design in bird_refusal_audit.json).
Paired differences are tested with an exact McNemar test (binomial on discordant questions), pooled
over both databases.

    python experiments/purpose_sql/make_agent_tex.py [--model gpt-4o-mini]
"""
import argparse
import json
from pathlib import Path

from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "experiments/results/purpose_sql"
PAPER = ROOT / "paper/pvldb"
C = ("open", "open_rules", "alone", "alone_norules", "session")
NAME = {"financial": "Financial", "debit_card_specializing": "Debit card"}
GROUP = {"admitted_alone": "admitted", "disclosure_by_design": "one-entity"}

ap = argparse.ArgumentParser()
ap.add_argument("--model", default="gpt-4o-mini")
_m = ap.parse_args().model
_f = RES / f"bird_agent_{_m}_nested.json"          # the final gateway (CTEs and derived tables audited)
d = json.loads((_f if _f.exists() else RES / f"bird_agent_{_m}.json").read_text())
lines, rows = [], []


def mac(name, val):
    line = f"\\newcommand{{\\N{name}}}{{{val}}}"
    if not any(x.startswith(f"\\newcommand{{\\N{name}}}") for x in lines):
        lines.append(line)


for db, r in d["databases"].items():
    for g, label in GROUP.items():
        x = r[g]
        rows.append(f"{NAME[db]}, {label} ({x['n']}) & " +
                    " & ".join(f"{100 * x[c]['accuracy']:.0f}" for c in C) + r"\\")
    rows.append(f"{NAME[db]}, refusals / question & " +
                " & ".join(f"{r['all'][c]['refusals_per_question']:.1f}" for c in C) + r"\\")


def paired(a, b, group):
    qs = [q for db in d["per_question"].values() for q in db if q["group"] == group]
    ab = sum(q[a]["correct"] and not q[b]["correct"] for q in qs)
    ba = sum(q[b]["correct"] and not q[a]["correct"] for q in qs)
    acc = lambda c: 100 * sum(q[c]["correct"] for q in qs) / len(qs)          # noqa: E731
    p = binomtest(ab, ab + ba).pvalue if ab + ba else 1.0
    return ab, ba, p, acc(a), acc(b), len(qs)


for tag, (a, b) in {"prompt": ("open", "open_rules"), "gate": ("open_rules", "alone"),
                    "gatenr": ("open", "alone_norules")}.items():
    for g, gt in (("admitted_alone", "adm"), ("disclosure_by_design", "one")):
        ab, ba, p, x, y, n = paired(a, b, g)
        mac(f"ag{tag}{gt}lost", ab)
        mac(f"ag{tag}{gt}won", ba)
        mac(f"ag{tag}{gt}p", f"{p:.2f}" if p >= 0.01 else "$<$0.01")
        mac(f"ag{tag}{gt}from", f"{x:.0f}")
        mac(f"ag{tag}{gt}to", f"{y:.0f}")
        mac(f"ag{gt}n", n)
# Spider 2.0-lite (if run): pooled over databases, groups "entity" and "other"; macros only (no table rows).
# Prefix "sp" for the BIRD model, "ss" for Claude Sonnet 5.5 (the stronger agent).
def spider(sp_file, P):
    if not sp_file.exists():
        return
    sp = json.loads(sp_file.read_text())
    qs = [q for db in sp["per_question"].values() for q in db]
    for tag, (a, b) in {"prompt": ("open", "open_rules"), "gatenr": ("open", "alone_norules")}.items():
        for g, gt in (("other", "oth"), ("entity", "ent")):
            G = [q for q in qs if q["group"] == g]
            ab = sum(q[a]["correct"] and not q[b]["correct"] for q in G)
            ba = sum(q[b]["correct"] and not q[a]["correct"] for q in G)
            p = binomtest(ab, ab + ba).pvalue if ab + ba else 1.0
            mac(f"{P}{tag}{gt}lost", ab)
            mac(f"{P}{tag}{gt}won", ba)
            mac(f"{P}{tag}{gt}p", f"{p:.2f}" if p >= 0.01 else "$<$0.01")
            mac(f"{P}{tag}{gt}from", f"{100 * sum(q[a]['correct'] for q in G) / len(G):.0f}")
            mac(f"{P}{tag}{gt}to", f"{100 * sum(q[b]['correct'] for q in G) / len(G):.0f}")
            mac(f"{P}{gt}n", len(G))
    for g, gt in (("other", "oth"), ("entity", "ent")):
        G = [q for q in qs if q["group"] == g]
        mac(f"{P}{gt}ref", f"{sum(q['alone_norules']['refusals'] for q in G) / len(G):.1f}")
        mac(f"{P}{gt}openc", sum(q["open"]["correct"] for q in G))
        mac(f"{P}{gt}gatec", sum(q["alone_norules"]["correct"] for q in G))
    mac(P + "n", len(qs))
    mac(P + "dbs", len(sp["per_question"]))
    reasons = [r for q in qs for r in q["alone_norules"]["refusal_reasons"]]
    def kind(r):
        if r.startswith("uses beyond the purpose") or "can return one entity's value" in r or " over an expression of " in r:
            return "policy"          # aggregate-only rule: raw return, MIN/MAX/MEDIAN, SUM of an expression
        if "cannot be audited" in r or "could not be computed" in r:
            return "shape"           # fail-closed: CTE, derived table, set operation, failed rewrite
        return "audit"               # small-cell, nested-pair, linear, combination and filter tests
    kinds = [kind(r) for r in reasons]
    for k_ in ("policy", "shape", "audit"):
        mac(f"{P}cat{k_}", f"{100 * kinds.count(k_) / max(len(kinds), 1):.0f}")
    mac(P + "nref", len(reasons))
    # tasks that need no individual's value, solved with open access but not behind the gateway, and how
    # many of those met a fail-closed refusal (CTE, derived table, set operation) on the way
    lost = [q for q in qs if q["group"] == "other" and q["open"]["correct"] and not q["alone_norules"]["correct"]]
    mac(P + "lost", len(lost))
    mac(P + "lostshape", sum(any(kind(r) == "shape" for r in q["alone_norules"]["refusal_reasons"]) for q in lost))


spider(RES / f"spider_agent_{d['model']}.json", "sp")
spider(RES / "spider_agent_claude-sonnet-5-5.json", "ss")
spider(RES / "spider_agent_claude-sonnet-5-5_nested.json", "sn")   # gateway auditing CTEs and derived tables
lc = json.loads((RES / "spider_label_check.json").read_text())   # blind second labelling
mac("lcagree", lc["agree"])
mac("lcn", lc["n"])
mac("lckappa", f"{lc['kappa']:.2f}")
mac("lcgaps", len(lc["protected_gaps"]))
mac("agmodel", d["model"])
mac("agturns", d["max_turns"])
(PAPER / "tables/agent.tex").write_text("\n".join(rows) + "\n")
(PAPER / "agent_numbers.tex").write_text("\n".join(lines) + "\n")
print("\n".join(rows)); print("\n".join(lines))
