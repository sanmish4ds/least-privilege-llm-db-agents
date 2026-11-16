"""Write paper/pvldb/scale_numbers.tex, tables/scaling_1m.tex and tables/e2e_1m.tex.

Sources (each optional; missing ones are skipped):
  experiments/results/purpose_sql/audit_scaling_1m.json   linear-audit check at n = 1,000,000
  experiments/results/mcp_e2e/results_tpch1m.json         end-to-end replay on 1,000,000 customers
  experiments/results/purpose_sql/bird_benign_nested.json BIRD benign workloads on the final gateway

    python experiments/mcp_e2e/make_scale_tex.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "experiments/results"
PAPER = ROOT / "paper/pvldb"
lines = []


def mac(name, val):
    lines.append(f"\\newcommand{{\\N{name}}}{{{val}}}")


def fmt(x):
    return f"{x:.1f}" if x < 100 else f"{x:.0f}"


f = RES / "purpose_sql/audit_scaling_1m.json"
if f.exists():
    rows = json.loads(f.read_text())
    (PAPER / "tables/scaling_1m.tex").write_text("".join(
        f"{r['n']:,} & {r['rank']} & {r['check_ms']:,.2f} & {r['basis_mb']:,.0f} \\\\\n" for r in rows))
    big = max(rows, key=lambda r: r["rank"])
    mac("scalemms", f"{big['check_ms'] / 1000:.0f}")          # seconds
    mac("scalemmidms", f"{next(r for r in rows if r['rank'] == 100)['check_ms']:.0f}")
    mac("scalemmb", f"{big['basis_mb']:,.0f}")
    mac("scalemrank", big["rank"])

f = RES / "mcp_e2e/results_tpch1m.json"
if f.exists():
    e = json.loads(f.read_text())
    out = []
    for path, label in (("direct", r"Gateway $\to$ Postgres"), ("proxy", r"Gateway $\to$ DB MCP $\to$ Postgres")):
        p = e["paths"][path]
        out.append(f"{label} & {100 * p['decision_parity_with_library']:.1f}\\% & "
                   f"{fmt(p['check_ms']['median'])} / {fmt(p['check_ms']['p95'])} & "
                   f"{fmt(p['execute_ms']['median'])} / {fmt(p['execute_ms']['p95'])} & "
                   f"{p['transport_overhead_ms']['median']:.1f} & "
                   f"{fmt(p['roundtrip_ms']['median'])} / {fmt(p['roundtrip_ms']['p95'])} \\\\")
    (PAPER / "tables/e2e_1m.tex").write_text("\n".join(out) + "\n")
    d = e["paths"]["direct"]
    mac("eemchkmed", fmt(d["check_ms"]["median"]))
    mac("eemchkp", fmt(d["check_ms"]["p95"]))
    mac("eemexmed", fmt(d["execute_ms"]["median"]))
    mac("eemparity", f"{100 * min(p['decision_parity_with_library'] for p in e['paths'].values()):.0f}")
    # the tail: which checks are slow, and of what shape (direct path)
    pq = json.loads((RES / "mcp_e2e/per_query_tpch1m.json").read_text())["direct"]
    S = json.loads((RES / "mcp_e2e/sessions_pg_tpch1m.json").read_text())
    q1 = [(x["check_ms"], s["purpose"], q["sql"].upper()) for s, rec in zip(S, pq) for q, x in zip(s["queries"], rec)]
    slow = [x for x in q1 if x[0] > 1000]
    mac("eemn", f"{len(q1):,}")
    mac("eemoverone", len(slow))
    mac("eemoverten", sum(x[0] > 10000 for x in q1))
    mac("eemmax", f"{max(x[0] for x in q1) / 1000:.0f}")
    mac("eemslowpurposes", len({x[1] for x in slow}))
    mac("eemslowwhole", sum(" WHERE " not in x[2] and "GROUP BY" in x[2] for x in slow))
    mac("eemprevented", f"{100 * min(v for p in e['paths'].values() for v in p['attack_prevented'].values()):.0f}")

f = RES / "purpose_sql/bird_benign_nested.json"
if f.exists():
    b = json.loads(f.read_text())
    mac("fincovfinal", f"{100 * b['financial']['key_set_coverage']:.1f}")
    mac("debitcovfinal", f"{100 * b['debit_card_specializing']['key_set_coverage']:.1f}")

(PAPER / "scale_numbers.tex").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
