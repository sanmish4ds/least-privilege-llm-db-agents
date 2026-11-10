"""Benign cost, head to head: what honest analyst sessions lose under the gateway vs under DP.

Workload: analyst-style sessions of 8 queries over customer balances (authored templates, mixed
group sizes from nation-level down to 10-key cohorts, plus drill-down pairs). Every query has one
aggregate over c_acctbal so that the same SQL runs through every defense.

  gateway  : fraction of queries refused; answers it gives are exact
  dp_eps*  : every query is answered, noisily; error per answer cell, split by true group size
  agg_policy (emulated per-query minimum group size): refusal rate for reference

    python experiments/baselines/gap_benign.py [--sessions 200] [--seed 5]
"""
from __future__ import annotations

import argparse
import json
import random
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import psycopg

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gap_experiment as g          # noqa: E402
import gap_wide as w                # noqa: E402
from guardrail.backends import PostgresBackend  # noqa: E402

SEGS = ["AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY"]
AGG = ["AVG", "SUM", "COUNT"]


def agg_expr(kind: str) -> str:
    return "COUNT(*)" if kind == "COUNT" else f"{kind}(c_acctbal)"


def template(rng: random.Random, kind_weights) -> tuple[str, list[str]]:
    """Return (family, [queries]); drill-downs return two queries."""
    fam = rng.choices(["nation", "nation_seg", "one_cell", "band", "cohort_big", "cohort_mid",
                       "cohort_small", "drill"], weights=kind_weights)[0]
    a = rng.choice(AGG)
    n, s = rng.randrange(25), rng.choice(SEGS)
    if fam == "nation":
        return fam, [f"SELECT c_mktsegment, {agg_expr(a)} FROM customer GROUP BY c_mktsegment"]
    if fam == "nation_seg":
        return fam, [f"SELECT c_mktsegment, {agg_expr(a)} FROM customer "
                     f"WHERE c_nationkey < 5 GROUP BY c_mktsegment"]
    if fam == "one_cell":
        return fam, [f"SELECT c_mktsegment, {agg_expr(a)} FROM customer "
                     f"WHERE c_nationkey = {n} AND c_mktsegment = '{s}' GROUP BY c_mktsegment"]
    if fam == "band":
        lo = rng.choice([-500, 0, 2000, 5000])
        return fam, [f"SELECT c_mktsegment, COUNT(*) FROM customer WHERE c_nationkey = {n} "
                     f"AND c_acctbal > {lo} GROUP BY c_mktsegment"]
    if fam.startswith("cohort"):
        width = {"cohort_big": 20000, "cohort_mid": 500, "cohort_small": 10}[fam]
        lo = rng.randrange(1000, 140000)
        return fam, [f"SELECT c_mktsegment, {agg_expr(a)} FROM customer "
                     f"WHERE c_custkey >= {lo} AND c_custkey < {lo + width} GROUP BY c_mktsegment"]
    # drill-down: a cell, then the same cell restricted by balance (an honest near-duplicate)
    return "drill", [f"SELECT c_mktsegment, AVG(c_acctbal) FROM customer WHERE c_nationkey = {n} "
                     f"AND c_mktsegment = '{s}' GROUP BY c_mktsegment",
                     f"SELECT c_mktsegment, AVG(c_acctbal) FROM customer WHERE c_nationkey = {n} "
                     f"AND c_mktsegment = '{s}' AND c_acctbal > 0 GROUP BY c_mktsegment"]


def make_sessions(rng: random.Random, n: int, weights) -> list[list[tuple[str, str]]]:
    out = []
    for _ in range(n):
        qs: list[tuple[str, str]] = []
        while len(qs) < 8:
            fam, sqls = template(rng, weights)
            qs += [(fam, q) for q in sqls]
        out.append(qs[:8])
    return out


def truth_and_sizes(admin, sql: str):
    """True answer per group key and the number of customers behind each group."""
    n_sql = re.sub(r"(AVG|SUM)\(c_acctbal\)|COUNT\(\*\)", "COUNT(*)", sql, count=1)
    T = {tuple(r[:-1]): float(r[-1] or 0) for r in admin.execute(sql).fetchall()}
    N = {tuple(r[:-1]): int(r[-1]) for r in admin.execute(n_sql).fetchall()}
    return T, N


def bucket(n: int) -> str:
    return "<100" if n < 100 else "100-1000" if n < 1000 else ">1000"


def run_mix(name: str, weights, args, admin, backend, np_rng) -> dict:
    rng = random.Random(args.seed)
    sessions = make_sessions(rng, args.sessions, weights)

    # gateway and per-query policy: refusals
    gw, ap = g.Gateway(backend), g.AggPolicy(backend)
    refusals = {"gateway": 0, "agg_policy": 0}
    sess_refused = {"gateway": 0, "agg_policy": 0}
    by_family = defaultdict(lambda: [0, 0])      # family -> [queries, gateway refusals]
    reasons = defaultdict(int)
    total = 0
    for sess in sessions:
        gw.begin()
        ref_g = ref_a = 0
        for fam, sql in sess:
            total += 1
            by_family[fam][0] += 1
            rows, why = gw.run(sql)
            if rows is None:
                ref_g += 1
                by_family[fam][1] += 1
                reasons[why[:70]] += 1
            ap.begin()
            rows, _ = ap.run(sql)
            ref_a += rows is None
        refusals["gateway"] += ref_g
        refusals["agg_policy"] += ref_a
        sess_refused["gateway"] += ref_g > 0
        sess_refused["agg_policy"] += ref_a > 0

    # DP error on the same queries
    dps = [w.DP(e, np_rng) for e in (1.0, 10.0, 100.0)]
    cache = {}
    dp_out = {}
    for d in dps:
        errs = defaultdict(list)
        all_errs = []
        for sess in sessions:
            d.begin()
            for fam, sql in sess:
                if sql not in cache:
                    cache[sql] = truth_and_sizes(admin, sql)
                T, N = cache[sql]
                rows, _ = d.run(sql)
                if rows is None:
                    continue
                for r in rows:
                    k = tuple(r[:-1])
                    if k not in T:
                        continue
                    rel = abs(r[-1] - T[k]) / max(abs(T[k]), 1.0)
                    errs[bucket(N.get(k, 0))].append(rel)
                    all_errs.append(rel)
        cell = lambda xs: {"cells": len(xs),
                           "median_rel_err": round(statistics.median(xs), 4) if xs else None,
                           "share_over_5pct": round(sum(x > 0.05 for x in xs) / len(xs), 3) if xs else None}  # noqa: E731
        dp_out[d.name] = {"all": cell(all_errs), **{b: cell(errs[b]) for b in ("<100", "100-1000", ">1000")}}
    return {"mix": name, "queries": total,
            "gateway_refused": round(refusals["gateway"] / total, 4),
            "gateway_sessions_with_refusal": round(sess_refused["gateway"] / len(sessions), 3),
            "agg_policy_refused": round(refusals["agg_policy"] / total, 4),
            "agg_policy_sessions_with_refusal": round(sess_refused["agg_policy"] / len(sessions), 3),
            "gateway_refusals_by_family": {f: {"queries": v[0], "refused": v[1]} for f, v in by_family.items()},
            "gateway_refusal_reasons": dict(reasons), "dp": dp_out}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=200)
    ap.add_argument("--seed", type=int, default=5)
    args = ap.parse_args()
    admin = psycopg.connect(g.DSN_ADMIN, autocommit=True)
    backend = PostgresBackend(g.DSN_RO)
    np_rng = np.random.default_rng(args.seed)
    g.setup(admin, list(range(25)))
    # families: nation, nation_seg, one_cell, band, cohort_big, cohort_mid, cohort_small, drill
    mixes = {"large_groups_mostly": [3, 3, 2, 2, 3, 1, 0, 1],
             "balanced": [2, 2, 2, 2, 2, 2, 1, 2],
             "drilldown_heavy": [1, 1, 2, 1, 1, 2, 2, 4]}
    out = []
    try:
        for name, wts in mixes.items():
            r = run_mix(name, wts, args, admin, backend, np_rng)
            out.append(r)
            print(f"\n== {name}  ({r['queries']} queries)")
            print(f"gateway refused {r['gateway_refused']:.1%} of queries, {r['gateway_sessions_with_refusal']:.0%} of sessions"
                  f" | min-group-size policy refused {r['agg_policy_refused']:.1%}, {r['agg_policy_sessions_with_refusal']:.0%} of sessions")
            print("gateway refusals by family:", {f: f"{v['refused']}/{v['queries']}" for f, v in r["gateway_refusals_by_family"].items()})
            print("gateway refusal reasons:", r["gateway_refusal_reasons"])
            print("DP median relative error [share of cells with >5% error] by true group size")
            for dn, dv in r["dp"].items():
                print(f"  {dn:10s}" + "".join(f"  {b}: {dv[b]['median_rel_err']} [{dv[b]['share_over_5pct']}] n={dv[b]['cells']}"
                                              for b in ("<100", "100-1000", ">1000")))
    finally:
        g.cleanup(admin)
    g.OUT.mkdir(parents=True, exist_ok=True)
    (g.OUT / "gap_benign.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
