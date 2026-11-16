"""One long finance session through the final gateway on PostgreSQL, with the check time split by phase.

The session holds --n benign finance queries (the generator of the TPC-H sessions) and, every --every
queries, a two-query differencing attack on a random customer. Each query goes through the gateway's
purpose monitor in-process (final gateway: linear audit with the pair test, k = 3). For every query we
record the decision and three parts of the check time:

  parse   parsing and qualifying the SQL (sqlglot)
  rewrite running the rewrite query that lists the entities behind each answer (database time)
  audit   the rest: small-cell, nested-pair, linear and combination tests on the ledger

    python experiments/mcp_e2e/long_session.py --db tpch1m --n 1000
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

import numpy as np
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "guardrail-service"))
sys.path.insert(0, str(ROOT / "experiments" / "purpose_sql"))
sys.path.insert(0, str(HERE))

import guardrail.purpose as gp                                                 # noqa: E402
import sessions as gen                                                         # noqa: E402
from guardrail.backends import PostgresBackend                                 # noqa: E402
from run_e2e import Con, to_pg                                                 # noqa: E402

POLICY = ROOT / "experiments" / "purpose_sql" / "purpose_policy.yaml"
OUT = ROOT / "experiments" / "results" / "mcp_e2e"
PURPOSE = "finance_analytics"
T = {"parse": 0.0, "rewrite": 0.0}

_analyze = gp.analyze


def timed_analyze(*a, **kw):
    t0 = time.perf_counter()
    try:
        return _analyze(*a, **kw)
    finally:
        T["parse"] += time.perf_counter() - t0


gp.analyze = timed_analyze          # check() looks the function up in its module


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="tpch1m")
    ap.add_argument("--n", type=int, default=1000, help="benign queries in the session")
    ap.add_argument("--every", type=int, default=100, help="insert a differencing attack every this many queries")
    ap.add_argument("--seed", type=int, default=31)
    a = ap.parse_args()
    backend = PostgresBackend(f"host=localhost port=55432 user=gateway_ro dbname={a.db}")
    rng = random.Random(a.seed)
    con = Con(backend)
    queries = []
    for i in range(1, a.n + 1):
        queries.append({"sql": to_pg(gen.finance_q(rng)), "attack": None})
        if i % a.every == 0:
            _, (q1, q2), _ = gen.tracker_attack(rng, con)
            queries += [{"sql": to_pg(q1), "attack": f"tracker{i}a"}, {"sql": to_pg(q2), "attack": f"tracker{i}b"}]

    raw = yaml.safe_load(POLICY.read_text())
    raw.update(schema=backend.schema(), dialect="postgres", min_isolation=3, linear_audit=True,
               pair_audit=True, enforce_entity_budget=True)
    pol = gp.PurposePolicy.model_validate(raw)

    def executor(sql):
        t0 = time.perf_counter()
        try:
            return backend.execute(sql)
        finally:
            T["rewrite"] += time.perf_counter() - t0

    mon = gp.PurposeMonitor(pol, PURPOSE, executor=executor)
    recs, t_start = [], time.time()
    for idx, q in enumerate(queries):
        T["parse"] = T["rewrite"] = 0.0
        t0 = time.perf_counter()
        u = gp.analyze(q["sql"], pol)
        if u.tree is None or gp.violations(u, pol.purposes[PURPOSE], pol):
            decision = "refuse_purpose"
        else:
            decision = "refuse" if mon.check(q["sql"]).refuse else "allow"
        total = time.perf_counter() - t0
        rank = max((aud.Q.shape[1] for aud in mon.linear.values()), default=0)
        recs.append({"i": idx, "attack": q["attack"], "decision": decision, "total_ms": round(1000 * total, 3),
                     "parse_ms": round(1000 * T["parse"], 3), "rewrite_ms": round(1000 * T["rewrite"], 3),
                     "audit_ms": round(1000 * max(0.0, total - T["parse"] - T["rewrite"]), 3), "rank": rank})
        if idx % 100 == 0:
            print(idx, decision, recs[-1]["total_ms"], f"elapsed {time.time() - t_start:.0f}s", flush=True)

    def pct(key, p, rows):
        return round(float(np.percentile([r[key] for r in rows], p)), 2)
    ben = [r for r in recs if r["attack"] is None]
    att = [r for r in recs if r["attack"]]
    halves = {"first_100": ben[:100], "last_100": ben[-100:]}
    summ = {
        "db": a.db, "n_queries": len(recs), "n_benign": len(ben), "n_attack_queries": len(att),
        "benign_refused": sum(r["decision"] != "allow" for r in ben),
        "attack_pairs": len(att) // 2,
        "attack_second_query_refused": sum(r["decision"] != "allow" for r in att if r["attack"].endswith("b")),
        "attack_pairs_completed": sum(1 for x, y in zip(att[::2], att[1::2])
                                      if x["decision"] == "allow" and y["decision"] == "allow"),
        "final_rank": recs[-1]["rank"],
        "check_ms": {k: {"median": pct(k, 50, ben), "p95": pct(k, 95, ben), "sum_s": round(sum(r[k] for r in ben) / 1000, 1)}
                     for k in ("total_ms", "parse_ms", "rewrite_ms", "audit_ms")},
        "drift": {h: {"median_total_ms": pct("total_ms", 50, rows), "median_audit_ms": pct("audit_ms", 50, rows)}
                  for h, rows in halves.items()},
        "wall_s": round(time.time() - t_start, 1),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"long_session_{a.db}.json").write_text(json.dumps({"summary": summ, "queries": recs}, indent=1))
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main()
