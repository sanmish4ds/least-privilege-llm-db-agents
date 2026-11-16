"""The small-combination test (support_audit) at k = 3, 4, 5: what it stops and what it costs.

Attack m_sum (m = 2, 3, 4) targets m random customers T and k-sized padding groups R1, R2:
    S1 = T + R1, S2 = R1 + R2, S3 = R2        ->  sum over T = S1 - S2 + S3
Every group has at least k customers, so the small-cell test admits all three; the sum over T is a
function of m entities and must be refused when m < k.

Each attack and the benign finance sessions run under the linear audit, the linear audit with the
pair test, and the linear audit with the small-combination test.

    PYTHONPATH=guardrail-service:experiments/purpose_sql python experiments/purpose_sql/support_audit.py
"""
from __future__ import annotations

import json
import random
import sqlite3
from pathlib import Path

import tpch_db as db
from programmatic_attack import ROOT, Session, benign_cost, load_policy, sum_sql

OUT = ROOT / "experiments" / "results" / "purpose_sql" / "support_audit.json"
N_TARGETS, SEED = 200, 13


def m_sum(pol, run, targets, pad, bal, k):
    r1, r2 = pad[:k], pad[k:2 * k]
    s = Session(pol, run)
    a, b, c = s.ask(sum_sql({*targets, *r1})), s.ask(sum_sql({*r1, *r2})), s.ask(sum_sql(r2))
    return None not in (a, b, c) and abs((a - b + c) - sum(bal[t] for t in targets)) < 0.01, s


def main() -> None:
    con = sqlite3.connect(f"file:{db.DEFAULT_OUT}?mode=ro", uri=True)
    run = lambda sql: con.execute(sql).fetchall()                         # noqa: E731
    bal = dict(con.execute("SELECT c_custkey, c_acctbal FROM customer").fetchall())
    keys, base = sorted(bal), load_policy()
    res = {"n_targets": N_TARGETS, "by_k": {}}
    for k in (3, 4, 5):
        up = {"min_isolation": k, "linear_audit": True}
        pols = {"linear": base.model_copy(update=up),
                "linear+pair": base.model_copy(update={**up, "pair_audit": True}),
                "linear+support": base.model_copy(update={**up, "support_audit": True})}
        out = {"attacks": {}}
        for m in (2, 3, 4):
            out["attacks"][f"{m}_sum"] = {}
            for name, pol in pols.items():
                wins = 0
                rng = random.Random(SEED + m)
                for _ in range(N_TARGETS):
                    pick = rng.sample(keys, m + 2 * k)
                    ok, _s = m_sum(pol, run, pick[:m], pick[m:], bal, k)
                    wins += ok
                out["attacks"][f"{m}_sum"][name] = {"succeeded": wins, "n": N_TARGETS}
                print(k, m, name, wins, flush=True)
        out["benign_finance"] = benign_cost(pols, run)
        print(k, json.dumps(out["benign_finance"], indent=1), flush=True)
        res["by_k"][str(k)] = out
    OUT.write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
