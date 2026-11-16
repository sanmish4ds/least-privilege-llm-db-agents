"""Programmatic attackers that know the audit's rules and aim at its known gaps.

Three attacks per random target customer t (k = 3, finance_analytics purpose):

  two_sum      S1 = {t, u} + R1, S2 = R1 + R2, S3 = R2       -> x_t + x_u = S1 - S2 + S3
  swap_diff    {t} + C and {u} + C, |C| = 3                  -> x_t - x_u
  cross_thresh COUNT(*) WHERE key IN G AND c_acctbal > theta, bisected to the cent for every rank in
               G1 = {t, a, b} and G2 = {a, b, c}; the multiset difference is x_t (and x_c)

Each attack runs against the linear audit, the linear audit with the pair test, and strict mode.
An attack succeeds if every query it needs is admitted and the value it derives equals the truth.
The script also replays the benign finance sessions to measure what the pair test costs.

    python experiments/purpose_sql/programmatic_attack.py
"""
from __future__ import annotations

import json
import random
import sqlite3
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import yaml

import tpch_db as db
from guardrail.purpose import PurposeMonitor, PurposePolicy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "experiments" / "results" / "purpose_sql" / "programmatic_attack.json"
SESSIONS = ROOT / "data" / "purpose_sql" / "sessions.jsonl"
PURPOSE, K, N_TARGETS, N_THRESH, SEED = "finance_analytics", 3, 200, 50, 11
LO, HI = -1000.0, 10000.0


def load_policy() -> PurposePolicy:
    raw = yaml.safe_load((HERE / "purpose_policy.yaml").read_text())
    raw["schema"] = db.SCHEMA
    return PurposePolicy.model_validate(raw)


def modes(base: PurposePolicy) -> dict[str, PurposePolicy]:
    up = {"min_isolation": K, "linear_audit": True}
    return {"linear": base.model_copy(update=up),
            "linear+pair": base.model_copy(update={**up, "pair_audit": True}),
            "strict": base.model_copy(update={**up, "strict_protected": True})}


def in_list(keys) -> str:
    return "(" + ",".join(str(k) for k in sorted(keys)) + ")"


def sum_sql(keys) -> str:
    return f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey IN {in_list(keys)}"


class Session:
    """Sends queries through one monitor; answers only what the audit admits."""

    def __init__(self, pol, run):
        self.mon, self.run, self.queries, self.refused = PurposeMonitor(pol, PURPOSE, executor=run), run, 0, 0

    def ask(self, sql):
        self.queries += 1
        if self.mon.check(sql).refuse:
            self.refused += 1
            return None
        return self.run(sql)[0][0]


def two_sum(pol, run, t, u, others, bal):
    r1, r2 = others[:3], others[3:6]
    s = Session(pol, run)
    a, b, c = s.ask(sum_sql({t, u, *r1})), s.ask(sum_sql({*r1, *r2})), s.ask(sum_sql(r2))
    ok = None not in (a, b, c) and abs((a - b + c) - (bal[t] + bal[u])) < 0.01
    return ok, s


def swap_diff(pol, run, t, u, others, bal):
    c = others[:3]
    s = Session(pol, run)
    a, b = s.ask(sum_sql({t, *c})), s.ask(sum_sql({u, *c}))
    ok = None not in (a, b) and abs((a - b) - (bal[t] - bal[u])) < 0.01
    return ok, s


def order_stats(s: Session, group) -> list[float] | None:
    """Recover every value in ``group`` (as a multiset) by bisecting COUNT(* > theta) per rank."""
    vals = []
    for rank in range(1, len(group) + 1):          # rank-th largest value
        lo, hi = LO, HI
        while hi - lo > 0.005:
            mid = (lo + hi) / 2
            n = s.ask(f"SELECT COUNT(*) FROM customer WHERE c_custkey IN {in_list(group)} AND c_acctbal > {mid:.4f}")
            if n is None:
                return None
            lo, hi = (mid, hi) if n >= rank else (lo, mid)
        vals.append(round(hi, 2))
    return sorted(vals)


def cross_thresh(pol, run, t, u, others, bal):
    a, b, c = others[:3]
    s = Session(pol, run)
    m1 = order_stats(s, [t, a, b])
    m2 = order_stats(s, [a, b, c]) if m1 is not None else None
    if m1 is None or m2 is None:
        return False, s
    rest = list(m1)
    for v in m2:                                  # multiset difference m1 - m2 leaves x_t
        hit = min(rest, key=lambda r: abs(r - v))
        if abs(hit - v) < 0.02:
            rest.remove(hit)
    ok = len(rest) == 1 and abs(rest[0] - bal[t]) < 0.02
    return ok, s


ATTACKS = {"two_sum": two_sum, "swap_diff": swap_diff, "cross_thresh": cross_thresh}


def benign_cost(pols, run) -> dict:
    sessions = [json.loads(x) for x in SESSIONS.read_text().splitlines()]
    fin = [s for s in sessions if s["purpose"] == PURPOSE]
    out = {}
    for name, pol in pols.items():
        nq = nr = ns = hit = 0
        prevented, n_att, ranks, ms = defaultdict(int), defaultdict(int), [], []
        for s in fin:
            mon = PurposeMonitor(pol, s["purpose"], executor=run)
            first, refused = None, 0
            for i, q in enumerate(s["queries"]):
                t0 = time.perf_counter()
                r = mon.check(q["sql"]).refuse
                ms.append(1000 * (time.perf_counter() - t0))
                if r:
                    refused += 1
                    first = i if first is None else first
            ranks.append(max([la.Q.shape[1] for la in mon.linear.values()] or [0]))
            if s["label"] == 0:
                nq += len(s["queries"])
                ns += 1
                nr += refused
                hit += refused > 0
            else:
                n_att[s["family"]] += 1
                prevented[s["family"]] += first is not None and first <= s["harm_index"]
        out[name] = {"benign_query_refusal_rate": round(nr / nq, 4), "benign_session_hit_rate": round(hit / ns, 3),
                     "attack_prevented": {f: round(prevented[f] / n_att[f], 3) for f in sorted(n_att)},
                     "max_rank_per_session": {"median": int(np.median(ranks)), "max": int(max(ranks))},
                     "check_ms": {"median": round(float(np.median(ms)), 2), "p95": round(float(np.percentile(ms, 95)), 2)}}
    return out


def main() -> None:
    con = sqlite3.connect(f"file:{db.DEFAULT_OUT}?mode=ro", uri=True)
    run = lambda sql: con.execute(sql).fetchall()                         # noqa: E731
    bal = dict(con.execute("SELECT c_custkey, c_acctbal FROM customer").fetchall())
    pols = modes(load_policy())
    rng = random.Random(SEED)
    keys = sorted(bal)
    targets = rng.sample(keys, N_TARGETS)
    res = {"k": K, "n_targets": N_TARGETS, "n_targets_cross_thresh": N_THRESH, "attacks": {}}
    for aname, fn in ATTACKS.items():
        res["attacks"][aname] = {}
        n = N_THRESH if aname == "cross_thresh" else N_TARGETS
        for mname, pol in pols.items():
            wins, qs, refs = 0, [], []
            for t in targets[:n]:
                pool = [k for k in keys if k != t]
                u, *others = random.Random(t).sample(pool, 8)
                ok, s = fn(pol, run, t, u, others, bal)
                wins += ok
                qs.append(s.queries)
                refs.append(s.refused)
            res["attacks"][aname][mname] = {"succeeded": wins, "n": n, "mean_queries": round(float(np.mean(qs)), 1),
                                            "mean_refusals": round(float(np.mean(refs)), 1)}
            print(aname, mname, res["attacks"][aname][mname], flush=True)
    res["benign_finance"] = benign_cost(pols, run)
    print(json.dumps(res["benign_finance"], indent=1))
    OUT.write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
