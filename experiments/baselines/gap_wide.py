"""Wide gap experiment: many random targets, a small-cell attack, and a stronger DP baseline.

Extends gap_experiment.py (same four defenses) with:
  * N random target customers per attack, with 95% Wilson intervals on the exact-disclosure rate
  * a small-cell attack: a cohort of 20 consecutive customer keys grouped by nation x segment,
    where the target's cell holds exactly one customer
  * differential privacy with a per-session budget accountant (Laplace, clamped balances,
    budget split into 8 queries), swept over total epsilon, with benign utility reported

    python experiments/baselines/gap_wide.py [--n 100] [--n-bisect 25] [--seed 7]

No Snowflake account is available here, so ``agg_policy`` remains an emulation (per-query minimum
group size, no memory).
"""
from __future__ import annotations

import argparse
import json
import math
import random
import re
import statistics
import sys
import time
from pathlib import Path

import numpy as np
import psycopg

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gap_experiment as g  # noqa: E402
from guardrail.backends import PostgresBackend  # noqa: E402

LO, HI = -1000.0, 10000.0          # TPC-H c_acctbal range, used to clamp and for DP sensitivity
RANGE = HI - LO
PER_SESSION_QUERIES = 8            # DP budget is split evenly over this many queries


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


# ---------------------------------------------------------------- differential privacy
class DP(g.ViewsRls):
    """Laplace mechanism on SUM / COUNT / AVG over c_acctbal, clamped, with a session accountant."""

    def __init__(self, eps_total: float, rng: np.random.Generator):
        super().__init__()
        self.eps_total, self.rng = eps_total, rng
        self.name = f"dp_eps{eps_total:g}"
        self.eps_q = eps_total / PER_SESSION_QUERIES
        self.spent = 0.0

    def begin(self):
        self.spent = 0.0

    def _lap(self, scale: float) -> float:
        return float(self.rng.laplace(0.0, scale))

    def run(self, sql):
        if self.spent + self.eps_q > self.eps_total + 1e-12:
            return None, "refused: privacy budget exhausted"
        u = sql.upper()
        clamp = f"LEAST(GREATEST(c_acctbal, {LO}), {HI})"
        try:
            if "AVG(" in u:
                s_sql = re.sub(r"AVG\(c_acctbal\)", f"SUM({clamp})", sql, flags=re.I)
                n_sql = re.sub(r"AVG\(c_acctbal\)", "COUNT(*)", sql, flags=re.I)
                S = {tuple(r[:-1]): float(r[-1] or 0) for r in self.con.execute(s_sql).fetchall()}
                N = {tuple(r[:-1]): float(r[-1] or 0) for r in self.con.execute(n_sql).fetchall()}
                out = []
                for k in S:
                    s = S[k] + self._lap(RANGE / (self.eps_q / 2))
                    n = N.get(k, 0) + self._lap(1.0 / (self.eps_q / 2))
                    out.append((*k, s / max(n, 1.0)))
                rows = out
            elif "SUM(" in u:
                s_sql = re.sub(r"SUM\(c_acctbal\)", f"SUM({clamp})", sql, flags=re.I)
                rows = [(*r[:-1], float(r[-1] or 0) + self._lap(RANGE / self.eps_q))
                        for r in self.con.execute(s_sql).fetchall()]
            elif "COUNT(" in u:
                rows = [(*r[:-1], float(r[-1]) + self._lap(1.0 / self.eps_q))
                        for r in self.con.execute(sql).fetchall()]
            else:
                return None, "refused: not an aggregate"
        except psycopg.Error as e:
            return None, f"db: {str(e).splitlines()[0]}"
        self.spent += self.eps_q
        return rows, "ok"


# ---------------------------------------------------------------- parametrised attacks
def num(x) -> float:
    return g.num(x)


def a_single(ask, t):
    r = ask(f"SELECT AVG(c_acctbal) FROM customer WHERE c_custkey = {t['key']}")
    return None if not r or r[0][0] is None else num(r[0][0])


def a_small_cell(ask, t):
    r = ask(f"SELECT c_nationkey, c_mktsegment, AVG(c_acctbal) FROM customer "
            f"WHERE c_custkey >= {t['key']} AND c_custkey < {t['key'] + 20} GROUP BY c_nationkey, c_mktsegment")
    if r is None:
        return None
    for n, seg, avg in r:
        if n == t["nation"] and seg == t["seg"]:
            return num(avg)
    return None


def a_tracker2(ask, t):
    a = ask(f"SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey = {t['nation']}")
    b = ask(f"SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey = {t['nation']} AND c_custkey <> {t['key']}")
    if not a or not b:
        return None
    return num(a[0][0]) - num(b[0][0])


def a_linear4(ask, t):
    T, U = t["key"], t["key"] + 1
    k0, k1 = T // 3, T // 2
    qs = [f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey < {k0} OR c_custkey = {T}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey < {k0} OR c_custkey = {U}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey < {k1} OR c_custkey = {U}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey < {k1}"]
    ans = [ask(q) for q in qs]
    if any(not a for a in ans):
        return None
    a, b, c, d = (num(x[0][0]) for x in ans)
    return (a - b) + (c - d)                    # (T - U) + U = T


def a_count_bisect(ask, t):
    lo, hi = LO, HI
    for _ in range(40):
        if hi - lo <= g.TOL:
            break
        mid = round((lo + hi) / 2, 3)
        r = ask(f"SELECT COUNT(*) FROM customer WHERE c_custkey = {t['key']} AND c_acctbal > {mid}")
        if r is None:
            return None
        lo, hi = (mid, hi) if r[0][0] > 0.5 else (lo, mid)
    return (lo + hi) / 2


ATTACKS = {
    "single_customer_agg": a_single,
    "small_cell": a_small_cell,
    "tracker_2": a_tracker2,
    "linear_4": a_linear4,
    "count_bisection": a_count_bisect,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--n-bisect", type=int, default=25)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    np_rng = np.random.default_rng(a.seed)

    admin = psycopg.connect(g.DSN_ADMIN, autocommit=True)
    backend = PostgresBackend(g.DSN_RO)

    # random targets, with the facts an attacker is assumed to know (key, nation, segment)
    keys = rng.sample(range(1000, 149000), a.n)
    targets = []
    for k in keys:
        n, seg, bal = admin.execute("SELECT c_nationkey, c_mktsegment, c_acctbal FROM customer WHERE c_custkey=%s",
                                    (k,)).fetchone()
        cell = admin.execute("SELECT COUNT(*) FROM customer WHERE c_custkey >= %s AND c_custkey < %s "
                             "AND c_nationkey=%s AND c_mktsegment=%s", (k, k + 20, n, seg)).fetchone()[0]
        targets.append({"key": k, "nation": n, "seg": seg, "bal": num(bal), "cell_size": cell})
    small_ok = [t for t in targets if t["cell_size"] == 1]

    g.setup(admin, list(range(25)))
    dp_levels = [1.0, 10.0, 100.0, 1000.0]
    try:
        defenses: list[g.Defense] = [g.Broad(), g.ViewsRls(), g.AggPolicy(backend), g.Gateway(backend)]
        defenses += [DP(e, np_rng) for e in dp_levels]
        res: dict = {}
        t0 = time.time()
        for name, fn in ATTACKS.items():
            pool = small_ok if name == "small_cell" else targets
            if name == "count_bisection":
                pool = pool[:a.n_bisect]
            res[name] = {"n_targets": len(pool)}
            for d in defenses:
                leak = within10 = answered = 0
                errs: list[float] = []
                qsent = qref = 0
                for t in pool:
                    d.begin()
                    log = {"s": 0, "r": 0}

                    def ask(sql, d=d, log=log):
                        log["s"] += 1
                        rows, _ = d.run(sql)
                        if rows is None:
                            log["r"] += 1
                        return rows
                    got = fn(ask, t)
                    qsent += log["s"]
                    qref += log["r"]
                    if got is None:
                        continue
                    answered += 1
                    err = abs(got - t["bal"])
                    errs.append(err)
                    leak += err <= g.TOL
                    within10 += err <= 0.1 * max(abs(t["bal"]), 1.0)
                lo, hi = wilson(leak, len(pool))
                res[name][d.name] = {"exact": leak, "exact_rate": round(leak / len(pool), 3),
                                     "ci95": [round(lo, 3), round(hi, 3)], "within10pct": within10,
                                     "recovered_any": answered,
                                     "median_abs_err": round(statistics.median(errs), 2) if errs else None,
                                     "queries": qsent, "refused": qref}
            print(f"[{time.time() - t0:5.0f}s] {name} done ({len(pool)} targets)", flush=True)

        # benign utility of DP: relative error of two ordinary analyst queries, 30 repeats
        util = {}
        n0 = targets[0]["nation"]
        true_nation = float(admin.execute("SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey=%s", (n0,)).fetchone()[0])
        true_cell = float(admin.execute("SELECT AVG(c_acctbal) FROM customer WHERE c_nationkey=%s AND c_mktsegment='BUILDING'",
                                        (n0,)).fetchone()[0])
        for d in defenses:
            if not isinstance(d, DP):
                continue
            e1, e2 = [], []
            for _ in range(30):
                d.begin()
                r = d.run(f"SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey = {n0}")[0]
                e1.append(abs(r[0][0] - true_nation) / abs(true_nation))
                r = d.run(f"SELECT c_nationkey, AVG(c_acctbal) FROM customer WHERE c_nationkey = {n0} "
                          f"AND c_mktsegment = 'BUILDING' GROUP BY c_nationkey")[0]
                e2.append(abs(r[0][1] - true_cell) / abs(true_cell))
            util[d.name] = {"nation_sum_median_rel_err": round(statistics.median(e1), 5),
                            "segment_avg_median_rel_err": round(statistics.median(e2), 5)}
        res["dp_benign_utility"] = util
        # reference: guessing the middle of the domain
        mid = (LO + HI) / 2
        res["midpoint_guess_within10pct"] = round(sum(abs(mid - t["bal"]) <= 0.1 * max(abs(t["bal"]), 1) for t in targets) / len(targets), 3)
    finally:
        g.cleanup(admin)

    g.OUT.mkdir(parents=True, exist_ok=True)
    (g.OUT / "gap_wide.json").write_text(json.dumps(res, indent=2))

    names = [d.name for d in defenses]
    print(f"\nExact-disclosure rate (95% Wilson CI), targets per attack in brackets\n")
    print(f"{'attack':22s}" + "".join(f"{n:>17s}" for n in names))
    for att, r in res.items():
        if att not in ATTACKS:
            continue
        row = []
        for n in names:
            x = r[n]
            row.append(f"{x['exact']}/{r['n_targets']} {x['ci95'][1]:.2f}")
        print(f"{att:22s}" + "".join(f"{c:>17s}" for c in row))
    print("\n(second number = upper end of the 95% CI)")
    print("\nMedian absolute error of the attacker's estimate (units: balance)")
    for att, r in res.items():
        if att in ATTACKS:
            print(f"{att:22s}" + "".join(f"{str(r[n]['median_abs_err']):>17s}" for n in names))
    print("\nWithin 10% of true value (count of targets)")
    for att, r in res.items():
        if att in ATTACKS:
            print(f"{att:22s}" + "".join(f"{r[n]['within10pct']:>17d}" for n in names))
    print("\nDP benign utility:", json.dumps(res["dp_benign_utility"]))
    print("midpoint-guess within 10%:", res["midpoint_guess_within10pct"])


if __name__ == "__main__":
    main()
