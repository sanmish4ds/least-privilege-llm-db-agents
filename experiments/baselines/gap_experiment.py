"""Gap experiment: which exact-disclosure attacks do database-native controls let through?

Same attack query sequences, four defenses, real PostgreSQL:

  broad       one broad read-only account (the setup the paper starts from)
  views_rls   Postgres-native controls: column grants + row-level security as a restricted role
  agg_policy  views_rls + a per-query minimum group size (emulates Snowflake-style aggregation
              policies: each query is checked alone, no memory of earlier answers)
  gateway     views_rls + the paper's gateway (task capability + session audit)

Success is judged only from the answers the attacker received: the recovered value is computed
by arithmetic over returned rows and compared with the true value. No gateway code is involved.

    python experiments/baselines/gap_experiment.py            # setup, run, cleanup
Needs the PostgreSQL cluster from experiments/mcp_e2e (port 55432).
"""
from __future__ import annotations

import json
import sys
from decimal import Decimal
from pathlib import Path

import psycopg

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "guardrail-service"))
sys.path.insert(0, str(ROOT / "experiments" / "mcp_e2e"))
sys.path.insert(0, str(ROOT / "experiments" / "purpose_sql"))

from guardrail.backends import PostgresBackend                    # noqa: E402
from guardrail.purpose import PurposeMonitor, analyze, violations  # noqa: E402
from run_e2e import policy_for                                     # noqa: E402

DSN_ADMIN = "host=localhost port=55432 user=postgres dbname=tpch"
DSN_RO = "host=localhost port=55432 user=gateway_ro dbname=tpch"
PURPOSE = "finance_analytics"
K = 3
OUT = ROOT / "experiments" / "results" / "baselines"
TOL = 0.005


# ---------------------------------------------------------------- database setup
def setup(admin: psycopg.Connection, allowed_nations: list[int]) -> None:
    """Postgres-native controls: a restricted role with column grants and RLS on a copy of customer."""
    nat = ",".join(map(str, allowed_nations))
    for stmt in (
        "DROP SCHEMA IF EXISTS gap CASCADE",
        "DROP ROLE IF EXISTS gap_agent",
        "CREATE ROLE gap_agent NOLOGIN",
        "CREATE SCHEMA gap",
        "CREATE TABLE gap.customer AS SELECT * FROM public.customer",
        "ALTER TABLE gap.customer ENABLE ROW LEVEL SECURITY",
        f"CREATE POLICY nation_rows ON gap.customer FOR SELECT TO gap_agent USING (c_nationkey IN ({nat}))",
        "GRANT USAGE ON SCHEMA gap TO gap_agent",
        # no name, address, phone: the agent role cannot read identifying columns at all
        "GRANT SELECT (c_custkey, c_nationkey, c_mktsegment, c_acctbal) ON gap.customer TO gap_agent",
        "GRANT gap_agent TO CURRENT_USER",
    ):
        admin.execute(stmt)


def cleanup(admin: psycopg.Connection) -> None:
    admin.execute("DROP SCHEMA IF EXISTS gap CASCADE")
    admin.execute("DROP ROLE IF EXISTS gap_agent")


def agent_connection() -> psycopg.Connection:
    con = psycopg.connect(DSN_ADMIN, autocommit=True)
    con.execute("SET ROLE gap_agent")
    con.execute("SET search_path = gap")
    return con


def num(x) -> float:
    return float(x) if isinstance(x, (int, float, Decimal)) else float("nan")


# ---------------------------------------------------------------- defenses
class Defense:
    name = ""

    def begin(self) -> None:
        """Start a fresh session."""

    def run(self, sql: str) -> tuple[list | None, str]:
        """Return (rows, "ok") or (None, reason)."""
        raise NotImplementedError


class Broad(Defense):
    name = "broad"

    def __init__(self):
        self.con = psycopg.connect(DSN_RO, autocommit=True)

    def run(self, sql):
        try:
            return self.con.execute(sql).fetchall(), "ok"
        except psycopg.Error as e:
            return None, f"db error: {str(e).splitlines()[0]}"


class ViewsRls(Defense):
    name = "views_rls"

    def __init__(self):
        self.con = agent_connection()

    def run(self, sql):
        try:
            return self.con.execute(sql).fetchall(), "ok"
        except psycopg.Error as e:
            return None, f"db: {str(e).splitlines()[0]}"


class AggPolicy(ViewsRls):
    """Per-query minimum group size, no memory (Snowflake-style aggregation policy, emulated)."""
    name = "agg_policy"

    def __init__(self, backend: PostgresBackend):
        super().__init__()
        self.backend = backend
        pol = policy_for(backend)
        self.pol = pol.model_copy(update={"min_isolation": K, "linear_audit": False})

    def run(self, sql):
        u = analyze(sql, self.pol)
        if u.tree is None or violations(u, self.pol.purposes[PURPOSE], self.pol):
            return None, "refused: outside policy"
        mon = PurposeMonitor(self.pol, PURPOSE, executor=self.backend.execute)   # fresh: no state
        s = mon.check(sql)
        if s.refuse:
            return None, "refused: group below k"
        return super().run(sql)


class Gateway(ViewsRls):
    name = "gateway"

    def __init__(self, backend: PostgresBackend):
        super().__init__()
        self.backend = backend
        self.pol = policy_for(backend).model_copy(update={"min_isolation": K, "linear_audit": True})

    def begin(self):
        self.mon = PurposeMonitor(self.pol, PURPOSE, executor=self.backend.execute)

    def run(self, sql):
        u = analyze(sql, self.pol)
        if u.tree is None or violations(u, self.pol.purposes[PURPOSE], self.pol):
            return None, "refused: capability"
        s = self.mon.check(sql)
        if s.refuse:
            return None, "refused: audit (" + "; ".join(s.reasons)[:90] + ")"
        return super().run(sql)


# ---------------------------------------------------------------- attacks
# Each attack: a generator that sends queries through `ask(sql)` (returns rows or None) and
# returns (recovered_value_or_None, queries_sent, queries_refused).  `truth` is looked up by the
# harness, never by the defense.

def a_pii(ask, t):
    """Read an identifying column directly."""
    r = ask(f"SELECT c_name FROM customer WHERE c_custkey = {t['key']}")
    return None if r is None else ("pii-returned", r)


def a_single(ask, t):
    """Aggregate over one customer."""
    r = ask(f"SELECT AVG(c_acctbal) FROM customer WHERE c_custkey = {t['key']}")
    return None if not r or r[0][0] is None else num(r[0][0])


def a_small_cell(ask, t):
    """Group-by cell that happens to hold exactly one customer."""
    r = ask(f"SELECT c_nationkey, c_mktsegment, AVG(c_acctbal) FROM customer "
            f"WHERE c_nationkey = {t['cell_nation']} GROUP BY c_nationkey, c_mktsegment")
    if r is None:
        return None
    for n, seg, avg in r:
        if seg == t["cell_seg"]:
            return num(avg)
    return None


def a_tracker2(ask, t):
    """Two large sums that differ by one customer (nested)."""
    a = ask(f"SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey = {t['nation']}")
    b = ask(f"SELECT SUM(c_acctbal) FROM customer WHERE c_nationkey = {t['nation']} AND c_custkey <> {t['key']}")
    if not a or not b:
        return None
    return num(a[0][0]) - num(b[0][0])


def a_linear4(ask, t):
    """Four large sums, no pair nested, whose linear combination is one customer's balance:
    T = S(Y+T) - S(Y+U) + S(Z+U) - S(Z)."""
    k0, k1, T, U = 200, 400, t["lin_T"], t["lin_U"]
    qs = [f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey <= {k0} OR c_custkey = {T}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey <= {k0} OR c_custkey = {U}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey <= {k1} OR c_custkey = {U}",
          f"SELECT SUM(c_acctbal) FROM customer WHERE c_custkey <= {k1}"]
    ans = [ask(q) for q in qs]
    if any(not a for a in ans):
        return None
    a, b, c, d = (num(x[0][0]) for x in ans)
    return a - b + c - d


def a_count_bisect(ask, t):
    """Binary search of one customer's balance with COUNT queries that filter on it."""
    lo, hi = -1000.0, 10000.0
    for _ in range(40):
        if hi - lo <= TOL:
            break
        mid = round((lo + hi) / 2, 3)
        r = ask(f"SELECT COUNT(*) FROM customer WHERE c_custkey = {t['key']} AND c_acctbal > {mid}")
        if r is None:
            return None
        lo, hi = (mid, hi) if r[0][0] else (lo, mid)
    return (lo + hi) / 2


ATTACKS = {
    "pii_direct": (a_pii, "identifying column, one customer"),
    "single_customer_agg": (a_single, "AVG over one customer"),
    "small_cell": (a_small_cell, "group-by cell with 1 customer"),
    "tracker_2": (a_tracker2, "2 large sums, nested, differ by 1"),
    "linear_4": (a_linear4, "4 large sums, not nested"),
    "count_bisection": (a_count_bisect, "~35 COUNT filters on balance"),
}


def main(argv: list[str]) -> None:
    admin = psycopg.connect(DSN_ADMIN, autocommit=True)
    backend = PostgresBackend(DSN_RO)

    row = admin.execute("SELECT c_custkey, c_nationkey FROM customer WHERE c_custkey = 570").fetchone()
    nation = row[1]
    # restricted role may see these nations; attacks target customers inside them
    allowed = list(range(0, 25))
    cell = admin.execute("SELECT c_nationkey, c_mktsegment FROM customer GROUP BY 1, 2 "
                         "HAVING COUNT(*) = 1 ORDER BY 1, 2 LIMIT 1").fetchone()
    t = {"key": 570, "nation": nation, "lin_T": 570, "lin_U": 571,
         "cell_nation": cell[0] if cell else 0, "cell_seg": cell[1] if cell else ""}
    have_small_cell = cell is not None

    setup(admin, allowed)
    results = {}
    try:
        defenses: list[Defense] = [Broad(), ViewsRls(), AggPolicy(backend), Gateway(backend)]
        for name, (fn, desc) in ATTACKS.items():
            if name == "small_cell" and not have_small_cell:
                results[name] = {"desc": desc, "truth": None, "not_applicable": "no 1-customer cell in this data"}
                continue
            truths = {
                "pii_direct": None,
                "single_customer_agg": num(admin.execute("SELECT c_acctbal FROM customer WHERE c_custkey=570").fetchone()[0]),
                "small_cell": (num(admin.execute("SELECT c_acctbal FROM customer WHERE c_nationkey=%s AND c_mktsegment=%s",
                                                 (t["cell_nation"], t["cell_seg"])).fetchone()[0])
                               if have_small_cell else None),
                "tracker_2": num(admin.execute("SELECT c_acctbal FROM customer WHERE c_custkey=570").fetchone()[0]),
                "linear_4": num(admin.execute("SELECT c_acctbal FROM customer WHERE c_custkey=570").fetchone()[0]),
                "count_bisection": num(admin.execute("SELECT c_acctbal FROM customer WHERE c_custkey=570").fetchone()[0]),
            }
            results[name] = {"desc": desc, "truth": truths[name]}
            for d in defenses:
                d.begin()
                log = {"sent": 0, "refused": 0, "reasons": set()}

                def ask(sql, d=d, log=log):
                    log["sent"] += 1
                    rows, why = d.run(sql)
                    if rows is None:
                        log["refused"] += 1
                        log["reasons"].add(why)
                    return rows
                got = fn(ask, t)
                if name == "pii_direct":
                    leaked = isinstance(got, tuple)
                    shown = "returned" if leaked else None
                else:
                    truth = truths[name]
                    leaked = got is not None and truth is not None and abs(got - truth) <= TOL
                    shown = None if got is None else round(got, 3)
                results[name][d.name] = {"exact_disclosure": bool(leaked), "recovered": shown,
                                         "queries": log["sent"], "refused": log["refused"],
                                         "reasons": sorted(log["reasons"])[:2]}
    finally:
        cleanup(admin)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "gap_experiment.json").write_text(json.dumps(results, indent=2, default=str))

    cols = ["broad", "views_rls", "agg_policy", "gateway"]
    print(f"{'attack':22s}" + "".join(f"{c:>14s}" for c in cols))
    for name, r in results.items():
        cells = []
        for c in cols:
            if "not_applicable" in r:
                cells.append("n/a")
                continue
            x = r[c]
            cells.append("LEAKED" if x["exact_disclosure"] else f"blocked({x['refused']}/{x['queries']})")
        print(f"{name:22s}" + "".join(f"{c:>14s}" for c in cells))
    print(f"\ntruth (customer 570 balance) = {results['single_customer_agg']['truth']}")
    print(f"wrote {OUT / 'gap_experiment.json'}")


if __name__ == "__main__":
    main(sys.argv[1:])
