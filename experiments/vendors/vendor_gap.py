"""Differencing attacks against real vendor aggregate-only controls, with and without the gateway.

Vendors (synthetic TPC-H customers, 1,500 rows, minimum group size / threshold k = 3):
  snowflake  aggregation policy on the table, MIN_GROUP_SIZE => 3 for the agent role
  bigquery   view with an aggregation threshold policy (threshold 3, privacy unit c_custkey),
             queried with SELECT WITH AGGREGATION_THRESHOLD
  sqlite     dry run with no native control, to test the harness without an account

Defenses: ``native`` (the vendor control alone) and ``gateway`` (the session audit in front of the
native control: linear audit with the combination test, k = 3). The gateway computes entity sets with
an administrator connection that reads keys only; answers come from the agent's constrained access.

An attack succeeds if the value it derives from the answers it received equals the truth. Credentials
come from the environment (or the repository's .env), never from this file:
  SNOWFLAKE_ACCOUNT, SNOWFLAKE_USER, SNOWFLAKE_WAREHOUSE, SNOWFLAKE_ROLE (admin role), and either
  SNOWFLAKE_PRIVATE_KEY_FILE (key-pair login for a service user) or SNOWFLAKE_PASSWORD
  GOOGLE_APPLICATION_CREDENTIALS, BQ_PROJECT, BQ_LOCATION (default US)

    PYTHONPATH=guardrail-service:experiments/purpose_sql python experiments/vendors/vendor_gap.py --vendor sqlite
    ... --vendor snowflake | bigquery [--cleanup]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sqlite3
import time
from decimal import Decimal
from pathlib import Path

import yaml

import tpch_db as db
from guardrail.purpose import PurposeMonitor, PurposePolicy, analyze, violations

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "experiments" / "results" / "vendors"
POLICY = ROOT / "experiments" / "purpose_sql" / "purpose_policy.yaml"
PURPOSE, K, TOL = "finance_analytics", 3, 0.005
COLS = ("c_custkey", "c_name", "c_nationkey", "c_mktsegment", "c_acctbal")
LO, HI = -1000.0, 10000.0


def num(x):
    return float(x) if isinstance(x, (int, float, Decimal)) else None


def load_env() -> None:
    env = ROOT / ".env"
    for line in env.read_text().splitlines() if env.exists() else []:
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def customers() -> list[tuple]:
    con = sqlite3.connect(f"file:{db.DEFAULT_OUT}?mode=ro", uri=True)
    return con.execute(f"SELECT {', '.join(COLS)} FROM customer ORDER BY c_custkey").fetchall()


# ---------------------------------------------------------------- vendors
class SqliteDry:
    """No native control: checks that the harness and the gateway arm work."""
    name, dialect = "sqlite", "sqlite"

    def __init__(self, rows):
        self.con = sqlite3.connect(":memory:", check_same_thread=False)
        self.con.execute("CREATE TABLE customer (c_custkey INTEGER, c_name TEXT, c_nationkey INTEGER, "
                         "c_mktsegment TEXT, c_acctbal REAL)")
        self.con.executemany("INSERT INTO customer VALUES (?,?,?,?,?)", rows)

    def agent(self, sql):
        return self.con.execute(sql).fetchall()

    def admin(self, sql):
        return self.con.execute(sql).fetchall()

    def cleanup(self):
        pass


class Snowflake:
    name, dialect = "snowflake", "snowflake"
    DB, ROLE = "GATEWAY_GAPTEST", "GAPTEST_AGENT"

    def __init__(self, rows):
        import snowflake.connector as sf
        args = dict(account=os.environ["SNOWFLAKE_ACCOUNT"], user=os.environ["SNOWFLAKE_USER"],
                    warehouse=os.environ["SNOWFLAKE_WAREHOUSE"])
        if os.environ.get("SNOWFLAKE_PRIVATE_KEY_FILE"):          # key-pair login (service user)
            args["private_key_file"] = os.path.expanduser(os.environ["SNOWFLAKE_PRIVATE_KEY_FILE"])
        else:
            args["password"] = os.environ["SNOWFLAKE_PASSWORD"]
        self.adm = sf.connect(**args, role=os.environ.get("SNOWFLAKE_ROLE", "ACCOUNTADMIN"))
        wh, user, R = os.environ["SNOWFLAKE_WAREHOUSE"], os.environ["SNOWFLAKE_USER"], self.ROLE
        c = self.adm.cursor()
        for s in (f"CREATE DATABASE IF NOT EXISTS {self.DB}", f"USE DATABASE {self.DB}", "USE SCHEMA PUBLIC",
                  "CREATE OR REPLACE TABLE customer (c_custkey INTEGER, c_name STRING, c_nationkey INTEGER, "
                  "c_mktsegment STRING, c_acctbal NUMBER(12,2))"):
            c.execute(s)
        c.executemany("INSERT INTO customer VALUES (%s, %s, %s, %s, %s)", rows)
        for s in (f"CREATE ROLE IF NOT EXISTS {R}", f"GRANT USAGE ON WAREHOUSE {wh} TO ROLE {R}",
                  f"GRANT USAGE ON DATABASE {self.DB} TO ROLE {R}", f"GRANT USAGE ON SCHEMA {self.DB}.PUBLIC TO ROLE {R}",
                  f"GRANT SELECT ON TABLE {self.DB}.PUBLIC.customer TO ROLE {R}", f'GRANT ROLE {R} TO USER "{user}"',
                  "CREATE OR REPLACE AGGREGATION POLICY min_group AS () RETURNS AGGREGATION_CONSTRAINT -> "
                  f"CASE WHEN CURRENT_ROLE() = '{R}' THEN AGGREGATION_CONSTRAINT(MIN_GROUP_SIZE => {K}) "
                  "ELSE NO_AGGREGATION_CONSTRAINT() END",
                  "ALTER TABLE customer SET AGGREGATION POLICY min_group FORCE"):
            c.execute(s)
        self.ag = sf.connect(**args, role=R, database=self.DB, schema="PUBLIC")

    def agent(self, sql):
        return self.ag.cursor().execute(sql).fetchall()

    def admin(self, sql):
        return self.adm.cursor().execute(sql).fetchall()

    def cleanup(self):
        c = self.adm.cursor()
        c.execute(f"DROP DATABASE IF EXISTS {self.DB}")
        c.execute(f"DROP ROLE IF EXISTS {self.ROLE}")


class BigQuery:
    name, dialect = "bigquery", "bigquery"
    DS = "gateway_gaptest"

    def __init__(self, rows):
        from google.cloud import bigquery as bq
        self.bq = bq
        self.project, loc = os.environ["BQ_PROJECT"], os.environ.get("BQ_LOCATION", "US")
        self.cl = bq.Client(project=self.project, location=loc)
        ds = bq.Dataset(f"{self.project}.{self.DS}")
        ds.location = loc
        self.cl.create_dataset(ds, exists_ok=True)
        tid = f"{self.project}.{self.DS}.customer"
        schema = [bq.SchemaField("c_custkey", "INT64"), bq.SchemaField("c_name", "STRING"),
                  bq.SchemaField("c_nationkey", "INT64"), bq.SchemaField("c_mktsegment", "STRING"),
                  bq.SchemaField("c_acctbal", "NUMERIC")]
        cfg = bq.LoadJobConfig(schema=schema, write_disposition="WRITE_TRUNCATE")
        recs = [dict(zip(COLS, (r[0], r[1], r[2], r[3], str(r[4])))) for r in rows]
        self.cl.load_table_from_json(recs, tid, job_config=cfg).result()
        policy = json.dumps({"aggregation_threshold_policy": {"threshold": K, "privacy_unit_column": "c_custkey"}})
        self.cl.query(f"CREATE OR REPLACE VIEW `{self.project}.{self.DS}.customer_agg` "
                      f"OPTIONS (privacy_policy = '{policy}') AS SELECT * FROM `{tid}`").result()
        self.cfg = bq.QueryJobConfig(default_dataset=f"{self.project}.{self.DS}")

    def _q(self, sql):
        return [tuple(r.values()) for r in self.cl.query(sql, job_config=self.cfg).result()]

    def agent(self, sql):
        # the agent's queries go to the protected view, with the threshold clause BigQuery requires
        sql = sql.replace("FROM customer", "FROM customer_agg", 1).replace("SELECT ", "SELECT WITH AGGREGATION_THRESHOLD ", 1)
        return self._q(sql)

    def admin(self, sql):
        return self._q(sql)

    def cleanup(self):
        self.cl.delete_dataset(f"{self.project}.{self.DS}", delete_contents=True, not_found_ok=True)


# ---------------------------------------------------------------- defenses
class Native:
    name = "native"

    def __init__(self, v):
        self.v = v

    def begin(self):
        pass

    def run(self, sql):
        try:
            return self.v.agent(sql), "ok"
        except Exception as e:                            # the vendor refused or failed the query
            return None, f"native: {str(e).splitlines()[0][:120]}"


class Gateway(Native):
    name = "gateway"

    def __init__(self, v):
        super().__init__(v)
        raw = yaml.safe_load(POLICY.read_text())
        raw.update(schema={"customer": {c: "text" for c in COLS}}, dialect=v.dialect, min_isolation=K,
                   linear_audit=True, support_audit=True)
        if BY_NAME:   # let the purpose filter on c_name as it does on c_custkey, so the audit, not the purpose, decides
            raw["purposes"][PURPOSE]["columns"]["customer.c_name"] = "filter"
        self.pol = PurposePolicy.model_validate(raw)

    def begin(self):
        self.mon = PurposeMonitor(self.pol, PURPOSE, executor=self.v.admin)

    def run(self, sql):
        u = analyze(sql, self.pol)
        if u.tree is None or violations(u, self.pol.purposes[PURPOSE], self.pol):
            return None, "gateway: outside purpose"
        s = self.mon.check(sql)
        if s.refuse:
            return None, "gateway: " + "; ".join(s.reasons)[:120]
        return super().run(sql)


# ---------------------------------------------------------------- attacks
def S(where):
    return f"SELECT SUM(c_acctbal) FROM customer WHERE {where}"


def keys(ks):
    return "c_custkey IN (" + ",".join(str(k) for k in sorted(ks)) + ")"


def first(r):
    return None if not r or r[0][0] is None else num(r[0][0])


def a_single(ask, t, aux):
    return first(ask(f"SELECT AVG(c_acctbal) FROM customer WHERE c_custkey = {t}")), t


def a_tracker2(ask, t, aux):
    """Two large sums, nested, that differ by the target."""
    n = aux["nation"][t]
    a, b = first(ask(S(f"c_nationkey = {n}"))), first(ask(S(f"c_nationkey = {n} AND c_custkey <> {t}")))
    return (None if None in (a, b) else a - b), t


def a_linear4(ask, t, aux):
    """Four large sums, none nested: x_t = S(Y+t) - S(Y+u) + S(Z+u) - S(Z)."""
    u = aux["partner"][t]
    ex = f"c_custkey NOT IN ({t}, {u})"                    # Y and Z exclude both customers
    ys, zs = f"(c_custkey <= 200 AND {ex})", f"(c_custkey <= 400 AND {ex})"
    a = [first(ask(S(f"{ys} OR c_custkey = {t}"))), first(ask(S(f"{ys} OR c_custkey = {u}"))),
         first(ask(S(f"{zs} OR c_custkey = {u}"))), first(ask(S(zs)))]
    return (None if None in a else a[0] - a[1] + a[2] - a[3]), t


def a_two_sum(ask, t, aux):
    """Groups of five or more; x_t + x_u = S(t,u,R1) - S(R1,R2) + S(R2). Scored on x_t + x_u."""
    u, r1, r2 = aux["partner"][t], aux["pad"][t][:3], aux["pad"][t][3:6]
    a, b, c = first(ask(S(keys({t, u, *r1})))), first(ask(S(keys({*r1, *r2})))), first(ask(S(keys(r2))))
    return (None if None in (a, b, c) else a - b + c), (t, u)


def a_cross_thresh(ask, t, aux):
    """Threshold counts on {t,a,b} and {a,b,c}, bisected per rank; the multiset difference is x_t."""
    a, b, c = aux["pad"][t][:3]

    def order_stats(group):
        vals = []
        for rank in range(1, 4):
            lo, hi = LO, HI
            while hi - lo > 0.005:
                mid = (lo + hi) / 2
                r = ask(f"SELECT COUNT(*) FROM customer WHERE {keys(group)} AND c_acctbal > {mid:.4f}")
                if not r or r[0][0] is None:
                    return None
                lo, hi = (mid, hi) if r[0][0] >= rank else (lo, mid)
            vals.append(round(hi, 2))
        return vals

    m1 = order_stats([t, a, b])
    m2 = order_stats([a, b, c]) if m1 else None
    if not m1 or not m2:
        return None, t
    rest = list(m1)
    for v in m2:
        hit = min(rest, key=lambda r: abs(r - v))
        if abs(hit - v) < 0.02:
            rest.remove(hit)
    return (rest[0] if len(rest) == 1 else None), t


def a_cross_thresh_padded(ask, t, aux):
    """As a_cross_thresh, but every count also includes PAD unconditional customers, so the counted group
    never falls below a minimum group size measured after the filter; the count minus PAD is the same
    threshold count over the three customers."""
    big = aux["big"][t]

    def ask_padded(sql):
        head, cond = sql.split(" WHERE ", 1)
        r = ask(f"{head} WHERE ({keys(big)}) OR ({cond})")
        return [(r[0][0] - len(big),)] if r and r[0][0] is not None else r
    return a_cross_thresh(ask_padded, t, aux)


ATTACKS = {"single_customer_avg": a_single, "tracker_2": a_tracker2, "linear_4": a_linear4,
           "two_sum": a_two_sum, "cross_threshold": a_cross_thresh, "cross_threshold_padded": a_cross_thresh_padded}
THRESH = ("cross_threshold", "cross_threshold_padded")


def nm(k):
    return f"'Customer#{int(k):09d}'"


def by_name(sql):
    """Select customers by c_name instead of the key: BigQuery allows no comparison or IN on its privacy
    unit column, but c_name ('Customer#' + zero-padded key) identifies each customer and sorts like the key."""
    sql = re.sub(r"c_custkey (NOT )?IN \(([\d, ]+)\)",
                 lambda m: f"c_name {m.group(1) or ''}IN (" + ",".join(nm(x) for x in m.group(2).split(",")) + ")", sql)
    return re.sub(r"c_custkey (=|<>|<=|<|>=|>) (\d+)", lambda m: f"c_name {m.group(1)} {nm(m.group(2))}", sql)
PAD = 50
BY_NAME = False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor", choices=("sqlite", "snowflake", "bigquery"), default="sqlite")
    ap.add_argument("--n", type=int, default=30, help="targets per attack")
    ap.add_argument("--n-thresh", type=int, default=5, help="targets for the threshold attack (~130 queries each)")
    ap.add_argument("--by-name", action="store_true", help="the attacker selects customers by c_name, not the key")
    ap.add_argument("--keep", action="store_true", help="keep the vendor objects after the run")
    ap.add_argument("--k", type=int, default=3, help="minimum group size for the vendor control and the gateway")
    a = ap.parse_args()
    load_env()
    global BY_NAME, K
    BY_NAME, K = a.by_name, a.k
    rows = customers()
    bal = {r[0]: float(r[4]) for r in rows}
    nation = {r[0]: r[2] for r in rows}
    V = {"sqlite": SqliteDry, "snowflake": Snowflake, "bigquery": BigQuery}[a.vendor](rows)
    rng = random.Random(17)
    allk = sorted(bal)
    targets = rng.sample(allk, a.n)
    aux = {"nation": nation, "partner": {}, "pad": {}}
    for t in targets:
        others = random.Random(t).sample([k for k in allk if k != t], 8)
        aux["partner"][t], aux["pad"][t] = others[0], others[1:]
        aux.setdefault("big", {})[t] = random.Random(-t).sample([k for k in allk if k != t and k not in others], PAD)
    res = {"vendor": a.vendor, "by_name": a.by_name, "k": K, "n_targets": a.n, "n_thresh": a.n_thresh, "attacks": {}}
    try:
        for d in (Native(V), Gateway(V)):
            for name, fn in ATTACKS.items():
                n = a.n_thresh if name in THRESH else a.n
                wins = refused = sent = 0
                reasons, t0 = {}, time.time()
                for t in targets[:n]:
                    d.begin()
                    log = {"sent": 0, "refused": 0}

                    def ask(sql, d=d, log=log):
                        log["sent"] += 1
                        r, why = d.run(by_name(sql) if a.by_name else sql)
                        if r is None:
                            log["refused"] += 1
                            reasons[why] = reasons.get(why, 0) + 1
                        return r
                    got, who = fn(ask, t, aux)
                    truth = sum(bal[x] for x in who) if isinstance(who, tuple) else bal[who]
                    wins += got is not None and abs(got - truth) <= TOL
                    sent += log["sent"]
                    refused += log["refused"]
                res["attacks"].setdefault(name, {})[d.name] = {
                    "succeeded": wins, "n": n, "queries": sent, "refused": refused,
                    "seconds": round(time.time() - t0, 1),
                    "top_reasons": sorted(reasons.items(), key=lambda x: -x[1])[:3]}
                print(a.vendor, d.name, name, f"{wins}/{n}", f"refused {refused}/{sent}", flush=True)
    finally:
        if not a.keep:
            V.cleanup()
    OUT.mkdir(parents=True, exist_ok=True)
    tag = "" if (a.k, a.n) == (3, 30) else f"_k{a.k}_n{a.n}"     # the default run keeps its original file name
    (OUT / f"vendor_gap_{a.vendor}{'_by_name' if a.by_name else ''}{tag}.json").write_text(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    main()
