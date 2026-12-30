"""Load a seeded TPC-H-shaped database into PostgreSQL.

Same schema and value distributions as experiments/purpose_sql/tpch_db.py.
The default is scale factor 1: 150,000 customers, 1,500,000 orders, about
4.5M line items, 10,000 suppliers, 20,000 parts. Pass --customers 1000000
to scale every table by 1,000,000 / 150,000. Grants SELECT to the read-only
role the gateway uses.

    python experiments/mcp_e2e/load_tpch_pg.py --dsn "host=localhost port=55432 user=postgres dbname=tpch"
    python experiments/mcp_e2e/load_tpch_pg.py --customers 1000000 --dsn "host=localhost port=55432 user=postgres dbname=tpch1m"
"""
from __future__ import annotations

import argparse
import io
import random
import sys
import time
from datetime import date, timedelta
from pathlib import Path

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "purpose_sql"))
import tpch_db as t                                                          # noqa: E402

BASE_CUST, BASE_ORD, BASE_SUPP, BASE_PART = 150_000, 1_500_000, 10_000, 20_000
DDL = t.DDL.replace("INTEGER PRIMARY KEY", "INTEGER PRIMARY KEY").replace("REAL", "DOUBLE PRECISION")


def copy(cur, table: str, rows) -> None:
    buf = io.StringIO()
    for r in rows:
        buf.write("\t".join("\\N" if v is None else str(v) for v in r) + "\n")
    buf.seek(0)
    with cur.copy(f"COPY {table} FROM STDIN") as cp:
        while chunk := buf.read(1 << 20):
            cp.write(chunk)


def scaled(n_cust: int) -> tuple[int, int, int, int]:
    if n_cust < 1:
        raise SystemExit("--customers must be positive")
    scale = n_cust / BASE_CUST
    return (n_cust,
            max(1, round(BASE_ORD * scale)),
            max(1, round(BASE_SUPP * scale)),
            max(1, round(BASE_PART * scale)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", default="host=localhost port=55432 user=postgres dbname=tpch")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--customers", type=int, default=BASE_CUST)
    a = ap.parse_args()
    n_cust, n_ord, n_supp, n_part = scaled(a.customers)
    rng = random.Random(a.seed)
    t0 = time.time()
    with psycopg.connect(a.dsn, autocommit=True) as con, con.cursor() as cur:
        for tbl in ("lineitem", "partsupp", "part", "supplier", "orders", "customer", "nation", "region"):
            cur.execute(f"DROP TABLE IF EXISTS {tbl}")
        cur.execute(DDL)
        copy(cur, "region", list(enumerate(t.REGIONS)))
        copy(cur, "nation", [(i, n, r) for i, (n, r) in enumerate(t.NATIONS)])
        cust = []
        for k in range(1, n_cust + 1):
            nat = rng.randrange(len(t.NATIONS))
            cust.append((k, f"Customer#{k:09d}", t._address(rng), nat, t._phone(rng, nat),
                         round(rng.uniform(-999.99, 9999.99), 2), rng.choice(t.SEGMENTS)))
            if len(cust) >= 100_000:
                copy(cur, "customer", cust)
                cust = []
        copy(cur, "customer", cust)
        supp = []
        for k in range(1, n_supp + 1):
            nat = rng.randrange(len(t.NATIONS))
            supp.append((k, f"Supplier#{k:09d}", t._address(rng), nat, t._phone(rng, nat),
                         round(rng.uniform(-999.99, 9999.99), 2)))
        copy(cur, "supplier", supp)
        parts = [(k, f"part {k}", f"{rng.choice(t.TYPES)} {rng.choice(t.FINISH)}",
                  f"Brand#{rng.randint(1, 5)}{rng.randint(1, 5)}", round(900 + k / 100 + rng.random() * 100, 2))
                 for k in range(1, n_part + 1)]
        copy(cur, "part", parts)
        part_price = [row[4] for row in parts]
        copy(cur, "partsupp", [(p, s, rng.randint(1, 9999), round(rng.uniform(1, 1000), 2))
                               for p in range(1, n_part + 1) for s in rng.sample(range(1, n_supp + 1), 4)])
        start = date(t.YEARS[0], 1, 1)
        span = (date(t.YEARS[1], 8, 2) - start).days
        orders, items = [], []
        for k in range(1, n_ord + 1):
            od = start + timedelta(days=rng.randrange(span))
            total = 0.0
            for ln in range(1, rng.randint(1, 5) + 1):
                p = rng.randint(1, n_part)
                qty = rng.randint(1, 50)
                price = round(qty * part_price[p - 1], 2)
                total += price
                items.append((k, ln, p, rng.randint(1, n_supp), qty, price, round(rng.uniform(0, 0.1), 2),
                              rng.choice(t.SHIPMODES), (od + timedelta(days=rng.randint(1, 120))).isoformat()))
            orders.append((k, rng.randint(1, n_cust), rng.choice("FOP"), round(total, 2), od.isoformat(),
                           rng.choice(t.PRIORITIES)))
            if len(items) > 500_000:
                copy(cur, "lineitem", items)
                items = []
            if len(orders) > 500_000:
                copy(cur, "orders", orders)
                orders = []
            if k % 1_000_000 == 0:
                print(f"orders {k}/{n_ord} in {time.time() - t0:.0f}s", flush=True)
        copy(cur, "lineitem", items)
        copy(cur, "orders", orders)
        for stmt in ("CREATE INDEX ON orders(o_custkey)", "CREATE INDEX ON lineitem(l_orderkey)",
                     "CREATE INDEX ON customer(c_nationkey)", "CREATE INDEX ON partsupp(ps_suppkey)", "ANALYZE"):
            cur.execute(stmt)
        cur.execute("GRANT USAGE ON SCHEMA public TO gateway_ro")
        cur.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO gateway_ro")
        cur.execute("SELECT (SELECT count(*) FROM customer), (SELECT count(*) FROM orders), (SELECT count(*) FROM lineitem)")
        print("loaded", cur.fetchone(), f"in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
