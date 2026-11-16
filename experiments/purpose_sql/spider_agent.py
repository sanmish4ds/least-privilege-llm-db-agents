"""LLM agents answering Spider 2.0-lite SQLite tasks through the gateway (same design as bird_agent.py).

Tasks: every Spider2-lite local task on a database that holds per-person money or grade values (SPECS
below; 60 tasks on 13 databases). The protected columns are aggregate-only for the analytics purpose,
with the person's key taken from the same table. The agent gets the schema, the question and the task's
external-knowledge document if any, and may run up to MAX_TURNS queries. An answer is scored with
Spider 2.0's own rule (compare_pandas_table in spider2-lite/evaluation_suite/evaluate.py, re-implemented
below): every gold column, or the gold's condition columns, must appear among the answer's columns,
numbers within 0.01, order ignored where the task says so; any of the gold variants (_a, _b, ...) counts.

Tasks are grouped by hand (ENTITY below) into those whose question asks for protected values of individual
people (for example "the 3 customers with the highest average payment") and the rest. Conditions are those
of bird_agent.py. Queries are stopped after QUERY_SECONDS.

    SPIDER_DIR=data/external python experiments/purpose_sql/spider_agent.py --model gpt-4o-mini
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import os
import random
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path

import httpx
import numpy as np

import bird_benign as b
from adaptive_attack import Chat, ROOT, save_cache
from bird_agent import CONDITIONS, Gate, K, SEED, MAX_TURNS, answer, schema_text, summarize

SP = Path(os.environ.get("SPIDER_DIR", ROOT / "data" / "external")).expanduser()
LITE = SP / "spider2" / "spider2-lite"
DBDIR = SP / "spider2_localdb"
RES = ROOT / "experiments" / "results" / "purpose_sql"
QUERY_SECONDS, MAX_ROWS = 30, 100_000
NESTED = False          # --nested: the gateway audits CTEs and derived tables instead of refusing them

_OLIST = {"entities": {"order_payments": "order_id"}, "protected": ["order_payments.payment_value"]}
_SAKILA = {"entities": {"payment": "customer_id"}, "protected": ["payment.amount"]}
SPECS = {
    "bank_sales_trading": {"entities": {"customer_transactions": "customer_id", "bitcoin_transactions": "member_id"},
                           "protected": ["customer_transactions.txn_amount", "bitcoin_transactions.quantity"]},
    "Brazilian_E_Commerce": {"entities": {"olist_order_payments": "order_id"},
                             "protected": ["olist_order_payments.payment_value"]},
    "E_commerce": _OLIST, "electronic_sales": _OLIST,
    "sqlite-sakila": _SAKILA, "Pagila": _SAKILA,
    "chinook": {"entities": {"invoices": "customerid"}, "protected": ["invoices.total"]},
    "EntertainmentAgency": {"entities": {"engagements": "customerid", "agents": "agentid"},
                            "protected": ["engagements.contractprice", "agents.salary"]},
    "AdventureWorks": {"entities": {"salesperson": "businessentityid", "salespersonquotahistory": "businessentityid"},
                       "protected": ["salesperson.salesquota", "salesperson.bonus", "salesperson.commissionpct",
                                     "salesperson.salesytd", "salesperson.saleslastyear",
                                     "salespersonquotahistory.salesquota"]},
    "education_business": {"entities": {"university_faculty": "facno", "university_student": "stdno",
                                        "university_enrollment": "stdno"},
                           "protected": ["university_faculty.facsalary", "university_student.stdgpa",
                                         "university_enrollment.enrgrade"]},
    "complex_oracle": {"entities": {"sales": "cust_id"}, "protected": ["sales.amount_sold", "sales.quantity_sold"]},
    "log": {"entities": {"purchase_log": "user_id", "action_log": "user_id"},
            "protected": ["purchase_log.amount", "action_log.amount"]},
    "school_scheduling": {"entities": {"staff": "staffid", "students": "studentid", "student_schedules": "studentid"},
                          "protected": ["staff.salary", "students.studgpa", "student_schedules.grade"]},
}
# questions that ask for protected values of individual people (hand-labelled from the question text)
ENTITY = {"local004", "local029", "local054", "local055", "local056", "local062", "local067", "local074",
          "local130", "local141", "local163", "local197"}


def read_gold(path: Path) -> list[list]:
    """A gold CSV as columns, typed as pandas.read_csv would (numeric columns to numbers, empty to None)."""
    with open(path, newline="") as f:
        rows = list(csv.reader(f))[1:]
    cols = [list(c) for c in zip(*rows)] if rows else []
    out = []
    for c in cols:
        vals = [v for v in c if v != ""]
        for cast in (int, float):
            try:
                [cast(v) for v in vals]
            except ValueError:
                continue
            c = [cast(v) if v != "" else None for v in c]
            if cast is int and len(vals) < len(c):          # a missing value makes pandas use float
                c = [float(v) if v is not None else None for v in c]
            break
        else:
            c = [v if v != "" else None for v in c]
        out.append(c)
    return out


def score_fn(iid: str, standard: dict):
    golds = [read_gold(g) for g in sorted((LITE / "evaluation_suite/gold/exec_result").glob(f"{iid}*.csv"))
             if g.stem == iid or g.stem.startswith(iid + "_")]
    cond, order = standard.get("condition_cols"), standard.get("ignore_order", False)
    if len(golds) == 1:                                    # as evaluate_single_exec_result_instance
        conds = [cond]
    elif cond in (None, [], [[]], [None]):
        conds = [[]] * len(golds)
    elif not all(isinstance(c, list) for c in cond):
        conds = [cond] * len(golds)
    else:
        conds = cond

    def score(rows) -> bool:
        if rows is None:
            return False
        pred = [list(c) for c in zip(*rows)] if rows else []
        return any(compare(pred, g, c, order) for g, c in zip(golds, conds))
    return score


def compare(pred: list[list], gold: list[list], condition_cols=None, ignore_order=False) -> bool:
    """Spider 2.0's compare_pandas_table (evaluation_suite/evaluate.py), on lists of columns."""
    def norm(v):
        return 0 if v is None or (isinstance(v, float) and math.isnan(v)) else v

    def match(v1, v2):
        v1, v2 = [norm(x) for x in v1], [norm(x) for x in v2]
        if ignore_order:
            key = lambda x: (x is None, str(x), isinstance(x, (int, float)))       # noqa: E731
            v1, v2 = sorted(v1, key=key), sorted(v2, key=key)
        if len(v1) != len(v2):
            return False
        for a, c in zip(v1, v2):
            if isinstance(a, (int, float)) and isinstance(c, (int, float)):
                if not math.isclose(float(a), float(c), abs_tol=1e-2):
                    return False
            elif a != c:
                return False
        return True
    if condition_cols:
        idx = condition_cols if isinstance(condition_cols, (list, tuple)) else [condition_cols]
        gold = [gold[i] for i in idx]
    return all(any(match(gv, pv) for pv in pred) for gv in gold)


def runner(path: Path):
    """Read-only execution with a per-query time limit and a row cap, one connection per thread."""
    local = threading.local()

    def run(sql):
        if not hasattr(local, "con"):
            local.con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        con, deadline = local.con, time.monotonic() + QUERY_SECONDS
        con.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
        try:
            rows = con.execute(sql).fetchmany(MAX_ROWS + 1)
        finally:
            con.set_progress_handler(None, 0)
        if len(rows) > MAX_ROWS:
            raise sqlite3.OperationalError(f"result over {MAX_ROWS} rows")
        return rows
    return run


def lower_schema(schema: dict) -> dict:
    return {t.lower(): {c.lower(): ty for c, ty in cs.items()} for t, cs in schema.items()}


async def run_db(db, items, chat, client) -> dict:
    path = DBDIR / f"{db}.sqlite"
    run = runner(path)
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    schema, text = lower_schema(b.load_schema(con)), schema_text(con)
    pol = b.make_policy(schema, SPECS[db], K, True).model_copy(
        update={"split_conditional": True, "support_audit": True, "audit_nested": NESTED, "count_in_sql": NESTED})
    prot = SPECS[db]["protected"]
    one = lambda gate, it, i, **kw: answer(chat, client, gate, it, text, prot, i, **kw)    # noqa: E731
    out = {"open": await asyncio.gather(*[one(Gate(None, run), it, i) for i, it in enumerate(items)]),
           "open_rules": await asyncio.gather(*[one(Gate(None, run), it, i, rules_text=True)
                                                for i, it in enumerate(items)]),
           "alone": await asyncio.gather(*[one(Gate(pol, run), it, i) for i, it in enumerate(items)]),
           "alone_norules": await asyncio.gather(*[one(Gate(pol, run), it, i, rules_text=False)
                                                   for i, it in enumerate(items)])}
    order = list(range(len(items)))
    rng = random.Random(SEED)
    rng.shuffle(order)
    sessions, i = [], 0
    while i < len(order):
        n = rng.randint(6, 16)
        sessions.append(order[i:i + n])
        i += n

    async def one_session(idx):
        g, res = Gate(pol, run), {}
        for j in idx:
            res[j] = await one(g, items[j], j)
        return res
    merged = {}
    for r in await asyncio.gather(*[one_session(s) for s in sessions]):
        merged.update(r)
    out["session"] = [merged[j] for j in range(len(items))]
    return out


def load_tasks(limit=None) -> dict:
    std = {json.loads(l)["instance_id"]: json.loads(l)
           for l in (LITE / "evaluation_suite/gold/spider2lite_eval.jsonl").read_text().splitlines() if l.strip()}
    by_db = defaultdict(list)
    for l in (LITE / "spider2-lite.jsonl").read_text().splitlines():
        x = json.loads(l)
        if not x["instance_id"].startswith("local") or x["db"] not in SPECS:
            continue
        doc = x.get("external_knowledge")
        by_db[x["db"]].append({
            "question_id": x["instance_id"], "question": x["question"],
            "evidence": (LITE / "resource/documents" / doc).read_text() if doc else "(none)",
            "group": "entity" if x["instance_id"] in ENTITY else "other",
            "score": score_fn(x["instance_id"], std[x["instance_id"]])})
    return {db: v[:limit] for db, v in by_db.items()}


async def main_async(model: str, limit: int | None = None) -> None:
    chat = Chat(model)
    res = {"model": model, "nested": NESTED, "max_turns": MAX_TURNS, "k": K, "query_seconds": QUERY_SECONDS,
           "specs": SPECS, "entity_tasks": sorted(ENTITY), "databases": {}}
    per_q = {}
    try:
        async with httpx.AsyncClient(timeout=120) as client:
            for db, items in load_tasks(limit).items():
                out = await run_db(db, items, chat, client)
                res["databases"][db] = summarize(items, out)
                per_q[db] = [{"question_id": it["question_id"], "group": it["group"],
                              **{c: out[c][i] for c in CONDITIONS}} for i, it in enumerate(items)]
                print(db, {c: round(float(np.mean([o["correct"] for o in out[c]])), 2) for c in CONDITIONS},
                      flush=True)
    finally:
        save_cache(chat.cache)
        if model.startswith("claude"):
            import anthropic_backend
            print("claude usage", anthropic_backend.USAGE, flush=True)
    if limit:
        return
    (RES / f"spider_agent_{model}{'_nested' if NESTED else ''}.json").write_text(json.dumps({**res, "per_question": per_q}, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gpt-4o-mini")
    ap.add_argument("--limit", type=int, default=None, help="tasks per database (smoke test)")
    ap.add_argument("--nested", action="store_true", help="audit CTEs and derived tables (writes *_nested.json)")
    a = ap.parse_args()
    global NESTED
    NESTED = a.nested
    extra = os.environ.get("EXTRA_ENV")                    # another project's .env: take only the Anthropic key
    if extra and Path(extra).expanduser().exists():
        for line in Path(extra).expanduser().read_text().splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                os.environ.setdefault("ANTHROPIC_API_KEY", line.split("=", 1)[1].strip().strip('"').strip("'"))
    env = ROOT / ".env"
    for line in env.read_text().splitlines() if env.exists() else []:
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    asyncio.run(main_async(a.model, a.limit))


if __name__ == "__main__":
    main()
