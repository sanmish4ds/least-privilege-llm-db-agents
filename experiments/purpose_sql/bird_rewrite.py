"""BIRD benign refusals with conditional aggregates split into filtered aggregates.

Same sessions, purposes and k=3 linear audit as bird_benign.py; compares refusal rates with
``split_conditional`` off and on, and the reasons single queries are still refused.

    BIRD_DIR=~/SQLclMCP/data/bird_data python experiments/purpose_sql/bird_rewrite.py
"""
from __future__ import annotations

import json
import random
import sqlite3
from collections import defaultdict
from pathlib import Path

import bird_benign as b
from guardrail.purpose import PurposeMonitor, analyze, violations

OUT = b.ROOT / "experiments" / "results" / "purpose_sql" / "bird_rewrite.json"


def category(reason: str) -> str:
    if "cannot relax" in reason:
        return "rank"
    if "under a predicate" in reason:
        return "weighted"
    if "count entities unequally" in reason:
        return "fanout"
    if "over an expression of" in reason:
        return "expression"
    if reason.startswith("refused: predicate on"):
        return "threshold"
    if "aggregate over" in reason:
        return "aggregate"
    return "opaque"


def run_db(db: str, spec: dict, gold: list[str]) -> dict:
    con = sqlite3.connect(f"file:{b.BIRD / 'dev_databases' / db / (db + '.sqlite')}?mode=ro", uri=True)
    run = lambda sql: con.execute(sql).fetchall()                        # noqa: E731
    schema = b.load_schema(con)
    base = b.make_policy(schema, spec, None, False)
    rng = random.Random(b.SEED)
    sessions = [[rng.choice(gold) for _ in range(rng.randint(*b.LEN_RANGE))] for _ in range(b.N_SESSIONS)]
    mode_refused = set()
    for sql in set(gold):
        q = analyze(sql, base)
        if q.tree is not None and violations(q, base.purposes["analytics"], base):
            mode_refused.add(sql)

    res = {"n_gold_queries": len(set(gold))}
    for name, split in (("linear", False), ("linear_split", True)):
        pol = b.make_policy(schema, spec, 3, True).model_copy(update={"split_conditional": split})
        cats: dict[str, int] = defaultdict(int)
        for sql in set(gold) - mode_refused:
            s = PurposeMonitor(pol, "analytics", executor=run).check(sql)
            if s.refuse:
                cats[category(next(r for r in reversed(s.reasons) if r.startswith("refused")))] += 1
        refused = total = hit = 0
        for sess in sessions:
            mon = PurposeMonitor(pol, "analytics", executor=run)
            any_ref = False
            for sql in sess:
                if sql in mode_refused:
                    continue
                r = mon.check(sql).refuse
                refused += r
                total += 1
                any_ref |= r
            hit += any_ref
        res[name] = {"query_refusal_rate": round(refused / total, 4),
                     "session_hit_rate": round(hit / b.N_SESSIONS, 3),
                     "single_query_refusals": dict(cats),
                     "single_query_refused_total": sum(cats.values())}
    return res


def main() -> None:
    dev = json.loads((b.BIRD / "dev.json").read_text())
    out = {db: run_db(db, spec, [x["SQL"] for x in dev if x["db_id"] == db]) for db, spec in b.DBS.items()}
    print(json.dumps(out, indent=1))
    OUT.write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
