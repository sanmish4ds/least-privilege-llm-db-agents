"""Agreement between the Spider 2.0 one-entity labels (spider_agent.ENTITY) and a second, blind labelling.

The blind labels (results/purpose_sql/spider_blind_labels.json) were made by a separate model instance
that saw only each task's question, database, protected columns and entity keys, not ENTITY. It also
reviewed whether each database's protected columns cover the per-person amounts the questions use.
Writes results/purpose_sql/spider_label_check.json.

    python experiments/purpose_sql/spider_label_check.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "guardrail-service"))
import spider_agent as s                                                       # noqa: E402

RES = HERE.parents[1] / "experiments" / "results" / "purpose_sql"


def main() -> None:
    blind = json.loads((RES / "spider_blind_labels.json").read_text())
    ids = sorted(k for k in blind if not k.startswith("_"))
    a = [i in s.ENTITY for i in ids]
    b = [blind[i]["label"] == "entity" for i in ids]
    n, agree = len(ids), sum(x == y for x, y in zip(a, b))
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    gaps = {db: v for db, v in blind["_protected_review"].items() if v != "agree"}
    out = {"n": n, "agree": agree, "kappa": round((agree / n - pe) / (1 - pe), 3),
           "entity_ours": sum(a), "entity_blind": sum(b),
           "disagreements": [i for i, x, y in zip(ids, a, b) if x != y],
           "protected_gaps": gaps}
    (RES / "spider_label_check.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
