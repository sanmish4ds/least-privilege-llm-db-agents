"""Write paper/pvldb/split_numbers.tex from bird_rewrite.json.

    python experiments/purpose_sql/make_split_tex.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
res = json.loads((ROOT / "experiments/results/purpose_sql/bird_rewrite.json").read_text())
OUT = ROOT / "paper/pvldb/split_numbers.tex"

lines = []
for db, tag in (("financial", "fin"), ("debit_card_specializing", "debit")):
    s = res[db]["linear_split"]
    lines.append(f"\\newcommand{{\\N{tag}refsplit}}{{{100 * s['query_refusal_rate']:.1f}}}")
    lines.append(f"\\newcommand{{\\N{tag}singlesplit}}{{{s['single_query_refused_total']}}}")
    lines.append(f"\\newcommand{{\\N{tag}hitsplit}}{{{100 * s['session_hit_rate']:.1f}}}")
OUT.write_text("\n".join(lines) + "\n")
print(OUT.read_text())
