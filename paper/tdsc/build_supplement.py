"""Resolve the supplement's references to the paper (labels defined in main.aux) and write
supplement_resolved.tex, which supplement.tex inputs. Run after main.tex has been compiled.

    python build_supplement.py && latexmk -pdf supplement.tex
"""
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
labels = {}
for m in re.finditer(r"\\newlabel\{([^}]*)\}\{\{", (HERE / "main.aux").read_text()):
    # the first field may hold nested braces, e.g. {\mbox {IV-C}}: read it to its matching brace
    text, i, depth = m.string, m.end(), 1
    j = i
    while depth:
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        j += 1
    labels[m.group(1)] = text[i:j - 1]
body = (HERE / "supplement_body.tex").read_text()
own = set(re.findall(r"\\label\{([^}]*)\}", body))


def sub(m):
    key = m.group(1)
    if key in own:
        return m.group(0)
    if key not in labels:
        raise SystemExit(f"unresolved reference to the paper: {key}")
    return labels[key]


(HERE / "supplement_resolved.tex").write_text(re.sub(r"\\ref\{([^}]*)\}", sub, body))
