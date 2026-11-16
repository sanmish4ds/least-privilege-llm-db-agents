#!/usr/bin/env bash
# Build a self-contained Overleaf project zip for the IEEE TDSC version (paper and supplementary
# material) and check that both compile from a clean copy. Shared inputs are symlinks; cp -L copies them.
set -euo pipefail
cd "$(dirname "$0")"
OUT=overleaf
PY=../../guardrail-service/.venv/bin/python
FILES="main.tex supplement.tex supplement_body.tex supplement_resolved.tex build_supplement.py journal_numbers.tex tab_gap.tex tab_vendor_k.tex numbers.tex split_numbers.tex new_numbers.tex support_numbers.tex agent_numbers.tex vendor_numbers.tex scale_numbers.tex references.bib"
latexmk -pdf -interaction=nonstopmode main.tex > /dev/null 2>&1
$PY build_supplement.py
rm -rf "$OUT/project" && mkdir -p "$OUT/project/figures" "$OUT/project/tables"
cp -L $FILES "$OUT/project/"
cp -L figures/*.pdf "$OUT/project/figures/"
cp -L tables/*.tex "$OUT/project/tables/"
( cd "$OUT/project" && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > ../clean_build.log 2>&1 \
  && latexmk -pdf -interaction=nonstopmode -halt-on-error supplement.tex > ../clean_build_supp.log 2>&1 )
pm=$(grep -o 'main.pdf ([0-9]* pages' "$OUT/project/main.log" | grep -o '[0-9]*' | tail -1)
ps=$(grep -o 'supplement.pdf ([0-9]* pages' "$OUT/project/supplement.log" | grep -o '[0-9]*' | tail -1)
cp "$OUT/project/main.pdf" "$OUT/tdsc-main.pdf"; cp "$OUT/project/supplement.pdf" "$OUT/tdsc-supplement.pdf"
( cd "$OUT/project" && latexmk -c main.tex > /dev/null 2>&1; latexmk -c supplement.tex > /dev/null 2>&1; rm -f main.bbl supplement.bbl )
rm -f "$OUT/tdsc-overleaf.zip"
( cd "$OUT/project" && zip -qr ../tdsc-overleaf.zip $FILES figures tables )
echo "clean build OK: paper ${pm:-?} pages, supplement ${ps:-?} pages -> $OUT/tdsc-overleaf.zip"
