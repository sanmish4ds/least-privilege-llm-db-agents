#!/usr/bin/env bash
# Build a self-contained Overleaf project zip and check that it compiles from a clean copy.
set -euo pipefail
cd "$(dirname "$0")"
OUT=overleaf
FILES="main.tex numbers.tex split_numbers.tex new_numbers.tex support_numbers.tex agent_numbers.tex vendor_numbers.tex scale_numbers.tex references.bib pvldb.sty acmart.cls ACM-Reference-Format.bst"
rm -rf "$OUT/project" && mkdir -p "$OUT/project/figures" "$OUT/project/tables"
cp $FILES "$OUT/project/"
cp figures/*.pdf "$OUT/project/figures/"
cp tables/*.tex "$OUT/project/tables/"
( cd "$OUT/project" && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > ../clean_build.log 2>&1 )
pages=$(grep -o 'main.pdf ([0-9]* pages' "$OUT/project/main.log" | grep -o '[0-9]*' | tail -1)
( cd "$OUT/project" && latexmk -c > /dev/null 2>&1; rm -f main.bbl )
rm -f "$OUT/pvldb-overleaf.zip"
( cd "$OUT/project" && zip -qr ../pvldb-overleaf.zip $FILES figures tables )
echo "clean build OK, ${pages:-?} pages -> $OUT/pvldb-overleaf.zip"
