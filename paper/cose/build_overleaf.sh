#!/usr/bin/env bash
# Build a self-contained Overleaf project zip for the Computers & Security version and check that it
# compiles from a clean copy. Shared inputs are symlinks into ../pvldb; cp -L copies their contents.
set -euo pipefail
cd "$(dirname "$0")"
OUT=overleaf
FILES="main.tex journal_numbers.tex tab_gap.tex tab_vendor_k.tex numbers.tex split_numbers.tex new_numbers.tex support_numbers.tex agent_numbers.tex vendor_numbers.tex scale_numbers.tex references.bib"
rm -rf "$OUT/project" && mkdir -p "$OUT/project/figures" "$OUT/project/tables"
cp -L $FILES "$OUT/project/"
cp -L figures/*.pdf "$OUT/project/figures/"
cp -L tables/*.tex "$OUT/project/tables/"
( cd "$OUT/project" && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > ../clean_build.log 2>&1 )
pages=$(grep -o 'main.pdf ([0-9]* pages' "$OUT/project/main.log" | grep -o '[0-9]*' | tail -1)
( cd "$OUT/project" && latexmk -c > /dev/null 2>&1; rm -f main.bbl )
rm -f "$OUT/cose-overleaf.zip"
( cd "$OUT/project" && zip -qr ../cose-overleaf.zip $FILES figures tables )
echo "clean build OK, ${pages:-?} pages -> $OUT/cose-overleaf.zip"
