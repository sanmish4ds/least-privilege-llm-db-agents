#!/usr/bin/env bash
# Build the anonymized PoPETs 2027 submission and check the 12-page main-body limit.
# The main body ends at the "% End of the main body" marker in main.tex.
set -euo pipefail
cd "$(dirname "$0")"
sed 's/^% End of the main body (12-page limit)./\\makeatletter\\typeout{PTEND page \\thepage\\space col \\if@firstcolumn 1\\else 2\\fi}\\makeatother/' main.tex > probe.tex
latexmk -pdf -interaction=nonstopmode -halt-on-error probe.tex > /dev/null 2>&1
end=$(grep '^PTEND' probe.log)
rm -f probe.*
latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > build.log 2>&1
pages=$(grep -o 'main.pdf ([0-9]* pages' main.log | grep -o '[0-9]*' | tail -1)
mkdir -p submission
cp main.pdf submission/PETS2027-anonymous-submission.pdf
echo "built: ${pages} pages in total; main body ends on ${end#PTEND } (limit: page 12)"
