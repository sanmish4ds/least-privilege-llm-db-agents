# IEEE TDSC submission: what to upload and what to type

Submit through the ScholarOne or IEEE Author Portal link on the TDSC author page:
https://www.computer.org/csdl/journal/tq/write-for-us/15068
You sign in, accept the terms and press Submit yourself.

## Files to upload

| File | ScholarOne designation | Notes |
|---|---|---|
| `Mishra-TDSC-manuscript.pdf` | Main Document | 12 pages including references (the regular-paper limit). Keep it first in the file order. |
| `Mishra-TDSC-supp.pdf` | Supplemental Material | Proofs, Tables S1–S6, Figures S1–S3. It has to be a separate file from the main paper. |
| `Mishra-TDSC-cover-letter.pdf` | Cover Letter | One page. |
| `Mishra-TDSC-latex-source.zip` | Not needed now | LaTeX source for the final version after acceptance. Upload it now only if the form asks for source files. |

## Form fields

- **Manuscript type:** Regular Paper
- **Title:** Session-Level Inference Control for LLM Agents on Analytical Databases
- **Running head (if asked):** Session-Level Inference Control for LLM Agents
- **Authors, in this order:**
  1. Sanjay Mishra (corresponding). Independent Researcher, Raleigh, NC, USA. sanmish4@icloud.com. ORCID 0009-0006-7854-996X
  2. Divya Chukkapalli. Independent Researcher, Raleigh, NC, USA. divya.95j@gmail.com. ORCID 0009-0005-4691-3395
  
  IEEE requires an ORCID for every author. ScholarOne will email Divya to confirm co-authorship.
- **Keywords as printed in the paper:** Inference control, query auditing, statistical databases, LLM agents, text-to-SQL, data privacy
- **ScholarOne keyword picker (ACM taxonomy):** choose at least three of the closest matches, for example:
  - Security and privacy → Database and storage security / Data anonymization and sanitization / Privacy-preserving protocols
  - Information systems → Data management systems / Query languages (SQL)
  - Computing methodologies → Natural language processing
- **Abstract** (200 words, within the 100–200 limit; paste as plain text):

> Agents built on large language models (LLMs) write SQL against analytical databases for analysts. Some data, such as customer balances, may be released only in aggregate, and analytical databases enforce this one query at a time, for example with a minimum group size. But answers combine: two averages whose groups differ by one customer give that customer's balance. Through the aggregation controls of Snowflake and BigQuery, four such attacks recovered every target's exact value. We present a session audit in a gateway in front of the agent's SQL tool. It records which individuals each answer covered and refuses a query whose answer, combined with earlier ones, would single out fewer than a set number of people; other answers are returned exactly. Behind the gateway every attack we ran failed on Snowflake, BigQuery and PostgreSQL, including adaptive LLM attackers and a programmatic attacker that knows the rules, at the benign cost of a per-query minimum group size. On human-written BIRD questions, LLM agents lost no significant accuracy on the questions the gateway admits. On longer Spider 2.0 tasks a stronger agent solved a quarter fewer, because those tasks take ratios, clamps or rankings of totals over one or a few people.

## Questions the form asks

- **Previously published or under review elsewhere?** No. This is true only if no version (PVLDB, TKDE or Computers & Security) is submitted or under review anywhere. Confirm this before you answer.
- **Preprint (e.g., arXiv)?** Disclose one if it exists. IEEE allows preprints.
- **Double-anonymous review?** Not offered by TDSC. The paper shows author names, which is correct.
- **Funding:** None.
- **Conflicts of interest:** None.
- **Human or animal subjects:** None.
- **Open Access:** Choose traditional (no fee) unless you want to pay the open-access charge.
- **Suggested or excluded reviewers:** optional. Only name people with no conflict of interest.

## Limits checked against the official pages (November 2026)

- 12 pages including references and biographies. Overlength pages after acceptance cost $220 each, up to 18 pages.
- Abstract of 100–200 words, with no math and no references.
- Biographies are not needed at submission. After acceptance, add a biography and photo for each author. They count toward the 12 pages.
- AI use is disclosed in the Acknowledgments, naming the tool and the sections where it was used.
- Each author may submit at most two papers a month to TDSC. No co-authors can be added during revision.
- Template: IEEE Template Selector → TDSC → Original Research → LaTeX (`\documentclass[lettersize,journal]{IEEEtran}`).
