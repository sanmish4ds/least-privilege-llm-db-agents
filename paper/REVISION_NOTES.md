# Revision notes

These notes describe the PVLDB manuscript on `cursor/pvldb-revision-3de2`. The TKDE manuscript in `paper/tkde/` was not edited. Author: Sanjay Mishra, Independent Researcher. No employer is listed.

## Status of this interim push

The free presentation fixes below are in `paper/pvldb/main.tex`. The 1,000,000-customer PostgreSQL replay is **incomplete**. The manuscript does not report 1,000,000-customer timings, and it does not reuse the old unlogged figures (471 of 2,942 checks over 1 s, maximum 231 s).

Paid experiments were not run: BIRD agent study, Spider 2.0, Snowflake, and BigQuery. Spend remains **$0**.

## What changed in the manuscript

- Repository bookkeeping is gone from the abstract and body. The evaluation scope is PostgreSQL, SQLite, and DuckDB.
- Stale setup text is gone: the unused “200 random target customers / 1,600-query mixes”, the unevaluated “final gateway” baseline, and the claim that the figures call differencing “tracker”.
- PIMENTO is described as differential privacy plus contextual integrity for natural-language analytics over text grounded in a relational database. It is not described as a minimum-frequency rule.
- Aggregate provenance cites Amsterdamer, Deutch, and Tannen, PODS 2011, pp. 153–164, DOI 10.1145/1989284.1989302.
- The 14.0 ms versus 53.7 ms gap is explained from `experiments/results/mcp_e2e/per_query.json`. On the 2,616 executed queries, the median check, execute, and transport times are 1.5, 11.5, and 1.0 ms. Those medians sum to 14.0 ms. The median of the per-query sum is 53.7 ms, which equals the median round trip. The check includes the entity-set rewrite; 644 of those checks exceed 100 ms, and the mean executed check is 181 ms. Transport stays near 1 ms.
- Declarations and Data and Code Availability are restored in the manuscript.
- Appendix material that fits is in the body: BIRD refusal reasons, the rank-test counterexample, DuckDB timings, and the Laplace-plus-noisy-count result. The DP text no longer says that no budget gave both useful answers and protection. At \(\varepsilon=100\), the noisy-count run has median relative error 1.8%, 77.4% of released answers within 5%, and attacker success 11.2%, against an uninformed prior of 11.5%.
- Unlogged BIRD claims are removed: the combination-test sentence, the conditional-split rows, and the 30/7/3 refusal classification.
- The conclusion is rewritten. It no longer ends on “a sum of two customers, when answered, is a sum,” and it does not say that vendors or Spider 2.0 were unmeasured because of the repository.

## Page count

Compiled with pdfLaTeX and the PVLDB Vol. 20 template: **13 pages total**. Declarations end on page 12 and the reference list starts on page 12, so the body fits the 12-page limit excluding references. No undefined citations.

## 1,000,000-customer replay

A local PostgreSQL database with 1,000,000 customers, 10,000,000 orders, and 30,002,256 line items was loaded with `experiments/mcp_e2e/load_tpch_pg.py --customers 1000000`. The same 260 sessions are being replayed by `experiments/mcp_e2e/run_e2e.py`. The run checkpoints each session and is incomplete. No partial library checkpoint is a paper result.

The earlier Overleaf table in `paper/pvldb/tables/e2e_1m.tex` is not input by `main.tex` and is not a result of this replay.

## Still pending

- Completed 1,000,000-customer PostgreSQL replay and any numbers from its finished log.
- BIRD agent study.
- Spider 2.0.
- Snowflake and BigQuery, including \(k=3,5,10\).
- Adaptive arm against the combination test, and the padded \(m\)-customer sums.
- Count-after-filter minimum-group baseline and padded bisection.

## What the paper uses

Finance-session audit rates, session-alarm rates, cached adaptive attackers, BIRD gold-query refusals, the Laplace baseline, the 150,000-customer MCP replay, and the 50,000-entity scaling rows come from files under `experiments/results/`. The 100-target portfolio, the two-customer sum, the rational rank comparison, the DuckDB timings, and the Laplace-plus-noisy-count run come from the revision scripts, via `revision_numbers.tex`.
