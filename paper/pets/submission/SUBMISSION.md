# PETS 2027 (PoPETs Issue 3) submission

- **Deadline:** November 30, 2026, 23:59 Anywhere on Earth. This deadline is firm.
- **Submission site (HotCRP):** https://submit.petsymposium.org/ (choose the 2027 Issue 3 site)
- **Rebuttal:** January 12–18, 2027
- **Decision:** February 1, 2027
- **Fees:** none. PoPETs charges no article or submission fees.

You create the HotCRP account, fill in the form and press Submit yourself.

## Before you submit (required)

1. **Make the anonymous code link.** Without it, the Open Science section shows `[ANONYMOUS-LINK]`.
   - Go to https://anonymous.4open.science, sign in with GitHub, and anonymize `least-privilege-llm-db-agents`.
   - Add these as words to hide: `sanmish4ds`, `Sanjay`, `Mishra`, `Divya`, `Chukkapalli`, `sanmish4`, `Raleigh`.
   - Then paste the link it gives you into `main.tex`, replacing `[ANONYMOUS-LINK]`, and run `bash build.sh`.
2. **Confirm no double submission.** The paper must not be under review anywhere else, TDSC included. PoPETs shares submission data with other venues to detect this.

## File to upload

- `PETS2027-anonymous-submission.pdf`
  - 14 pages in total. The main body ends on page 12, within the 12-page limit.
  - The three required sections (Ethical Considerations, Open Science, AI Use), the references and Appendix A (proofs) are outside the limit.
  - It is anonymized: no author names or emails, the acknowledgments are hidden, and I checked that the PDF's text and metadata contain neither author's name.

## HotCRP form

- **Title:** Session-Level Inference Control for LLM Agents on Analytical Databases
- **Authors:** enter both. HotCRP keeps them hidden from reviewers.
  1. Sanjay Mishra, Independent Researcher, sanmish4@icloud.com
  2. Divya Chukkapalli, Independent Researcher, divya.95j@gmail.com
- **Abstract** (paste as plain text):

> Agents built on large language models (LLMs) write SQL against analytical databases for analysts. Some data, such as customer balances, may be released only in aggregate, and analytical databases enforce this one query at a time, for example with a minimum group size. But answers combine: two averages whose groups differ by one customer give that customer's balance. Through the aggregation controls of Snowflake and BigQuery, four such attacks recovered every target's exact value. We present a session audit in a gateway in front of the agent's SQL tool. It records which individuals each answer covered and refuses a query whose answer, combined with earlier ones, would single out fewer than a set number of people; other answers are returned exactly. Behind the gateway every attack we ran failed on Snowflake, BigQuery and PostgreSQL, including adaptive LLM attackers and a programmatic attacker that knows the rules, at the benign cost of a per-query minimum group size. On human-written BIRD questions, LLM agents lost no significant accuracy on the questions the gateway admits. On longer Spider 2.0 tasks a stronger agent solved a quarter fewer, because those tasks take ratios, clamps or rankings of totals over one or a few people.

- **Paper type:** regular research paper (not SoK)
- **Topics:** pick the closest matches from the list, such as inference attacks or statistical disclosure control, privacy in databases, and privacy of machine learning or LLM systems.
- **Conflicts of interest:** mark any PC member who shares your affiliation, was your advisor or advisee, or co-authored with you in the last two years. Divya is a co-author, so she is not entered as a conflict.
- **Code and data release:** yes. It is described in the Open Science section.

## Notes

- There is no cover letter. PETS does not use one.
- A preprint such as arXiv is allowed. The program committee ignores it.
- If the decision is "Revise", the revised paper may have 13 main-body pages.
- After acceptance, the camera-ready version uses `camera-ready-template-2027.zip`, with names and acknowledgments shown.
