# Session-Level Inference Control for LLM Agents on Analytical Databases

Anonymized artifact for the PoPETs 2027 submission of the same title. It contains the gateway, the experiment code, the attacker and agent prompts, the cached LLM responses and every result file the paper's numbers come from.

| Path | Contents |
|---|---|
| `guardrail-service/guardrail/` | Gateway: `purpose.py` (aggregate-only policy and session audit), `mcp_gateway.py` (MCP proxy), `db_mcp_server.py`, `backends.py` (SQLite, PostgreSQL) |
| `guardrail-service/tests/` | Unit tests for the policy and the audit |
| `experiments/purpose_sql/` | TPC-H-shaped sessions, audit modes, adaptive and programmatic attackers, DP baseline, BIRD workloads and agents, Spider 2.0 agents, scaling |
| `experiments/vendors/` | Differencing attacks through Snowflake aggregation policies and BigQuery aggregation thresholds |
| `experiments/mcp_e2e/` | End-to-end MCP deployment on PostgreSQL 16, and the long-session run |
| `experiments/results/` | Result files and LLM caches |
| `paper/pets/` | Paper source (PoPETs 2027 template); generated number and table files are included |
| `review/` | Small probes for the filter test and join weights |

## Setup

```bash
cd guardrail-service && uv venv .venv \
  && uv pip install --python .venv/bin/python -r ../requirements-pinned.txt \
  && uv pip install --python .venv/bin/python --no-deps -e .
```

## Running

```bash
P=guardrail-service/.venv/bin/python
$P -m pytest -q guardrail-service/tests
$P experiments/purpose_sql/run_eval.py          # audit modes on the TPC-H-shaped sessions
$P experiments/purpose_sql/adaptive_attack.py   # adaptive LLM attackers (uses the cache; new calls need an API key)
$P experiments/purpose_sql/programmatic_attack.py
(cd paper/pets && bash build.sh)                # builds the paper and checks the 12-page main body
```

- The TPC-H-shaped data is regenerated from a fixed seed (`experiments/purpose_sql/tpch_db.py`, `sessions.py`).
- BIRD and Spider 2.0 are not redistributed. Set `BIRD_DIR` to a local copy.
- LLM reruns read API keys from a `.env` file, which is not included. The cached responses in `experiments/results/` reproduce the reported runs without new calls.
- Snowflake and BigQuery runs need your own accounts. Credentials are read from environment variables, and none are included.
- The scripts that write the paper's number files (`experiments/make_journal_tex.py`, `experiments/mcp_e2e/make_scale_tex.py`) target the paper folders of the full repository. Their outputs are already copied into `paper/pets/`.
