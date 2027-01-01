# Agentic GRC Platform Runbook

## Local & CI Verification
- Apply migrations idempotently: `./scripts/apply-migrations.ps1 -BackfillExisting`
- Run test suite: `pytest -v`
- Verify OPA Rego contracts and outbox queue health (`PENDING`, `RETRYING`, `DEAD_LETTER`).

## Recovery & Reconciliation
1. Inspect `outbox_jobs` for `DEAD_LETTER` rows and verify `last_error`.
2. Re-run evidence connectors with deterministic timestamps to confirm idempotency (`status: duplicate`).
3. Audit `agent_runs` and `tool_calls` via `/v1/audit/traces/{trace_id}`.
