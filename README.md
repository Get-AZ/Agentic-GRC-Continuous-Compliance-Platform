[![CI](https://github.com/Get-AZ/Agentic-GRC-Continuous-Compliance-Platform/actions/workflows/ci.yml/badge.svg)](https://github.com/Get-AZ/Agentic-GRC-Continuous-Compliance-Platform/actions/workflows/ci.yml)


## Architecture & Operations

- **Database:** PostgreSQL 17 (`grc` database on port `5433` via `grc-postgres`).
- **Check Constraints:** Status and severity columns enforce uppercase literals (`PASS`/`FAIL`, `HIGH`/`MEDIUM`/`LOW`/`CRITICAL`, `OPEN`/`IN_REMEDIATION`/`EXCEPTION_PENDING`/`RESOLVED`).
- **Append-Only Audit Trail:** `agent_runs` and `tool_calls` block `UPDATE` and `DELETE` via `prevent_audit_mutation()`, using single-insert completion in `AuditTracer` and `X-Trace-Id` propagation.
- **Workflows & Sweeps:** `outbox_jobs` uses `FOR UPDATE SKIP LOCKED` with exponential backoff and dead-lettering; `POST /v1/evaluations/sweep` expires lapsed exceptions back to `OPEN` and re-evaluates stale evidence.
- **Reporting & Integrity:** `GET /dashboard` provides a read-only summary; `GET /v1/audit/packets/{framework}` includes a canonical `packet_sha256` digest over the packet body.
