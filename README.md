![Agentic GRC Continuous Compliance Platform](docs/assets/agentic-grc-banner.png)

[![CI](https://github.com/Get-AZ/Agentic-GRC-Continuous-Compliance-Platform/actions/workflows/ci.yml/badge.svg)](https://github.com/Get-AZ/Agentic-GRC-Continuous-Compliance-Platform/actions/workflows/ci.yml)

# Agentic-GRC-Continuous-Compliance-Platform

Continuous compliance and Governance, Risk, and Compliance (GRC) platform that ingests normalized evidence from identity, cloud, code, and HRIS sources, evaluates bitemporal control posture via Open Policy Agent (OPA) Rego policies, coordinates audited agent workflows, and produces immutable audit trails and evidence packets.

- **Repository:** `Get-AZ/Agentic-GRC-Continuous-Compliance-Platform`
- **Release:** [`v0.2.0`](https://github.com/Get-AZ/Agentic-GRC-Continuous-Compliance-Platform/releases/tag/v0.2.0) (`main` @ `0d8482c`)
- **Walkthrough Asset:** `demo-walkthrough-silent.mp4` (attached to `v0.2.0`, SHA-256 `b2f93fdadb1614d1cfa9fdc70dbd2b51955403a4381f25bc0ac0cf7e3da653d4`)

---

## Purpose

Traditional GRC programs rely on periodic spreadsheets and point-in-time screenshots that go stale immediately. This platform establishes a repeatable, verifiable compliance pipeline:

- **Deterministic ingestion:** Deduplicate incoming evidence using idempotency keys and canonical payload hashing.
- **Bitemporal evaluation:** Track both when evidence became effective (`effective_from`) and when it was evaluated/superseded (`evaluated_at`, `superseded_at`) without rewriting history.
- **Policy-as-code enforcement:** Separate control logic into versioned Rego policies with safe fallback handling.
- **Auditable agent execution:** Record every agent run, prompt digest, policy version, and tool call in PostgreSQL via `AuditTracer`.

---

## What It Does

- **Connectors (`app/connectors/`):** Collect and normalize evidence across Azure, Entra ID, GitHub, and HRIS sources with idempotent ingest payloads (`created` on first ingest, `duplicate` on replay).
- **Ingestion & Outbox (`app/main.py`, `app/workflows.py`):** Expose `/v1/evidence/ingest` and durable outbox processing with retry backoff and `DEAD_LETTER` transition tracking.
- **Policy-as-Code (`policies/`):**
  - `policies/branch_protection.rego` â€” GitHub branch protection and required review checks (`GH-BR-001` alignment).
  - `policies/iam_mfa.rego` â€” Entra ID MFA enforcement and PIM eligibility checks.
  - `policies/exceptions_ttl.rego` â€” Exception approval status, expiration, and maximum TTL enforcement.
- **Bitemporal Evaluator (`app/evaluator.py`):** Queries OPA (`/v1/data/...`) with deterministic fallback rules, supersedes prior active evaluations, opens `OPEN` findings on `FAIL`, and resolves them when posture returns to `PASS`.
- **Audited Agents (`app/agents/grc_agents.py`, `app/audit.py`):**
  - `EvidenceCollectionAgent` â€” Collects connector records and logs tool-call counts/hashes.
  - `RiskAnalysisAgent` â€” Scores violations across IAM, repository, and HRIS evidence.
  - `AuditReviewAgent` â€” Evaluates packet readiness against control status and reason codes.
- **Reporting & Audit APIs (`app/reporting.py`, `/v1/audit/*`):** Supports exception approval workflows, audit packet digests, and trace inspection (`/v1/audit/runs`, `/v1/audit/traces/{trace_id}`).
- **Infrastructure & Docs (`infra/terraform/main.tf`, `docs/`):** Baseline Terraform scaffold plus operational runbook (`docs/runbook.md`) and technical case study (`docs/case-study.md`).

---

## Architecture & Operations

- **Database:** PostgreSQL 17 (`grc` database on port `5433` via `grc-postgres`).
- **Check Constraints:** Status and severity columns enforce uppercase literals (`PASS`/`FAIL`, `HIGH`/`MEDIUM`/`LOW`/`CRITICAL`, `OPEN`/`IN_REMEDIATION`/`EXCEPTION_PENDING`/`RESOLVED`).
- **Append-Only Audit Trail:** `agent_runs` and `tool_calls` block `UPDATE` and `DELETE` via `prevent_audit_mutation()`, using single-insert completion in `AuditTracer` and `X-Trace-Id` propagation.
- **Workflows & Sweeps:** `outbox_jobs` uses `FOR UPDATE SKIP LOCKED` with exponential backoff and dead-lettering; `POST /v1/evaluations/sweep` expires lapsed exceptions back to `OPEN` and re-evaluates stale evidence.
- **Reporting & Integrity:** `GET /dashboard` provides a read-only summary; `GET /v1/audit/packets/{framework}` includes a canonical `packet_sha256` digest over the packet body.

---

## Findings, Evidence & Results

### Verification & Release Results (`v0.2.0`)

| Check / Artifact | Result | Notes |
| :--- | :--- | :--- |
| **Local `pytest` suite** | **12/12 passed** (~15.8s) | Covers connectors, bitemporal evaluations, migrations, Rego TTL contract, audit immutability, outbox DLQ, agents, and docs/recovery tests. |
| **GitHub Actions CI (`main`)** | **Success** (Run `53197750430`) | Verified on commit `0d8482c` after merging PRs #20â€“#22. |
| **Connector idempotency** | **Verified** | First ingest returns `created`; replay with matching key returns `duplicate` and the same `evidence_id`. |
| **Outbox DLQ recovery** | **Verified** | Exhausting `max_attempts` transitions jobs to `DEAD_LETTER` for operator inspection and replay. |
| **Release walkthrough** | **Attached** | `demo-walkthrough-silent.mp4` uploaded to `v0.2.0` after stripping unrelated audio. |

### Evidence & Finding Lifecycle

1. **Ingest:** Connector emits normalized evidence + `idempotency_key` -> persisted in `evidence_envelopes`.
2. **Evaluate:** `run_bitemporal_evaluation` records a `ControlEvaluation` (`PASS` or `FAIL`) with `reason_codes` and closes any prior `superseded_at IS NULL` row for `(asset_id, policy_id)`.
3. **Finding State:** `FAIL` opens a `Finding` (`OPEN`, severity-mapped) if none is open; subsequent `PASS` transitions open findings to `RESOLVED` with `resolved_at`.
4. **Auditability:** `agent_runs` and `tool_calls` store SHA-256 hashes of prompts, evidence payloads, requests, and responses tied to `trace_id`.

---

## Quick Start

```powershell
# 1. Activate virtual environment and configure Postgres
.\.venv\Scripts\Activate.ps1
$env:DATABASE_URL = "postgresql+psycopg://postgres:password@127.0.0.1:5433/grc"

# 2. Apply migrations (if needed)
.\scripts\apply-migrations.ps1 -BackfillExisting

# 3. Run the full test suite
pytest -v


## Targeted Verification Commands

pytest -v tests\test_connectors.py
pytest -v tests\test_agents_and_policies.py tests\test_audit_trail.py tests\test_policy_contract.py
pytest -v tests\test_reliability_and_docs.py tests\test_workflows_and_reporting.py


## Repository Layout

app/
  agents/grc_agents.py          # EvidenceCollectionAgent, RiskAnalysisAgent, AuditReviewAgent
  connectors/                   # Azure, Entra ID, GitHub, HRIS connectors
  audit.py                      # AuditTracer, AgentRun, ToolCall, /v1/audit routes
  evaluator.py                  # OPA client, fallback rules, bitemporal finding transitions
  workflows.py                  # Durable outbox enqueue, claim, retry/backoff, DLQ
db/migrations/                  # Schema and backfill migrations (001-005)
docs/
  runbook.md                    # Operational verification & DLQ recovery guide
  case-study.md                 # Architecture & milestone summary
infra/terraform/main.tf         # Baseline deployment scaffold
policies/
  branch_protection.rego        # GitHub branch protection policy
  iam_mfa.rego                  # Entra ID MFA/PIM policy
  exceptions_ttl.rego           # Exception TTL & approval policy
tests/                          # 12 pytest suites covering end-to-end contracts