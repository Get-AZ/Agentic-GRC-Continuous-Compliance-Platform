# Technical Case Study: Agentic GRC Continuous Compliance

## Architecture Highlights
- Idempotent evidence ingestion (`SHA-256` payloads + `idempotency_key` deduplication).
- Bitemporal control evaluation with OPA Rego policy contracts and fallback guards.
- Immutable audit trails linking agent runs, tool calls, and finding transitions.

## Current Milestone
- Stabilized CI and migration backfill through `v0.1.4` and PRs #17?#21.
