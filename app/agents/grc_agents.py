from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import os
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.audit import AuditTracer
from app.connectors.base import BaseConnector, EvidenceRecord


@dataclass
class AgentDecision:
    agent_name: str
    trace_id: str
    summary: dict[str, Any]


class EvidenceCollectionAgent:
    agent_name = "evidence_collector_agent"
    prompt_version = "v1.0.0"

    def __init__(self, db: Session) -> None:
        self.db = db
        self.tracer = AuditTracer(db)

    def collect_records(
        self,
        connectors: list[BaseConnector],
        *,
        trace_id: str | None = None,
        collected_at: datetime | None = None,
    ) -> tuple[list[EvidenceRecord], AgentDecision]:
        records: list[EvidenceRecord] = []
        with self.tracer.start_run(
            agent_name=self.agent_name,
            model_provider="anthropic" if os.getenv("ANTHROPIC_API_KEY") else "deterministic",
            model_name=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
            prompt_text="Collect normalized compliance evidence from configured connectors.",
            system_prompt_version=self.prompt_version,
            trace_id=trace_id,
            input_summary={"connectors": [c.collector_name for c in connectors]},
        ) as handle:
            for conn in connectors:
                batch = conn.collect(collected_at=collected_at)
                records.extend(batch)
                self.tracer.record_tool_call(
                    run_id=handle.run_id,
                    trace_id=handle.trace_id,
                    tool_name=f"connector.{conn.source_system}.collect",
                    request_payload={"collector_name": conn.collector_name},
                    response_payload={"count": len(batch)},
                    status="OK",
                )
            summary = {"collected_count": len(records), "sources": sorted({r.source_system for r in records})}
            handle.output_summary = summary
            return records, AgentDecision(self.agent_name, handle.trace_id, summary)


class RiskAnalysisAgent:
    agent_name = "risk_analyst_agent"
    prompt_version = "v1.0.0"

    def __init__(self, db: Session) -> None:
        self.db = db
        self.tracer = AuditTracer(db)

    def score_evidence(
        self,
        records: list[EvidenceRecord],
        *,
        trace_id: str | None = None,
        policy_id: UUID | None = None,
        policy_version: str | None = None,
    ) -> AgentDecision:
        findings: list[dict[str, Any]] = []
        for rec in records:
            norm = rec.normalized_payload
            reasons: list[str] = []
            if rec.source_system == "entra_id" and not norm.get("mfa_enforced", False):
                reasons.append("MFA_NOT_ENFORCED")
            if rec.source_system == "github" and not norm.get("branch_protection", False):
                reasons.append("BRANCH_PROTECTION_DISABLED")
            if rec.source_system == "hris" and not norm.get("active", True):
                reasons.append("INACTIVE_WORKER_ACCESS")
            if reasons:
                findings.append({"external_id": rec.external_id, "source": rec.source_system, "reasons": reasons})

        with self.tracer.start_run(
            agent_name=self.agent_name,
            model_provider="anthropic" if os.getenv("ANTHROPIC_API_KEY") else "deterministic",
            model_name=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
            prompt_text="Score evidence records for control violations and risk severity.",
            system_prompt_version=self.prompt_version,
            trace_id=trace_id,
            policy_id=policy_id,
            policy_version=policy_version,
            evidence_payload=[r.normalized_payload for r in records],
            input_summary={"record_count": len(records)},
        ) as handle:
            summary = {"risk_count": len(findings), "findings": findings}
            handle.output_summary = summary
            self.tracer.record_tool_call(
                run_id=handle.run_id,
                trace_id=handle.trace_id,
                tool_name="risk_scorer.evaluate_batch",
                request_payload={"record_count": len(records)},
                response_payload=summary,
                status="OK",
            )
            return AgentDecision(self.agent_name, handle.trace_id, summary)


class AuditReviewAgent:
    agent_name = "audit_reviewer_agent"
    prompt_version = "v1.0.0"

    def __init__(self, db: Session) -> None:
        self.db = db
        self.tracer = AuditTracer(db)

    def review_packet(
        self,
        *,
        trace_id: str,
        evaluation_status: str,
        reason_codes: list[str],
    ) -> AgentDecision:
        ready = evaluation_status == "PASS" and len(reason_codes) == 0
        with self.tracer.start_run(
            agent_name=self.agent_name,
            model_provider="anthropic" if os.getenv("ANTHROPIC_API_KEY") else "deterministic",
            model_name=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
            prompt_text="Verify control evaluation evidence completeness for audit readiness.",
            system_prompt_version=self.prompt_version,
            trace_id=trace_id,
            input_summary={"evaluation_status": evaluation_status, "reason_codes": reason_codes},
        ) as handle:
            summary = {"audit_ready": ready, "reason_count": len(reason_codes)}
            handle.output_summary = summary
            return AgentDecision(self.agent_name, handle.trace_id, summary)
