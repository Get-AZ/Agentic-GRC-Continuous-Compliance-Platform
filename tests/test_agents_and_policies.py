from datetime import datetime, timezone
from pathlib import Path

from app.agents import AuditReviewAgent, EvidenceCollectionAgent, RiskAnalysisAgent
from app.connectors import EntraIdConnector, GitHubConnector
from app.db import SessionLocal


def test_rego_policies_exist_and_agents_emit_traced_runs() -> None:
    assert Path("policies/branch_protection.rego").exists()
    assert Path("policies/iam_mfa.rego").exists()

    ts = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    connectors = [
        EntraIdConnector([{"id": "u-1", "type": "iam_principal", "mfa_enforced": False, "pim_eligible": True}]),
        GitHubConnector([{"id": "org/repo", "type": "repository", "branch_protection": False, "required_reviews": 1}]),
    ]

    with SessionLocal() as db:
        collector = EvidenceCollectionAgent(db)
        records, collect_res = collector.collect_records(connectors, collected_at=ts)
        assert collect_res.summary["collected_count"] == 2

        risk_agent = RiskAnalysisAgent(db)
        risk_res = risk_agent.score_evidence(records, trace_id=collect_res.trace_id)
        assert risk_res.summary["risk_count"] == 2

        reviewer = AuditReviewAgent(db)
        review_res = reviewer.review_packet(
            trace_id=collect_res.trace_id,
            evaluation_status="FAIL",
            reason_codes=["MFA_NOT_ENFORCED", "BRANCH_PROTECTION_DISABLED"],
        )
        assert review_res.summary["audit_ready"] is False
